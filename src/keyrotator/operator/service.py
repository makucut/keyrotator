from __future__ import annotations

import json
import platform
import re
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Protocol

from keyrotator.access.authorizer import AuthorizationIdentity, Authorizer
from keyrotator.access.handoff import HandoffService, parse_handoff_ttl
from keyrotator.access.resolver import KeyResolver
from keyrotator.access.secret_store import (
    MacOSKeychainSecretStore,
    SecretRead,
    SecretWrite,
    keychain_secret_service,
)
from keyrotator.auth.human import (
    HumanAuthenticationResult,
    MacLocalAuthenticationAuthenticator,
)
from keyrotator.auth.enrollments import (
    AgentEnrollmentService,
    AgentEnrollmentInvalidError,
    AgentEnrollmentUsedError,
)
from keyrotator.auth.session import HumanSession, SessionManager
from keyrotator.errors import (
    AuthorizationRequiredError,
    HandoffCodeTTLInvalidError,
    HandoffDescriptionInvalidError,
    KeyNotAvailableError,
    KeyrotatorError,
)
from keyrotator.keychain import KeychainClient
from keyrotator.operator.groups import KeyGroupService
from keyrotator.operator.management import OpenRouterManagementKeyStore
from keyrotator.providers.models import SecretMaterial
from keyrotator.providers.openrouter import (
    OpenRouterCredentialInspection,
    OpenRouterRotationAdapter,
    ProviderCredentialInvalidError,
)
from keyrotator.rotation.adapters import (
    AdapterCredentialStore,
    BoundOpenRouterAdapter,
    RotationProviderPreset,
    adapter_credential_service,
    build_openrouter_adapter,
    list_provider_presets,
    provider_preset,
)
from keyrotator.rotation.service import RotationService
from keyrotator.rotation.scheduler import RotationScheduler
from keyrotator.rotation.backends import (
    BackendRegistration,
    default_backend_registry,
)
from keyrotator.state.audit import AuditService, append_event
from keyrotator.state.db import database_connection
from keyrotator.state.handoff import HandoffCodeRepository
from keyrotator.state.agents import AgentNameConflictError
from keyrotator.state.migrate import default_database_path, initialize_database
from keyrotator.state.rotation_adapters import (
    KeyRotationBinding,
    RotationAdapterRecord,
    RotationAdapterRepository,
)
from keyrotator.state.schema import metadata_json


_KEY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PROVIDER_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_ENV_VAR = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_CREDENTIAL_LIKE_TEXT = re.compile(
    r"(?:"
    r"\bkrh1\.[A-Za-z0-9._-]{16,}"
    r"|\bsk-[A-Za-z0-9_-]{12,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[A-Za-z0-9_-]{20,}"
    r")"
)


class OperatorInputInvalidError(KeyrotatorError):
    code = "OPERATOR_INPUT_INVALID"


class OperatorRequestTooLargeError(OperatorInputInvalidError):
    code = "OPERATOR_REQUEST_TOO_LARGE"


class OperatorAuthenticationFailedError(KeyrotatorError):
    code = "OPERATOR_AUTH_FAILED"


class OperatorKeyConflictError(KeyrotatorError):
    code = "OPERATOR_KEY_CONFLICT"


class OperatorKeyValidationError(KeyrotatorError):
    code = "OPERATOR_KEY_VALIDATION_FAILED"


class OpenRouterManagementKeyInvalidError(KeyrotatorError):
    code = "OPENROUTER_MANAGEMENT_KEY_INVALID"


class OperatorRotationUnavailableError(KeyrotatorError):
    code = "OPERATOR_ROTATION_UNAVAILABLE"


class RotationAdapterConflictError(KeyrotatorError):
    code = "ROTATION_ADAPTER_CONFLICT"


class RotationAdapterInvalidError(KeyrotatorError):
    code = "ROTATION_ADAPTER_INVALID"


class RotationBindingInvalidError(KeyrotatorError):
    code = "ROTATION_BINDING_INVALID"


class HumanAuthProtocol(Protocol):
    def authenticate(self, reason: str) -> HumanAuthenticationResult:
        """Authenticate the local human."""


class RotationProtocol(Protocol):
    def plan(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        backend_name: str,
    ) -> dict[str, object]:
        """Create one rotation plan."""

    def apply(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        backend_name: str,
        plan_digest: str,
        idempotency_id: str,
    ) -> dict[str, object]:
        """Apply one rotation plan."""


class HandoffProtocol(Protocol):
    def issue(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        code_sink: Callable[[str], None],
        ttl_seconds: int,
        description: str,
    ) -> Any:
        """Issue one metadata-recorded handoff capability."""

    def revoke(
        self,
        identity: AuthorizationIdentity,
        *,
        code_id: str,
    ) -> Any:
        """Revoke one handoff capability."""


class SecretPresenceProtocol(Protocol):
    def exists(self, service: str) -> bool:
        """Return whether a versioned Keychain entry exists."""


class KeyInspectorProtocol(Protocol):
    def inspect_credential(
        self,
        credential: SecretMaterial,
    ) -> OpenRouterCredentialInspection:
        """Validate a Provider key without returning its plaintext."""


class ManagementKeyStoreProtocol(Protocol):
    def source(self) -> str | None:
        """Return a non-secret source label."""

    def credential(self) -> SecretMaterial | None:
        """Return the protected management credential when available."""

    def set(self, value: str) -> None:
        """Persist the management credential without logging it."""

    def remove(self) -> None:
        """Remove the locally persisted management credential."""


class ManagementKeyValidatorProtocol(Protocol):
    def validate_management_credential(
        self,
        credential: SecretMaterial,
    ) -> int:
        """Validate a management credential and return its key count."""


AdapterStoreFactoryProtocol = Callable[[str], AdapterCredentialStore]
AdapterRuntimeFactoryProtocol = Callable[
    [Callable[[], SecretMaterial | None]],
    OpenRouterRotationAdapter,
]


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _timestamp(value: datetime) -> str:
    return _as_utc(value).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    return _as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))


def _json_object(value: str | None) -> dict[str, object]:
    if not value:
        return {}
    try:
        decoded = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return {}
    return decoded if isinstance(decoded, dict) else {}


class LocalOperatorService:
    """Metadata inventory, write-only intake, and rotation for the local page."""

    def __init__(
        self,
        database_path: Path | None = None,
        *,
        session_database_path: Path | None = None,
        authenticator: HumanAuthProtocol | None = None,
        session_manager: SessionManager | None = None,
        secret_store: SecretWrite | SecretRead | None = None,
        keychain: SecretPresenceProtocol | None = None,
        management_key_store: ManagementKeyStoreProtocol | None = None,
        management_key_validator: ManagementKeyValidatorProtocol | None = None,
        key_inspector: KeyInspectorProtocol | None = None,
        adapter_store_factory: AdapterStoreFactoryProtocol | None = None,
        adapter_runtime_factory: AdapterRuntimeFactoryProtocol | None = None,
        rotation_service: RotationProtocol | None = None,
        handoff_service: HandoffProtocol | None = None,
        group_service: KeyGroupService | None = None,
        enrollment_service: AgentEnrollmentService | None = None,
        platform_name: str | None = None,
        clock: Callable[[], datetime] | None = None,
        session_ttl_seconds: int = 15 * 60,
    ) -> None:
        self.database_path = database_path or default_database_path()
        self.session_database_path = (
            session_database_path or self.database_path
        )
        self.authenticator = (
            authenticator or MacLocalAuthenticationAuthenticator()
        )
        self.session_manager = session_manager or SessionManager(
            self.session_database_path,
            clock=clock,
        )
        self.secret_store = (
            secret_store or MacOSKeychainSecretStore()
        )
        self.keychain = keychain or KeychainClient()
        self.rotation_adapters = RotationAdapterRepository(
            self.database_path
        )
        self.provider_presets = list_provider_presets()
        if adapter_store_factory is None:
            keychain_client = (
                self.keychain
                if isinstance(self.keychain, KeychainClient)
                else None
            )
            adapter_store_factory = (
                lambda service: AdapterCredentialStore(
                    credential_service=service,
                    keychain=keychain_client,
                )
            )
        self._adapter_store_factory = adapter_store_factory
        self._adapter_runtime_factory = (
            adapter_runtime_factory or build_openrouter_adapter
        )
        self.management_key_store = (
            management_key_store
            or OpenRouterManagementKeyStore(
                keychain=(
                    self.keychain
                    if isinstance(self.keychain, KeychainClient)
                    else None
                )
            )
        )
        openrouter_adapter = OpenRouterRotationAdapter(
            management_credential=self.management_key_store.credential,
        )
        self.key_inspector = key_inspector or openrouter_adapter
        self._key_inspector_injected = key_inspector is not None
        self.management_key_validator = (
            management_key_validator or openrouter_adapter
        )
        self._management_key_validator_injected = (
            management_key_validator is not None
        )
        if rotation_service is not None:
            self.rotation_service = rotation_service
        else:
            backends = default_backend_registry()
            backends["openrouter"] = BackendRegistration(
                name="openrouter",
                kind="provider-api",
                adapter=BoundOpenRouterAdapter(
                    self.database_path,
                    store_factory=self._adapter_store_factory,
                ),
                persist_secret=True,
            )
            self.rotation_service = RotationService(
                self.database_path,
                secret_store=self.secret_store,
                backends=backends,
                clock=clock,
            )
        self.rotation_scheduler = RotationScheduler(
            self.database_path,
            rotation_service=self.rotation_service,
            store_factory=self._adapter_store_factory,
            clock=clock,
        )
        handoff_authorizer = Authorizer(
            self.database_path,
            session_database_path=self.session_database_path,
        )
        self.handoff_service = handoff_service or HandoffService(
            self.database_path,
            authorizer=handoff_authorizer,
            clock=clock,
        )
        self.group_service = group_service or KeyGroupService(
            self.database_path,
            clock=clock,
        )
        self.enrollment_service = enrollment_service or AgentEnrollmentService(
            self.database_path,
            clock=clock,
        )
        self.platform_name = platform_name or platform.system()
        self.session_ttl_seconds = session_ttl_seconds
        self._clock = clock or (lambda: datetime.now(UTC))

    def now(self) -> datetime:
        return _as_utc(self._clock())

    def login(
        self,
        *,
        reason: str = "Authenticate to open the keyrotator local operator page",
    ) -> tuple[str, dict[str, object]]:
        if self.platform_name != "Darwin":
            raise OperatorAuthenticationFailedError(
                "local human authentication is supported only on macOS"
            )
        try:
            authenticated = self.authenticator.authenticate(reason)
        except Exception:
            self._record_login_failure("HUMAN_AUTH_FAILED")
            raise OperatorAuthenticationFailedError(
                "local human authentication failed"
            ) from None
        if not authenticated.authenticated:
            self._record_login_failure(authenticated.reason_code)
            raise OperatorAuthenticationFailedError(
                "local human authentication failed"
            )
        try:
            created = self.session_manager.create(
                ttl_seconds=self.session_ttl_seconds
            )
        except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
            self._record_login_failure("OPERATOR_SESSION_CREATE_FAILED")
            raise OperatorAuthenticationFailedError(
                "the local human session could not be created"
            ) from None
        return created.token, self._session_payload(created.session)

    def _record_login_failure(self, reason_code: str) -> None:
        try:
            self.session_manager.record_login_failure(reason_code)
        except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
            pass

    def session(self, token: str | None) -> dict[str, object]:
        session = self.session_manager.validate(token)
        return self._session_payload(session)

    def logout(self, token: str | None) -> dict[str, object]:
        session = self.session_manager.logout(token)
        return {
            "authenticated": False,
            "session_id": session.session_id,
            "revoked_at": _timestamp(self.now()),
        }

    def _session_payload(self, session: HumanSession) -> dict[str, object]:
        now = self.now()
        return {
            "authenticated": True,
            "session_id": session.session_id,
            "issued_at": _timestamp(session.issued_at),
            "expires_at": _timestamp(session.expires_at),
            "remaining_seconds": max(
                0,
                int((session.expires_at - now).total_seconds()),
            ),
        }

    def _require_session(self, token: str | None) -> HumanSession:
        try:
            return self.session_manager.validate(token)
        except KeyrotatorError as error:
            raise AuthorizationRequiredError(
                "open the local page and authenticate first"
            ) from error

    def _secret_present(
        self,
        storage_service: str | None,
        active_version: int | None,
    ) -> bool:
        if not storage_service or active_version is None:
            return False
        try:
            service = keychain_secret_service(
                storage_service,
                active_version,
            )
            return bool(self.keychain.exists(service))
        except Exception:
            return False

    def summary(self, token: str | None) -> dict[str, object]:
        self._require_session(token)
        initialize_database(self.database_path)
        keys = KeyResolver(self.database_path).list_keys()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            metadata_rows = connection.execute(
                """
                SELECT key_id, metadata_json
                FROM keys
                """
            ).fetchall()
            version_rows = connection.execute(
                """
                SELECT key_id, version, provider_resource_id, state,
                       verified_at, activated_at, retired_at,
                       rollback_until
                FROM rotation_versions
                """
            ).fetchall()
            binding_rows = connection.execute(
                """
                SELECT key_id, adapter_id, mode, enabled, verified_at,
                       last_error_code, created_at, updated_at
                FROM key_rotation_bindings
                """
            ).fetchall()
            session_row = connection.execute(
                """
                SELECT COUNT(*) AS count
                FROM human_sessions
                WHERE revoked_at IS NULL AND expires_at > ?
                """,
                (self.now().isoformat(),),
            ).fetchone()

        key_metadata = {
            str(row["key_id"]): _json_object(str(row["metadata_json"]))
            for row in metadata_rows
        }
        versions = {
            (str(row["key_id"]), int(row["version"])): row
            for row in version_rows
        }
        bindings: dict[str, KeyRotationBinding] = {}
        for row in binding_rows:
            bindings[str(row["key_id"])] = KeyRotationBinding(
                key_id=str(row["key_id"]),
                adapter_id=str(row["adapter_id"]),
                mode=str(row["mode"]),
                enabled=bool(row["enabled"]),
                verified_at=str(row["verified_at"]),
                last_error_code=(
                    str(row["last_error_code"])
                    if row["last_error_code"] is not None
                    else None
                ),
                created_at=str(row["created_at"]),
                updated_at=str(row["updated_at"]),
            )
        adapter_records = {
            record.adapter_id: record
            for record in self.rotation_adapters.list()
        }
        public_adapters = [
            self._adapter_public(record)
            for record in adapter_records.values()
        ]
        standby_by_key: dict[str, sqlite3.Row] = {}
        for row in version_rows:
            if str(row["state"]) != "standby":
                continue
            key_id = str(row["key_id"])
            current = standby_by_key.get(key_id)
            if current is None or int(row["version"]) > int(current["version"]):
                standby_by_key[key_id] = row

        safe_keys: list[dict[str, object]] = []
        available_count = 0
        rotation_ready_count = 0
        due_count = 0
        management_key_source = self.management_key_store.source()
        management_key_present = management_key_source is not None
        for key in keys:
            version_row = (
                versions.get((key.key_id, int(key.active_version)))
                if key.active_version is not None
                else None
            )
            resource_linked = bool(
                version_row is not None
                and version_row["provider_resource_id"]
            )
            secret_present = self._secret_present(
                key.storage_service,
                key.active_version,
            )
            binding = bindings.get(key.key_id)
            adapter_record = (
                adapter_records.get(binding.adapter_id)
                if binding is not None
                else None
            )
            adapter_preset = (
                provider_preset(adapter_record.provider_preset)
                if adapter_record is not None
                else None
            )
            adapter_store = (
                self._adapter_store(adapter_record)
                if adapter_record is not None
                else None
            )
            adapter_credential_present = bool(
                adapter_store is not None
                and adapter_store.source() is not None
            )
            adapter_ready = bool(
                adapter_record is not None
                and adapter_record.status == "ready"
                and adapter_credential_present
                and adapter_preset is not None
                and adapter_preset.provider_id == key.provider_id.casefold()
            )
            backend = adapter_preset.backend_name if adapter_ready else None
            rotation_ready = bool(
                key.available
                and secret_present
                and resource_linked
                and binding is not None
                and binding.mode == "automatic"
                and binding.enabled
                and adapter_ready
                and backend is not None
            )
            if key.available and secret_present:
                available_count += 1
            if rotation_ready:
                rotation_ready_count += 1
            due_state = self._due_state(key.next_due)
            if due_state in {"due", "overdue"}:
                due_count += 1
            stored_metadata = key_metadata.get(key.key_id, {})
            operator_metadata = stored_metadata.get("operator")
            provider_metadata = (
                operator_metadata.get("provider_metadata")
                if (
                    isinstance(operator_metadata, dict)
                    and isinstance(
                        operator_metadata.get("provider_metadata"),
                        dict,
                    )
                )
                else {}
            )
            standby_row = standby_by_key.get(key.key_id)
            standby_note = None
            standby_staged_at = None
            if isinstance(operator_metadata, dict):
                standby_metadata = operator_metadata.get("standby")
                if isinstance(standby_metadata, dict):
                    raw_note = standby_metadata.get("note")
                    raw_staged_at = standby_metadata.get("staged_at")
                    standby_note = (
                        raw_note if isinstance(raw_note, str) else None
                    )
                    standby_staged_at = (
                        raw_staged_at
                        if isinstance(raw_staged_at, str)
                        else None
                    )
            item = key.as_dict()
            item.update(
                {
                    "due_state": due_state,
                    "secret_present": secret_present,
                    "provider_resource_linked": resource_linked,
                    "rotation_backend": backend,
                    "rotation_ready": rotation_ready,
                    "rotation_reason": self._rotation_reason(
                        binding=binding,
                        secret_present=secret_present,
                        resource_linked=resource_linked,
                        adapter_ready=adapter_ready,
                        adapter_credential_present=(
                            adapter_credential_present
                        ),
                    ),
                    "rotation_binding": (
                        {
                            **binding.as_dict(),
                            "adapter_name": (
                                adapter_record.adapter_name
                                if adapter_record is not None
                                else None
                            ),
                            "provider_preset": (
                                adapter_record.provider_preset
                                if adapter_record is not None
                                else None
                            ),
                        }
                        if binding is not None
                        else None
                    ),
                    "active_version_state": (
                        str(version_row["state"])
                        if version_row is not None
                        else None
                    ),
                    "verified_at": (
                        str(version_row["verified_at"])
                        if (
                            version_row is not None
                            and version_row["verified_at"] is not None
                        )
                        else None
                    ),
                    "provider_metadata": provider_metadata,
                    "standby": (
                        {
                            "version": int(standby_row["version"]),
                            "state": str(standby_row["state"]),
                            "verified_at": (
                                str(standby_row["verified_at"])
                                if standby_row["verified_at"] is not None
                                else None
                            ),
                            "provider_resource_linked": bool(
                                standby_row["provider_resource_id"]
                            ),
                            "note": standby_note,
                            "staged_at": standby_staged_at,
                        }
                        if standby_row is not None
                        else None
                    ),
                }
            )
            safe_keys.append(item)

        audit_events = AuditService(
            self.database_path,
            clock=self._clock,
        ).tail(8)
        handoff_codes: list[dict[str, object]] = []
        for record in HandoffCodeRepository(self.database_path).list()[:12]:
            item = record.metadata(now=self.now())
            item["description"] = record.description
            handoff_codes.append(item)
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            issued_enrollment_ids = {
                str(row["enrollment_id"])
                for row in connection.execute(
                    """
                    SELECT enrollment_id
                    FROM agent_authorization_codes
                    WHERE enrollment_id IS NOT NULL
                      AND revoked_at IS NULL
                    """
                ).fetchall()
            }
        return {
            "ok": True,
            "version": "operator-page.v1",
            "database_path": str(self.database_path),
            "openrouter_management_key_present": (
                management_key_present
            ),
            "openrouter_management_key_source": management_key_source,
            "provider_presets": [
                preset.as_dict() for preset in self.provider_presets
            ],
            "rotation_adapters": public_adapters,
            "active_session_count": (
                int(session_row["count"]) if session_row is not None else 0
            ),
            "counts": {
                "total": len(safe_keys),
                "available": available_count,
                "rotation_ready": rotation_ready_count,
                "due": due_count,
            },
            "keys": safe_keys,
            "groups": self.group_service.list_groups(),
            "agents": self.group_service.list_agents(),
            "agent_enrollments": [
                (
                    lambda item, receive_code_issued: {
                        **item,
                        "group_name": self._public_group_name(
                            enrollment.scope_value
                        ),
                        "receive_code_issued": receive_code_issued,
                        "status": (
                            "created"
                            if not receive_code_issued
                            else item["status"]
                        ),
                    }
                )(
                    enrollment.metadata(now=self.now()),
                    enrollment.enrollment_id in issued_enrollment_ids,
                )
                for enrollment in self.enrollment_service.list()
            ],
            "handoff_codes": handoff_codes,
            "audit": audit_events,
            "secret_values": "never_returned",
        }

    def _due_state(self, next_due: str | None) -> str:
        if not next_due:
            return "unset"
        try:
            due_at = _parse_timestamp(next_due)
        except ValueError:
            return "unset"
        now = self.now()
        if due_at <= now:
            return "overdue"
        if due_at <= now + timedelta(days=7):
            return "due"
        return "current"

    def _adapter_store(
        self,
        adapter: RotationAdapterRecord,
    ) -> AdapterCredentialStore:
        return self._adapter_store_factory(adapter.credential_service)

    def _adapter_runtime(
        self,
        adapter: RotationAdapterRecord,
    ) -> OpenRouterRotationAdapter:
        store = self._adapter_store(adapter)
        if store.source() is None:
            raise RotationAdapterInvalidError(
                "the rotation adapter management credential is unavailable"
            )
        return self._adapter_runtime_factory(store.credential)

    def _adapter_public(
        self,
        adapter: RotationAdapterRecord,
    ) -> dict[str, object]:
        store = self._adapter_store(adapter)
        preset = provider_preset(adapter.provider_preset)
        return {
            **adapter.as_dict(),
            "display_name": (
                preset.display_name if preset is not None else adapter.provider_preset
            ),
            "credential_present": store.source() is not None,
            "bound_key_count": self.rotation_adapters.bound_key_count(
                adapter.adapter_id
            ),
        }

    def create_rotation_adapter(
        self,
        token: str | None,
        *,
        adapter_name: object,
        provider_preset_id: object,
        secret_value: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(provider_preset_id, str):
            raise RotationAdapterInvalidError(
                "the rotation Provider preset is invalid"
            )
        preset = provider_preset(provider_preset_id.strip())
        if preset is None:
            raise RotationAdapterInvalidError(
                "the rotation Provider preset is unavailable"
            )
        clean_name = self._key_name(adapter_name)
        value = self._secret_value(secret_value)
        adapter_id = f"adapter_{secrets.token_hex(8)}"
        credential_service = adapter_credential_service(adapter_id)
        store = self._adapter_store_factory(credential_service)
        runtime = self._adapter_runtime_factory(store.credential)
        try:
            if self._management_key_validator_injected:
                key_count = (
                    self.management_key_validator
                    .validate_management_credential(
                        SecretMaterial(value)
                    )
                )
            else:
                key_count = runtime.validate_management_credential(
                    SecretMaterial(value)
                )
        except (
            ProviderCredentialInvalidError,
            OSError,
            RuntimeError,
            ValueError,
        ):
            raise RotationAdapterInvalidError(
                "the rotation adapter management credential could not be verified"
            ) from None
        try:
            store.set(value)
        except Exception:
            raise OperatorInputInvalidError(
                "the rotation adapter management credential could not be stored"
            ) from None
        finally:
            value = ""

        timestamp = _timestamp(self.now())
        try:
            record = self.rotation_adapters.create(
                adapter_id=adapter_id,
                adapter_name=clean_name,
                provider_preset=preset.preset_id,
                credential_service=credential_service,
                metadata={
                    "provider_id": preset.provider_id,
                    "backend_name": preset.backend_name,
                    "management_key_count": key_count,
                },
                created_at=timestamp,
                last_verified_at=timestamp,
            )
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    append_event(
                        connection,
                        occurred_at=timestamp,
                        actor_type="human",
                        actor_id="local-user",
                        action="rotation.adapter.create",
                        result="success",
                        metadata={
                            "adapter_id": record.adapter_id,
                            "provider_preset": record.provider_preset,
                            "management_key_count": key_count,
                        },
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        except sqlite3.IntegrityError:
            store.remove()
            raise RotationAdapterConflictError(
                "a rotation adapter with this name already exists"
            ) from None
        except Exception:
            try:
                self.rotation_adapters.remove(adapter_id)
            except Exception:
                pass
            store.remove()
            raise OperatorInputInvalidError(
                "the rotation adapter could not be stored"
            ) from None
        return {
            "ok": True,
            "adapter": self._adapter_public(record),
            "secret_values": "never_returned",
        }

    def remove_rotation_adapter(
        self,
        token: str | None,
        *,
        adapter_id: object,
    ) -> dict[str, object]:
        self._require_session(token)
        selected = adapter_id.strip() if isinstance(adapter_id, str) else ""
        record = self.rotation_adapters.get(selected)
        if record is None:
            raise RotationAdapterInvalidError(
                "the selected rotation adapter is unavailable"
            )
        if self.rotation_adapters.bound_key_count(record.adapter_id):
            raise RotationAdapterConflictError(
                "detach Keys before removing this rotation adapter"
            )
        store = self._adapter_store(record)
        try:
            store.remove()
        except Exception:
            raise OperatorInputInvalidError(
                "the rotation adapter credential could not be removed"
            ) from None
        if not self.rotation_adapters.remove(record.adapter_id):
            raise RotationAdapterInvalidError(
                "the selected rotation adapter is unavailable"
            )
        occurred_at = _timestamp(self.now())
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                append_event(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="rotation.adapter.remove",
                    result="success",
                    metadata={
                        "adapter_id": record.adapter_id,
                        "provider_preset": record.provider_preset,
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return {
            "ok": True,
            "removed": True,
            "adapter_id": record.adapter_id,
            "secret_values": "never_returned",
        }

    def set_openrouter_management_key(
        self,
        token: str | None,
        *,
        secret_value: object,
    ) -> dict[str, object]:
        self._require_session(token)
        value = self._secret_value(secret_value)
        try:
            key_count = self.management_key_validator.validate_management_credential(
                SecretMaterial(value)
            )
        except (
            ProviderCredentialInvalidError,
            OSError,
            RuntimeError,
            ValueError,
        ):
            raise OpenRouterManagementKeyInvalidError(
                "the OpenRouter management key could not be verified"
            ) from None

        replaced = self.management_key_store.source() == "page-keychain"
        try:
            self.management_key_store.set(value)
        except Exception:
            raise OperatorInputInvalidError(
                "the OpenRouter management key could not be stored"
            ) from None
        finally:
            value = ""

        occurred_at = _timestamp(self.now())
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    append_event(
                        connection,
                        occurred_at=occurred_at,
                        actor_type="human",
                        actor_id="local-user",
                        action="openrouter.management-key.set",
                        result="success",
                        metadata={
                            "source": "operator-page",
                            "replaced": replaced,
                            "management_key_count": key_count,
                        },
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
            try:
                self.management_key_store.remove()
            except Exception:
                pass
            raise OperatorInputInvalidError(
                "the OpenRouter management key audit could not be recorded"
            ) from None
        return {
            "ok": True,
            "openrouter_management_key_present": True,
            "openrouter_management_key_source": "page-keychain",
            "management_key_count": key_count,
            "secret_values": "never_returned",
        }

    def remove_openrouter_management_key(
        self,
        token: str | None,
    ) -> dict[str, object]:
        self._require_session(token)
        source_before = self.management_key_store.source()
        if source_before != "page-keychain":
            return {
                "ok": True,
                "removed": False,
                "openrouter_management_key_present": (
                    source_before is not None
                ),
                "openrouter_management_key_source": source_before,
                "secret_values": "never_returned",
            }
        try:
            self.management_key_store.remove()
        except Exception:
            raise OperatorInputInvalidError(
                "the OpenRouter management key could not be removed"
            ) from None
        occurred_at = _timestamp(self.now())
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                append_event(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="openrouter.management-key.remove",
                    result="success",
                    metadata={"source": "operator-page"},
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        source_after = self.management_key_store.source()
        return {
            "ok": True,
            "removed": True,
            "openrouter_management_key_present": (
                source_after is not None
            ),
            "openrouter_management_key_source": source_after,
            "secret_values": "never_returned",
        }

    def replace_key_group(
        self,
        token: str | None,
        *,
        name: object,
        key_ids: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(name, str) or not isinstance(key_ids, list):
            raise OperatorInputInvalidError("key group input is invalid")
        group = self.group_service.replace_group(
            name=name,
            key_ids=key_ids,
        )
        return {
            "ok": True,
            "group": group,
            "secret_values": "never_returned",
        }

    def delete_key_group(
        self,
        token: str | None,
        *,
        name: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(name, str):
            raise OperatorInputInvalidError("key group input is invalid")
        return {
            "ok": True,
            "group": self.group_service.delete_group(name=name),
            "secret_values": "never_returned",
        }

    def register_agent(
        self,
        token: str | None,
        *,
        name: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(name, str):
            raise OperatorInputInvalidError("agent name is invalid")
        return {
            "ok": True,
            **self.group_service.register_agent(name=name),
        }

    def create_agent_enrollment(
        self,
        token: str | None,
        *,
        agent_name: object,
        group_name: object,
        allowed_actions: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if (
            not isinstance(agent_name, str)
            or not isinstance(group_name, str)
            or not isinstance(allowed_actions, list)
        ):
            raise OperatorInputInvalidError("agent enrollment input is invalid")
        clean_group = group_name.strip()
        groups = {
            group["name"]: group for group in self.group_service.list_groups()
        }
        if clean_group not in groups:
            raise OperatorInputInvalidError(
                "the selected key group does not exist"
            )
        try:
            issued = self.enrollment_service.create(
                agent_name=agent_name,
                scope_type="project",
                scope_value=f"operator-group:{clean_group}",
                allowed_actions=[str(value) for value in allowed_actions],
            )
        except (
            AgentEnrollmentInvalidError,
            AgentNameConflictError,
            AgentEnrollmentUsedError,
        ) as error:
            raise OperatorInputInvalidError(error.message) from None
        return {
            "ok": True,
            "enrollment": {
                **issued.enrollment.metadata(now=self.now()),
                "group_name": clean_group,
                "status": "created",
                "receive_code_issued": False,
            },
            "secret_values": "never_returned",
        }

    def issue_agent_enrollment_receive_code(
        self,
        token: str | None,
        *,
        enrollment_id: object,
        ttl_seconds: object = 600,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(enrollment_id, str) or not isinstance(
            ttl_seconds, int
        ):
            raise OperatorInputInvalidError(
                "agent authorization handoff input is invalid"
            )
        try:
            issued = self.enrollment_service.issue_receive_code(
                enrollment_id=enrollment_id,
                ttl_seconds=ttl_seconds,
            )
        except (
            AgentEnrollmentInvalidError,
            AgentEnrollmentUsedError,
        ) as error:
            raise OperatorInputInvalidError(error.message) from None
        return {
            "ok": True,
            "enrollment": {
                **issued.enrollment.metadata(now=self.now()),
                "group_name": self._public_group_name(
                    issued.enrollment.scope_value
                ),
            },
            "receive_code": issued.receive_code,
            "receive_code_delivery": {
                "state": "shown-once",
                "included_in_history": False,
            },
            "secret_values": "show-once",
        }

    def issue_agent_credential_handoff(
        self,
        token: str | None,
        *,
        agent_name: object,
        ttl_seconds: object = 600,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(agent_name, str) or not isinstance(
            ttl_seconds, int
        ):
            raise OperatorInputInvalidError(
                "agent authorization handoff input is invalid"
            )
        try:
            issued = self.enrollment_service.issue_agent_credential_handoff(
                agent_name=agent_name,
                ttl_seconds=ttl_seconds,
            )
        except (
            AgentEnrollmentInvalidError,
            AgentNameConflictError,
            AgentEnrollmentUsedError,
        ) as error:
            raise OperatorInputInvalidError(error.message) from None
        agent_id = next(
            agent["agent_id"]
            for agent in self.group_service.list_agents()
            if agent["name"] == issued.enrollment.agent_name
        )
        return {
            "ok": True,
            "agent": {
                "agent_id": agent_id,
                "name": issued.enrollment.agent_name,
            },
            "enrollment": {
                **issued.enrollment.metadata(now=self.now()),
                "group_name": self._public_group_name(
                    issued.enrollment.scope_value
                ),
            },
            "receive_code": issued.receive_code,
            "receive_code_delivery": {
                "state": "shown-once",
                "included_in_history": False,
            },
            "secret_values": "show-once",
        }

    def revoke_agent_enrollment(
        self,
        token: str | None,
        *,
        enrollment_id: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(enrollment_id, str):
            raise OperatorInputInvalidError("agent enrollment input is invalid")
        try:
            enrollment = self.enrollment_service.revoke(
                enrollment_id=enrollment_id,
            )
        except (
            AgentEnrollmentInvalidError,
            AgentEnrollmentUsedError,
        ) as error:
            raise OperatorInputInvalidError(error.message) from None
        return {
            "ok": True,
            "enrollment": {
                **enrollment.metadata(now=self.now()),
                "group_name": self._public_group_name(enrollment.scope_value),
            },
            "secret_values": "never_returned",
        }

    @staticmethod
    def _public_group_name(scope_value: str) -> str | None:
        prefix = "operator-group:"
        if not scope_value.startswith(prefix):
            return None
        return scope_value[len(prefix):] or None

    def authorize_agent_group(
        self,
        token: str | None,
        *,
        agent_name: object,
        group_name: object,
        allowed_actions: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if (
            not isinstance(agent_name, str)
            or not isinstance(group_name, str)
            or not isinstance(allowed_actions, list)
        ):
            raise OperatorInputInvalidError(
                "agent group authorization input is invalid"
            )
        return {
            "ok": True,
            **self.group_service.set_group_authorization(
                agent_name=agent_name,
                group_name=group_name,
                allowed_actions=allowed_actions,
            ),
            "secret_values": "never_returned",
        }

    def clear_agent_authorization(
        self,
        token: str | None,
        *,
        agent_name: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(agent_name, str):
            raise OperatorInputInvalidError("agent name is invalid")
        return {
            "ok": True,
            **self.group_service.clear_agent_policy(
                agent_name=agent_name,
            ),
            "secret_values": "never_returned",
        }

    @staticmethod
    def _rotation_reason(
        *,
        binding: KeyRotationBinding | None,
        secret_present: bool,
        resource_linked: bool,
        adapter_ready: bool,
        adapter_credential_present: bool,
    ) -> str:
        if not secret_present:
            return "secret-missing"
        if binding is None:
            return "adapter-not-bound"
        if binding.mode != "automatic" or not binding.enabled:
            return "manual-mode"
        if not adapter_credential_present:
            return "adapter-credential-missing"
        if not adapter_ready:
            return "adapter-unavailable"
        if not resource_linked:
            return "provider-resource-unlinked"
        return "ready"

    def _inspect_rotation_binding(
        self,
        *,
        provider_id: str,
        secret: str,
        adapter_id: str,
    ) -> tuple[RotationAdapterRecord, OpenRouterCredentialInspection]:
        adapter = self.rotation_adapters.get(adapter_id)
        if adapter is None or adapter.status != "ready":
            raise RotationBindingInvalidError(
                "the selected rotation adapter is unavailable"
            )
        preset = provider_preset(adapter.provider_preset)
        if preset is None or preset.provider_id != provider_id.casefold():
            raise RotationBindingInvalidError(
                "the selected rotation adapter does not match this Provider"
            )
        try:
            runtime = self._adapter_runtime(adapter)
            inspector = (
                self.key_inspector
                if self._key_inspector_injected
                else runtime
            )
            inspection = inspector.inspect_credential(
                SecretMaterial(secret)
            )
        except (
            ProviderCredentialInvalidError,
            RotationAdapterInvalidError,
            OSError,
            RuntimeError,
            ValueError,
        ):
            raise RotationBindingInvalidError(
                "the selected Key could not be verified for this adapter"
            ) from None
        if not inspection.resource_id:
            raise RotationBindingInvalidError(
                "the selected Key cannot be linked to its Provider resource"
            )
        return adapter, inspection

    def add_key(
        self,
        token: str | None,
        *,
        key_name: object,
        provider_id: object,
        secret_value: object,
        adapter_id: object = None,
        env_var: object = None,
        due_in_days: object = 30,
        source: str = "operator-page",
    ) -> dict[str, object]:
        self._require_session(token)
        if source not in {"operator-page", "cli-import"}:
            raise OperatorInputInvalidError("key import source is invalid")
        clean_name = self._key_name(key_name)
        clean_provider = self._provider_id(provider_id)
        secret = self._secret_value(secret_value)
        clean_adapter_id = (
            adapter_id.strip()
            if isinstance(adapter_id, str) and adapter_id.strip()
            else None
        )
        clean_env = self._environment_binding(env_var)
        interval_days = self._due_days(due_in_days)
        inspection: OpenRouterCredentialInspection | None = None
        selected_adapter: RotationAdapterRecord | None = None
        if clean_adapter_id is not None:
            selected_adapter, inspection = self._inspect_rotation_binding(
                provider_id=clean_provider,
                secret=secret,
                adapter_id=clean_adapter_id,
            )

        timestamp = _timestamp(self.now())
        next_due = _timestamp(self.now() + timedelta(days=interval_days))
        key_id = f"key_{secrets.token_hex(8)}"
        storage_service = f"keyrotator.keys.{key_id}"
        provider_metadata = (
            dict(inspection.metadata) if inspection is not None else {}
        )
        operator_metadata: dict[str, object] = {
            "source": source,
            "provider_metadata": provider_metadata,
            "rotation_interval_days": interval_days,
        }
        if inspection is not None and inspection.provider_name:
            operator_metadata["provider_name"] = inspection.provider_name
        metadata = {
            "label": clean_name,
            "aliases": [],
            "operator": operator_metadata,
        }
        rotation_capability = (
            "automatic" if selected_adapter is not None else "manual"
        )
        provider_resource_id = (
            inspection.resource_id if inspection is not None else None
        )
        verified_at = timestamp if inspection is not None else None
        secret_write_started = False

        initialize_database(self.database_path)
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    connection.execute(
                        """
                        INSERT INTO keys (
                            key_id, key_name, provider_id, enabled,
                            lifecycle_state, active_version, storage_service,
                            created_at, rotated_at, next_due,
                            rotation_capability, metadata_json
                        )
                        VALUES (?, ?, ?, 1, 'active', 1, ?, ?, NULL, ?,
                                ?, ?)
                        """,
                        (
                            key_id,
                            clean_name,
                            clean_provider,
                            storage_service,
                            timestamp,
                            next_due,
                            rotation_capability,
                            metadata_json(metadata),
                        ),
                    )
                    if clean_env is not None:
                        connection.execute(
                            """
                            INSERT INTO key_bindings (
                                binding_id, key_id, binding_type,
                                target_name, env_var, enabled
                            )
                            VALUES (?, ?, 'environment', 'local', ?, 1)
                            """,
                            (
                                f"binding_{secrets.token_hex(8)}",
                                key_id,
                                clean_env,
                            ),
                        )
                    connection.execute(
                        """
                        INSERT INTO rotation_versions (
                            key_id, version, provider_resource_id, state,
                            created_at, verified_at, activated_at,
                            retired_at, rollback_until
                        )
                        VALUES (?, 1, ?, 'active', ?, ?, ?, NULL, NULL)
                        """,
                        (
                            key_id,
                            provider_resource_id,
                            timestamp,
                            verified_at,
                            timestamp,
                        ),
                    )
                    if selected_adapter is not None:
                        connection.execute(
                            """
                            INSERT INTO key_rotation_bindings (
                                key_id, adapter_id, mode, enabled,
                                verified_at, last_error_code,
                                created_at, updated_at
                            )
                            VALUES (?, ?, 'automatic', 1, ?, NULL, ?, ?)
                            """,
                            (
                                key_id,
                                selected_adapter.adapter_id,
                                verified_at,
                                timestamp,
                                timestamp,
                            ),
                        )
                    secret_write_started = True
                    self.secret_store.write(
                        storage_service=storage_service,
                        version=1,
                        value=secret,
                    )
                    append_event(
                        connection,
                        occurred_at=timestamp,
                        actor_type="human",
                        actor_id="local-user",
                        action="key.import",
                        result="success",
                        key_id=key_id,
                        metadata={
                            "provider_id": clean_provider,
                            "provider_verified": inspection is not None,
                            "provider_resource_linked": bool(
                                provider_resource_id
                            ),
                            "adapter_id": (
                                selected_adapter.adapter_id
                                if selected_adapter is not None
                                else None
                            ),
                            "source": source,
                        },
                    )
                    connection.commit()
                except sqlite3.IntegrityError:
                    connection.rollback()
                    raise OperatorKeyConflictError(
                        "a key with this name already exists"
                    ) from None
                except Exception:
                    connection.rollback()
                    raise
        except KeyrotatorError:
            if secret_write_started:
                self._delete_imported_secret(storage_service)
            raise
        except (OSError, sqlite3.Error, RuntimeError, ValueError):
            if secret_write_started:
                self._delete_imported_secret(storage_service)
            raise OperatorInputInvalidError(
                "the key could not be stored"
            ) from None

        return {
            "ok": True,
            "key": {
                "key_id": key_id,
                "key_name": clean_name,
                "provider": clean_provider,
                "active_version": 1,
                "next_due": next_due,
                "secret_present": True,
                "provider_resource_linked": bool(provider_resource_id),
                "rotation_capability": rotation_capability,
                "rotation_ready": selected_adapter is not None,
                "rotation_binding": (
                    self.rotation_adapters.binding_for_key(key_id).as_dict()
                    if selected_adapter is not None
                    else None
                ),
            },
            "secret_values": "never_returned",
        }

    def update_key_metadata(
        self,
        token: str | None,
        *,
        selector: object,
        key_name: object,
        label: object,
        env_var: object,
        adapter_id: object = None,
    ) -> dict[str, object]:
        self._require_session(token)
        selector_text = selector.strip() if isinstance(selector, str) else ""
        if not selector_text:
            raise OperatorInputInvalidError("select one key")
        try:
            selected = KeyResolver(self.database_path).resolve(selector_text)
        except KeyNotAvailableError:
            raise OperatorInputInvalidError("the selected key is unavailable") from None
        if not isinstance(key_name, str) or not isinstance(label, str) or not isinstance(env_var, str):
            raise OperatorInputInvalidError("key edit input is invalid")
        clean_name = self._key_name(key_name)
        clean_label = label.strip()[:128] or clean_name
        clean_env = self._environment_binding(env_var)
        adapter_choice_provided = adapter_id is not None
        clean_adapter_id = (
            adapter_id.strip()
            if isinstance(adapter_id, str) and adapter_id.strip()
            else None
        )
        selected_adapter: RotationAdapterRecord | None = None
        inspection: OpenRouterCredentialInspection | None = None
        if clean_adapter_id is not None:
            if (
                selected.storage_service is None
                or selected.active_version is None
            ):
                raise RotationBindingInvalidError(
                    "the selected Key has no active secret"
                )
            try:
                secret = self.secret_store.read(
                    storage_service=selected.storage_service,
                    active_version=int(selected.active_version),
                )
            except Exception:
                raise RotationBindingInvalidError(
                    "the selected Key secret is unavailable"
                ) from None
            selected_adapter, inspection = self._inspect_rotation_binding(
                provider_id=selected.provider_id,
                secret=secret,
                adapter_id=clean_adapter_id,
            )
            secret = ""
        timestamp = _timestamp(self.now())
        initialize_database(self.database_path)
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    row = connection.execute(
                        """
                        SELECT key_id, key_name, metadata_json
                        FROM keys
                        WHERE key_id = ?
                        """,
                        (selected.key_id,),
                    ).fetchone()
                    if row is None:
                        raise OperatorInputInvalidError(
                            "the selected key is unavailable"
                        )
                    metadata = _json_object(str(row["metadata_json"]))
                    metadata["label"] = clean_label
                    aliases = metadata.get("aliases")
                    if not isinstance(aliases, list):
                        aliases = []
                    metadata["aliases"] = aliases
                    if inspection is not None:
                        operator_metadata = metadata.get("operator")
                        if not isinstance(operator_metadata, dict):
                            operator_metadata = {}
                        operator_metadata["provider_metadata"] = dict(
                            inspection.metadata
                        )
                        if inspection.provider_name:
                            operator_metadata["provider_name"] = (
                                inspection.provider_name
                            )
                        metadata["operator"] = operator_metadata
                    connection.execute(
                        """
                        UPDATE keys
                        SET key_name = ?, metadata_json = ?
                        WHERE key_id = ?
                        """,
                        (
                            clean_name,
                            metadata_json(metadata),
                            selected.key_id,
                        ),
                    )
                    binding = connection.execute(
                        """
                        SELECT binding_id, env_var
                        FROM key_bindings
                        WHERE key_id = ?
                          AND binding_type = 'environment'
                          AND target_name = 'local'
                          AND enabled = 1
                        ORDER BY binding_id
                        LIMIT 1
                        """,
                        (selected.key_id,),
                    ).fetchone()
                    if clean_env:
                        if binding is None:
                            connection.execute(
                                """
                                INSERT INTO key_bindings (
                                    binding_id, key_id, binding_type,
                                    target_name, env_var, enabled
                                )
                                VALUES (?, ?, 'environment', 'local', ?, 1)
                                """,
                                (
                                    f"binding_{secrets.token_hex(8)}",
                                    selected.key_id,
                                    clean_env,
                                ),
                            )
                        elif str(binding["env_var"]) != clean_env:
                            connection.execute(
                                """
                                UPDATE key_bindings
                                SET env_var = ?
                                WHERE binding_id = ?
                                """,
                                (clean_env, str(binding["binding_id"])),
                            )
                    elif binding is not None:
                        connection.execute(
                            "DELETE FROM key_bindings WHERE binding_id = ?",
                            (str(binding["binding_id"]),),
                        )
                    if adapter_choice_provided:
                        if selected_adapter is None:
                            connection.execute(
                                """
                                DELETE FROM key_rotation_bindings
                                WHERE key_id = ?
                                """,
                                (selected.key_id,),
                            )
                            connection.execute(
                                """
                                UPDATE keys
                                SET rotation_capability = 'manual'
                                WHERE key_id = ?
                                """,
                                (selected.key_id,),
                            )
                        else:
                            assert inspection is not None
                            connection.execute(
                                """
                                UPDATE rotation_versions
                                SET provider_resource_id = ?,
                                    verified_at = ?
                                WHERE key_id = ? AND version = ?
                                """,
                                (
                                    inspection.resource_id,
                                    timestamp,
                                    selected.key_id,
                                    int(selected.active_version),
                                ),
                            )
                            connection.execute(
                                """
                                INSERT INTO key_rotation_bindings (
                                    key_id, adapter_id, mode, enabled,
                                    verified_at, last_error_code,
                                    created_at, updated_at
                                )
                                VALUES (?, ?, 'automatic', 1, ?, NULL, ?, ?)
                                ON CONFLICT(key_id) DO UPDATE SET
                                    adapter_id = excluded.adapter_id,
                                    mode = 'automatic',
                                    enabled = 1,
                                    verified_at = excluded.verified_at,
                                    last_error_code = NULL,
                                    updated_at = excluded.updated_at
                                """,
                                (
                                    selected.key_id,
                                    selected_adapter.adapter_id,
                                    timestamp,
                                    timestamp,
                                    timestamp,
                                ),
                            )
                            connection.execute(
                                """
                                UPDATE keys
                                SET rotation_capability = 'automatic'
                                WHERE key_id = ?
                                """,
                                (selected.key_id,),
                            )
                    old_env = (
                        str(binding["env_var"])
                        if binding is not None
                        else None
                    )
                    append_event(
                        connection,
                        occurred_at=timestamp,
                        actor_type="human",
                        actor_id="local-user",
                        action="key.metadata.update",
                        result="success",
                        key_id=selected.key_id,
                        metadata={
                            "name_changed": clean_name != row["key_name"],
                            "environment_changed": clean_env != old_env,
                            "adapter_id": (
                                selected_adapter.adapter_id
                                if selected_adapter is not None
                                else clean_adapter_id
                            ),
                        },
                    )
                    connection.commit()
                except sqlite3.IntegrityError:
                    connection.rollback()
                    raise OperatorKeyConflictError(
                        "a key with this name already exists"
                    ) from None
                except Exception:
                    connection.rollback()
                    raise
        except OperatorInputInvalidError:
            raise
        except OperatorKeyConflictError:
            raise
        except (OSError, sqlite3.Error, ValueError):
            raise OperatorInputInvalidError(
                "the key could not be updated"
            ) from None
        return {
            "ok": True,
            "key": {
                "key_id": selected.key_id,
                "key_name": clean_name,
                "label": clean_label,
                "env_var": clean_env,
            },
            "rotation_binding": (
                self.rotation_adapters.binding_for_key(
                    selected.key_id
                ).as_dict()
                if adapter_choice_provided and selected_adapter is not None
                else None
            ),
            "secret_values": "never_returned",
        }

    def delete_key(
        self,
        token: str | None,
        *,
        selector: object,
        confirm: object,
    ) -> dict[str, object]:
        self._require_session(token)
        if confirm is not True:
            raise OperatorInputInvalidError(
                "key deletion must be explicitly confirmed"
            )
        selector_text = selector.strip() if isinstance(selector, str) else ""
        if not selector_text:
            raise OperatorInputInvalidError("select one key")
        try:
            selected = KeyResolver(self.database_path).resolve(selector_text)
        except KeyNotAvailableError:
            raise OperatorInputInvalidError(
                "the selected key is unavailable"
            ) from None

        timestamp = _timestamp(self.now())
        storage_service = selected.storage_service
        initialize_database(self.database_path)
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    key_row = connection.execute(
                        """
                        SELECT storage_service, active_version
                        FROM keys
                        WHERE key_id = ?
                        """,
                        (selected.key_id,),
                    ).fetchone()
                    if key_row is None:
                        raise OperatorInputInvalidError(
                            "the selected key is unavailable"
                        )
                    versions = [
                        int(row["version"])
                        for row in connection.execute(
                            """
                            SELECT version
                            FROM rotation_versions
                            WHERE key_id = ?
                            ORDER BY version
                            """,
                            (selected.key_id,),
                        ).fetchall()
                    ]
                    if storage_service is None:
                        storage_service = (
                            str(key_row["storage_service"])
                            if key_row["storage_service"] is not None
                            else None
                        )
                    if (
                        key_row["active_version"] is not None
                        and int(key_row["active_version"]) not in versions
                    ):
                        versions.append(int(key_row["active_version"]))
                    connection.execute(
                        """
                        DELETE FROM handoff_codes
                        WHERE key_id = ?
                        """,
                        (selected.key_id,),
                    )
                    connection.execute(
                        """
                        DELETE FROM rotation_idempotency
                        WHERE key_id = ?
                        """,
                        (selected.key_id,),
                    )
                    connection.execute(
                        """
                        DELETE FROM rotation_plans
                        WHERE key_id = ?
                        """,
                        (selected.key_id,),
                    )
                    deleted = connection.execute(
                        "DELETE FROM keys WHERE key_id = ?",
                        (selected.key_id,),
                    )
                    if deleted.rowcount != 1:
                        raise OperatorInputInvalidError(
                            "the selected key is unavailable"
                        )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        except (OSError, sqlite3.Error, ValueError):
            raise OperatorInputInvalidError(
                "the key could not be deleted"
            ) from None

        deleted_versions: list[int] = []
        failed_versions: list[int] = []
        if storage_service:
            for version in versions:
                try:
                    self.secret_store.delete(
                        storage_service=storage_service,
                        version=version,
                    )
                    deleted_versions.append(version)
                except Exception:
                    failed_versions.append(version)
        cleanup_state = (
            "not-required"
            if not storage_service or not versions
            else "deleted"
            if not failed_versions
            else "partially-deleted"
        )
        occurred_at = _timestamp(self.now())
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    append_event(
                        connection,
                        occurred_at=occurred_at,
                        actor_type="human",
                        actor_id="local-user",
                        action="key.delete",
                        result=(
                            "success"
                            if not failed_versions
                            else "failure"
                        ),
                        reason_code=(
                            None
                            if not failed_versions
                            else "SECRET_CLEANUP_INCOMPLETE"
                        ),
                        key_id=selected.key_id,
                        metadata={
                            "local_only": True,
                            "provider_side_effect": "none",
                            "keychain_versions_deleted": len(
                                deleted_versions
                            ),
                            "keychain_versions_failed": len(
                                failed_versions
                            ),
                            "keychain_cleanup_state": cleanup_state,
                        },
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
            pass

        return {
            "ok": True,
            "key": {
                "key_id": selected.key_id,
                "key_name": selected.key_name,
                "provider": selected.provider_id,
                "active_version": selected.active_version,
            },
            "secret_versions_deleted": len(deleted_versions),
            "secret_cleanup_state": cleanup_state,
            "provider_side_effect": "none",
            "secret_values": "never_returned",
        }

    def _delete_imported_secret(self, storage_service: str) -> None:
        try:
            self.secret_store.delete(
                storage_service=storage_service,
                version=1,
            )
        except Exception:
            pass

    @staticmethod
    def _key_name(value: object) -> str:
        name = value.strip() if isinstance(value, str) else ""
        if _KEY_NAME.fullmatch(name) is None:
            raise OperatorInputInvalidError(
                "key name must use letters, numbers, dots, dashes, or underscores"
            )
        return name

    @staticmethod
    def _provider_id(value: object) -> str:
        provider = value.strip().casefold() if isinstance(value, str) else ""
        if _PROVIDER_ID.fullmatch(provider) is None:
            raise OperatorInputInvalidError(
                "provider must use a short lowercase identifier"
            )
        return provider

    @staticmethod
    def _secret_value(value: object) -> str:
        candidate = value if isinstance(value, str) else ""
        secret = candidate.strip()
        if (
            len(secret) < 8
            or len(secret) > 16_384
            or any(ord(character) < 32 for character in secret)
        ):
            raise OperatorInputInvalidError(
                "the key value is invalid"
            )
        return secret

    @staticmethod
    def _environment_binding(value: object) -> str | None:
        if value is None:
            return None
        name = value.strip() if isinstance(value, str) else ""
        if not name:
            return None
        if _ENV_VAR.fullmatch(name) is None:
            raise OperatorInputInvalidError(
                "environment variable must use uppercase letters, "
                "numbers, and underscores"
            )
        return name

    @staticmethod
    def _due_days(value: object) -> int:
        if value is None or value == "":
            return 30
        if isinstance(value, bool):
            raise OperatorInputInvalidError(
                "due interval must be a whole number of days"
            )
        try:
            days = int(value)
        except (TypeError, ValueError):
            raise OperatorInputInvalidError(
                "due interval must be a whole number of days"
            ) from None
        if days < 1 or days > 3650:
            raise OperatorInputInvalidError(
                "due interval must be between 1 and 3650 days"
            )
        return days

    def stage_standby_key(
        self,
        token: str | None,
        *,
        selector: object,
        secret_value: object,
        note: object = "",
    ) -> dict[str, object]:
        self._require_session(token)
        selected = selector.strip() if isinstance(selector, str) else ""
        if not selected:
            raise OperatorInputInvalidError("select one key")
        try:
            key = KeyResolver(self.database_path).resolve(selected)
        except KeyNotAvailableError:
            raise OperatorInputInvalidError(
                "the selected key is unavailable"
            ) from None
        secret = self._secret_value(secret_value)
        clean_note = self._standby_note(note)
        inspection: OpenRouterCredentialInspection | None = None
        if key.provider_id.casefold() == "openrouter":
            try:
                inspection = self.key_inspector.inspect_credential(
                    SecretMaterial(secret)
                )
            except (
                ProviderCredentialInvalidError,
                OSError,
                RuntimeError,
                ValueError,
            ):
                raise OperatorKeyValidationError(
                    "the standby OpenRouter key could not be verified"
                ) from None

        initialize_database(self.database_path)
        if key.storage_service is None:
            raise OperatorRotationUnavailableError(
                "this key has no local storage"
            )
        staged_at = _timestamp(self.now())
        secret_write_started = False
        next_version = 0
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                version_row = connection.execute(
                    """
                    SELECT MAX(version) AS version
                    FROM rotation_versions
                    WHERE key_id = ?
                    """,
                    (key.key_id,),
                ).fetchone()
                next_version = int(version_row["version"] or 0) + 1
                metadata_row = connection.execute(
                    "SELECT metadata_json FROM keys WHERE key_id = ?",
                    (key.key_id,),
                ).fetchone()
                if metadata_row is None:
                    raise OperatorInputInvalidError(
                        "the selected key is unavailable"
                    )
                metadata = _json_object(str(metadata_row["metadata_json"]))
                previous_standbys = [
                    int(row["version"])
                    for row in connection.execute(
                        """
                        SELECT version
                        FROM rotation_versions
                        WHERE key_id = ? AND state = 'standby'
                        """,
                        (key.key_id,),
                    ).fetchall()
                ]
                operator_metadata = metadata.get("operator")
                if not isinstance(operator_metadata, dict):
                    operator_metadata = {}
                operator_metadata = dict(operator_metadata)
                operator_metadata["standby"] = {
                    "version": next_version,
                    "note": clean_note,
                    "staged_at": staged_at,
                }
                metadata["operator"] = operator_metadata
                connection.execute(
                    """
                    UPDATE rotation_versions
                    SET state = 'superseded'
                    WHERE key_id = ? AND state = 'standby'
                    """,
                    (key.key_id,),
                )
                connection.execute(
                    """
                    INSERT INTO rotation_versions (
                        key_id, version, provider_resource_id, state,
                        created_at, verified_at, activated_at,
                        retired_at, rollback_until
                    )
                    VALUES (?, ?, ?, 'standby', ?, ?, NULL, NULL, NULL)
                    """,
                    (
                        key.key_id,
                        next_version,
                        (
                            inspection.resource_id
                            if inspection is not None
                            else None
                        ),
                        staged_at,
                        staged_at if inspection is not None else None,
                    ),
                )
                secret_write_started = True
                self.secret_store.write(
                    storage_service=str(key.storage_service),
                    version=next_version,
                    value=secret,
                )
                connection.execute(
                    "UPDATE keys SET metadata_json = ? WHERE key_id = ?",
                    (
                        metadata_json(metadata),
                        key.key_id,
                    ),
                )
                append_event(
                    connection,
                    occurred_at=staged_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="key.standby.stage",
                    result="success",
                    key_id=key.key_id,
                    metadata={
                        "standby_version": next_version,
                        "provider_verified": inspection is not None,
                        "provider_resource_linked": bool(
                            inspection is not None
                            and inspection.resource_id
                        ),
                    },
                )
                connection.commit()
            except KeyrotatorError:
                connection.rollback()
                if secret_write_started and key.storage_service:
                    self._delete_secret_version(
                        key.storage_service,
                        next_version,
                    )
                raise
            except (OSError, sqlite3.Error, RuntimeError, ValueError):
                connection.rollback()
                if secret_write_started and key.storage_service:
                    self._delete_secret_version(
                        key.storage_service,
                        next_version,
                    )
                raise OperatorInputInvalidError(
                    "the standby key could not be stored"
                ) from None
        for previous_version in previous_standbys:
            self._delete_secret_version(
                key.storage_service,
                previous_version,
            )
        return {
            "ok": True,
            "standby": {
                "key_id": key.key_id,
                "key_name": key.key_name,
                "version": next_version,
                "provider_verified": inspection is not None,
                "provider_resource_linked": bool(
                    inspection is not None and inspection.resource_id
                ),
            },
            "secret_values": "never_returned",
        }

    def activate_standby_key(
        self,
        token: str | None,
        *,
        selector: object,
    ) -> dict[str, object]:
        self._require_session(token)
        selected = selector.strip() if isinstance(selector, str) else ""
        if not selected:
            raise OperatorInputInvalidError("select one key")
        try:
            key = KeyResolver(self.database_path).resolve(selected)
        except KeyNotAvailableError:
            raise OperatorInputInvalidError(
                "the selected key is unavailable"
            ) from None
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            standby_row = connection.execute(
                """
                SELECT version
                FROM rotation_versions
                WHERE key_id = ? AND state = 'standby'
                ORDER BY version DESC
                LIMIT 1
                """,
                (key.key_id,),
            ).fetchone()
        if standby_row is None:
            raise OperatorRotationUnavailableError(
                "this key has no standby value"
            )
        standby_version = int(standby_row["version"])
        if key.storage_service is None:
            raise OperatorRotationUnavailableError(
                "this key has no local storage"
            )
        if not self._secret_present(
            key.storage_service,
            standby_version,
        ):
            raise OperatorRotationUnavailableError(
                "the standby value is missing from Keychain"
            )

        activated_at = _timestamp(self.now())
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                metadata_row = connection.execute(
                    "SELECT metadata_json FROM keys WHERE key_id = ?",
                    (key.key_id,),
                ).fetchone()
                if metadata_row is None:
                    raise OperatorInputInvalidError(
                        "the selected key is unavailable"
                    )
                metadata = _json_object(str(metadata_row["metadata_json"]))
                operator_metadata = metadata.get("operator")
                if isinstance(operator_metadata, dict):
                    operator_metadata = dict(operator_metadata)
                    operator_metadata.pop("standby", None)
                    metadata["operator"] = operator_metadata
                interval_days = self._rotation_interval_days(
                    operator_metadata
                )
                next_due = _timestamp(
                    self.now() + timedelta(days=interval_days)
                )
                previous_version = key.active_version
                current_standby = connection.execute(
                    """
                    SELECT state
                    FROM rotation_versions
                    WHERE key_id = ? AND version = ?
                    """,
                    (key.key_id, standby_version),
                ).fetchone()
                if (
                    current_standby is None
                    or str(current_standby["state"]) != "standby"
                ):
                    raise OperatorRotationUnavailableError(
                        "the standby value changed; refresh and try again"
                    )
                connection.execute(
                    """
                    UPDATE rotation_versions
                    SET state = 'manual-retired', retired_at = ?
                    WHERE key_id = ? AND state = 'active'
                    """,
                    (activated_at, key.key_id),
                )
                activated = connection.execute(
                    """
                    UPDATE rotation_versions
                    SET state = 'active', activated_at = ?
                    WHERE key_id = ? AND version = ? AND state = 'standby'
                    """,
                    (activated_at, key.key_id, standby_version),
                )
                if activated.rowcount != 1:
                    raise OperatorRotationUnavailableError(
                        "the standby value changed; refresh and try again"
                    )
                connection.execute(
                    """
                    UPDATE keys
                    SET active_version = ?, rotated_at = ?, next_due = ?,
                        metadata_json = ?
                    WHERE key_id = ?
                    """,
                    (
                        standby_version,
                        activated_at,
                        next_due,
                        metadata_json(metadata),
                        key.key_id,
                    ),
                )
                append_event(
                    connection,
                    occurred_at=activated_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="key.standby.activate",
                    result="success",
                    key_id=key.key_id,
                    metadata={
                        "previous_version": previous_version,
                        "active_version": standby_version,
                        "cleanup_state": "provider-delete-required",
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return {
            "ok": True,
            "rotation": {
                "key_id": key.key_id,
                "key_name": key.key_name,
                "active_version": standby_version,
                "next_due": next_due,
                "cleanup_state": "provider-delete-required",
            },
            "secret_values": "never_returned",
        }

    @staticmethod
    def _rotated_interval_days(metadata: dict[str, object]) -> int:
        operator_metadata = metadata.get("operator")
        return LocalOperatorService._rotation_interval_days(
            operator_metadata
        )

    @staticmethod
    def _rotation_interval_days(value: object) -> int:
        if not isinstance(value, dict):
            return 30
        raw_days = value.get("rotation_interval_days")
        if isinstance(raw_days, bool):
            return 30
        try:
            days = int(raw_days)
        except (TypeError, ValueError):
            return 30
        return min(3650, max(1, days))

    @staticmethod
    def _standby_note(value: object) -> str:
        note = value.strip() if isinstance(value, str) else ""
        if len(note) > 200 or any(
            ord(character) < 32 and character not in "\n\t"
            for character in note
        ) or _CREDENTIAL_LIKE_TEXT.search(note):
            raise OperatorInputInvalidError(
                "standby note is invalid"
            )
        return note

    def _delete_secret_version(
        self,
        storage_service: str,
        version: int,
    ) -> None:
        try:
            self.secret_store.delete(
                storage_service=storage_service,
                version=version,
            )
        except Exception:
            pass

    def issue_handoff_code(
        self,
        token: str | None,
        *,
        selector: object,
        description: object = "",
        ttl: object = "8h",
    ) -> dict[str, object]:
        self._require_session(token)
        selected = selector.strip() if isinstance(selector, str) else ""
        if not selected:
            raise OperatorInputInvalidError("select one key")
        clean_description = self._handoff_description(description)
        ttl_value = ttl.strip() if isinstance(ttl, str) else "8h"
        ttl_seconds = parse_handoff_ttl(ttl_value)
        captured: list[str] = []
        record = self.handoff_service.issue(
            AuthorizationIdentity(principal_type="human"),
            selector=selected,
            code_sink=captured.append,
            ttl_seconds=ttl_seconds,
            description=clean_description,
        )
        if not captured:
            raise OperatorInputInvalidError(
                "the handoff code could not be created"
            )
        code = captured[0]
        metadata = record.metadata(now=self.now())
        metadata["description"] = record.description
        return {
            "ok": True,
            "handoff_code": metadata,
            "code": code,
            "code_delivery": {
                "state": "shown-once",
                "included_in_history": False,
            },
            "secret_values": "never_returned",
        }

    def revoke_handoff_code(
        self,
        token: str | None,
        *,
        code_id: object,
    ) -> dict[str, object]:
        self._require_session(token)
        selected = code_id.strip() if isinstance(code_id, str) else ""
        if not selected:
            raise OperatorInputInvalidError(
                "select one handoff code"
            )
        record = self.handoff_service.revoke(
            AuthorizationIdentity(principal_type="human"),
            code_id=selected,
        )
        return {
            "ok": True,
            "handoff_code": record.metadata(now=self.now()),
            "code_values": "never_returned",
        }

    @staticmethod
    def _handoff_description(value: object) -> str:
        description = value.strip() if isinstance(value, str) else ""
        if len(description) > 280 or any(
            ord(character) < 32 and character not in "\n\t"
            for character in description
        ) or _CREDENTIAL_LIKE_TEXT.search(description):
            raise HandoffDescriptionInvalidError(
                "handoff description is invalid"
            )
        return description

    def _rotation_target(
        self,
        token: str | None,
        selector: object,
    ) -> tuple[str, str]:
        self._require_session(token)
        selected = selector.strip() if isinstance(selector, str) else ""
        if not selected:
            raise OperatorInputInvalidError(
                "select one key"
            )
        try:
            key = KeyResolver(self.database_path).resolve(selected)
        except KeyNotAvailableError:
            raise OperatorInputInvalidError(
                "the selected key is unavailable"
            ) from None
        binding = self.rotation_adapters.binding_for_key(key.key_id)
        if (
            binding is None
            or binding.mode != "automatic"
            or not binding.enabled
        ):
            raise OperatorRotationUnavailableError(
                "the selected key has no automatic rotation adapter"
            )
        adapter = self.rotation_adapters.get(binding.adapter_id)
        preset = (
            provider_preset(adapter.provider_preset)
            if adapter is not None
            else None
        )
        if (
            adapter is None
            or adapter.status != "ready"
            or preset is None
            or preset.provider_id != key.provider_id.casefold()
            or self._adapter_store(adapter).source() is None
        ):
            raise OperatorRotationUnavailableError(
                "the selected rotation adapter is unavailable"
            )
        if key.active_version is None:
            raise OperatorRotationUnavailableError(
                "the selected key has no active version"
            )
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT provider_resource_id
                FROM rotation_versions
                WHERE key_id = ? AND version = ?
                """,
                (key.key_id, key.active_version),
            ).fetchone()
        if row is None or not row["provider_resource_id"]:
            raise OperatorRotationUnavailableError(
                "the OpenRouter key is not linked to its management record"
            )
        return key.key_id, preset.backend_name

    def plan_rotation(
        self,
        token: str | None,
        *,
        selector: object,
    ) -> dict[str, object]:
        key_id, backend_name = self._rotation_target(token, selector)
        plan = self.rotation_service.plan(
            AuthorizationIdentity(principal_type="human"),
            selector=key_id,
            backend_name=backend_name,
        )
        return {
            "ok": True,
            "plan": {
                "key_id": plan.get("key_id"),
                "key_name": plan.get("key_name"),
                "provider_id": plan.get("provider_id"),
                "plan_digest": plan.get("plan_digest"),
                "backend": plan.get("backend"),
                "mode": plan.get("mode"),
                "capability": plan.get("capability"),
                "rollback_kind": plan.get("rollback_kind"),
                "expires_at": plan.get("expires_at"),
                "steps": plan.get("steps", []),
            },
            "secret_values": "never_returned",
        }

    def run_due_rotations(
        self,
        token: str | None,
        *,
        limit: object = 10,
        dry_run: object = False,
    ) -> dict[str, object]:
        self._require_session(token)
        if not isinstance(limit, int) or not isinstance(dry_run, bool):
            raise OperatorInputInvalidError(
                "rotation scheduler input is invalid"
            )
        try:
            return {
                "ok": True,
                **self.rotation_scheduler.run_due(
                    AuthorizationIdentity(principal_type="human"),
                    limit=limit,
                    dry_run=dry_run,
                ),
            }
        except ValueError:
            raise OperatorInputInvalidError(
                "rotation scheduler input is invalid"
            ) from None

    def run_due_rotations_unattended(
        self,
        *,
        limit: int = 10,
    ) -> dict[str, object]:
        return {
            "ok": True,
            **self.rotation_scheduler.run_due(
                AuthorizationIdentity(principal_type="human"),
                limit=limit,
                dry_run=False,
            ),
        }

    def apply_rotation(
        self,
        token: str | None,
        *,
        selector: object,
        plan_digest: object,
        idempotency_id: object,
    ) -> dict[str, object]:
        key_id, backend_name = self._rotation_target(token, selector)
        digest = (
            plan_digest.strip() if isinstance(plan_digest, str) else ""
        )
        request_id = (
            idempotency_id.strip()
            if isinstance(idempotency_id, str)
            else ""
        )
        if not digest or not request_id:
            raise OperatorInputInvalidError(
                "the rotation confirmation is incomplete"
            )
        result = self.rotation_service.apply(
            AuthorizationIdentity(principal_type="human"),
            selector=key_id,
            backend_name=backend_name,
            plan_digest=digest,
            idempotency_id=request_id,
        )
        next_due = None
        try:
            with database_connection(self.database_path) as connection:
                metadata_row = connection.execute(
                    "SELECT metadata_json FROM keys WHERE key_id = ?",
                    (key_id,),
                ).fetchone()
                metadata = (
                    _json_object(str(metadata_row["metadata_json"]))
                    if metadata_row is not None
                    else {}
                )
                interval_days = self._rotated_interval_days(metadata)
                next_due = _timestamp(
                    self.now() + timedelta(days=interval_days)
                )
                connection.execute(
                    "UPDATE keys SET next_due = ? WHERE key_id = ?",
                    (next_due, key_id),
                )
                connection.commit()
        except (OSError, sqlite3.Error, ValueError):
            next_due = None
        return {
            "ok": True,
            "rotation": {
                "key_id": result.get("key_id"),
                "key_name": result.get("key_name"),
                "state": result.get("state"),
                "verified": result.get("verified"),
                "cleanup_state": result.get("cleanup_state"),
                "rollback_kind": result.get("rollback_kind"),
                "plan_digest": result.get("plan_digest"),
                "next_due": next_due,
            },
            "secret_values": "never_returned",
        }
