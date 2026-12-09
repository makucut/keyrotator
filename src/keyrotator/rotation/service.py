from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping

from keyrotator.access.authorizer import AuthorizationIdentity, Authorizer
from keyrotator.access.secret_store import (
    MacOSKeychainSecretStore,
    SecretWrite,
)
from keyrotator.errors import (
    BackendFailedError,
    BackendUnavailableError,
    IdempotencyConflictError,
    IdempotencyInputInvalidError,
    KeyAccessDeniedError,
    KeyNotAvailableError,
    KeyrotatorError,
    ManualActionRequiredError,
    RotationFailedError,
    RotationVerifyFailedError,
    StalePlanError,
)
from keyrotator.generic_profile import (
    CONTRACT_PROFILE,
    ROTATION_RESULT_SCHEMA_VERSION,
    ROTATION_SCHEMA_VERSION,
    profile_identity,
)
from keyrotator.providers.models import (
    ActivateRequest,
    CreateRequest,
    OutcomeStatus,
    PlanRequest,
    ProviderCapability,
    ProviderKeyReference,
    ProviderResource,
    RevokeRequest,
    RollbackRequest,
    SecretMaterial,
    VerifyRequest,
)
from keyrotator.rotation.backends import (
    BackendRegistration,
    default_backend_registry,
)
from keyrotator.state.audit import append_event
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import default_database_path, initialize_database
from keyrotator.state.schema import metadata_json


PLAN_TTL_SECONDS = 15 * 60
_BACKEND_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_IDEMPOTENCY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PLAN_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_SENSITIVE_IDEMPOTENCY_PREFIXES = (
    "kra1.",
    "krh1.",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "xox",
    "aiza",
    "bearer ",
    "basic ",
)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _utc_timestamp(value: datetime) -> str:
    return _as_utc(value).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    return _as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))


def _actor(identity: AuthorizationIdentity) -> tuple[str, str]:
    if identity.principal_type == "agent" and identity.agent_id:
        return "agent", identity.agent_id
    return "human", "local-user"


def validate_backend_name(value: str) -> str:
    backend = value.strip()
    if _BACKEND_NAME.fullmatch(backend) is None:
        raise BackendUnavailableError(
            "the selected rotation backend is unavailable"
        )
    return backend


def validate_idempotency_id(value: str) -> str:
    identifier = value.strip()
    if (
        _IDEMPOTENCY_ID.fullmatch(identifier) is None
        or identifier.casefold().startswith(
            _SENSITIVE_IDEMPOTENCY_PREFIXES
        )
    ):
        raise IdempotencyInputInvalidError(
            "the idempotency input is invalid"
        )
    return identifier


def validate_plan_digest(value: str) -> str:
    digest = value.strip()
    if _PLAN_DIGEST.fullmatch(digest) is None:
        raise StalePlanError("the rotation plan is stale or changed")
    return digest


def _digest(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _resource_digest(resource_id: str) -> str:
    return f"sha256:{hashlib.sha256(resource_id.encode('utf-8')).hexdigest()}"


class RotationService:
    """Provider-agnostic plan/apply orchestration for metadata-only rotation."""

    def __init__(
        self,
        database_path: Path | None = None,
        *,
        authorizer: Authorizer | None = None,
        backends: Mapping[str, BackendRegistration] | None = None,
        secret_store: SecretWrite | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        active_database = database_path or default_database_path()
        self.database_path = active_database
        self.authorizer = authorizer or Authorizer(
            active_database,
            session_database_path=active_database,
        )
        self.backends = dict(
            default_backend_registry()
            if backends is None
            else backends
        )
        self.secret_store = secret_store or MacOSKeychainSecretStore()
        self._clock = clock or (lambda: datetime.now(UTC))

    def now(self) -> datetime:
        return _as_utc(self._clock())

    def _backend(self, name: str) -> BackendRegistration:
        backend = self.backends.get(validate_backend_name(name))
        if backend is None:
            raise BackendUnavailableError(
                "the selected rotation backend is unavailable"
            )
        return backend

    def _authorized_key(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        action: str,
    ) -> Any:
        try:
            return self.authorizer.authorize_key(
                identity,
                selector=selector,
                action=action,
            )
        except KeyNotAvailableError as error:
            raise KeyAccessDeniedError(
                "rotation access is denied"
            ) from error

    def _record_failure(
        self,
        *,
        identity: AuthorizationIdentity,
        action: str,
        error: Exception,
        key_id: str | None = None,
        metadata: Mapping[str, object] | None = None,
    ) -> None:
        actor_type, actor_id = _actor(identity)
        occurred_at = _utc_timestamp(self.now())
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    append_event(
                        connection,
                        occurred_at=occurred_at,
                        actor_type=actor_type,
                        actor_id=actor_id,
                        action=action,
                        result="failure",
                        reason_code=(
                            error.code
                            if isinstance(error, KeyrotatorError)
                            else "ROTATION_FAILED"
                        ),
                        key_id=key_id,
                        metadata=dict(metadata or {}),
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
            return

    def _current_resource_id(self, key: Any) -> str:
        active_version = int(key.active_version)
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT provider_resource_id
                FROM rotation_versions
                WHERE key_id = ?
                  AND version = ?
                """,
                (key.key_id, active_version),
            ).fetchone()
        if row is None or not row["provider_resource_id"]:
            raise BackendFailedError(
                "the active Provider resource is unavailable"
            )
        return str(row["provider_resource_id"])

    @staticmethod
    def _target(
        key: Any,
        *,
        current_resource_id: str,
    ) -> ProviderKeyReference:
        return ProviderKeyReference(
            provider_id=key.provider_id,
            key_id=key.key_id,
            profile=CONTRACT_PROFILE,
            current_resource_id=current_resource_id,
            current_version=int(key.active_version),
        )

    @staticmethod
    def _plan_metadata(
        *,
        key: Any,
        backend: BackendRegistration,
        mode: str,
        rollback_kind: str,
        capability: ProviderCapability,
        steps: tuple[Any, ...],
        current_resource_id: str,
    ) -> dict[str, object]:
        return {
            "profile": profile_identity(),
            "key_id": key.key_id,
            "key_name": key.key_name,
            "provider_id": key.provider_id,
            "active_version": int(key.active_version),
            "current_resource_digest": _resource_digest(
                current_resource_id
            ),
            "backend_name": backend.name,
            "backend_kind": backend.kind,
            "mode": mode,
            "rollback_kind": rollback_kind,
            "capability": capability.value,
            "steps": [
                {
                    "operation": step.operation.value,
                    "description": step.description,
                    "requires_human": bool(step.requires_human),
                }
                for step in steps
            ],
        }

    def plan(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        backend_name: str,
    ) -> dict[str, object]:
        key = self._authorized_key(
            identity,
            selector=selector,
            action="rotation_plan",
        )
        backend: BackendRegistration | None = None
        try:
            backend = self._backend(backend_name)
            current_resource_id = self._current_resource_id(key)
            target = self._target(
                key,
                current_resource_id=current_resource_id,
            )
            try:
                outcome = backend.adapter.plan(
                    PlanRequest(target=target)
                )
            except Exception as error:
                raise BackendFailedError(
                    "the rotation backend failed to create a plan"
                ) from error
            if outcome.status not in {
                OutcomeStatus.SUCCEEDED,
                OutcomeStatus.MANUAL_ACTION_REQUIRED,
            }:
                if outcome.status is OutcomeStatus.UNSUPPORTED:
                    raise BackendUnavailableError(
                        "the rotation backend does not support planning"
                    )
                raise BackendFailedError(
                    "the rotation backend failed to create a plan"
                )

            mode = (
                "automatic"
                if outcome.capability is ProviderCapability.AUTOMATIC
                else "manual"
            )
            rollback_kind = (
                "previous-key" if mode == "automatic" else "none"
            )
            plan_metadata = self._plan_metadata(
                key=key,
                backend=backend,
                mode=mode,
                rollback_kind=rollback_kind,
                capability=outcome.capability,
                steps=outcome.steps,
                current_resource_id=current_resource_id,
            )
            plan_digest = _digest(plan_metadata)
            expires_at = _utc_timestamp(
                self.now() + timedelta(seconds=PLAN_TTL_SECONDS)
            )
            created_at = _utc_timestamp(self.now())

            initialize_database(self.database_path)
            actor_type, actor_id = _actor(identity)
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    connection.execute(
                        """
                        INSERT INTO rotation_plans (
                            plan_digest, key_id, key_name, provider_id,
                            backend_name, backend_kind, mode, rollback_kind,
                            active_version, expires_at, created_at,
                            plan_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(plan_digest) DO UPDATE SET
                            expires_at = excluded.expires_at,
                            plan_json = excluded.plan_json
                        """,
                        (
                            plan_digest,
                            key.key_id,
                            key.key_name,
                            key.provider_id,
                            backend.name,
                            backend.kind,
                            mode,
                            rollback_kind,
                            int(key.active_version),
                            expires_at,
                            created_at,
                            metadata_json(plan_metadata),
                        ),
                    )
                    append_event(
                        connection,
                        occurred_at=created_at,
                        actor_type=actor_type,
                        actor_id=actor_id,
                        action="rotation.plan",
                        result="success",
                        key_id=key.key_id,
                        request_id=plan_digest,
                        metadata={
                            "backend_name": backend.name,
                            "backend_kind": backend.kind,
                            "mode": mode,
                            "plan_digest": plan_digest,
                            "rollback_kind": rollback_kind,
                            "expires_at": expires_at,
                        },
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise

            data: dict[str, object] = {
                "schema_version": ROTATION_SCHEMA_VERSION,
                "profile": profile_identity(),
                "key": {
                    "key_id": key.key_id,
                    "key_name": key.key_name,
                    "provider": key.provider_id,
                    "enabled": key.enabled,
                    "available": key.available,
                },
                "backend": {
                    "name": backend.name,
                    "kind": backend.kind,
                },
                "mode": mode,
                "plan_digest": plan_digest,
                "rollback_kind": rollback_kind,
                "expires_at": expires_at,
                "secret_values": "never_returned",
            }
            if mode == "manual":
                data["reason_code"] = "MANUAL_ACTION_REQUIRED"
            return data
        except KeyrotatorError as error:
            self._record_failure(
                identity=identity,
                action="rotation.plan",
                error=error,
                key_id=key.key_id,
                metadata={
                    "backend_name": backend.name if backend else "",
                },
            )
            raise

    @staticmethod
    def _result_from_json(value: str) -> dict[str, object]:
        try:
            result = json.loads(value)
        except json.JSONDecodeError as error:
            raise RotationFailedError(
                "the stored rotation result is invalid"
            ) from error
        if not isinstance(result, dict):
            raise RotationFailedError(
                "the stored rotation result is invalid"
            )
        return result

    @staticmethod
    def _plan_from_json(value: str) -> dict[str, object]:
        try:
            plan = json.loads(value)
        except json.JSONDecodeError as error:
            raise StalePlanError(
                "the rotation plan is stale or changed"
            ) from error
        if not isinstance(plan, dict):
            raise StalePlanError(
                "the rotation plan is stale or changed"
            )
        return plan

    @staticmethod
    def _request_parameters(
        *,
        plan_digest: str,
        idempotency_id: str,
    ) -> dict[str, str]:
        return {
            "plan_digest": plan_digest,
            "idempotency_id": idempotency_id,
        }

    def apply(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        backend_name: str,
        plan_digest: str,
        idempotency_id: str,
    ) -> dict[str, object]:
        key = self._authorized_key(
            identity,
            selector=selector,
            action="rotation_apply",
        )
        backend: BackendRegistration | None = None
        digest = validate_plan_digest(plan_digest)
        identifier = validate_idempotency_id(idempotency_id)
        try:
            backend = self._backend(backend_name)
            initialize_database(self.database_path)
            actor_type, actor_id = _actor(identity)
            occurred_at = _utc_timestamp(self.now())

            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    replay = connection.execute(
                        """
                        SELECT plan_digest, result_json
                        FROM rotation_idempotency
                        WHERE idempotency_id = ?
                        """,
                        (identifier,),
                    ).fetchone()
                    if replay is not None:
                        if str(replay["plan_digest"]) != digest:
                            raise IdempotencyConflictError(
                                "the idempotency identifier was already used "
                                "with a different plan"
                            )
                        result = self._result_from_json(
                            str(replay["result_json"])
                        )
                        append_event(
                            connection,
                            occurred_at=occurred_at,
                            actor_type=actor_type,
                            actor_id=actor_id,
                            action="rotation.apply",
                            result="success",
                            key_id=key.key_id,
                            request_id=identifier,
                            metadata={
                                "plan_digest": digest,
                                "idempotency_id": identifier,
                                "idempotent_replay": True,
                                "state": result.get("state", "completed"),
                            },
                        )
                        connection.commit()
                        return result

                    plan_row = connection.execute(
                        """
                        SELECT key_id, key_name, provider_id, backend_name,
                               backend_kind, mode, rollback_kind,
                               active_version, expires_at, plan_json
                        FROM rotation_plans
                        WHERE plan_digest = ?
                        """,
                        (digest,),
                    ).fetchone()
                    if plan_row is None:
                        raise StalePlanError(
                            "the rotation plan is stale or changed"
                        )
                    if _parse_timestamp(
                        str(plan_row["expires_at"])
                    ) <= self.now():
                        raise StalePlanError(
                            "the rotation plan is stale or changed"
                        )

                    current = connection.execute(
                        """
                        SELECT key_id, key_name, provider_id, active_version
                        FROM keys
                        WHERE key_id = ?
                        """,
                        (key.key_id,),
                    ).fetchone()
                    if (
                        str(plan_row["key_id"]) != key.key_id
                        or str(plan_row["backend_name"]) != backend.name
                        or str(plan_row["backend_kind"]) != backend.kind
                        or current is None
                        or str(plan_row["key_name"])
                        != str(current["key_name"])
                        or str(plan_row["provider_id"])
                        != str(current["provider_id"])
                        or int(plan_row["active_version"])
                        != int(current["active_version"])
                    ):
                        raise StalePlanError(
                            "the rotation plan is stale or changed"
                        )
                    if str(plan_row["mode"]) != "automatic":
                        raise ManualActionRequiredError(
                            "the rotation requires manual action"
                        )

                    active_resource = connection.execute(
                        """
                        SELECT provider_resource_id
                        FROM rotation_versions
                        WHERE key_id = ?
                          AND version = ?
                        """,
                        (
                            key.key_id,
                            int(plan_row["active_version"]),
                        ),
                    ).fetchone()
                    if (
                        active_resource is None
                        or not active_resource["provider_resource_id"]
                    ):
                        raise StalePlanError(
                            "the rotation plan is stale or changed"
                        )
                    current_resource_id = str(
                        active_resource["provider_resource_id"]
                    )
                    stored_plan = self._plan_from_json(
                        str(plan_row["plan_json"])
                    )
                    if (
                        _digest(stored_plan) != digest
                        or stored_plan.get("current_resource_digest")
                        != _resource_digest(current_resource_id)
                    ):
                        raise StalePlanError(
                            "the rotation plan is stale or changed"
                        )
                    target = ProviderKeyReference(
                        provider_id=str(plan_row["provider_id"]),
                        key_id=str(plan_row["key_id"]),
                        profile=CONTRACT_PROFILE,
                        current_resource_id=current_resource_id,
                        current_version=int(plan_row["active_version"]),
                    )
                    parameters = self._request_parameters(
                        plan_digest=digest,
                        idempotency_id=identifier,
                    )
                    previous_resource = ProviderResource(
                        resource_id=current_resource_id
                    )
                    try:
                        created = backend.adapter.create(
                            CreateRequest(
                                target=target,
                                request_id=identifier,
                                parameters=parameters,
                            )
                        )
                    except Exception as error:
                        raise BackendFailedError(
                            "the rotation backend failed"
                        ) from error
                    if (
                        created.status is not OutcomeStatus.SUCCEEDED
                        or created.resource is None
                    ):
                        raise BackendFailedError(
                            "the rotation backend failed"
                        )

                    candidate: SecretMaterial | None = created.secret
                    try:
                        verified = backend.adapter.verify(
                            VerifyRequest(
                                target=target,
                                request_id=identifier,
                                parameters=parameters,
                                candidate=candidate,
                                resource=created.resource,
                            )
                        )
                    except Exception as error:
                        self._rollback_backend(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=previous_resource,
                        )
                        self._discard_candidate(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=created.resource,
                        )
                        raise RotationVerifyFailedError(
                            "the replacement could not be verified"
                        ) from error
                    if (
                        verified.status is not OutcomeStatus.SUCCEEDED
                        or not verified.verified
                    ):
                        self._rollback_backend(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=previous_resource,
                        )
                        self._discard_candidate(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=created.resource,
                        )
                        raise RotationVerifyFailedError(
                            "the replacement could not be verified"
                        )

                    next_version = int(plan_row["active_version"]) + 1
                    stored_candidate = False
                    if backend.persist_secret:
                        if candidate is None or not key.storage_service:
                            self._discard_candidate(
                                backend,
                                target=target,
                                request_id=identifier,
                                parameters=parameters,
                                resource=created.resource,
                            )
                            raise RotationFailedError(
                                "rotation could not be completed"
                            )
                        try:
                            self.secret_store.write(
                                storage_service=key.storage_service,
                                version=next_version,
                                value=candidate.reveal(),
                            )
                        except Exception as error:
                            self._rollback_backend(
                                backend,
                                target=target,
                                request_id=identifier,
                                parameters=parameters,
                                resource=previous_resource,
                            )
                            self._discard_candidate(
                                backend,
                                target=target,
                                request_id=identifier,
                                parameters=parameters,
                                resource=created.resource,
                            )
                            raise RotationFailedError(
                                "rotation could not be completed"
                            ) from error
                        stored_candidate = True

                    try:
                        activated = backend.adapter.activate(
                            ActivateRequest(
                                target=target,
                                request_id=identifier,
                                parameters=parameters,
                                resource=created.resource,
                            )
                        )
                    except Exception as error:
                        if stored_candidate:
                            self._delete_stored_candidate(
                                key.storage_service,
                                next_version,
                            )
                        self._rollback_backend(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=previous_resource,
                        )
                        self._discard_candidate(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=created.resource,
                        )
                        raise RotationFailedError(
                            "rotation could not be completed"
                        ) from error
                    if (
                        activated.status is not OutcomeStatus.SUCCEEDED
                        or not activated.activated
                        or activated.resource is None
                    ):
                        if stored_candidate:
                            self._delete_stored_candidate(
                                key.storage_service,
                                next_version,
                            )
                        self._rollback_backend(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=previous_resource,
                        )
                        self._discard_candidate(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=created.resource,
                        )
                        raise RotationFailedError(
                            "rotation could not be completed"
                        )

                    connection.execute(
                        """
                        UPDATE rotation_versions
                        SET state = 'retired', retired_at = ?
                        WHERE key_id = ? AND state = 'active'
                        """,
                        (occurred_at, key.key_id),
                    )
                    connection.execute(
                        """
                        INSERT INTO rotation_versions (
                            key_id, version, provider_resource_id, state,
                            created_at, verified_at, activated_at,
                            retired_at, rollback_until
                        )
                        VALUES (?, ?, ?, 'active', ?, ?, ?, NULL, ?)
                        """,
                        (
                            key.key_id,
                            next_version,
                            created.resource.resource_id,
                            occurred_at,
                            occurred_at,
                            occurred_at,
                            _utc_timestamp(
                                self.now()
                                + timedelta(seconds=PLAN_TTL_SECONDS)
                            ),
                        ),
                    )
                    connection.execute(
                        """
                        UPDATE keys
                        SET active_version = ?, rotated_at = ?
                        WHERE key_id = ?
                        """,
                        (next_version, occurred_at, key.key_id),
                    )

                    checkpoint_id = activated.resource.resource_id
                    rollback_ref = (
                        f"rollback-{digest.removeprefix('sha256:')[:20]}"
                    )
                    result: dict[str, object] = {
                        "schema_version": ROTATION_RESULT_SCHEMA_VERSION,
                        "profile": profile_identity(),
                        "key_id": key.key_id,
                        "key_name": str(plan_row["key_name"]),
                        "previous_key_id": str(
                            target.current_resource_id
                        ),
                        "next_key_id": created.resource.resource_id,
                        "backend": {
                            "name": backend.name,
                            "kind": backend.kind,
                        },
                        "state": "completed",
                        "plan_digest": digest,
                        "idempotency_id": identifier,
                        "checkpoint_id": checkpoint_id,
                        "verified": True,
                        "rollback_kind": str(
                            plan_row["rollback_kind"]
                        ),
                        "rollback_ref": rollback_ref,
                        "cleanup_state": (
                            "pending"
                            if backend.persist_secret
                            else "not-required"
                        ),
                        "secret_values": "never_returned",
                    }
                    connection.execute(
                        """
                        INSERT INTO rotation_idempotency (
                            idempotency_id, plan_digest, key_id,
                            result_json, created_at
                        )
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            identifier,
                            digest,
                            key.key_id,
                            json.dumps(
                                result,
                                ensure_ascii=True,
                                sort_keys=True,
                            ),
                            occurred_at,
                        ),
                    )
                    append_event(
                        connection,
                        occurred_at=occurred_at,
                        actor_type=actor_type,
                        actor_id=actor_id,
                        action="rotation.apply",
                        result="success",
                        key_id=key.key_id,
                        request_id=identifier,
                        metadata={
                            "plan_digest": digest,
                            "idempotency_id": identifier,
                            "idempotent_replay": False,
                            "checkpoint_digest": _resource_digest(
                                checkpoint_id
                            ),
                            "rollback_ref": rollback_ref,
                            "state": "completed",
                            "verified": True,
                            "cleanup_state": (
                                "pending"
                                if backend.persist_secret
                                else "not-required"
                            ),
                            "previous_key_digest": _resource_digest(
                                str(target.current_resource_id)
                            ),
                            "next_key_digest": _resource_digest(
                                created.resource.resource_id
                            ),
                        },
                    )
                    connection.commit()
                    completed_result = result
                except Exception as error:
                    connection.rollback()
                    if locals().get("stored_candidate"):
                        self._delete_stored_candidate(
                            key.storage_service,
                            next_version,
                        )
                    created_candidate = locals().get("created")
                    if (
                        created_candidate is not None
                        and getattr(
                            created_candidate,
                            "resource",
                            None,
                        )
                        is not None
                    ):
                        self._discard_candidate(
                            backend,
                            target=target,
                            request_id=identifier,
                            parameters=parameters,
                            resource=created_candidate.resource,
                        )
                    if isinstance(error, KeyrotatorError):
                        raise
                    raise RotationFailedError(
                        "rotation could not be completed"
                    ) from error
            if backend.persist_secret:
                cleanup_state = self._cleanup_previous(
                    backend=backend,
                    target=target,
                    request_id=identifier,
                    parameters=parameters,
                    resource=previous_resource,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    key_id=key.key_id,
                    plan_digest=digest,
                    idempotency_id=identifier,
                    result=completed_result,
                )
                completed_result["cleanup_state"] = cleanup_state
            return completed_result
        except KeyrotatorError as error:
            self._record_failure(
                identity=identity,
                action="rotation.apply",
                error=error,
                key_id=key.key_id,
                metadata={
                    "backend_name": backend.name if backend else "",
                    "idempotency_id": identifier,
                    "plan_digest": digest,
                },
            )
            raise

    def _rollback_backend(
        self,
        backend: BackendRegistration,
        *,
        target: ProviderKeyReference,
        request_id: str,
        parameters: Mapping[str, object],
        resource: ProviderResource,
    ) -> None:
        try:
            backend.adapter.rollback(
                RollbackRequest(
                    target=target,
                    request_id=request_id,
                    parameters=parameters,
                    resource=resource,
                )
            )
        except Exception:
            return

    def _cleanup_previous(
        self,
        *,
        backend: BackendRegistration,
        target: ProviderKeyReference,
        request_id: str,
        parameters: Mapping[str, object],
        resource: ProviderResource,
        actor_type: str,
        actor_id: str,
        key_id: str,
        plan_digest: str,
        idempotency_id: str,
        result: dict[str, object],
    ) -> str:
        revoked = False
        try:
            outcome = backend.adapter.revoke(
                RevokeRequest(
                    target=target,
                    request_id=request_id,
                    parameters=parameters,
                    resource=resource,
                )
            )
            revoked = (
                outcome.status is OutcomeStatus.SUCCEEDED
                and outcome.revoked
            )
        except Exception:
            revoked = False

        cleanup_state = "revoked" if revoked else "pending"
        finalized = dict(result)
        finalized["cleanup_state"] = cleanup_state
        occurred_at = _utc_timestamp(self.now())
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    connection.execute(
                        """
                        UPDATE rotation_idempotency
                        SET result_json = ?
                        WHERE idempotency_id = ?
                        """,
                        (
                            json.dumps(
                                finalized,
                                ensure_ascii=True,
                                sort_keys=True,
                            ),
                            idempotency_id,
                        ),
                    )
                    append_event(
                        connection,
                        occurred_at=occurred_at,
                        actor_type=actor_type,
                        actor_id=actor_id,
                        action="rotation.cleanup",
                        result="success" if revoked else "failure",
                        reason_code=(
                            None
                            if revoked
                            else "ROTATION_CLEANUP_FAILED"
                        ),
                        key_id=key_id,
                        request_id=idempotency_id,
                        metadata={
                            "plan_digest": plan_digest,
                            "cleanup_state": cleanup_state,
                        },
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
        except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
            pass
        return cleanup_state

    def _discard_candidate(
        self,
        backend: BackendRegistration,
        *,
        target: ProviderKeyReference,
        request_id: str,
        parameters: Mapping[str, object],
        resource: ProviderResource,
    ) -> None:
        try:
            backend.adapter.revoke(
                RevokeRequest(
                    target=target,
                    request_id=request_id,
                    parameters=parameters,
                    resource=resource,
                )
            )
        except Exception:
            return

    def _delete_stored_candidate(
        self,
        storage_service: str | None,
        version: int,
    ) -> None:
        if not storage_service:
            return
        try:
            self.secret_store.delete(
                storage_service=storage_service,
                version=version,
            )
        except Exception:
            return
