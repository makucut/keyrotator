from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Mapping

from keyrotator.access.authorizer import (
    AuthorizationIdentity,
    Authorizer,
)
from keyrotator.access.handoff import HandoffService
from keyrotator.access.resolver import ManagedKey
from keyrotator.access.secret_store import (
    MacOSKeychainSecretStore,
    SecretRead,
)
from keyrotator.access.streaming import CommandExecutor, StreamingExecutor
from keyrotator.errors import (
    ChildCommandRequiredError,
    KeyEnvironmentBindingError,
    KeyrotatorError,
    SecretReadError,
)
from keyrotator.state.audit import (
    AUTH_ACTOR_ID,
    AUTH_ACTOR_TYPE,
    append_event,
)
from keyrotator.state.db import database_connection


SAFE_ENVIRONMENT_NAMES = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "SHELL",
    "TERM",
)
_SAFE_ENVIRONMENT_NAMES = {
    name.casefold() for name in SAFE_ENVIRONMENT_NAMES
}
_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class RetrievedSecret:
    key_id: str
    key_name: str
    active_version: int
    value: str
    capability: str

    def __repr__(self) -> str:
        return (
            "RetrievedSecret("
            f"key_id={self.key_id!r}, "
            f"key_name={self.key_name!r}, "
            f"active_version={self.active_version!r}, "
            f"capability={self.capability!r}, value=<redacted>)"
        )


@dataclass(frozen=True)
class PreparedSecret:
    key: ManagedKey
    env_var: str | None
    active_version: int
    storage_service: str
    value: str

    def __repr__(self) -> str:
        return (
            "PreparedSecret("
            f"key_id={self.key.key_id!r}, "
            f"env_var={self.env_var!r}, "
            f"active_version={self.active_version!r}, value=<redacted>)"
        )


class SecretAccessService:
    def __init__(
        self,
        *,
        authorizer: Authorizer | None = None,
        handoff_service: HandoffService | None = None,
        secret_store: SecretRead | None = None,
        streaming_executor: CommandExecutor | None = None,
        database_path: Path | None = None,
        base_environment: Mapping[str, str] | None = None,
    ) -> None:
        self.authorizer = authorizer
        self.handoff_service = handoff_service
        self.secret_store = secret_store or MacOSKeychainSecretStore()
        self.streaming_executor = streaming_executor
        self.database_path = (
            database_path
            or (
                authorizer.agent_service.agent_repository.database_path
                if authorizer is not None
                else None
            )
            or (
                handoff_service.repository.database_path
                if handoff_service is not None
                else None
            )
        )
        self.base_environment = (
            base_environment
            if base_environment is not None
            else os.environ
        )

    def _require_authorizer(self) -> Authorizer:
        if self.authorizer is None:
            raise RuntimeError("authorizer is required")
        return self.authorizer

    def _require_handoff_service(self) -> HandoffService:
        if self.handoff_service is None:
            self.handoff_service = HandoffService(
                database_path=self.database_path,
                authorizer=self.authorizer,
            )
        return self.handoff_service

    @staticmethod
    def _key_metadata(
        keys: tuple[ManagedKey, ...],
        *,
        env_vars: tuple[str, ...] = (),
    ) -> dict[str, object]:
        metadata: dict[str, object] = {
            "key_ids": [key.key_id for key in keys],
            "active_versions": {
                key.key_id: key.active_version for key in keys
            },
        }
        if env_vars:
            metadata["env_vars"] = list(env_vars)
        return metadata

    def _record_event(
        self,
        *,
        actor_type: str,
        actor_id: str,
        action: str,
        keys: tuple[ManagedKey, ...],
        result: str,
        metadata: dict[str, object],
        reason_code: str | None = None,
        code_id: str | None = None,
    ) -> None:
        database_path = self.database_path
        if database_path is None:
            raise RuntimeError("database path is required")
        with database_connection(database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                append_event(
                    connection,
                    occurred_at=self._now(),
                    actor_type=actor_type,
                    actor_id=actor_id,
                    action=action,
                    result=result,
                    reason_code=reason_code,
                    key_id=keys[0].key_id if len(keys) == 1 else None,
                    code_id=code_id,
                    metadata={
                        **metadata,
                        "key_count": len(keys),
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _identity_actor(
        identity: AuthorizationIdentity,
    ) -> tuple[str, str]:
        if identity.principal_type == "human":
            return AUTH_ACTOR_TYPE, AUTH_ACTOR_ID
        return "agent", identity.agent_id or "unknown"

    @staticmethod
    def _reason_code(error: Exception) -> str:
        if isinstance(error, KeyrotatorError):
            return error.code
        return "ACCESS_FAILED"

    def _read(
        self,
        key: ManagedKey,
        *,
        storage_service: str | None = None,
        active_version: int | None = None,
    ) -> str:
        version = active_version or key.active_version
        service = storage_service or key.storage_service
        if version is None or version <= 0 or not service:
            raise SecretReadError("the selected key content is unavailable")
        try:
            value = self.secret_store.read(
                storage_service=service,
                active_version=version,
            )
        except Exception:
            raise SecretReadError(
                "the selected key content is unavailable"
            ) from None
        if not isinstance(value, str) or not value:
            raise SecretReadError("the selected key content is unavailable")
        return value

    def _direct_keys(
        self,
        identity: AuthorizationIdentity,
        *,
        selectors: tuple[str, ...],
        action: str,
    ) -> tuple[ManagedKey, ...]:
        if not selectors:
            raise KeyEnvironmentBindingError(
                "at least one key selector is required"
            )
        authorizer = self._require_authorizer()
        keys = tuple(
            authorizer.authorize_key(
                identity,
                selector=selector,
                action=action,
            )
            for selector in selectors
        )
        if len({key.key_id for key in keys}) != len(keys):
            raise KeyEnvironmentBindingError(
                "duplicate keys are not accepted"
            )
        return keys

    @staticmethod
    def _environment_for_keys(
        keys: tuple[ManagedKey, ...],
    ) -> tuple[str, ...]:
        env_vars: list[str] = []
        for key in keys:
            candidates = sorted(
                {
                    binding.env_var.strip()
                    for binding in key.bindings
                    if binding.enabled and binding.env_var.strip()
                }
            )
            if len(candidates) != 1:
                raise KeyEnvironmentBindingError(
                    "the selected key has no unique environment binding"
                )
            env_var = candidates[0]
            if (
                _ENVIRONMENT_NAME.fullmatch(env_var) is None
                or env_var.casefold() in _SAFE_ENVIRONMENT_NAMES
                or env_var.casefold().startswith("keyrotator_")
            ):
                raise KeyEnvironmentBindingError(
                    "the selected key has an unsafe environment binding"
                )
            env_vars.append(env_var)
        normalized_env_vars = [env_var.casefold() for env_var in env_vars]
        if len(set(normalized_env_vars)) != len(normalized_env_vars):
            raise KeyEnvironmentBindingError(
                "the selected keys have conflicting environment bindings"
            )
        return tuple(env_vars)

    def _prepare(
        self,
        keys: tuple[ManagedKey, ...],
        *,
        with_environment: bool,
    ) -> tuple[PreparedSecret, ...]:
        env_vars = (
            self._environment_for_keys(keys)
            if with_environment
            else tuple(None for _key in keys)
        )
        prepared: list[PreparedSecret] = []
        for key, env_var in zip(keys, env_vars, strict=True):
            if key.active_version is None or key.active_version <= 0:
                raise SecretReadError(
                    "the selected key content is unavailable"
                )
            if not key.storage_service:
                raise SecretReadError(
                    "the selected key content is unavailable"
                )
            prepared.append(
                PreparedSecret(
                    key=key,
                    env_var=env_var,
                    active_version=key.active_version,
                    storage_service=key.storage_service,
                    value=self._read(key),
                )
            )
        return tuple(prepared)

    def _environment(
        self,
        prepared: tuple[PreparedSecret, ...],
    ) -> dict[str, str]:
        environment = {
            name: self.base_environment[name]
            for name in SAFE_ENVIRONMENT_NAMES
            if name in self.base_environment
        }
        for secret in prepared:
            if secret.env_var is None:
                raise KeyEnvironmentBindingError(
                    "the selected key has no environment binding"
                )
            environment[secret.env_var] = secret.value
        return environment

    def get_direct(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
    ) -> RetrievedSecret:
        try:
            key = self._direct_keys(
                identity,
                selectors=(selector,),
                action="get",
            )[0]
        except Exception as error:
            self.record_failure(
                action="access.get",
                error=error,
                identity=identity,
            )
            raise
        try:
            value = self._read(key)
        except Exception as error:
            actor_type, actor_id = self._identity_actor(identity)
            self._record_event(
                actor_type=actor_type,
                actor_id=actor_id,
                action="access.get",
                keys=(key,),
                result="failure",
                reason_code=self._reason_code(error),
                metadata=self._key_metadata((key,)),
            )
            raise
        actor_type, actor_id = self._identity_actor(identity)
        self._record_event(
            actor_type=actor_type,
            actor_id=actor_id,
            action="access.get",
            keys=(key,),
            result="success",
            metadata={
                **self._key_metadata((key,)),
                "capability": "direct-agent-or-human",
                "channel": "stdout",
            },
        )
        assert key.active_version is not None
        return RetrievedSecret(
            key_id=key.key_id,
            key_name=key.key_name,
            active_version=key.active_version,
            value=value,
            capability="direct",
        )

    def get_code(self, code: str) -> RetrievedSecret:
        redemption = self._require_handoff_service().redeem(code)
        snapshot = redemption.record.key
        authorizer = self._require_authorizer()
        key = authorizer.resolver.resolve(snapshot.key_id)
        try:
            value = self._read(
                key,
                storage_service=(
                    snapshot.storage_service or key.storage_service
                ),
                active_version=snapshot.active_version,
            )
        except Exception as error:
            self._record_event(
                actor_type="handoff_recipient",
                actor_id=redemption.record.code.code_id,
                action="access.get",
                keys=(key,),
                code_id=redemption.record.code.code_id,
                result="failure",
                reason_code=self._reason_code(error),
                metadata=self._key_metadata((key,)),
            )
            raise
        self._record_event(
            actor_type="handoff_recipient",
            actor_id=redemption.record.code.code_id,
            action="access.get",
            keys=(key,),
            code_id=redemption.record.code.code_id,
            result="success",
            metadata={
                **self._key_metadata((key,)),
                "capability": "single-key-handoff",
                "channel": "stdout",
            },
        )
        assert snapshot.active_version is not None
        return RetrievedSecret(
            key_id=snapshot.key_id,
            key_name=snapshot.key_name,
            active_version=snapshot.active_version,
            value=value,
            capability="handoff",
        )

    def _execute(
        self,
        *,
        identity: AuthorizationIdentity | None,
        code_id: str | None,
        command: tuple[str, ...],
        prepared: tuple[PreparedSecret, ...],
        stdout: BinaryIO,
        stderr: BinaryIO,
        stdin: int | None,
    ) -> int:
        keys = tuple(secret.key for secret in prepared)
        env_vars = tuple(
            secret.env_var
            for secret in prepared
            if secret.env_var is not None
        )
        environment = self._environment(prepared)
        if identity is None:
            actor_type = "handoff_recipient"
            actor_id = code_id or "unknown"
        else:
            actor_type, actor_id = self._identity_actor(identity)
        executor = self.streaming_executor or StreamingExecutor(
            stdout=stdout,
            stderr=stderr,
        )
        try:
            execution = executor.run(
                command,
                environment=environment,
                secrets=tuple(secret.value for secret in prepared),
                stdin=stdin,
            )
        except Exception as error:
            self._record_event(
                actor_type=actor_type,
                actor_id=actor_id,
                action="access.exec",
                keys=keys,
                code_id=code_id,
                result="failure",
                reason_code=self._reason_code(error),
                metadata=self._key_metadata(keys, env_vars=env_vars),
            )
            raise
        exit_code = int(execution)
        leak_detected = bool(getattr(execution, "leak_detected", False))
        suppressed_streams = tuple(
            getattr(execution, "suppressed_streams", ())
        )
        result = "success" if exit_code == 0 else "failure"
        self._record_event(
            actor_type=actor_type,
            actor_id=actor_id,
            action="access.exec",
            keys=keys,
            code_id=code_id,
            result=result,
            reason_code=(
                None
                if exit_code == 0
                else (
                    "OUTPUT_SUPPRESSED"
                    if leak_detected
                    else "CHILD_EXIT_NONZERO"
                )
            ),
            metadata={
                **self._key_metadata(keys, env_vars=env_vars),
                "capability": (
                    "single-key-handoff"
                    if code_id is not None
                    else "direct-agent-or-human"
                ),
                "exit_code": exit_code,
                "output_suppressed": leak_detected,
                "suppressed_streams": list(suppressed_streams),
            },
        )
        return exit_code

    def exec_direct(
        self,
        identity: AuthorizationIdentity,
        *,
        selectors: tuple[str, ...],
        command: tuple[str, ...],
        stdout: BinaryIO,
        stderr: BinaryIO,
        stdin: int | None = None,
    ) -> int:
        if not command:
            error = ChildCommandRequiredError(
                "a child command is required"
            )
            self.record_failure(
                action="access.exec",
                error=error,
                identity=identity,
            )
            raise error
        try:
            keys = self._direct_keys(
                identity,
                selectors=selectors,
                action="exec",
            )
        except Exception as error:
            self.record_failure(
                action="access.exec",
                error=error,
                identity=identity,
            )
            raise
        try:
            prepared = self._prepare(keys, with_environment=True)
        except Exception as error:
            actor_type, actor_id = self._identity_actor(identity)
            self._record_event(
                actor_type=actor_type,
                actor_id=actor_id,
                action="access.exec",
                keys=keys,
                result="failure",
                reason_code=self._reason_code(error),
                metadata=self._key_metadata(keys),
            )
            raise
        return self._execute(
            identity=identity,
            code_id=None,
            command=command,
            prepared=prepared,
            stdout=stdout,
            stderr=stderr,
            stdin=stdin,
        )

    def exec_code(
        self,
        code: str,
        *,
        command: tuple[str, ...],
        stdout: BinaryIO,
        stderr: BinaryIO,
        stdin: int | None = None,
    ) -> int:
        if not command:
            raise ChildCommandRequiredError(
                "a child command is required"
            )
        redemption = self._require_handoff_service().redeem(code)
        snapshot = redemption.record.key
        authorizer = self._require_authorizer()
        key = authorizer.resolver.resolve(snapshot.key_id)
        key_with_snapshot_storage = ManagedKey(
            key_id=key.key_id,
            key_name=key.key_name,
            provider_id=key.provider_id,
            enabled=key.enabled,
            lifecycle_state=key.lifecycle_state,
            active_version=snapshot.active_version,
            storage_service=snapshot.storage_service or key.storage_service,
            created_at=key.created_at,
            rotated_at=key.rotated_at,
            next_due=key.next_due,
            rotation_capability=key.rotation_capability,
            label=key.label,
            aliases=key.aliases,
            bindings=key.bindings,
        )
        try:
            prepared = self._prepare(
                (key_with_snapshot_storage,),
                with_environment=True,
            )
        except Exception as error:
            self._record_event(
                actor_type="handoff_recipient",
                actor_id=redemption.record.code.code_id,
                action="access.exec",
                keys=(key,),
                code_id=redemption.record.code.code_id,
                result="failure",
                reason_code=self._reason_code(error),
                metadata=self._key_metadata((key,)),
            )
            raise
        return self._execute(
            identity=None,
            code_id=redemption.record.code.code_id,
            command=command,
            prepared=prepared,
            stdout=stdout,
            stderr=stderr,
            stdin=stdin,
        )

    def record_failure(
        self,
        *,
        action: str,
        error: Exception,
        identity: AuthorizationIdentity | None = None,
        code_id: str | None = None,
    ) -> None:
        if identity is None:
            actor_type = "unknown"
            actor_id = "unknown"
        else:
            actor_type, actor_id = self._identity_actor(identity)
        self._record_event(
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            keys=(),
            code_id=code_id,
            result="failure",
            reason_code=self._reason_code(error),
            metadata={"operation": action},
        )
