from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

from keyrotator.access.authorizer import (
    AuthorizationIdentity,
    Authorizer,
)
from keyrotator.errors import (
    HandoffCodeInvalidError,
    HandoffCodeKeyUnavailableError,
    HandoffCodeSinkInvalidError,
    HandoffCodeSinkRequiredError,
    HandoffCodeTTLInvalidError,
    HandoffDescriptionInvalidError,
    HandoffManagementForbiddenError,
    KeyrotatorError,
)
from keyrotator.state.handoff import (
    HandoffCodeRecord,
    HandoffCodeRepository,
    HandoffKeySnapshot,
    HandoffRedemptionRecord,
    new_code_id,
)


DEFAULT_HANDOFF_TTL_SECONDS = 8 * 60 * 60
HANDOFF_CODE_PREFIX = "krh1."
_TTL_PATTERN = re.compile(
    r"^(?P<value>\d+(?:\.\d+)?)(?P<unit>[smhd]?)$"
)


class SecretReferenceFactory(Protocol):
    def __call__(self, key: HandoffKeySnapshot) -> object:
        """Create an injected reference to the current active secret."""


@dataclass(frozen=True)
class HandoffAccessContext:
    code_id: str
    key_id: str
    provider_id: str
    active_version: int
    secret_reference: str

    def metadata(self) -> dict[str, object]:
        return {
            "capability": "single-key-handoff",
            "code_id": self.code_id,
            "key_id": self.key_id,
            "provider": self.provider_id,
            "active_version": self.active_version,
            "secret_reference": self.secret_reference,
            "plaintext_included": False,
        }


@dataclass(frozen=True)
class HandoffRedemption:
    record: HandoffRedemptionRecord
    access_context: HandoffAccessContext

    def metadata(self, *, now: datetime | None = None) -> dict[str, object]:
        return {
            "code": self.record.code.metadata(now=now),
            "key": self.record.key.metadata(),
            "access_context": self.access_context.metadata(),
            "redeemed_at": self.record.redeemed_at,
        }


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def parse_handoff_ttl(value: str) -> int:
    match = _TTL_PATTERN.fullmatch(value.strip().lower())
    if match is None:
        raise HandoffCodeTTLInvalidError(
            "handoff code TTL must use seconds, minutes, hours, or days"
        )
    multiplier = {
        "": 1,
        "s": 1,
        "m": 60,
        "h": 60 * 60,
        "d": 24 * 60 * 60,
    }[match.group("unit")]
    try:
        ttl_seconds = int(
            Decimal(match.group("value")) * multiplier
        )
    except (InvalidOperation, OverflowError) as error:
        raise HandoffCodeTTLInvalidError(
            "handoff code TTL is too large"
        ) from error
    if ttl_seconds <= 0:
        raise HandoffCodeTTLInvalidError(
            "handoff code TTL must be positive"
        )
    return ttl_seconds


def generate_handoff_code() -> str:
    return f"{HANDOFF_CODE_PREFIX}{secrets.token_urlsafe(32)}"


def handoff_code_hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def validate_handoff_code_output_fd(fd: int) -> None:
    if fd < 3:
        raise HandoffCodeSinkInvalidError(
            "the handoff code output descriptor must be a dedicated FD"
        )
    try:
        mode = os.fstat(fd).st_mode
    except OSError as error:
        raise HandoffCodeSinkInvalidError(
            "the handoff code output descriptor is invalid"
        ) from error
    if stat.S_ISCHR(mode) and os.isatty(fd):
        raise HandoffCodeSinkInvalidError(
            "the handoff code output descriptor must not be a terminal"
        )


def write_handoff_code_fd(fd: int, code: str) -> None:
    validate_handoff_code_output_fd(fd)
    data = code.encode("ascii") + b"\n"
    offset = 0
    try:
        while offset < len(data):
            written = os.write(fd, data[offset:])
            if written <= 0:
                raise HandoffCodeSinkInvalidError(
                    "the handoff code output descriptor rejected data"
                )
            offset += written
    except OSError as error:
        raise HandoffCodeSinkInvalidError(
            "the handoff code output descriptor rejected data"
        ) from error


def _default_secret_reference(key: HandoffKeySnapshot) -> str:
    return f"keyrotator://handoff/{key.key_id}/versions/{key.active_version}"


class HandoffService:
    def __init__(
        self,
        database_path: Path | None = None,
        *,
        authorizer: Authorizer | None = None,
        repository: HandoffCodeRepository | None = None,
        clock: Callable[[], datetime] | None = None,
        code_factory: Callable[[], str] = generate_handoff_code,
        code_id_factory: Callable[[], str] = new_code_id,
        secret_reference_factory: SecretReferenceFactory | None = None,
    ) -> None:
        self.authorizer = authorizer or Authorizer(database_path)
        active_path = (
            database_path
            or self.authorizer.agent_service.agent_repository.database_path
        )
        self.repository = repository or HandoffCodeRepository(active_path)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._code_factory = code_factory
        self._code_id_factory = code_id_factory
        self._secret_reference_factory = (
            secret_reference_factory or _default_secret_reference
        )

    def now(self) -> datetime:
        return _as_utc(self._clock())

    def issue(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        code_sink: Callable[[str], None] | None,
        ttl_seconds: int = DEFAULT_HANDOFF_TTL_SECONDS,
        description: str = "",
        request_fields: Mapping[str, Any] | None = None,
    ) -> HandoffCodeRecord:
        if code_sink is None:
            raise HandoffCodeSinkRequiredError(
                "a dedicated handoff code output is required"
            )
        if ttl_seconds <= 0:
            raise HandoffCodeTTLInvalidError(
                "handoff code TTL must be positive"
            )
        clean_description = (
            description.strip()
            if isinstance(description, str)
            else ""
        )
        if (
            len(clean_description) > 280
            or any(
                ord(character) < 32 and character not in "\n\t"
                for character in clean_description
            )
        ):
            raise HandoffDescriptionInvalidError(
                "handoff description is invalid"
            )
        key = self.authorizer.authorize_key(
            identity,
            selector=selector,
            action="handoff_issue",
            request_fields=request_fields,
        )
        created_at = self.now()
        try:
            expires_at = created_at + timedelta(seconds=ttl_seconds)
        except OverflowError as error:
            raise HandoffCodeTTLInvalidError(
                "handoff code TTL is too large"
            ) from error
        code = self._code_factory()
        try:
            return self.repository.create(
                code_id=self._code_id_factory(),
                code_hash=handoff_code_hash(code),
                key_id=key.key_id,
                issuer_type=identity.principal_type,
                issuer_id=identity.agent_id or "local-user",
                created_at=created_at.isoformat(),
                expires_at=expires_at.isoformat(),
                ttl_seconds=ttl_seconds,
                description=clean_description,
                before_commit=lambda: code_sink(code),
            )
        finally:
            code = ""

    def redeem(self, code: str) -> HandoffRedemption:
        if not isinstance(code, str) or not code.strip():
            raise HandoffCodeInvalidError("the handoff code is invalid")
        clean_code = code.strip()
        try:
            redemption = self.repository.redeem(
                code_hash=handoff_code_hash(clean_code),
                redeemed_at=self.now().isoformat(),
            )
        finally:
            clean_code = ""
        snapshot = redemption.key
        if snapshot.active_version is None or snapshot.active_version <= 0:
            raise HandoffCodeKeyUnavailableError(
                "the bound key is unavailable"
            )
        context = HandoffAccessContext(
            code_id=redemption.code.code_id,
            key_id=snapshot.key_id,
            provider_id=snapshot.provider_id,
            active_version=snapshot.active_version,
            secret_reference=str(
                self._secret_reference_factory(snapshot)
            ),
        )
        return HandoffRedemption(
            record=redemption,
            access_context=context,
        )

    def _actor(
        self,
        identity: AuthorizationIdentity,
    ) -> tuple[str, str]:
        return (
            identity.principal_type,
            identity.agent_id or "local-user",
        )

    def _agent_has_key_permission(
        self,
        identity: AuthorizationIdentity,
        *,
        key_id: str,
    ) -> bool:
        return (
            identity.principal_type == "agent"
            and identity.agent_id is not None
            and "handoff_issue"
            in self.authorizer.allowed_actions(identity, key_id=key_id)
        )

    def list_codes(
        self,
        identity: AuthorizationIdentity,
    ) -> tuple[HandoffCodeRecord, ...]:
        records = self.repository.list()
        if identity.principal_type != "human":
            records = tuple(
                record
                for record in records
                if self._agent_has_key_permission(
                    identity,
                    key_id=record.key_id,
                )
            )
        actor_type, actor_id = self._actor(identity)
        self.repository.record_event(
            occurred_at=self.now().isoformat(),
            actor_type=actor_type,
            actor_id=actor_id,
            action="access.handoff.list",
            result="success",
            metadata={"codes": len(records)},
        )
        return records

    def inspect(
        self,
        identity: AuthorizationIdentity,
        *,
        code_id: str,
    ) -> HandoffCodeRecord:
        record = self.repository.get(code_id)
        if (
            identity.principal_type != "human"
            and not self._agent_has_key_permission(
                identity,
                key_id=record.key_id,
            )
        ):
            raise HandoffManagementForbiddenError(
                "handoff code management is not authorized"
            )
        actor_type, actor_id = self._actor(identity)
        self.repository.record_event(
            occurred_at=self.now().isoformat(),
            actor_type=actor_type,
            actor_id=actor_id,
            action="access.handoff.inspect",
            result="success",
            key_id=record.key_id,
            code_id=record.code_id,
            metadata={"status": record.status_at(self.now())},
        )
        return record

    def revoke(
        self,
        identity: AuthorizationIdentity,
        *,
        code_id: str,
    ) -> HandoffCodeRecord:
        record = self.repository.get(code_id)
        if identity.principal_type != "human":
            is_issuer = (
                record.issuer_type == "agent"
                and identity.agent_id == record.issuer_id
            )
            if not is_issuer or not self._agent_has_key_permission(
                identity,
                key_id=record.key_id,
            ):
                raise HandoffManagementForbiddenError(
                    "handoff code revocation is not authorized"
                )
        actor_type, actor_id = self._actor(identity)
        return self.repository.revoke(
            code_id=code_id,
            revoked_at=self.now().isoformat(),
            actor_type=actor_type,
            actor_id=actor_id,
        )

    def record_failure(
        self,
        *,
        action: str,
        error: Exception,
        identity: AuthorizationIdentity | None = None,
    ) -> None:
        reason_code = (
            error.code
            if isinstance(error, KeyrotatorError)
            else "ACCESS_COMMAND_FAILED"
        )
        if identity is None:
            actor_type = "unknown"
            actor_id = "unknown"
        else:
            actor_type, actor_id = self._actor(identity)
        self.repository.record_event(
            occurred_at=self.now().isoformat(),
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            result="failure",
            reason_code=reason_code,
            metadata={"operation": action},
        )
