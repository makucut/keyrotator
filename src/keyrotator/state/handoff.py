from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from keyrotator.errors import (
    HandoffCodeExpiredError,
    HandoffCodeInvalidError,
    HandoffCodeKeyUnavailableError,
    HandoffCodeKeyUnresolvedError,
    HandoffCodeNotFoundError,
    HandoffCodeRevokedError,
)
from keyrotator.state.audit import append_event
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import default_database_path, initialize_database


_UNAVAILABLE_LIFECYCLES = frozenset(
    {"deleted", "deleting", "disabled", "revoked"}
)


def _as_utc(value: datetime | str) -> datetime:
    parsed = (
        datetime.fromisoformat(value)
        if isinstance(value, str)
        else value
    )
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _label(metadata_json: str | None, *, key_id: str | None) -> str | None:
    if key_id is None:
        return None
    try:
        metadata = json.loads(metadata_json or "{}")
    except (TypeError, json.JSONDecodeError):
        metadata = {}
    if isinstance(metadata, dict):
        value = metadata.get("label")
        if isinstance(value, str) and value:
            return value
    return key_id


@dataclass(frozen=True)
class HandoffKeySnapshot:
    key_id: str
    key_name: str
    provider_id: str
    label: str | None
    enabled: bool
    lifecycle_state: str
    active_version: int | None
    storage_service: str | None

    @property
    def unavailable_reason(self) -> str | None:
        if not self.enabled:
            return "disabled"
        if self.lifecycle_state.casefold() in _UNAVAILABLE_LIFECYCLES:
            return self.lifecycle_state.casefold()
        if self.active_version is None or self.active_version <= 0:
            return "no-active-version"
        return None

    def metadata(self) -> dict[str, object]:
        return {
            "key_id": self.key_id,
            "key_name": self.key_name,
            "provider": self.provider_id,
            "label": self.label,
            "enabled": self.enabled,
            "lifecycle_state": self.lifecycle_state,
            "active_version": self.active_version,
            "available": self.unavailable_reason is None,
            "unavailable_reason": self.unavailable_reason,
        }


@dataclass(frozen=True)
class HandoffCodeRecord:
    code_id: str
    key_id: str
    issuer_type: str
    issuer_id: str
    created_at: str
    expires_at: str
    revoked_at: str | None
    last_used_at: str | None
    key: HandoffKeySnapshot | None
    description: str = ""

    @property
    def status(self) -> str:
        return self.status_at(datetime.now(UTC))

    def status_at(self, now: datetime) -> str:
        if self.revoked_at is not None:
            return "revoked"
        if _as_utc(now) >= _as_utc(self.expires_at):
            return "expired"
        return "active"

    def metadata(self, *, now: datetime | None = None) -> dict[str, object]:
        current = _as_utc(now or datetime.now(UTC))
        return {
            "code_id": self.code_id,
            "issuer": {
                "type": self.issuer_type,
                "id": self.issuer_id,
            },
            "bound_key": (
                self.key.metadata()
                if self.key is not None
                else {
                    "key_id": self.key_id,
                    "binding_status": "unresolved",
                }
            ),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
            "status": self.status_at(current),
        }


@dataclass(frozen=True)
class HandoffRedemptionRecord:
    code: HandoffCodeRecord
    key: HandoffKeySnapshot
    redeemed_at: str


def _record_from_row(row: sqlite3.Row) -> HandoffCodeRecord:
    resolved_key_id = row["resolved_key_id"]
    key = (
        HandoffKeySnapshot(
            key_id=str(resolved_key_id),
            key_name=str(row["key_name"]),
            provider_id=str(row["provider_id"]),
            label=_label(
                str(row["key_metadata_json"]),
                key_id=str(resolved_key_id),
            ),
            enabled=bool(row["enabled"]),
            lifecycle_state=str(row["lifecycle_state"]),
            active_version=(
                int(row["active_version"])
                if row["active_version"] is not None
                else None
            ),
            storage_service=(
                str(row["storage_service"])
                if row["storage_service"] is not None
                else None
            ),
        )
        if resolved_key_id is not None
        else None
    )
    return HandoffCodeRecord(
        code_id=str(row["code_id"]),
        key_id=str(row["key_id"]),
        issuer_type=str(row["issuer_type"]),
        issuer_id=str(row["issuer_id"]),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        revoked_at=(
            str(row["revoked_at"])
            if row["revoked_at"] is not None
            else None
        ),
        last_used_at=(
            str(row["last_used_at"])
            if row["last_used_at"] is not None
            else None
        ),
        key=key,
        description=str(row["description"]),
    )


_SELECT_CODES = """
SELECT h.code_id, h.key_id, h.issuer_type, h.issuer_id,
       h.created_at, h.expires_at, h.revoked_at, h.last_used_at,
       COALESCE(d.description, '') AS description,
       k.key_id AS resolved_key_id, k.key_name, k.provider_id,
       k.enabled, k.lifecycle_state, k.active_version,
       k.storage_service, k.metadata_json AS key_metadata_json
FROM handoff_codes AS h
LEFT JOIN handoff_code_descriptions AS d ON d.code_id = h.code_id
LEFT JOIN keys AS k ON k.key_id = h.key_id
"""


class HandoffCodeRepository:
    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or default_database_path()

    def initialize(self) -> None:
        initialize_database(self.database_path)

    def create(
        self,
        *,
        code_id: str,
        code_hash: str,
        key_id: str,
        issuer_type: str,
        issuer_id: str,
        created_at: str,
        expires_at: str,
        ttl_seconds: int,
        description: str,
        before_commit: Callable[[], None],
    ) -> HandoffCodeRecord:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO handoff_codes (
                        code_id, code_hash, key_id, issuer_type, issuer_id,
                        created_at, expires_at, revoked_at, last_used_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (
                        code_id,
                        code_hash,
                        key_id,
                        issuer_type,
                        issuer_id,
                        created_at,
                        expires_at,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO handoff_code_descriptions (
                        code_id, description
                    )
                    VALUES (?, ?)
                    """,
                    (code_id, description),
                )
                audit_metadata: dict[str, object] = {
                    "expires_at": expires_at,
                    "ttl_seconds": ttl_seconds,
                    "binding": "exact-key",
                }
                if description:
                    audit_metadata["described"] = True
                append_event(
                    connection,
                    occurred_at=created_at,
                    actor_type=issuer_type,
                    actor_id=issuer_id,
                    action="access.handoff.issue",
                    result="success",
                    key_id=key_id,
                    code_id=code_id,
                    metadata=audit_metadata,
                )
                before_commit()
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return self.get(code_id)

    def list(self) -> tuple[HandoffCodeRecord, ...]:
        self.initialize()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                f"{_SELECT_CODES} ORDER BY h.created_at DESC, h.code_id"
            ).fetchall()
        return tuple(_record_from_row(row) for row in rows)

    def get(self, code_id: str) -> HandoffCodeRecord:
        self.initialize()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                f"{_SELECT_CODES} WHERE h.code_id = ?",
                (code_id,),
            ).fetchone()
        if row is None:
            raise HandoffCodeNotFoundError("the handoff code does not exist")
        return _record_from_row(row)

    def revoke(
        self,
        *,
        code_id: str,
        revoked_at: str,
        actor_type: str,
        actor_id: str,
    ) -> HandoffCodeRecord:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT key_id, revoked_at FROM handoff_codes "
                    "WHERE code_id = ?",
                    (code_id,),
                ).fetchone()
                if row is None:
                    raise HandoffCodeNotFoundError(
                        "the handoff code does not exist"
                    )
                already_revoked = row["revoked_at"] is not None
                if not already_revoked:
                    connection.execute(
                        """
                        UPDATE handoff_codes
                        SET revoked_at = ?
                        WHERE code_id = ? AND revoked_at IS NULL
                        """,
                        (revoked_at, code_id),
                    )
                append_event(
                    connection,
                    occurred_at=revoked_at,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    action="access.handoff.revoke",
                    result="success",
                    key_id=str(row["key_id"]),
                    code_id=code_id,
                    metadata={"already_revoked": already_revoked},
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return self.get(code_id)

    def redeem(
        self,
        *,
        code_hash: str,
        redeemed_at: str,
    ) -> HandoffRedemptionRecord:
        self.initialize()
        failure: Exception | None = None
        result: HandoffRedemptionRecord | None = None
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    f"{_SELECT_CODES} WHERE h.code_hash = ?",
                    (code_hash,),
                ).fetchone()
                if row is None:
                    append_event(
                        connection,
                        occurred_at=redeemed_at,
                        actor_type="handoff_recipient",
                        actor_id="unknown",
                        action="access.handoff.redeem",
                        result="failure",
                        reason_code=HandoffCodeInvalidError.code,
                        metadata={"binding": "not-found"},
                    )
                    failure = HandoffCodeInvalidError(
                        "the handoff code is invalid"
                    )
                else:
                    code = _record_from_row(row)
                    if code.revoked_at is not None:
                        failure = HandoffCodeRevokedError(
                            "the handoff code was revoked"
                        )
                    elif _as_utc(redeemed_at) >= _as_utc(code.expires_at):
                        failure = HandoffCodeExpiredError(
                            "the handoff code has expired"
                        )
                    elif code.key is None:
                        failure = HandoffCodeKeyUnresolvedError(
                            "the handoff code binding cannot be resolved"
                        )
                    elif code.key.unavailable_reason is not None:
                        failure = HandoffCodeKeyUnavailableError(
                            "the bound key is unavailable"
                        )

                    if failure is not None:
                        append_event(
                            connection,
                            occurred_at=redeemed_at,
                            actor_type="handoff_recipient",
                            actor_id=code.code_id,
                            action="access.handoff.redeem",
                            result="failure",
                            key_id=code.key_id,
                            code_id=code.code_id,
                            reason_code=getattr(
                                failure,
                                "code",
                                HandoffCodeInvalidError.code,
                            ),
                            metadata={
                                "binding": (
                                    "unresolved"
                                    if isinstance(
                                        failure,
                                        HandoffCodeKeyUnresolvedError,
                                    )
                                    else "resolved"
                                ),
                                "expires_at": code.expires_at,
                            },
                        )
                    else:
                        assert code.key is not None
                        connection.execute(
                            """
                            UPDATE handoff_codes
                            SET last_used_at = ?
                            WHERE code_id = ?
                            """,
                            (redeemed_at, code.code_id),
                        )
                        append_event(
                            connection,
                            occurred_at=redeemed_at,
                            actor_type="handoff_recipient",
                            actor_id=code.code_id,
                            action="access.handoff.redeem",
                            result="success",
                            key_id=code.key_id,
                            code_id=code.code_id,
                            metadata={
                                "active_version": code.key.active_version,
                                "binding": "exact-key",
                            },
                        )
                        result = HandoffRedemptionRecord(
                            code=HandoffCodeRecord(
                                code_id=code.code_id,
                                key_id=code.key_id,
                                issuer_type=code.issuer_type,
                                issuer_id=code.issuer_id,
                                created_at=code.created_at,
                                expires_at=code.expires_at,
                                revoked_at=code.revoked_at,
                                last_used_at=redeemed_at,
                                key=code.key,
                                description=code.description,
                            ),
                            key=code.key,
                            redeemed_at=redeemed_at,
                        )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        if failure is not None:
            raise failure
        if result is None:
            raise HandoffCodeInvalidError("the handoff code is invalid")
        return result

    def record_event(
        self,
        *,
        occurred_at: str,
        actor_type: str,
        actor_id: str,
        action: str,
        result: str,
        reason_code: str | None = None,
        key_id: str | None = None,
        code_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                append_event(
                    connection,
                    occurred_at=occurred_at,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    action=action,
                    result=result,
                    reason_code=reason_code,
                    key_id=key_id,
                    code_id=code_id,
                    metadata=metadata,
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise


def new_code_id() -> str:
    return f"code-{uuid.uuid4().hex}"
