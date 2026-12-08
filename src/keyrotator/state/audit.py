from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from keyrotator.errors import (
    AuditLimitInvalidError,
    AuditMetadataUnsafeError,
    AuditRetentionInvalidError,
    MetadataValidationError,
)

from .db import database_connection
from .schema import metadata_json, validate_metadata


MIGRATION_ACTOR_TYPE = "migration"
MIGRATION_ACTOR_ID = "operations"
AUTH_ACTOR_TYPE = "human"
AUTH_ACTOR_ID = "local-user"
DEFAULT_RETENTION_DAYS = 90
MAX_TAIL_LIMIT = 1000

_NO_DELETE_TRIGGER = """
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END
"""


@dataclass(frozen=True)
class AuditPurgeResult:
    deleted_count: int
    older_than_days: int
    cutoff: str
    retention_days: int
    purge_event_id: str

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": True,
            "deleted_count": self.deleted_count,
            "older_than_days": self.older_than_days,
            "cutoff": self.cutoff,
            "retention_days": self.retention_days,
            "purge_event_id": self.purge_event_id,
        }


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _validated_limit(limit: int) -> int:
    if limit < 1 or limit > MAX_TAIL_LIMIT:
        raise AuditLimitInvalidError(
            f"audit limit must be between 1 and {MAX_TAIL_LIMIT}"
        )
    return limit


class AuditRepository:
    """Connection-scoped access to metadata-only audit events."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        retention_days: int = DEFAULT_RETENTION_DAYS,
    ) -> None:
        if retention_days < DEFAULT_RETENTION_DAYS:
            raise AuditRetentionInvalidError(
                f"audit retention must be at least {DEFAULT_RETENTION_DAYS} days"
            )
        self.connection = connection
        self.retention_days = retention_days

    def append(
        self,
        *,
        occurred_at: str,
        actor_type: str,
        actor_id: str,
        action: str,
        result: str,
        metadata: dict[str, Any] | None = None,
        key_id: str | None = None,
        code_id: str | None = None,
        reason_code: str | None = None,
        request_id: str | None = None,
        event_id: str | None = None,
    ) -> str:
        identifier = event_id or f"event-{uuid.uuid4().hex}"
        self.connection.execute(
            """
            INSERT INTO audit_events (
                event_id, occurred_at, actor_type, actor_id, action, key_id,
                code_id, result, reason_code, request_id, metadata_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                identifier,
                occurred_at,
                actor_type,
                actor_id,
                action,
                key_id,
                code_id,
                result,
                reason_code,
                request_id,
                metadata_json(metadata or {}),
            ),
        )
        return identifier

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            """
            SELECT event_id, occurred_at, actor_type, actor_id, action, key_id,
                   code_id, result, reason_code, request_id, metadata_json
            FROM audit_events
            ORDER BY occurred_at DESC, rowid DESC
            LIMIT ?
            """,
            (_validated_limit(limit),),
        ).fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            try:
                metadata = json.loads(row["metadata_json"])
                if not isinstance(metadata, dict):
                    raise MetadataValidationError(
                        "stored audit metadata must be an object"
                    )
                validate_metadata(metadata)
            except (MetadataValidationError, json.JSONDecodeError) as error:
                raise AuditMetadataUnsafeError(
                    "stored audit metadata failed the metadata-only contract"
                ) from error
            event = dict(row)
            event["metadata"] = metadata
            del event["metadata_json"]
            events.append(event)
        return events

    def purge(
        self,
        *,
        older_than_days: int,
        occurred_at: str,
        actor_type: str = AUTH_ACTOR_TYPE,
        actor_id: str = AUTH_ACTOR_ID,
    ) -> AuditPurgeResult:
        if not self.connection.in_transaction:
            raise RuntimeError(
                "audit purge must run inside a controlled transaction"
            )
        if older_than_days < self.retention_days:
            raise AuditRetentionInvalidError(
                f"audit retention must be at least {self.retention_days} days"
            )
        current = _as_utc(datetime.fromisoformat(occurred_at))
        cutoff = (
            current - timedelta(days=older_than_days)
        ).isoformat()

        # This is the sole application-layer delete path. The deletion trigger
        # remains the default boundary for every other SQLite connection.
        self.connection.execute("DROP TRIGGER IF EXISTS audit_events_no_delete")
        cursor = self.connection.execute(
            """
            DELETE FROM audit_events
            WHERE julianday(occurred_at) < julianday(?)
            """,
            (cutoff,),
        )
        self.connection.execute(_NO_DELETE_TRIGGER)
        deleted_count = max(0, int(cursor.rowcount))
        purge_event_id = self.append(
            occurred_at=occurred_at,
            actor_type=actor_type,
            actor_id=actor_id,
            action="audit.purge",
            result="success",
            metadata={
                "deleted_count": deleted_count,
                "older_than_days": older_than_days,
                "cutoff": cutoff,
                "retention_days": self.retention_days,
            },
        )
        return AuditPurgeResult(
            deleted_count=deleted_count,
            older_than_days=older_than_days,
            cutoff=cutoff,
            retention_days=self.retention_days,
            purge_event_id=purge_event_id,
        )


class AuditService:
    """Database-owning audit operations shared by CLI and application callers."""

    def __init__(
        self,
        database_path: Path,
        *,
        clock: Callable[[], datetime] | None = None,
        retention_days: int = DEFAULT_RETENTION_DAYS,
    ) -> None:
        if retention_days < DEFAULT_RETENTION_DAYS:
            raise AuditRetentionInvalidError(
                f"audit retention must be at least {DEFAULT_RETENTION_DAYS} days"
            )
        self.database_path = database_path
        self.retention_days = retention_days
        self._clock = clock or (lambda: datetime.now(UTC))

    def _initialize(self) -> None:
        from .migrate import initialize_database

        initialize_database(self.database_path)

    def append(
        self,
        *,
        occurred_at: str,
        actor_type: str,
        actor_id: str,
        action: str,
        result: str,
        metadata: dict[str, Any] | None = None,
        key_id: str | None = None,
        code_id: str | None = None,
        reason_code: str | None = None,
        request_id: str | None = None,
        event_id: str | None = None,
    ) -> str:
        self._initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                identifier = AuditRepository(
                    connection,
                    retention_days=self.retention_days,
                ).append(
                    occurred_at=occurred_at,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    action=action,
                    result=result,
                    metadata=metadata,
                    key_id=key_id,
                    code_id=code_id,
                    reason_code=reason_code,
                    request_id=request_id,
                    event_id=event_id,
                )
                connection.commit()
                return identifier
            except Exception:
                connection.rollback()
                raise

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        self._initialize()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            return AuditRepository(
                connection,
                retention_days=self.retention_days,
            ).tail(limit)

    def purge(
        self,
        *,
        older_than_days: int = DEFAULT_RETENTION_DAYS,
        actor_id: str = AUTH_ACTOR_ID,
    ) -> AuditPurgeResult:
        if older_than_days < self.retention_days:
            raise AuditRetentionInvalidError(
                f"audit retention must be at least {self.retention_days} days"
            )
        self._initialize()
        occurred_at = _as_utc(self._clock()).isoformat()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                result = AuditRepository(
                    connection,
                    retention_days=self.retention_days,
                ).purge(
                    older_than_days=older_than_days,
                    occurred_at=occurred_at,
                    actor_id=actor_id,
                )
                connection.commit()
                return result
            except Exception:
                connection.rollback()
                raise


def append_event(
    connection: sqlite3.Connection,
    *,
    occurred_at: str,
    actor_type: str,
    actor_id: str,
    action: str,
    result: str,
    metadata: dict[str, Any] | None = None,
    key_id: str | None = None,
    code_id: str | None = None,
    reason_code: str | None = None,
    request_id: str | None = None,
    event_id: str | None = None,
) -> str:
    return AuditRepository(connection).append(
        occurred_at=occurred_at,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        result=result,
        metadata=metadata,
        key_id=key_id,
        code_id=code_id,
        reason_code=reason_code,
        request_id=request_id,
        event_id=event_id,
    )


def recent_events(
    connection: sqlite3.Connection,
    limit: int = 20,
) -> list[dict[str, Any]]:
    return AuditRepository(connection).tail(limit)


def has_business_events(connection: sqlite3.Connection) -> bool:
    tables = {
        str(row["name"])
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    if "audit_events" not in tables:
        return False
    row = connection.execute(
        """
        SELECT COUNT(*) AS count
        FROM audit_events
        WHERE (actor_type != ? OR actor_id != ?)
          AND NOT (
              actor_type = ?
              AND action IN (
                  'auth.login',
                  'auth.logout',
                  'auth.legacy-tty',
                  'auth.session.invalid',
                  'auth.session.expired',
                  'auth.session.revoked'
              )
          )
        """,
        (MIGRATION_ACTOR_TYPE, MIGRATION_ACTOR_ID, AUTH_ACTOR_TYPE),
    ).fetchone()
    return bool(row and row["count"])
