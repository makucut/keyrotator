from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from .schema import metadata_json


MIGRATION_ACTOR_TYPE = "migration"
MIGRATION_ACTOR_ID = "operations"
AUTH_ACTOR_TYPE = "human"
AUTH_ACTOR_ID = "local-user"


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
    identifier = event_id or f"event-{uuid.uuid4().hex}"
    connection.execute(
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


def recent_events(
    connection: sqlite3.Connection,
    limit: int = 20,
) -> list[dict[str, Any]]:
    rows = connection.execute(
        """
        SELECT event_id, occurred_at, actor_type, actor_id, action, key_id,
               code_id, result, reason_code, request_id, metadata_json
        FROM audit_events
        ORDER BY occurred_at DESC, rowid DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [
        {
            **dict(row),
            "metadata": json.loads(row["metadata_json"]),
        }
        for row in rows
    ]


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
