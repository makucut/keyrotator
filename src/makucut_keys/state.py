from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from keyrotator.paths import (
    LEGACY_STATE_DIR_ENV,
    ensure_private_directory,
    ensure_private_file,
    state_dir,
)
from keyrotator.state.audit import append_event
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database
from keyrotator.state.schema import metadata_json


def default_state_path() -> Path:
    legacy = os.environ.get(LEGACY_STATE_DIR_ENV)
    base = (
        Path(legacy).expanduser()
        if legacy is not None
        else state_dir()
    )
    return base / "state.db"


class StateStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_state_path()
        ensure_private_directory(self.path.parent)
        initialize_database(self.path)
        ensure_private_file(self.path)
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("StateStore is closed")

    def close(self) -> None:
        self._closed = True

    def __enter__(self) -> StateStore:
        self._ensure_open()
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    def record(
        self,
        action: str,
        status: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        self._ensure_open()
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = metadata_json(metadata or {})
        with database_connection(self.path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    """
                    INSERT INTO operations
                        (action, status, started_at, finished_at, metadata_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (action, status, timestamp, timestamp, payload),
                )
                if cursor.lastrowid is None:
                    raise RuntimeError("operation insert returned no row id")
                record_id = int(cursor.lastrowid)
                append_event(
                    connection,
                    event_id=f"operation-{record_id}-{action}",
                    occurred_at=timestamp,
                    actor_type="local-user",
                    actor_id="operator",
                    action=action,
                    result=status,
                    metadata=metadata or {},
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        ensure_private_file(self.path)
        return record_id

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        self._ensure_open()
        with database_connection(self.path, read_only=True) as connection:
            rows = connection.execute(
                """
                SELECT id, action, status, started_at, finished_at, metadata_json
                FROM operations
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "action": row["action"],
                "status": row["status"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "metadata": json.loads(row["metadata_json"]),
            }
            for row in rows
        ]

