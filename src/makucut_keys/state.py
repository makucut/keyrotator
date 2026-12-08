from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from keyrotator.paths import (
    LEGACY_STATE_DIR_ENV,
    ensure_private_directory,
    state_dir,
)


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
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS operations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
        self.path.chmod(0o600)

    def record(
        self,
        action: str,
        status: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(metadata or {}, ensure_ascii=True, sort_keys=True)
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO operations
                    (action, status, started_at, finished_at, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (action, status, timestamp, timestamp, payload),
            )
            return int(cursor.lastrowid)

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as connection:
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

