from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from makucut_keys.state import StateStore


class StateStoreTests(unittest.TestCase):
    def test_records_non_secret_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "state.db"
            with StateStore(path) as store:
                record_id = store.record(
                    "backup",
                    "success",
                    {"profiles": ["cn", "local", "intl"]},
                )
                records = store.recent(1)
            mode = path.stat().st_mode & 0o777
        self.assertGreater(record_id, 0)
        self.assertEqual(records[0]["action"], "backup")
        self.assertEqual(records[0]["status"], "success")
        self.assertEqual(mode, 0o600)

    def test_context_manager_and_explicit_close(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "state.db"
            store = StateStore(path)
            self.assertFalse(store.closed)
            store.close()
            store.close()
            self.assertTrue(store.closed)
            with self.assertRaisesRegex(RuntimeError, "closed"):
                store.recent()

    def test_record_also_appends_business_audit_event(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "state.db"
            with StateStore(path) as store:
                record_id = store.record(
                    "rotate",
                    "success",
                    {"key_id": "example", "provider": "example"},
                )
            with closing(sqlite3.connect(path)) as connection:
                row = connection.execute(
                    """
                    SELECT event_id, actor_type, actor_id, result, metadata_json
                    FROM audit_events
                    """
                ).fetchone()
        self.assertEqual(row[0], f"operation-{record_id}-rotate")
        self.assertEqual(row[1], "local-user")
        self.assertEqual(row[2], "operator")
        self.assertEqual(row[3], "success")
        self.assertEqual(json.loads(row[4])["key_id"], "example")

    def test_initialize_migrates_v0_operations_without_losing_records(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "state.db"
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(
                    """
                    CREATE TABLE operations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        action TEXT NOT NULL,
                        status TEXT NOT NULL,
                        started_at TEXT NOT NULL,
                        finished_at TEXT NOT NULL,
                        metadata_json TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    INSERT INTO operations
                        (action, status, started_at, finished_at, metadata_json)
                    VALUES ('legacy', 'success', '2026-12-01T00:00:00+00:00',
                            '2026-12-01T00:00:00+00:00', '{}')
                    """
                )
                connection.commit()
            with StateStore(path) as store:
                records = store.recent()
            with closing(sqlite3.connect(path)) as connection:
                user_version = connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]
                migrations = connection.execute(
                    "SELECT version FROM schema_migrations"
                ).fetchall()
        self.assertEqual(records[0]["action"], "legacy")
        self.assertEqual(user_version, 1)
        self.assertEqual(migrations, [(1,)])


if __name__ == "__main__":
    unittest.main()

