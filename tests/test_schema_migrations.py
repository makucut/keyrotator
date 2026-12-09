from __future__ import annotations

import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV, SessionManager
from keyrotator.errors import MigrationChecksumError, MigrationInputError
from keyrotator.state.db import database_connection, table_names
from keyrotator.state.migrate import MigrationService, initialize_database
from keyrotator.state.schema import (
    CURRENT_SCHEMA_VERSION,
    MIGRATIONS,
    REQUIRED_TABLES,
)


REGISTRY = {
    "version": 1,
    "keys": [
        {
            "id": "example-key",
            "provider": "Example",
            "label": "Example",
            "profiles": ["local"],
            "env_var": "EXAMPLE_API_KEY",
            "enabled": True,
        }
    ],
    "extra_keys": [],
}


class SchemaMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "state" / "state.db"
        self.registry = self.root / "registry.json"
        self.registry.write_text(json.dumps(REGISTRY), encoding="utf-8")

    def service(self, *, grants: Path | None = None) -> MigrationService:
        return MigrationService(
            database_path=self.database,
            registry_path_value=self.registry,
            grants_path_value=grants or self.root / "missing-grants.json",
        )

    def test_empty_database_gets_all_tables_and_checksums(self) -> None:
        result = self.service().apply()

        self.assertEqual(
            result.applied_versions,
            tuple(migration.version for migration in MIGRATIONS),
        )
        self.assertTrue(self.database.is_file())
        self.assertEqual(set(table_names(self.database)), set(REQUIRED_TABLES))
        with database_connection(self.database, read_only=True) as connection:
            user_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            migrations = connection.execute(
                "SELECT version, checksum FROM schema_migrations ORDER BY version"
            ).fetchall()
        self.assertEqual(user_version, CURRENT_SCHEMA_VERSION)
        self.assertEqual(
            [
                (row["version"], row["checksum"])
                for row in migrations
            ],
            [
                (migration.version, migration.checksum)
                for migration in MIGRATIONS
            ],
        )

    def test_repeated_apply_is_idempotent(self) -> None:
        service = self.service()
        service.apply()
        second = service.apply()

        with database_connection(self.database, read_only=True) as connection:
            counts = {
                table: connection.execute(
                    f"SELECT COUNT(*) FROM {table}"
                ).fetchone()[0]
                for table in (
                    "keys",
                    "key_bindings",
                    "schema_migrations",
                    "legacy_grants",
                )
            }
        self.assertFalse(second.changed)
        self.assertEqual(counts["keys"], 1)
        self.assertEqual(counts["key_bindings"], 1)
        self.assertEqual(
            counts["schema_migrations"],
            len(MIGRATIONS),
        )
        self.assertEqual(counts["legacy_grants"], 0)
        self.assertIsNone(second.backup_path)

    def test_v2_handoff_codes_gain_empty_operator_descriptions(self) -> None:
        initialize_database(self.database)
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (
                    'key-v2', 'legacy', 'openrouter', 1, 'active', 1,
                    NULL, '2026-12-09T00:00:00Z', NULL, NULL, 'automatic',
                    '{"label":"legacy"}'
                )
                """
            )
            connection.execute(
                """
                INSERT INTO handoff_codes (
                    code_id, code_hash, key_id, issuer_type, issuer_id,
                    created_at, expires_at, revoked_at, last_used_at
                )
                VALUES (
                    'code-v2', 'hash-v2', 'key-v2', 'human', 'local-user',
                    '2026-12-09T00:00:00Z', '2026-12-09T08:00:00Z',
                    NULL, NULL
                )
                """
            )
            connection.execute("DROP TABLE handoff_code_descriptions")
            connection.execute(
                "DELETE FROM schema_migrations WHERE version = 3"
            )
            connection.execute("PRAGMA user_version = 2")
            connection.commit()

        initialize_database(self.database)

        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(handoff_code_descriptions)"
                )
            }
            description = connection.execute(
                """
                SELECT COALESCE(d.description, '') AS description
                FROM handoff_codes AS h
                LEFT JOIN handoff_code_descriptions AS d
                    ON d.code_id = h.code_id
                WHERE h.code_id = 'code-v2'
                """
            ).fetchone()["description"]
            user_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
        self.assertEqual(columns, {"code_id", "description"})
        self.assertEqual(description, "")
        self.assertEqual(user_version, CURRENT_SCHEMA_VERSION)

    def test_inspect_and_apply_dry_run_do_not_write(self) -> None:
        service = self.service()

        inspection = service.inspect()
        preview = service.apply(dry_run=True)

        self.assertFalse(inspection.database.exists)
        self.assertTrue(preview.dry_run)
        self.assertFalse(preview.changed)
        self.assertFalse(self.database.parent.exists())
        self.assertFalse(service.backup_dir.exists())

    def test_checksum_mismatch_is_rejected(self) -> None:
        self.service().apply()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1"
            )
            connection.commit()

        with self.assertRaises(MigrationChecksumError):
            self.service().inspect()

    def test_failed_transaction_restores_v0_database_and_keeps_backup(self) -> None:
        self.database.parent.mkdir(parents=True)
        with closing(sqlite3.connect(self.database)) as connection:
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
                VALUES ('broken', 'success', '2026-12-01T00:00:00+00:00',
                        '2026-12-01T00:00:00+00:00', '{not-json')
                """
            )
            connection.commit()

        service = self.service()
        with self.assertRaises(MigrationInputError):
            service.apply()

        with database_connection(self.database, read_only=True) as connection:
            user_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            tables = {
                row["name"]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                )
            }
            operation_count = connection.execute(
                "SELECT COUNT(*) FROM operations"
            ).fetchone()[0]
        backups = list(service.backup_dir.glob("pre-migration-*.db"))
        self.assertEqual(user_version, 0)
        self.assertEqual(tables, {"operations"})
        self.assertEqual(operation_count, 1)
        self.assertEqual(len(backups), 1)

    def test_database_directories_and_backup_permissions_are_private(self) -> None:
        service = self.service()
        first = service.apply()
        service.apply()

        self.assertEqual(self.database.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(service.backup_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.database.stat().st_mode & 0o777, 0o600)
        self.assertIsNotNone(first.backup_path)
        self.assertEqual(first.backup_path.stat().st_mode & 0o777, 0o600)

    def test_audit_events_are_append_only(self) -> None:
        self.service().apply()
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO audit_events (
                    event_id, occurred_at, actor_type, actor_id, action,
                    key_id, code_id, result, reason_code, request_id,
                    metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL, ?)
                """,
                (
                    "event-backup",
                    "2026-12-08T12:00:00+00:00",
                    "human",
                    "local-user",
                    "rotation.backup",
                    "example-key",
                    "success",
                    '{"profile":"local"}',
                ),
            )
            connection.commit()

        with database_connection(self.database) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE audit_events SET result = 'failed'"
                )
            connection.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM audit_events")



if __name__ == "__main__":
    unittest.main()
