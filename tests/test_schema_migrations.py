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
from keyrotator.state.migrate import MigrationService
from keyrotator.state.schema import (
    CURRENT_SCHEMA_VERSION,
    MIGRATIONS,
    REQUIRED_TABLES,
)
from makucut_keys.cli import main
from makucut_keys.state import StateStore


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

    def test_empty_database_gets_all_v1_tables_and_checksum(self) -> None:
        result = self.service().apply()

        self.assertEqual(result.applied_versions, (1,))
        self.assertTrue(self.database.is_file())
        self.assertEqual(set(table_names(self.database)), set(REQUIRED_TABLES))
        with database_connection(self.database, read_only=True) as connection:
            user_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            migration = connection.execute(
                "SELECT version, checksum FROM schema_migrations"
            ).fetchone()
        self.assertEqual(user_version, CURRENT_SCHEMA_VERSION)
        self.assertEqual(migration["version"], 1)
        self.assertEqual(migration["checksum"], MIGRATIONS[0].checksum)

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
        self.assertEqual(counts["schema_migrations"], 1)
        self.assertEqual(counts["legacy_grants"], 0)
        self.assertIsNone(second.backup_path)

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
        with StateStore(self.database) as store:
            store.record("backup", "success", {"profile": "local"})

        with database_connection(self.database) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE audit_events SET result = 'failed'"
                )
            connection.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM audit_events")

    def test_cli_apply_inspect_paths_and_rollback(self) -> None:
        state_dir = self.root / "cli-state"
        database = state_dir / "state.db"
        grants = self.root / "grants.json"
        session_database = self.root / "session-state" / "state.db"
        created = SessionManager(
            session_database,
            token_factory=lambda: "test-session-token-" + ("s" * 40),
        ).create()

        def invoke(argv: list[str]) -> tuple[int, dict[str, object], str]:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(argv, prog="keyrotator")
            return code, json.loads(stdout.getvalue()), stderr.getvalue()

        with (
            patch.dict(
                os.environ,
                {HUMAN_SESSION_TOKEN_ENV: created.token},
                clear=False,
            ),
            patch(
                "keyrotator.auth.session.platform.system",
                return_value="Darwin",
            ),
        ):
            code, applied, stderr = invoke(
                [
                    "migrate",
                    "apply",
                    "--db",
                    str(database),
                    "--session-db",
                    str(session_database),
                    "--registry",
                    str(self.registry),
                    "--grants",
                    str(grants),
                    "--json",
                ]
            )
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(applied["applied_versions"], [1])

        code, inspected, stderr = invoke(
            [
                "migrate",
                "inspect",
                "--db",
                str(database),
                "--registry",
                str(self.registry),
                "--grants",
                str(grants),
                "--json",
            ]
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(inspected["database"]["user_version"], 1)
        self.assertEqual(inspected["secret_sources_accessed"], [])

        code, paths, stderr = invoke(["migrate", "paths", "--dry-run", "--json"])
        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(paths["dry_run"])
        self.assertFalse(paths["changed"])

        with (
            patch.dict(
                os.environ,
                {HUMAN_SESSION_TOKEN_ENV: created.token},
                clear=False,
            ),
            patch(
                "keyrotator.auth.session.platform.system",
                return_value="Darwin",
            ),
        ):
            code, rolled_back, stderr = invoke(
                [
                    "migrate",
                    "rollback",
                    "--backup",
                    str(applied["backup"]),
                    "--db",
                    str(database),
                    "--session-db",
                    str(session_database),
                    "--json",
                ]
            )
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(rolled_back["restored"], str(database))


if __name__ == "__main__":
    unittest.main()
