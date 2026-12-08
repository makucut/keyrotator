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
from keyrotator.errors import MigrationInputError, RollbackBlockedError
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import MigrationService
from makucut_keys.cli import main
from makucut_keys.state import StateStore


REGISTRY = {
    "rotation_days": 30,
    "keys": [
        {
            "id": "main-enabled",
            "provider": "Provider One",
            "label": "Main",
            "profiles": ["local", "intl"],
            "env_var": "MAIN_API_KEY",
            "enabled": True,
            "last_rotated": "2026-12-01",
            "next_due": "2026-12-31",
            "console_url": "https://example.invalid/main",
        },
        {
            "id": "main-disabled",
            "provider": "Provider Two",
            "label": "Disabled",
            "profiles": ["local"],
            "env_var": "DISABLED_API_KEY",
            "enabled": False,
        },
    ],
    "extra_keys": [
        {
            "id": "extra-default-disabled",
            "provider": "Extra",
            "label": "Reserved",
            "profiles": ["local"],
            "env_var": "EXTRA_API_KEY",
            "console_url": "https://example.invalid/extra",
            "action_hint": "keep this metadata",
        },
        {
            "id": "extra-explicit-enabled",
            "provider": "Extra",
            "label": "Enabled",
            "profiles": ["intl"],
            "env_var": "EXTRA_ENABLED_API_KEY",
            "enabled": True,
        },
    ],
}

GRANTS = [
    {
        "grant_id": "grant-legacy",
        "agent": "legacy-agent",
        "profile": "local",
        "providers": ["example"],
        "allowed_commands": ["/usr/bin/true"],
        "created_at": "2026-12-01T00:00:00+00:00",
        "expires_at": "2026-12-01T02:00:00+00:00",
        "revoked_at": None,
    }
]


class LegacyMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "state" / "state.db"
        self.registry = self.root / "rotation-registry.json"
        self.grants = self.root / "grants.json"
        self.registry.write_text(json.dumps(REGISTRY), encoding="utf-8")
        self.grants.write_text(json.dumps(GRANTS), encoding="utf-8")
        self._create_v0_database()

    def _create_v0_database(self) -> None:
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
                VALUES (
                    'legacy-backup',
                    'success',
                    '2026-12-01T00:00:00+00:00',
                    '2026-12-01T00:00:01+00:00',
                    '{"profile":"local"}'
                )
                """
            )
            connection.commit()

    def service(self) -> MigrationService:
        return MigrationService(
            database_path=self.database,
            registry_path_value=self.registry,
            grants_path_value=self.grants,
        )

    def test_imports_registry_operations_and_grants_without_creating_agents(self) -> None:
        registry_before = self.registry.read_bytes()
        grants_before = self.grants.read_bytes()
        env_file = self.root / ".env.local"
        env_file.write_text("SECRET_VALUE=must-not-be-read\n", encoding="utf-8")
        original_open = Path.open

        def guarded_open(path: Path, *args, **kwargs):
            if ".env." in path.name:
                raise AssertionError(f"unexpected secret file read: {path}")
            return original_open(path, *args, **kwargs)

        with (
            patch.object(Path, "open", guarded_open),
            patch("subprocess.run", side_effect=AssertionError("subprocess used")),
        ):
            result = self.service().apply()

        self.assertEqual(result.applied_versions, (1,))
        self.assertEqual(self.registry.read_bytes(), registry_before)
        self.assertEqual(self.grants.read_bytes(), grants_before)
        with database_connection(self.database, read_only=True) as connection:
            keys = {
                row["key_id"]: row
                for row in connection.execute(
                    "SELECT key_id, enabled, metadata_json FROM keys ORDER BY key_id"
                )
            }
            bindings = connection.execute(
                "SELECT COUNT(*) FROM key_bindings"
            ).fetchone()[0]
            scopes = connection.execute(
                "SELECT scope_type, COUNT(*) FROM key_scope_memberships "
                "GROUP BY scope_type ORDER BY scope_type"
            ).fetchall()
            agents = connection.execute(
                "SELECT COUNT(*) FROM agents"
            ).fetchone()[0]
            grants = connection.execute(
                "SELECT grant_id, metadata_json FROM legacy_grants"
            ).fetchall()
            events = connection.execute(
                "SELECT event_id, result, metadata_json FROM audit_events"
            ).fetchall()
            operations = connection.execute(
                "SELECT COUNT(*) FROM operations"
            ).fetchone()[0]

        self.assertEqual(set(keys), {
            "extra-default-disabled",
            "extra-explicit-enabled",
            "main-disabled",
            "main-enabled",
        })
        self.assertEqual(keys["extra-default-disabled"]["enabled"], 0)
        self.assertEqual(keys["extra-explicit-enabled"]["enabled"], 1)
        self.assertEqual(keys["main-disabled"]["enabled"], 0)
        self.assertIn(
            "https://example.invalid/extra",
            keys["extra-default-disabled"]["metadata_json"],
        )
        self.assertEqual(bindings, 5)
        self.assertEqual(dict(scopes), {"provider": 4})
        self.assertEqual(agents, 0)
        self.assertEqual([row["grant_id"] for row in grants], ["grant-legacy"])
        self.assertNotIn("agent_id", grants[0]["metadata_json"])
        self.assertEqual(events[0]["event_id"], "legacy-operation-1")
        self.assertEqual(events[0]["result"], "success")
        self.assertIn("migration_source", events[0]["metadata_json"])
        self.assertEqual(operations, 1)

    def test_repeated_migration_does_not_duplicate_rows(self) -> None:
        service = self.service()
        service.apply()
        with StateStore(self.database) as store:
            store.record("rotation", "success", {"key_id": "main-enabled"})
        service.apply()

        with database_connection(self.database, read_only=True) as connection:
            counts = {
                table: connection.execute(
                    f"SELECT COUNT(*) FROM {table}"
                ).fetchone()[0]
                for table in (
                    "keys",
                    "key_bindings",
                    "legacy_grants",
                    "audit_events",
                )
            }
        self.assertEqual(
            counts,
            {
                "keys": 4,
                "key_bindings": 5,
                "legacy_grants": 1,
                "audit_events": 2,
            },
        )

    def test_corrupt_json_fails_without_writing_database_or_input(self) -> None:
        corrupt = b'{"keys": ['
        self.registry.write_bytes(corrupt)
        backup_dir = self.root / "state" / "backups"

        with self.assertRaises(MigrationInputError):
            self.service().apply()

        self.assertEqual(self.registry.read_bytes(), corrupt)
        self.assertFalse(backup_dir.exists())
        with closing(sqlite3.connect(self.database)) as connection:
            user_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
        self.assertEqual(user_version, 0)

        session_database = self.root / "session-state" / "state.db"
        created = SessionManager(
            session_database,
            token_factory=lambda: "test-session-token-" + ("l" * 40),
        ).create()
        stdout = io.StringIO()
        stderr = io.StringIO()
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
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            exit_code = main(
                [
                    "migrate",
                    "apply",
                    "--db",
                    str(self.database),
                    "--session-db",
                    str(session_database),
                    "--registry",
                    str(self.registry),
                    "--grants",
                    str(self.grants),
                    "--json",
                ],
                prog="keyrotator",
            )
        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 1)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(payload["error"], "MIGRATION_INPUT_INVALID")

    def test_rollback_restores_pre_migration_backup_before_business_events(self) -> None:
        service = self.service()
        applied = service.apply()
        self.assertIsNotNone(applied.backup_path)

        restored = service.rollback(applied.backup_path)

        self.assertEqual(restored, self.database)
        with database_connection(self.database, read_only=True) as connection:
            tables = {
                row["name"]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                )
            }
            user_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            operation_count = connection.execute(
                "SELECT COUNT(*) FROM operations"
            ).fetchone()[0]
        self.assertEqual(tables, {"operations"})
        self.assertEqual(user_version, 0)
        self.assertEqual(operation_count, 1)

    def test_rollback_is_blocked_after_new_business_event(self) -> None:
        service = self.service()
        applied = service.apply()
        with StateStore(self.database) as store:
            store.record("rotation", "success", {"key_id": "main-enabled"})

        with self.assertRaises(RollbackBlockedError):
            service.rollback(applied.backup_path)

    def test_metadata_with_prohibited_secret_field_is_rejected(self) -> None:
        registry = dict(REGISTRY)
        registry["keys"] = [dict(REGISTRY["keys"][0], api_key="not-stored")]
        self.registry.write_text(json.dumps(registry), encoding="utf-8")

        with self.assertRaises(MigrationInputError):
            self.service().apply()

        with closing(sqlite3.connect(self.database)) as connection:
            user_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
        self.assertEqual(user_version, 0)


if __name__ == "__main__":
    unittest.main()
