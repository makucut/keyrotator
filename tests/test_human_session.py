from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from keyrotator.auth.session import (
    HUMAN_SESSION_TOKEN_ENV,
    HumanSessionExpiredError,
    HumanSessionInvalidError,
    HumanSessionRequiredError,
    HumanSessionRevokedError,
    SessionManager,
    authorize_human_or_legacy_tty,
    require_human_session,
)
from keyrotator.cli.commands.auth import run_auth_command
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import MigrationService
from keyrotator.cli.main import main


class MutableClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 8, 8, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class HumanSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "state" / "state.db"
        self.clock = MutableClock()
        self.token = "test-human-session-token-" + ("x" * 40)
        self.manager = SessionManager(
            self.database,
            clock=self.clock,
            token_factory=lambda: self.token,
        )

    def invoke_cli(
        self,
        argv: list[str],
        *,
        stdin: str = "",
        platform_name: str = "Darwin",
    ) -> tuple[int, dict[str, object], str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_auth_command(
            argv,
            prog="keyrotator",
            session_manager=self.manager,
            platform_name=platform_name,
            stdin=io.StringIO(stdin),
            stdout=stdout,
            stderr=stderr,
        )
        return (
            code,
            json.loads(stdout.getvalue()) if stdout.getvalue() else {},
            stdout.getvalue(),
            stderr.getvalue(),
        )

    def test_valid_session_survives_multiple_checks_without_extension(self) -> None:
        created = self.manager.create(ttl_seconds=900)
        self.clock.advance(60)

        first = self.manager.validate(created.token)
        second = self.manager.validate(created.token)

        self.assertEqual(first.session_id, second.session_id)
        self.assertEqual(
            first.expires_at,
            created.session.issued_at + timedelta(seconds=900),
        )
        with database_connection(self.database, read_only=True) as connection:
            rows = connection.execute(
                "SELECT session_hash FROM human_sessions"
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertNotEqual(rows[0]["session_hash"], created.token)

    def test_environment_and_status_stdin_are_supported(self) -> None:
        created = self.manager.create()

        with patch.dict(
            os.environ,
            {HUMAN_SESSION_TOKEN_ENV: created.token},
            clear=False,
        ):
            session = require_human_session(
                database_path=self.database,
                manager=self.manager,
            )
        self.assertEqual(session.session_id, created.session.session_id)

        code, payload, stdout, stderr = self.invoke_cli(
            ["status", "--db", str(self.database), "--session-stdin", "--json"],
            stdin=created.token + "\n",
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertNotIn(created.token, stdout)
        self.assertTrue(payload["authenticated"])
        self.assertEqual(payload["session_id"], created.session.session_id)

    def test_expired_session_fails_and_is_audited(self) -> None:
        created = self.manager.create(ttl_seconds=1)
        self.clock.advance(2)

        with self.assertRaises(HumanSessionExpiredError):
            self.manager.validate(created.token)

        with database_connection(self.database, read_only=True) as connection:
            event = connection.execute(
                """
                SELECT action, reason_code
                FROM audit_events
                ORDER BY occurred_at DESC, rowid DESC
                LIMIT 1
                """
            ).fetchone()
        self.assertEqual(event["action"], "auth.session.expired")
        self.assertEqual(event["reason_code"], "HUMAN_SESSION_EXPIRED")

    def test_logout_revokes_session_and_is_audited(self) -> None:
        created = self.manager.create()
        self.manager.logout(created.token)

        with self.assertRaises(HumanSessionRevokedError):
            self.manager.validate(created.token)

        with database_connection(self.database, read_only=True) as connection:
            actions = [
                row["action"]
                for row in connection.execute(
                    """
                    SELECT action
                    FROM audit_events
                    ORDER BY occurred_at, rowid
                    """
                )
            ]
        self.assertEqual(
            actions,
            ["auth.login", "auth.logout", "auth.session.revoked"],
        )

    def test_forged_and_missing_sessions_fail_closed(self) -> None:
        self.manager.create()
        forged = "forged-" + ("z" * 64)

        with self.assertRaises(HumanSessionInvalidError):
            self.manager.validate(forged)
        with self.assertRaises(HumanSessionRequiredError):
            require_human_session(
                database_path=self.database,
                environ={},
            )

        with database_connection(self.database, read_only=True) as connection:
            event = connection.execute(
                """
                SELECT action, result, metadata_json
                FROM audit_events
                WHERE action = 'auth.session.invalid'
                """
            ).fetchone()
        self.assertEqual(event["result"], "failure")
        self.assertNotIn(forged, event["metadata_json"])

    def test_auth_status_without_session_has_stable_json_error(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = main(
                [
                    "auth",
                    "status",
                    "--db",
                    str(self.database),
                    "--json",
                ],
                prog="keyrotator",
            )

        payload = json.loads(stdout.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "HUMAN_SESSION_REQUIRED")
        self.assertEqual(stderr.getvalue(), "")
        self.assertNotIn("Traceback", stdout.getvalue() + stderr.getvalue())

    def test_non_darwin_auth_status_is_unsupported(self) -> None:
        created = self.manager.create()
        code, payload, _stdout, stderr = self.invoke_cli(
            ["status", "--db", str(self.database), "--session-stdin", "--json"],
            stdin=created.token,
            platform_name="Linux",
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "HUMAN_AUTH_UNSUPPORTED")

    def test_migrate_apply_requires_human_authorization(self) -> None:
        target = self.root / "migration" / "state.db"
        registry = self.root / "registry.json"
        registry.write_text('{"version": 1, "keys": [], "extra_keys": []}')
        session_db = self.root / "sessions" / "state.db"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch(
                "keyrotator.auth.session.platform.system",
                return_value="Darwin",
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = main(
                [
                    "migrate",
                    "apply",
                    "--db",
                    str(target),
                    "--session-db",
                    str(session_db),
                    "--registry",
                    str(registry),
                    "--grants",
                    str(self.root / "missing-grants.json"),
                    "--json",
                ],
                prog="keyrotator",
            )

        payload = json.loads(stdout.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(payload["error"], "HUMAN_SESSION_REQUIRED")
        self.assertFalse(target.exists())
        self.assertEqual(stderr.getvalue(), "")

    def test_migrate_apply_and_rollback_accept_valid_session(self) -> None:
        target = self.root / "migration" / "state.db"
        registry = self.root / "registry.json"
        registry.write_text('{"version": 1, "keys": [], "extra_keys": []}')
        session_db = self.root / "sessions" / "state.db"
        session_manager = SessionManager(
            session_db,
            clock=self.clock,
            token_factory=lambda: self.token,
        )
        created = session_manager.create()
        environment = {HUMAN_SESSION_TOKEN_ENV: created.token}

        def invoke(argv: list[str]) -> tuple[int, dict[str, object], str]:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                patch.dict(os.environ, environment, clear=True),
                patch(
                    "keyrotator.auth.session.platform.system",
                    return_value="Darwin",
                ),
                patch(
                    "keyrotator.auth.session.SessionManager",
                    return_value=session_manager,
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                code = main(argv, prog="keyrotator")
            return (
                code,
                json.loads(stdout.getvalue()) if stdout.getvalue() else {},
                stderr.getvalue(),
            )

        apply_code, applied, apply_stderr = invoke(
            [
                "migrate",
                "apply",
                "--db",
                str(target),
                "--session-db",
                str(session_db),
                "--registry",
                str(registry),
                "--grants",
                str(self.root / "missing-grants.json"),
                "--json",
            ]
        )
        self.assertEqual((apply_code, apply_stderr), (0, ""))
        backup = str(applied["backup"])

        rollback_code, rolled_back, rollback_stderr = invoke(
            [
                "migrate",
                "rollback",
                "--db",
                str(target),
                "--session-db",
                str(session_db),
                "--backup",
                backup,
                "--json",
            ]
        )
        self.assertEqual((rollback_code, rollback_stderr), (0, ""))
        self.assertEqual(rolled_back["restored"], str(target))

    def test_migrate_rollback_without_session_leaves_database_unchanged(self) -> None:
        target = self.root / "migration" / "state.db"
        registry = self.root / "registry.json"
        registry.write_text('{"version": 1, "keys": [], "extra_keys": []}')
        service = MigrationService(
            database_path=target,
            registry_path_value=registry,
            grants_path_value=self.root / "missing-grants.json",
        )
        applied = service.apply()
        before = target.read_bytes()

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch(
                "keyrotator.auth.session.platform.system",
                return_value="Darwin",
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = main(
                [
                    "migrate",
                    "rollback",
                    "--db",
                    str(target),
                    "--session-db",
                    str(self.root / "sessions" / "state.db"),
                    "--backup",
                    str(applied.backup_path),
                    "--json",
                ],
                prog="keyrotator",
            )

        self.assertEqual(code, 1)
        self.assertEqual(json.loads(stdout.getvalue())["error"], "HUMAN_SESSION_REQUIRED")
        self.assertEqual(target.read_bytes(), before)

    def test_non_darwin_migration_is_unsupported(self) -> None:
        target = self.root / "migration" / "state.db"
        registry = self.root / "registry.json"
        registry.write_text('{"version": 1, "keys": [], "extra_keys": []}')
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch(
                "keyrotator.auth.session.platform.system",
                return_value="Linux",
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = main(
                [
                    "migrate",
                    "apply",
                    "--db",
                    str(target),
                    "--registry",
                    str(registry),
                    "--grants",
                    str(self.root / "missing-grants.json"),
                    "--json",
                ],
                prog="keyrotator",
            )

        self.assertEqual(code, 1)
        self.assertEqual(
            json.loads(stdout.getvalue())["error"],
            "HUMAN_AUTH_UNSUPPORTED",
        )
        self.assertFalse(target.exists())

    def test_legacy_tty_confirmation_is_explicit(self) -> None:
        class TTYInput(io.StringIO):
            def isatty(self) -> bool:
                return True

        with (
            patch.dict(os.environ, {}, clear=True),
            patch(
                "keyrotator.auth.session.platform.system",
                return_value="Darwin",
            ),
            redirect_stderr(io.StringIO()) as stderr,
        ):
            session, method = authorize_human_or_legacy_tty(
                action="migration apply",
                database_path=self.database,
                stdin=TTYInput("yes\n"),
            )

        self.assertIsNone(session)
        self.assertEqual(method, "legacy-tty")
        self.assertIn("LEGACY", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
