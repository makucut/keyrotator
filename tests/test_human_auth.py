from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from keyrotator.auth.human import (
    HumanAuthenticationResult,
    HumanAuthUnsupportedError,
    MacLocalAuthenticationAuthenticator,
)
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV
from keyrotator.cli.commands.auth import run_auth_command
from keyrotator.state.db import database_connection


class FakeAuthenticator:
    def __init__(
        self,
        *,
        authenticated: bool,
        reason_code: str = "HUMAN_AUTH_FAILED",
    ) -> None:
        self.result = HumanAuthenticationResult(
            authenticated=authenticated,
            reason_code=reason_code,
        )
        self.calls: list[str] = []

    def authenticate(self, reason: str) -> HumanAuthenticationResult:
        self.calls.append(reason)
        return self.result


class HumanAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "state" / "state.db"

    def invoke(
        self,
        argv: list[str],
        authenticator: FakeAuthenticator,
        *,
        platform_name: str = "Darwin",
        stdin: io.StringIO | None = None,
    ) -> tuple[int, dict[str, object], str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_auth_command(
            argv,
            prog="keyrotator",
            authenticator=authenticator,
            platform_name=platform_name,
            stdin=stdin or io.StringIO(),
            stdout=stdout,
            stderr=stderr,
        )
        payload = json.loads(stdout.getvalue()) if stdout.getvalue() else {}
        return code, payload, stderr.getvalue()

    def test_login_creates_hash_only_session_and_audit_metadata(self) -> None:
        authenticator = FakeAuthenticator(
            authenticated=True,
            reason_code="HUMAN_AUTH_SUCCEEDED",
        )
        code, payload, stderr = self.invoke(
            [
                "login",
                "--db",
                str(self.database),
                "--json",
                "--ttl-minutes",
                "15",
            ],
            authenticator,
        )

        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(payload["authenticated"])
        self.assertEqual(payload["ttl_seconds"], 900)
        token = str(payload["session_token"])
        self.assertGreaterEqual(len(token), 32)
        self.assertEqual(
            payload["token_storage"]["environment_variable"],
            HUMAN_SESSION_TOKEN_ENV,
        )
        self.assertIn("stdin", payload["token_storage"]["stdin_flag"])
        self.assertEqual(len(authenticator.calls), 1)
        self.assertNotIn(token, authenticator.calls[0])

        with database_connection(self.database, read_only=True) as connection:
            session = connection.execute(
                """
                SELECT session_hash, issued_at, expires_at, revoked_at
                FROM human_sessions
                """
            ).fetchone()
            audit = connection.execute(
                """
                SELECT actor_type, actor_id, action, result, metadata_json
                FROM audit_events
                """
            ).fetchone()
        self.assertNotEqual(session["session_hash"], token)
        self.assertEqual(len(session["session_hash"]), 64)
        self.assertIsNone(session["revoked_at"])
        self.assertEqual(
            (audit["actor_type"], audit["actor_id"]),
            ("human", "local-user"),
        )
        self.assertEqual((audit["action"], audit["result"]), ("auth.login", "success"))

        database_bytes = self.database.read_bytes()
        self.assertNotIn(token.encode("utf-8"), database_bytes)
        self.assertNotIn(token, audit["metadata_json"])

    def test_authentication_failure_is_audited_without_token(self) -> None:
        authenticator = FakeAuthenticator(
            authenticated=False,
            reason_code="HUMAN_AUTH_CANCELLED",
        )
        code, payload, stderr = self.invoke(
            ["login", "--db", str(self.database), "--json"],
            authenticator,
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "HUMAN_AUTH_CANCELLED")
        self.assertNotIn("session_token", payload)
        with database_connection(self.database, read_only=True) as connection:
            session_count = connection.execute(
                "SELECT COUNT(*) FROM human_sessions"
            ).fetchone()[0]
            event = connection.execute(
                """
                SELECT action, result, reason_code, metadata_json
                FROM audit_events
                """
            ).fetchone()
        self.assertEqual(session_count, 0)
        self.assertEqual(event["action"], "auth.login")
        self.assertEqual(event["result"], "failure")
        self.assertEqual(event["reason_code"], "HUMAN_AUTH_CANCELLED")
        self.assertNotIn("token", event["metadata_json"].lower())

    def test_non_darwin_login_is_unsupported_without_calling_authenticator(self) -> None:
        authenticator = FakeAuthenticator(authenticated=True)
        code, payload, stderr = self.invoke(
            ["login", "--db", str(self.database), "--json"],
            authenticator,
            platform_name="Linux",
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "HUMAN_AUTH_UNSUPPORTED")
        self.assertEqual(authenticator.calls, [])
        with database_connection(self.database, read_only=True) as connection:
            session_count = connection.execute(
                "SELECT COUNT(*) FROM human_sessions"
            ).fetchone()[0]
            event = connection.execute(
                "SELECT result, reason_code FROM audit_events"
            ).fetchone()
        self.assertEqual(session_count, 0)
        self.assertEqual(
            (event["result"], event["reason_code"]),
            ("failure", "HUMAN_AUTH_UNSUPPORTED"),
        )

    def test_production_adapter_is_darwin_only_and_uses_device_owner_auth(self) -> None:
        adapter = MacLocalAuthenticationAuthenticator()
        with (
            patch("keyrotator.auth.human.platform.system", return_value="Linux"),
            patch("keyrotator.auth.human.subprocess.run") as run,
        ):
            available, reason_code = adapter.availability()
            with self.assertRaises(HumanAuthUnsupportedError):
                adapter.authenticate("test authentication")

        self.assertEqual((available, reason_code), (False, "HUMAN_AUTH_UNSUPPORTED"))
        run.assert_not_called()
        source = (
            Path(__file__).parents[1] / "src/keyrotator/auth/human.py"
        ).read_text(encoding="utf-8")
        self.assertIn("deviceOwnerAuthentication", source)
        self.assertNotIn("PyObjC", source)
        self.assertNotIn("touch_id=", source)

    def test_cli_rejects_fake_success_flags(self) -> None:
        stdout = io.StringIO()
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                run_auth_command(
                    ["login", "--fake-success", "--json"],
                    prog="keyrotator",
                    authenticator=FakeAuthenticator(authenticated=True),
                    platform_name="Darwin",
                    stdout=stdout,
                )

    def test_unrepresentable_ttl_returns_stable_error(self) -> None:
        authenticator = FakeAuthenticator(authenticated=True)
        code, payload, stderr = self.invoke(
            [
                "login",
                "--db",
                str(self.database),
                "--json",
                "--ttl-minutes",
                "100000000000000000000",
            ],
            authenticator,
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "HUMAN_SESSION_CREATE_FAILED")
        self.assertNotIn("session_token", payload)
        with database_connection(self.database, read_only=True) as connection:
            event = connection.execute(
                """
                SELECT action, result, reason_code
                FROM audit_events
                ORDER BY rowid DESC
                LIMIT 1
                """
            ).fetchone()
        self.assertEqual(
            (event["action"], event["result"], event["reason_code"]),
            (
                "auth.login",
                "failure",
                "HUMAN_SESSION_CREATE_FAILED",
            ),
        )

    def test_session_token_is_not_accepted_as_an_argv_option(self) -> None:
        stdout = io.StringIO()
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                run_auth_command(
                    ["status", "--session-token", "not-accepted"],
                    prog="keyrotator",
                    platform_name="Darwin",
                    stdout=stdout,
                )


if __name__ == "__main__":
    unittest.main()
