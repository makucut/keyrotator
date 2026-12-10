from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from keyrotator.cli.commands.keys import run_key_management_command
from keyrotator.cli.main import main
from keyrotator.operator.service import (
    OperatorInputInvalidError,
    OperatorKeyConflictError,
)


class FakeKeyImportService:
    def __init__(self) -> None:
        self.login_reasons: list[str] = []
        self.imports: list[dict[str, object]] = []
        self.logout_tokens: list[str | None] = []
        self.failure: Exception | None = None
        self.deletions: list[dict[str, object]] = []

    def login(
        self,
        *,
        reason: str,
    ) -> tuple[str, dict[str, object]]:
        self.login_reasons.append(reason)
        return "human-session-token-for-tests-" + ("s" * 32), {
            "authenticated": True
        }

    def logout(self, token: str | None) -> dict[str, object]:
        self.logout_tokens.append(token)
        return {"authenticated": False}

    def add_key(
        self,
        token: str | None,
        *,
        key_name: object,
        provider_id: object,
        secret_value: object,
        env_var: object = None,
        due_in_days: object = 30,
        source: str = "operator-page",
    ) -> dict[str, object]:
        self.imports.append(
            {
                "token": token,
                "key_name": key_name,
                "provider_id": provider_id,
                "secret_value": secret_value,
                "env_var": env_var,
                "due_in_days": due_in_days,
                "source": source,
            }
        )
        if self.failure is not None:
            raise self.failure
        return {
            "ok": True,
            "key": {
                "key_id": "key_cli_fixture",
                "key_name": key_name,
                "provider": provider_id,
                "active_version": 1,
                "next_due": "2027-01-09T08:00:00Z",
                "secret_present": True,
                "provider_resource_linked": False,
                "rotation_capability": "manual",
                "rotation_ready": False,
            },
            "secret_values": "never_returned",
        }

    def delete_key(
        self,
        token: str | None,
        *,
        selector: object,
        confirm: object,
    ) -> dict[str, object]:
        self.deletions.append(
            {
                "token": token,
                "selector": selector,
                "confirm": confirm,
            }
        )
        if confirm is not True:
            raise OperatorInputInvalidError(
                "key deletion must be explicitly confirmed"
            )
        if self.failure is not None:
            raise self.failure
        return {
            "ok": True,
            "key": {
                "key_id": "key_cli_fixture",
                "key_name": "deleted-production",
                "provider": "example",
                "active_version": 1,
            },
            "secret_versions_deleted": 2,
            "secret_cleanup_state": "deleted",
            "provider_side_effect": "none",
            "secret_values": "never_returned",
        }


class KeyImportCliTests(unittest.TestCase):
    def invoke(
        self,
        argv: list[str],
        *,
        secret: str,
        service: FakeKeyImportService,
    ) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_key_management_command(
            argv,
            prog="keyrotator",
            service_factory=lambda _database, _session: service,
            stdin=io.StringIO(secret + "\n"),
            stdout=stdout,
            stderr=stderr,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_import_authenticates_reads_stdin_and_never_returns_secret(self) -> None:
        service = FakeKeyImportService()
        secret = "synthetic-provider-secret-" + ("k" * 32)
        database = Path("/tmp/keyrotator-test.db")
        session_database = Path("/tmp/keyrotator-session.db")
        captured_paths: list[tuple[Path | None, Path | None]] = []
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_key_management_command(
            [
                "import",
                "--provider",
                "example",
                "--name",
                "example-production",
                "--key-stdin",
                "--env-var",
                "EXAMPLE_API_KEY",
                "--due-in-days",
                "45",
                "--db",
                str(database),
                "--session-db",
                str(session_database),
                "--json",
            ],
            prog="keyrotator",
            service_factory=lambda db, session: (
                captured_paths.append((db, session)) or service
            ),
            stdin=io.StringIO(secret + "\n"),
            stdout=stdout,
            stderr=stderr,
        )

        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(captured_paths, [(database, session_database)])
        self.assertEqual(
            service.login_reasons,
            ["Authenticate to import one key into keyrotator"],
        )
        self.assertEqual(len(service.logout_tokens), 1)
        self.assertEqual(service.imports[0]["secret_value"], secret)
        self.assertEqual(service.imports[0]["provider_id"], "example")
        self.assertEqual(service.imports[0]["source"], "cli-import")
        self.assertEqual(service.imports[0]["due_in_days"], 45)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["ok"])
        self.assertNotIn(secret, stdout.getvalue())
        self.assertNotIn(service.logout_tokens[0] or "", stdout.getvalue())
        self.assertNotIn(secret, stderr.getvalue())

    def test_import_failure_is_metadata_only_and_still_logs_out(self) -> None:
        service = FakeKeyImportService()
        service.failure = OperatorKeyConflictError(
            "a key with this name already exists"
        )
        secret = "synthetic-provider-secret-" + ("f" * 32)

        code, stdout, stderr = self.invoke(
            [
                "import",
                "--provider",
                "example",
                "--name",
                "duplicate",
                "--key-stdin",
                "--json",
            ],
            secret=secret,
            service=service,
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(len(service.logout_tokens), 1)
        payload = json.loads(stdout)
        self.assertEqual(payload["error"], "OPERATOR_KEY_CONFLICT")
        self.assertNotIn(secret, stdout)

    def test_import_human_output_is_metadata_only(self) -> None:
        service = FakeKeyImportService()
        secret = "synthetic-provider-secret-" + ("p" * 32)

        code, stdout, stderr = self.invoke(
            [
                "import",
                "--provider",
                "example",
                "--name",
                "plain-output",
                "--key-stdin",
            ],
            secret=secret,
            service=service,
        )

        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("imported plain-output", stdout)
        self.assertIn("secret_values=never_returned", stdout)
        self.assertNotIn(secret, stdout)

    def test_secret_in_argv_is_rejected_without_echo_or_service_call(self) -> None:
        secret = "synthetic-provider-secret-" + ("a" * 32)
        service_called = False

        def factory(
            _database: Path | None,
            _session_database: Path | None,
        ) -> FakeKeyImportService:
            nonlocal service_called
            service_called = True
            return FakeKeyImportService()

        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_key_management_command(
            [
                "import",
                "--provider",
                "example",
                "--name",
                "argv-secret",
                "--key-stdin",
                "--key",
                secret,
                "--json",
            ],
            prog="keyrotator",
            service_factory=factory,
            stdin=io.StringIO(),
            stdout=stdout,
            stderr=stderr,
        )

        self.assertEqual((code, stderr.getvalue()), (1, ""))
        self.assertFalse(service_called)
        self.assertNotIn(secret, stdout.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["error"], "OPERATOR_INPUT_INVALID")

    def test_delete_requires_authentication_confirmation_and_logout(self) -> None:
        service = FakeKeyImportService()
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_key_management_command(
            [
                "delete",
                "--key",
                "deleted-production",
                "--confirm-delete",
                "--json",
            ],
            prog="keyrotator",
            service_factory=lambda _database, _session: service,
            stdin=io.StringIO(),
            stdout=stdout,
            stderr=stderr,
        )

        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(service.login_reasons,
                         ["Authenticate to delete one key from keyrotator"])
        self.assertEqual(service.deletions[0]["selector"], "deleted-production")
        self.assertTrue(service.deletions[0]["confirm"])
        self.assertEqual(len(service.logout_tokens), 1)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["provider_side_effect"], "none")
        self.assertEqual(payload["secret_cleanup_state"], "deleted")

    def test_delete_without_confirmation_is_rejected(self) -> None:
        service = FakeKeyImportService()
        stdout = io.StringIO()
        stderr = io.StringIO()

        code = run_key_management_command(
            ["delete", "--key", "deleted-production", "--json"],
            prog="keyrotator",
            service_factory=lambda _database, _session: service,
            stdin=io.StringIO(),
            stdout=stdout,
            stderr=stderr,
        )

        self.assertEqual(code, 1)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["error"], "OPERATOR_INPUT_INVALID")
        self.assertEqual(service.deletions[0]["confirm"], False)

    def test_top_level_help_exposes_keys_and_import_help_is_executable(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("keys        import or delete local key records", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

        import_stdout = io.StringIO()
        import_stderr = io.StringIO()
        with (
            redirect_stdout(import_stdout),
            redirect_stderr(import_stderr),
            self.assertRaises(SystemExit) as exited,
        ):
            run_key_management_command(
                ["import", "--help"],
                prog="keyrotator",
            )
        self.assertEqual(exited.exception.code, 0)
        self.assertIn("--key-stdin", import_stdout.getvalue())
        self.assertEqual(import_stderr.getvalue(), "")

        routed_stdout = io.StringIO()
        routed_stderr = io.StringIO()
        with (
            redirect_stdout(routed_stdout),
            redirect_stderr(routed_stderr),
            self.assertRaises(SystemExit) as routed,
        ):
            main(["keys", "import", "--help"])
        self.assertEqual(routed.exception.code, 0)
        self.assertIn("--key-stdin", routed_stdout.getvalue())
        self.assertEqual(routed_stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
