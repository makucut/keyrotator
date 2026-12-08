from __future__ import annotations

import io
import json
import unittest

from keyrotator.auth.credentials import AGENT_CREDENTIAL_ENV
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV
from keyrotator.access.secret_store import MacOSKeychainSecretStore
from keyrotator.cli.commands.get import run_get_command

from access_test_support import AccessTestBase, InMemorySecretStore


class TTYBuffer(io.StringIO):
    def isatty(self) -> bool:
        return True


class GetTests(AccessTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.insert_key(
            key_id="alpha-id",
            key_name="alpha-key",
            env_var="ALPHA_API_KEY",
            storage_service="io.keyrotator.key.alpha-id",
        )
        self.secret = "synthetic-get-secret"
        self.store = InMemorySecretStore(
            {"io.keyrotator.key.alpha-id": self.secret}
        )

    def invoke(
        self,
        argv: list[str],
        *,
        environment: dict[str, str],
        stdin_text: str = "",
        stdout: io.StringIO | None = None,
        handoff_service=None,
        secret_store=None,
    ) -> tuple[int, str, str]:
        active_stdout = stdout or io.StringIO()
        stderr = io.StringIO()
        code = run_get_command(
            argv,
            prog="keyrotator",
            authorizer=self.authorizer,
            handoff_service=handoff_service,
            secret_store=secret_store or self.store,
            environ=environment,
            stdin=io.StringIO(stdin_text),
            stdout=active_stdout,
            stderr=stderr,
        )
        return code, active_stdout.getvalue(), stderr.getvalue()

    def test_direct_get_requires_policy_and_tty_has_no_warning(self) -> None:
        code, stdout, stderr = self.invoke(
            ["--key", "alpha-key"],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
            stdout=TTYBuffer(),
        )
        self.assertEqual((code, stdout, stderr), (0, self.secret, ""))
        self.assertEqual(
            self.store.reads,
            [("io.keyrotator.key.alpha-id", 1)],
        )

        human_code, human_stdout, human_stderr = self.invoke(
            ["--key", "alpha-key"],
            environment={HUMAN_SESSION_TOKEN_ENV: self.human_token},
            stdout=TTYBuffer(),
        )
        self.assertEqual(
            (human_code, human_stdout, human_stderr),
            (0, self.secret, ""),
        )

        self.set_policy(("exec",))
        code, stdout, stderr = self.invoke(
            ["--key", "alpha-key"],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )
        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(json.loads(stderr)["error"], "KEY_NOT_AVAILABLE")

    def test_non_tty_warning_is_metadata_only_and_stdout_is_raw(
        self,
    ) -> None:
        code, stdout, stderr = self.invoke(
            ["--key", "alpha-key"],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )

        self.assertEqual(code, 0)
        self.assertEqual(stdout, self.secret)
        self.assertFalse(stdout.endswith("\n"))
        warning = json.loads(stderr)
        self.assertEqual(warning["warning"], "stdout_is_not_a_tty")
        self.assertEqual(warning["secret_channel"], "stdout")
        self.assertNotIn(self.secret, stderr)

    def test_code_get_is_code_only_and_redacts_warning_and_audit(
        self,
    ) -> None:
        _code_id, code, service = self.issue_code(selector="alpha-key")
        result_code, stdout, stderr = self.invoke(
            ["--code-stdin"],
            environment={},
            stdin_text=code,
            handoff_service=service,
        )

        self.assertEqual((result_code, stdout), (0, self.secret))
        self.assertEqual(
            json.loads(stderr)["warning"],
            "stdout_is_not_a_tty",
        )
        protected = stderr + self.audit_text()
        self.assertNotIn(code, protected)
        self.assertNotIn(self.secret, protected)
        self.assertNotIn(
            code,
            self.database.read_bytes().decode("utf-8", "ignore"),
        )

    def test_error_outputs_and_audit_never_echo_secret_and_no_auth_is_stable(
        self,
    ) -> None:
        failing_store = InMemorySecretStore(
            {"io.keyrotator.key.alpha-id": self.secret},
            error=RuntimeError(f"store failed with {self.secret}"),
        )
        code, stdout, stderr = self.invoke(
            ["--key", "alpha-key"],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
            secret_store=failing_store,
        )

        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(json.loads(stderr)["error"], "SECRET_READ_FAILED")
        self.assertNotIn(self.secret, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn(self.secret, self.audit_text())

        auth_code, auth_stdout, auth_stderr = self.invoke(
            ["--key", "alpha-key"],
            environment={},
        )
        self.assertEqual((auth_code, auth_stdout), (1, ""))
        self.assertEqual(json.loads(auth_stderr)["error"], "AUTH_REQUIRED")
        self.assertNotIn("Traceback", auth_stderr)

    def test_get_audit_is_metadata_only(self) -> None:
        code, _stdout, stderr = self.invoke(
            ["--key", "alpha-key"],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )
        self.assertEqual((code, stderr), (0, stderr))

        events = self.audit_rows()
        get_event = next(
            event for event in events if event["action"] == "access.get"
        )
        self.assertEqual(get_event["key_id"], "alpha-id")
        self.assertEqual(get_event["metadata"]["active_versions"], {"alpha-id": 1})
        self.assertNotIn(self.secret, json.dumps(get_event, sort_keys=True))

    def test_scope_field_is_rejected_before_secret_read(self) -> None:
        code, stdout, stderr = self.invoke(
            ["--key", "alpha-key", "--scope", "all"],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )

        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(
            json.loads(stderr)["error"],
            "SCOPE_FIELD_FORBIDDEN",
        )
        self.assertEqual(self.store.reads, [])

    def test_default_reader_uses_database_service_and_active_version(self) -> None:
        class RecordingKeychain:
            def __init__(self) -> None:
                self.services: list[str] = []

            def get_password(self, service: str) -> str:
                self.services.append(service)
                return "fake-keychain-value"

        keychain = RecordingKeychain()
        store = MacOSKeychainSecretStore(keychain=keychain)  # type: ignore[arg-type]
        value = store.read(
            storage_service="io.keyrotator.key.alpha-id",
            active_version=7,
        )

        self.assertEqual(value, "fake-keychain-value")
        self.assertEqual(
            keychain.services,
            ["io.keyrotator.key.alpha-id.v7"],
        )


if __name__ == "__main__":
    unittest.main()
