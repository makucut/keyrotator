from __future__ import annotations

import io
import json
import sys
import unittest
from unittest.mock import patch

from keyrotator.auth.credentials import AGENT_CREDENTIAL_ENV
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV
from keyrotator.cli.commands.exec import run_exec_command
from keyrotator.cli.main import main as target_main

from access_test_support import AccessTestBase, InMemorySecretStore


class DirectExecTests(AccessTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.insert_key(
            key_id="alpha-id",
            key_name="alpha-key",
            env_var="ALPHA_API_KEY",
            storage_service="io.keyrotator.key.alpha-id",
        )
        self.insert_key(
            key_id="beta-id",
            key_name="beta-key",
            env_var="BETA_API_KEY",
            storage_service="io.keyrotator.key.beta-id",
        )
        self.store = InMemorySecretStore(
            {
                "io.keyrotator.key.alpha-id": "alpha-secret",
                "io.keyrotator.key.beta-id": "beta-secret",
            }
        )

    def invoke(
        self,
        argv: list[str],
        *,
        environment: dict[str, str],
    ) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_exec_command(
            argv,
            prog="keyrotator",
            authorizer=self.authorizer,
            secret_store=self.store,
            environ=environment,
            stdin=io.StringIO(),
            stdout=stdout,
            stderr=stderr,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_agent_credential_policy_multiple_keys_and_minimal_environment(
        self,
    ) -> None:
        environment = {
            AGENT_CREDENTIAL_ENV: self.issued.credential,
            "PATH": "/usr/bin:/bin",
            "UNRELATED_SECRET": "must-not-cross",
        }
        code, stdout, stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--key",
                "beta-key",
                "--",
                sys.executable,
                "-c",
                (
                    "import json,os;"
                    "print(json.dumps({"
                    "'alpha': os.environ.get('ALPHA_API_KEY') == "
                    "'alpha-secret',"
                    "'beta': os.environ.get('BETA_API_KEY') == "
                    "'beta-secret',"
                    "'unrelated': 'UNRELATED_SECRET' in os.environ,"
                    "'credential': 'KEYROTATOR_AGENT_CREDENTIAL' "
                    "in os.environ"
                    "}))"
                ),
            ],
            environment=environment,
        )

        self.assertEqual((code, stderr), (0, ""))
        values = json.loads(stdout)
        self.assertTrue(values["alpha"])
        self.assertTrue(values["beta"])
        self.assertFalse(values["unrelated"])
        self.assertFalse(values["credential"])
        self.assertEqual(
            self.store.reads,
            [
                ("io.keyrotator.key.alpha-id", 1),
                ("io.keyrotator.key.beta-id", 1),
            ],
        )

    def test_policy_and_human_session_are_enforced(self) -> None:
        self.set_policy(("get",))
        code, stdout, stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )
        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(json.loads(stderr)["error"], "KEY_NOT_AVAILABLE")
        self.assertEqual(self.store.reads, [])

        self.set_policy(("exec",))
        code, stdout, stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--",
                sys.executable,
                "-c",
                "print('human-ok')",
            ],
            environment={HUMAN_SESSION_TOKEN_ENV: self.human_token},
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(stdout, "human-ok\n")

    def test_conflicting_environment_bindings_fail_before_secret_read(
        self,
    ) -> None:
        from keyrotator.state.db import database_connection

        with database_connection(self.database) as connection:
            connection.execute(
                "UPDATE key_bindings SET env_var = 'ALPHA_API_KEY' "
                "WHERE key_id = 'beta-id'"
            )
            connection.commit()

        code, stdout, stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--key",
                "beta-key",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )

        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(
            json.loads(stderr)["error"],
            "KEY_ENV_BINDING_INVALID",
        )
        self.assertEqual(self.store.reads, [])

    def test_child_exit_code_is_preserved_and_missing_auth_is_stable(
        self,
    ) -> None:
        environment = {AGENT_CREDENTIAL_ENV: self.issued.credential}
        child_code, _stdout, child_stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--",
                sys.executable,
                "-c",
                "raise SystemExit(37)",
            ],
            environment=environment,
        )
        self.assertEqual((child_code, child_stderr), (37, ""))

        auth_code, stdout, stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            environment={},
        )
        self.assertEqual((auth_code, stdout), (1, ""))
        self.assertEqual(json.loads(stderr)["error"], "AUTH_REQUIRED")
        self.assertNotIn("Traceback", stderr)

    def test_genuine_child_126_is_not_audited_as_output_suppression(
        self,
    ) -> None:
        code, stdout, stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--",
                sys.executable,
                "-c",
                "raise SystemExit(126)",
            ],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )

        self.assertEqual((code, stdout, stderr), (126, "", ""))
        event = next(
            row
            for row in reversed(self.audit_rows())
            if row["action"] == "access.exec"
        )
        self.assertEqual(event["metadata"]["exit_code"], 126)
        self.assertFalse(event["metadata"]["output_suppressed"])
        self.assertEqual(event["reason_code"], "CHILD_EXIT_NONZERO")

    def test_detected_leak_is_audited_as_output_suppression(self) -> None:
        code, stdout, stderr = self.invoke(
            [
                "--key",
                "alpha-key",
                "--",
                sys.executable,
                "-c",
                "import os; print(os.environ['ALPHA_API_KEY'])",
            ],
            environment={AGENT_CREDENTIAL_ENV: self.issued.credential},
        )

        self.assertEqual(code, 126)
        self.assertNotIn("alpha-secret", stdout)
        self.assertIn("output suppressed", stderr)
        event = next(
            row
            for row in reversed(self.audit_rows())
            if row["action"] == "access.exec"
        )
        self.assertTrue(event["metadata"]["output_suppressed"])
        self.assertEqual(event["reason_code"], "OUTPUT_SUPPRESSED")
        self.assertEqual(
            event["metadata"]["suppressed_streams"],
            ["stdout", "stderr"],
        )

    def test_mixed_and_partial_percent_encoding_is_suppressed_and_audited(
        self,
    ) -> None:
        full_mixed = "".join(
            f"%{byte:02X}" if index % 2 else f"%{byte:02x}"
            for index, byte in enumerate(b"Synthetic-secret")
        )
        cases = (
            ("Synthetic-secret", full_mixed),
            ("sk-API-value", "sk-%41PI-value"),
        )
        for secret, encoded in cases:
            with self.subTest(secret=secret):
                self.store.values[
                    "io.keyrotator.key.alpha-id"
                ] = secret
                split = max(1, len(encoded) // 2)
                child = (
                    "import sys,time;"
                    f"sys.stdout.write({encoded[:split]!r});"
                    "sys.stdout.flush();"
                    "time.sleep(0.02);"
                    f"sys.stdout.write({encoded[split:] + chr(10)!r});"
                    "sys.stdout.flush()"
                )
                code, stdout, stderr = self.invoke(
                    [
                        "--key",
                        "alpha-key",
                        "--",
                        sys.executable,
                        "-c",
                        child,
                    ],
                    environment={
                        AGENT_CREDENTIAL_ENV: self.issued.credential
                    },
                )

                self.assertEqual(code, 126)
                self.assertNotIn(secret, stdout)
                self.assertNotIn(encoded, stdout)
                self.assertIn("output suppressed", stderr)
                event = next(
                    row
                    for row in reversed(self.audit_rows())
                    if row["action"] == "access.exec"
                )
                self.assertTrue(event["metadata"]["output_suppressed"])
                self.assertEqual(
                    event["reason_code"],
                    "OUTPUT_SUPPRESSED",
                )

    def test_cross_stream_secret_order_is_suppressed_in_both_directions(
        self,
    ) -> None:
        secret = "service-cross-stream-secret"
        raw = secret.encode("utf-8")
        mixed_percent = "".join(
            f"%{byte:02X}" if index % 2 else f"%{byte:02x}"
            for index, byte in enumerate(raw)
        ).encode("ascii")
        cases = (
            ("stdout", "stderr", raw),
            ("stderr", "stdout", mixed_percent),
        )
        for first_stream, second_stream, pattern in cases:
            with self.subTest(
                first_stream=first_stream,
                second_stream=second_stream,
            ):
                self.store.values[
                    "io.keyrotator.key.alpha-id"
                ] = secret
                midpoint = len(pattern) // 2
                trailing = b"\nTAIL"
                child = (
                    "import sys,time;"
                    f"sys.{first_stream}.buffer.write("
                    f"{pattern[:midpoint]!r});"
                    f"sys.{first_stream}.buffer.flush();"
                    "time.sleep(0.02);"
                    f"sys.{second_stream}.buffer.write("
                    f"{pattern[midpoint:] + trailing!r});"
                    f"sys.{second_stream}.buffer.flush()"
                )
                code, stdout, stderr = self.invoke(
                    [
                        "--key",
                        "alpha-key",
                        "--",
                        sys.executable,
                        "-c",
                        child,
                    ],
                    environment={
                        AGENT_CREDENTIAL_ENV: self.issued.credential
                    },
                )

                output = stdout + stderr
                self.assertEqual(code, 126)
                self.assertNotIn(secret, output)
                self.assertNotIn(
                    pattern[:midpoint].decode("utf-8", "ignore"),
                    output,
                )
                self.assertNotIn(
                    pattern[midpoint:].decode("utf-8", "ignore"),
                    output,
                )
                self.assertIn("output suppressed", stderr)
                event = next(
                    row
                    for row in reversed(self.audit_rows())
                    if row["action"] == "access.exec"
                )
                self.assertTrue(event["metadata"]["output_suppressed"])
                self.assertEqual(
                    event["reason_code"],
                    "OUTPUT_SUPPRESSED",
                )

    def test_legacy_grant_exec_forms_still_route_to_compatibility_path(
        self,
    ) -> None:
        legacy_cases = (
            [
                "exec",
                "--grant-id=grant-old",
                "--profile=intl",
                "--provider=openrouter",
                "--",
                "/bin/true",
            ],
            [
                "exec",
                "--gra",
                "grant-old",
                "--prof",
                "intl",
                "--prov",
                "openrouter",
                "--",
                "/bin/true",
            ],
        )
        for legacy_arguments in legacy_cases:
            with self.subTest(arguments=legacy_arguments):
                with patch(
                    "makucut_keys.cli.main",
                    return_value=0,
                ) as legacy_main:
                    exit_code = target_main(legacy_arguments)
                self.assertEqual(exit_code, 0)
                legacy_main.assert_called_once()
                self.assertEqual(
                    legacy_main.call_args.args[0],
                    legacy_arguments,
                )

        with patch(
            "keyrotator.cli.commands.exec.run_exec_command",
            return_value=0,
        ) as new_exec:
            exit_code = target_main(
                [
                    "exec",
                    "--key",
                    "alpha-key",
                    "/bin/echo",
                    "--prof",
                    "--prov",
                    "--gra",
                ]
            )
        self.assertEqual(exit_code, 0)
        new_exec.assert_called_once()


if __name__ == "__main__":
    unittest.main()
