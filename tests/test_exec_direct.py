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

    def test_legacy_grant_exec_forms_still_route_to_compatibility_path(
        self,
    ) -> None:
        with patch("makucut_keys.cli.main", return_value=0) as legacy_main:
            exit_code = target_main(
                [
                    "exec",
                    "--grant-id=grant-old",
                    "--profile=intl",
                    "--provider=openrouter",
                    "--",
                    "/bin/true",
                ]
            )

        self.assertEqual(exit_code, 0)
        legacy_main.assert_called_once()
        self.assertEqual(
            legacy_main.call_args.args[0],
            [
                "exec",
                "--grant-id=grant-old",
                "--profile=intl",
                "--provider=openrouter",
                "--",
                "/bin/true",
            ],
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
                    "--",
                    "/bin/echo",
                    "--grant-id",
                ]
            )
        self.assertEqual(exit_code, 0)
        new_exec.assert_called_once()


if __name__ == "__main__":
    unittest.main()
