from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from keyrotator.auth.agents import AgentService
from keyrotator.auth.credentials import AgentCredentialInvalidError
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV, SessionManager
from keyrotator.cli.commands.agents import run_agents_command
from keyrotator.state.db import database_connection


class AgentCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        self.token = "agent-cli-session-token-" + ("x" * 40)
        self.session = SessionManager(
            self.database,
            token_factory=lambda: self.token,
        ).create()
        self.environment = {HUMAN_SESSION_TOKEN_ENV: self.session.token}

    def invoke(
        self,
        argv: list[str],
        *,
        environment: dict[str, str] | None = None,
        stdin_text: str = "",
    ) -> tuple[int, dict[str, object], str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_agents_command(
            argv,
            prog="keyrotator",
            environ=(
                self.environment
                if environment is None
                else environment
            ),
            stdin=io.StringIO(stdin_text),
            stdout=stdout,
            stderr=stderr,
        )
        payload = json.loads(stdout.getvalue()) if stdout.getvalue() else {}
        return code, payload, stdout.getvalue(), stderr.getvalue()

    def register_with_fd(
        self,
        name: str = "cli-agent",
    ) -> tuple[dict[str, object], str, int, str]:
        read_fd, write_fd = os.pipe()
        try:
            code, payload, stdout, stderr = self.invoke(
                [
                    "register",
                    name,
                    "--credential-fd",
                    str(write_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ]
            )
        finally:
            os.close(write_fd)
        try:
            credential = os.read(read_fd, 4096).decode("ascii").strip()
        finally:
            os.close(read_fd)
        self.assertEqual((code, stderr), (0, ""))
        self.assertNotIn(credential, stdout)
        return payload, credential, code, stdout

    def test_register_uses_secure_fd_and_keeps_credential_out_of_output(self) -> None:
        payload, credential, _code, stdout = self.register_with_fd()

        self.assertTrue(payload["ok"])
        agent = payload["agent"]
        self.assertEqual(agent["name"], "cli-agent")
        self.assertEqual(
            payload["credential_delivery"]["channel"],
            "secure-fd",
        )
        self.assertFalse(
            payload["credential_delivery"]["credential_included"]
        )
        self.assertNotIn(credential, stdout)
        self.assertNotIn(credential.encode("ascii"), self.database.read_bytes())
        self.assertEqual(
            AgentService(self.database).authenticate(credential).agent_id,
            agent["agent_id"],
        )

    def test_register_requires_a_dedicated_credential_fd(self) -> None:
        code, payload, stdout, stderr = self.invoke(
            [
                "register",
                "missing-fd",
                "--db",
                str(self.database),
                "--json",
            ]
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "CREDENTIAL_SINK_REQUIRED")
        self.assertNotIn("kra1.", stdout)
        with database_connection(self.database, read_only=True) as connection:
            failure = connection.execute(
                """
                SELECT action, result, reason_code, metadata_json
                FROM audit_events
                WHERE action = 'agents.register'
                  AND result = 'failure'
                ORDER BY rowid DESC
                LIMIT 1
                """
            ).fetchone()
        self.assertEqual(
            (failure["action"], failure["reason_code"]),
            ("agents.register", "CREDENTIAL_SINK_REQUIRED"),
        )
        self.assertNotIn("kra1.", failure["metadata_json"])

    def test_mutating_agent_commands_require_human_session(self) -> None:
        code, payload, stdout, stderr = self.invoke(
            [
                "register",
                "unauthenticated",
                "--db",
                str(self.database),
                "--json",
            ],
            environment={},
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "HUMAN_SESSION_REQUIRED")
        self.assertNotIn("kra1.", stdout)
        with database_connection(self.database, read_only=True) as connection:
            failure = connection.execute(
                """
                SELECT action, result, reason_code
                FROM audit_events
                WHERE action = 'agents.register'
                ORDER BY rowid DESC
                LIMIT 1
                """
            ).fetchone()
        self.assertEqual(
            (failure["result"], failure["reason_code"]),
            ("failure", "HUMAN_SESSION_REQUIRED"),
        )

    def test_list_show_and_policy_json_are_stable_and_metadata_only(self) -> None:
        registered, credential, _code, _stdout = self.register_with_fd()
        agent_id = str(registered["agent"]["agent_id"])

        first_code, first_list, first_stdout, first_stderr = self.invoke(
            ["list", "--db", str(self.database), "--json"]
        )
        second_code, _second_list, second_stdout, second_stderr = self.invoke(
            ["list", "--db", str(self.database), "--json"]
        )
        self.assertEqual((first_code, second_code), (0, 0))
        self.assertEqual((first_stderr, second_stderr), ("", ""))
        self.assertEqual(first_stdout, second_stdout)
        self.assertEqual(len(first_list["agents"]), 1)
        self.assertEqual(
            first_stdout,
            json.dumps(
                first_list,
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
            )
            + "\n",
        )

        show_code, shown, show_stdout, show_stderr = self.invoke(
            [
                "show",
                agent_id,
                "--db",
                str(self.database),
                "--json",
            ]
        )
        self.assertEqual((show_code, show_stderr), (0, ""))
        self.assertEqual(shown["agent"]["agent_id"], agent_id)

        set_code, policy, _set_stdout, set_stderr = self.invoke(
            [
                "policy",
                "set",
                agent_id,
                "--scope-type",
                "provider",
                "--scope-value",
                "dashscope",
                "--allowed-actions",
                "inventory,get",
                "--db",
                str(self.database),
                "--json",
            ]
        )
        self.assertEqual((set_code, set_stderr), (0, ""))
        self.assertEqual(
            policy["rules"][0]["allowed_actions"],
            ["inventory", "get"],
        )

        show_policy_code, shown_policy, policy_stdout, policy_stderr = (
            self.invoke(
                [
                    "policy",
                    "show",
                    agent_id,
                    "--db",
                    str(self.database),
                    "--json",
                ]
            )
        )
        self.assertEqual((show_policy_code, policy_stderr), (0, ""))
        self.assertEqual(shown_policy["rules"], policy["rules"])
        combined = (
            first_stdout
            + show_stdout
            + policy_stdout
            + _set_stdout
        )
        self.assertNotIn(credential, combined)
        self.assertNotIn("credential_hash", combined)
        self.assertNotIn("credential_salt", combined)

    def test_rotate_writes_only_to_fd_and_revokes_previous_credential(self) -> None:
        registered, first_credential, _code, _stdout = self.register_with_fd(
            "rotate-cli"
        )
        agent_id = str(registered["agent"]["agent_id"])
        read_fd, write_fd = os.pipe()
        try:
            code, payload, stdout, stderr = self.invoke(
                [
                    "rotate",
                    agent_id,
                    "--credential-fd",
                    str(write_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ]
            )
        finally:
            os.close(write_fd)
        try:
            second_credential = (
                os.read(read_fd, 4096).decode("ascii").strip()
            )
        finally:
            os.close(read_fd)

        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(payload["ok"])
        self.assertNotIn(second_credential, stdout)
        service = AgentService(self.database)
        with self.assertRaises(AgentCredentialInvalidError):
            service.authenticate(first_credential)
        self.assertEqual(
            service.authenticate(second_credential).agent_id,
            agent_id,
        )

    def test_broken_credential_sink_rolls_back_register_and_rotate(self) -> None:
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            code, payload, _stdout, stderr = self.invoke(
                [
                    "register",
                    "broken-register",
                    "--credential-fd",
                    str(write_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ]
            )
        finally:
            os.close(write_fd)
        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "CREDENTIAL_SINK_INVALID")
        with database_connection(self.database, read_only=True) as connection:
            agent_count = connection.execute(
                "SELECT COUNT(*) FROM agents"
            ).fetchone()[0]
        self.assertEqual(agent_count, 0)

        registered, active_credential, _code, _stdout = self.register_with_fd(
            "preserve-on-rotate"
        )
        agent_id = str(registered["agent"]["agent_id"])
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            code, payload, _stdout, stderr = self.invoke(
                [
                    "rotate",
                    agent_id,
                    "--credential-fd",
                    str(write_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ]
            )
        finally:
            os.close(write_fd)
        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "CREDENTIAL_SINK_INVALID")
        authenticated = AgentService(self.database).authenticate(
            active_credential
        )
        self.assertEqual(authenticated.agent_id, agent_id)

    def test_read_commands_require_human_session(self) -> None:
        for argv in (
            ["list", "--db", str(self.database), "--json"],
            ["show", "missing", "--db", str(self.database), "--json"],
            [
                "policy",
                "show",
                "missing",
                "--db",
                str(self.database),
                "--json",
            ],
        ):
            with self.subTest(argv=argv[:2]):
                code, payload, _stdout, stderr = self.invoke(
                    argv,
                    environment={},
                )
                self.assertEqual((code, stderr), (1, ""))
                self.assertEqual(
                    payload["error"],
                    "HUMAN_SESSION_REQUIRED",
                )

    def test_agents_and_subcommand_help_are_executable(self) -> None:
        commands = (
            ["--help"],
            ["register", "--help"],
            ["list", "--help"],
            ["show", "--help"],
            ["rotate", "--help"],
            ["revoke", "--help"],
            ["policy", "--help"],
            ["policy", "show", "--help"],
            ["policy", "set", "--help"],
            ["redeem", "--help"],
        )
        for argv in commands:
            with self.subTest(argv=argv):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as exited:
                        run_agents_command(
                            argv,
                            prog="keyrotator",
                        )
                self.assertEqual(exited.exception.code, 0)
                self.assertIn("usage: keyrotator agents", stdout.getvalue())
                self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
