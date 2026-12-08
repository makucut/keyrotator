from __future__ import annotations

import io
import json
import sys
import unittest

from keyrotator.cli.commands.exec import run_exec_command
from keyrotator.state.db import database_connection

from access_test_support import AccessTestBase, InMemorySecretStore


class RecordingExecutor:
    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.environments: list[dict[str, str]] = []

    def run(
        self,
        command: tuple[str, ...],
        *,
        environment: dict[str, str],
        secrets: tuple[str, ...],
        stdin: int | None,
    ) -> int:
        self.commands.append(tuple(command))
        self.environments.append(dict(environment))
        return 0


class HandoffExecTests(AccessTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.insert_key(
            key_id="alpha-id",
            key_name="alpha-key",
            env_var="ALPHA_API_KEY",
            storage_service="io.keyrotator.key.alpha-id",
        )
        self.store = InMemorySecretStore(
            {"io.keyrotator.key.alpha-id": "handoff-secret"}
        )

    def test_code_only_exec_needs_no_agent_enrollment_or_selectors(self) -> None:
        _code_id, code, service = self.issue_code(selector="alpha-key")
        with database_connection(self.database) as connection:
            connection.execute("DELETE FROM agent_policy_rules")
            connection.execute("DELETE FROM agents")
            connection.commit()
        stdout = io.StringIO()
        stderr = io.StringIO()

        exit_code = run_exec_command(
            [
                "--code-stdin",
                "--",
                sys.executable,
                "-c",
                (
                    "import json,os;"
                    "print(json.dumps({"
                    "'alpha': os.environ.get('ALPHA_API_KEY') == "
                    "'handoff-secret',"
                    "'extra': sorted("
                    "set(os.environ) - {"
                    "'ALPHA_API_KEY','LC_CTYPE','__CF_USER_TEXT_ENCODING'"
                    "}"
                    ")"
                    "}))"
                ),
            ],
            prog="keyrotator",
            authorizer=self.authorizer,
            handoff_service=service,
            secret_store=self.store,
            environ={"PATH": "/usr/bin:/bin"},
            stdin=io.StringIO(code),
            stdout=stdout,
            stderr=stderr,
        )

        self.assertEqual((exit_code, stderr.getvalue()), (0, ""))
        values = json.loads(stdout.getvalue())
        self.assertTrue(values["alpha"])
        self.assertEqual(values["extra"], ["PATH"])
        self.assertNotIn(code, stdout.getvalue())
        self.assertNotIn(code, self.database.read_bytes().decode("utf-8", "ignore"))

    def test_code_is_never_placed_in_child_argv(self) -> None:
        _code_id, code, service = self.issue_code(selector="alpha-key")
        recorder = RecordingExecutor()

        exit_code = run_exec_command(
            ["--code-stdin", "--", "/bin/echo", "safe"],
            prog="keyrotator",
            authorizer=self.authorizer,
            handoff_service=service,
            secret_store=self.store,
            streaming_executor=recorder,
            environ={"PATH": "/usr/bin:/bin"},
            stdin=io.StringIO(code),
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )

        self.assertEqual(exit_code, 0)
        self.assertEqual(recorder.commands, [("/bin/echo", "safe")])
        self.assertNotIn(code, repr(recorder.commands))
        self.assertEqual(
            recorder.environments,
            [
                {
                    "PATH": "/usr/bin:/bin",
                    "ALPHA_API_KEY": "handoff-secret",
                }
            ],
        )

    def test_code_reads_the_current_active_version_and_redacts_audit(
        self,
    ) -> None:
        code_id, code, service = self.issue_code(selector="alpha-key")
        self.set_active_version("alpha-id", 2)
        self.store.values["io.keyrotator.key.alpha-id"] = "rotated-secret"
        stdout = io.StringIO()
        stderr = io.StringIO()

        exit_code = run_exec_command(
            [
                "--code-stdin",
                "--",
                sys.executable,
                "-c",
                (
                    "import json,os;"
                    "print(json.dumps({"
                    "'alpha': os.environ.get('ALPHA_API_KEY') == "
                    "'rotated-secret'"
                    "}))"
                ),
            ],
            prog="keyrotator",
            authorizer=self.authorizer,
            handoff_service=service,
            secret_store=self.store,
            environ={},
            stdin=io.StringIO(code),
            stdout=stdout,
            stderr=stderr,
        )

        self.assertEqual((exit_code, stderr.getvalue()), (0, ""))
        self.assertEqual(json.loads(stdout.getvalue()), {"alpha": True})
        self.assertEqual(
            self.store.reads,
            [("io.keyrotator.key.alpha-id", 2)],
        )
        audit_text = json.dumps(self.audit_rows(), sort_keys=True)
        self.assertNotIn(code, audit_text)
        self.assertNotIn("rotated-secret", audit_text)
        self.assertTrue(
            any(
                row["action"] == "access.exec"
                and row["code_id"] == code_id
                and row["metadata"]["capability"]
                == "single-key-handoff"
                for row in self.audit_rows()
            )
        )


if __name__ == "__main__":
    unittest.main()
