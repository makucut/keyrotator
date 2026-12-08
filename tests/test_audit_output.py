from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from keyrotator.auth.credentials import AGENT_CREDENTIAL_ENV
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV, SessionManager
from keyrotator.cli.commands.audit import run_audit_command
from keyrotator.cli.main import main as keyrotator_main
from keyrotator.state.audit import AuditService
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database
from makucut_keys.cli import main as legacy_main
from makucut_keys.state import StateStore


class AuditOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "state" / "state.db"
        self.session_database = self.root / "session" / "state.db"
        initialize_database(self.database)
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        self.token = "audit-output-session-" + ("s" * 40)
        self.session = SessionManager(
            self.session_database,
            clock=lambda: self.now,
            token_factory=lambda: self.token,
        ).create()
        self.environment = {HUMAN_SESSION_TOKEN_ENV: self.session.token}
        self.service = AuditService(
            self.database,
            clock=lambda: self.now,
        )
        self.service.append(
            event_id="event-1",
            occurred_at="2026-12-08T12:01:00+00:00",
            actor_type="human",
            actor_id="local-user",
            action="access.get",
            result="success",
            metadata={"key_id": "example-key"},
        )
        self.service.append(
            event_id="event-2",
            occurred_at="2026-12-08T12:02:00+00:00",
            actor_type="agent",
            actor_id="agent-audit-output",
            action="access.exec",
            result="success",
            metadata={"key_id": "example-key", "exit_code": 0},
        )
        self.service.append(
            event_id="event-3",
            occurred_at="2026-12-08T12:03:00+00:00",
            actor_type="handoff_recipient",
            actor_id="code-example",
            action="access.get",
            result="success",
            key_id="example-key",
            code_id="code-example",
            metadata={"key_id": "example-key"},
        )

    def invoke(
        self,
        argv: list[str],
        *,
        environment: dict[str, str] | None = None,
        stdin_text: str = "",
    ) -> tuple[int, dict[str, object], str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_audit_command(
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

    def common_arguments(self) -> list[str]:
        return [
            "--db",
            str(self.database),
            "--session-db",
            str(self.session_database),
        ]

    def test_tail_json_is_stable_and_limit_is_effective(self) -> None:
        argv = [
            "tail",
            "--limit",
            "2",
            "--json",
            *self.common_arguments(),
        ]
        first_code, first, first_stdout, first_stderr = self.invoke(argv)
        second_code, _second, second_stdout, second_stderr = self.invoke(argv)

        self.assertEqual((first_code, second_code), (0, 0))
        self.assertEqual((first_stderr, second_stderr), ("", ""))
        self.assertEqual(first_stdout, second_stdout)
        self.assertEqual(
            first_stdout,
            json.dumps(
                first,
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
            )
            + "\n",
        )
        self.assertEqual(
            set(first),
            {"ok", "events", "count", "retention_days"},
        )
        self.assertTrue(first["ok"])
        self.assertEqual(first["count"], 2)
        self.assertEqual(first["retention_days"], 90)
        self.assertEqual(
            [event["event_id"] for event in first["events"]],
            ["event-3", "event-2"],
        )

    def test_tail_requires_human_session_even_with_agent_credential(self) -> None:
        code, payload, stdout, stderr = self.invoke(
            ["tail", "--json", *self.common_arguments()],
            environment={
                AGENT_CREDENTIAL_ENV: "not-a-real-agent-credential",
            },
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "HUMAN_SESSION_REQUIRED")
        self.assertNotIn("not-a-real-agent-credential", stdout)

    def test_keyrotator_main_routes_the_new_audit_contract(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, self.environment, clear=False),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = keyrotator_main(
                [
                    "audit",
                    "tail",
                    "--limit",
                    "1",
                    "--json",
                    *self.common_arguments(),
                ]
            )

        payload = json.loads(stdout.getvalue())
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["retention_days"], 90)
        self.assertEqual(payload["events"][0]["event_id"], "event-3")

    def test_tail_limit_errors_are_stable_and_query_avoids_keychain(self) -> None:
        with patch(
            "subprocess.run",
            side_effect=AssertionError("audit query invoked a subprocess"),
        ):
            code, payload, stdout, stderr = self.invoke(
                [
                    "tail",
                    "--limit",
                    "0",
                    "--json",
                    *self.common_arguments(),
                ]
            )
            healthy_code, healthy, healthy_stdout, healthy_stderr = (
                self.invoke(
                    [
                        "tail",
                        "--json",
                        *self.common_arguments(),
                    ]
                )
            )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "AUDIT_LIMIT_INVALID")
        self.assertNotIn(self.token, stdout)
        self.assertEqual((healthy_code, healthy_stderr), (0, ""))
        self.assertEqual(healthy["count"], 3)
        self.assertNotIn(self.token, healthy_stdout)

    def test_purge_requires_session_confirmation_and_safe_retention(self) -> None:
        arguments = [
            "purge",
            "--older-than-days",
            "90",
            "--yes",
            "--json",
            *self.common_arguments(),
        ]
        no_session_code, no_session, _stdout, no_session_stderr = self.invoke(
            arguments,
            environment={},
        )
        self.assertEqual((no_session_code, no_session_stderr), (1, ""))
        self.assertEqual(
            no_session["error"],
            "HUMAN_SESSION_REQUIRED",
        )

        no_yes_code, no_yes, _stdout, no_yes_stderr = self.invoke(
            [
                "purge",
                "--json",
                *self.common_arguments(),
            ]
        )
        self.assertEqual((no_yes_code, no_yes_stderr), (1, ""))
        self.assertEqual(
            no_yes["error"],
            "AUDIT_CONFIRMATION_REQUIRED",
        )

        short_code, short, _stdout, short_stderr = self.invoke(
            [
                "purge",
                "--older-than-days",
                "30",
                "--yes",
                "--json",
                *self.common_arguments(),
            ]
        )
        self.assertEqual((short_code, short_stderr), (1, ""))
        self.assertEqual(short["error"], "AUDIT_RETENTION_INVALID")

        self.service.append(
            event_id="event-old",
            occurred_at="2026-01-01T00:00:00+00:00",
            actor_type="human",
            actor_id="local-user",
            action="access.get",
            result="success",
            metadata={"key_id": "example-key"},
        )
        purge_code, purged, _stdout, purge_stderr = self.invoke(arguments)
        self.assertEqual((purge_code, purge_stderr), (0, ""))
        self.assertEqual(purged["deleted_count"], 1)
        self.assertEqual(purged["retention_days"], 90)

        tail_code, tailed, _stdout, tail_stderr = self.invoke(
            ["tail", "--json", *self.common_arguments()]
        )
        self.assertEqual((tail_code, tail_stderr), (0, ""))
        event_ids = {event["event_id"] for event in tailed["events"]}
        self.assertNotIn("event-old", event_ids)
        self.assertIn(purged["purge_event_id"], event_ids)

    def test_unsafe_stored_metadata_fails_closed_without_echo(self) -> None:
        unsafe_value = "sk-live-A1b2C3d4E5f6G7h8"
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO audit_events (
                    event_id, occurred_at, actor_type, actor_id, action,
                    key_id, code_id, result, reason_code, request_id,
                    metadata_json
                )
                VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, NULL, NULL, ?)
                """,
                (
                    "event-unsafe",
                    "2026-12-08T12:04:00+00:00",
                    "human",
                    "local-user",
                    "access.get",
                    "success",
                    json.dumps({"note": unsafe_value}),
                ),
            )
            connection.commit()

        code, payload, stdout, stderr = self.invoke(
            ["tail", "--json", *self.common_arguments()]
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "AUDIT_METADATA_UNSAFE")
        self.assertNotIn(unsafe_value, stdout)
        self.assertNotIn(self.token, stdout)

    def test_legacy_makucut_audit_tail_contract_remains_an_array(self) -> None:
        legacy_state = self.root / "legacy"
        with patch.dict(
            os.environ,
            {"KEYROTATOR_STATE_DIR": str(legacy_state)},
            clear=False,
        ):
            with StateStore() as store:
                store.record(
                    "secret-exec",
                    "success",
                    {
                        "provider": "example",
                        "profile": "local",
                        "key_id": "example-key",
                    },
                )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = legacy_main(
                    ["audit", "tail", "--all", "--json"],
                    prog="makucut-keys",
                )

        payload = json.loads(stdout.getvalue())
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertIsInstance(payload, list)
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["action"], "secret-exec")
        self.assertEqual(
            set(payload[0]),
            {
                "id",
                "action",
                "status",
                "started_at",
                "finished_at",
                "metadata",
            },
        )


if __name__ == "__main__":
    unittest.main()
