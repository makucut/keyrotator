from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from keyrotator.access.authorizer import Authorizer
from keyrotator.access.handoff import (
    DEFAULT_HANDOFF_TTL_SECONDS,
    HandoffService,
    handoff_code_hash,
    validate_handoff_code_output_fd,
)
from keyrotator.auth.agents import AgentService
from keyrotator.auth.credentials import AGENT_CREDENTIAL_ENV
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV, SessionManager
from keyrotator.cli.commands.access import run_access_command
from keyrotator.errors import (
    HandoffCodeSinkInvalidError,
    HandoffManagementForbiddenError,
    KeyNotAvailableError,
)
from keyrotator.state.agents import PolicyRule
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database


class MutableClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 8, 8, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class HandoffIssueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.clock = MutableClock()
        self.human_token = "handoff-human-" + ("h" * 40)
        self.session_manager = SessionManager(
            self.database,
            clock=self.clock,
            token_factory=lambda: self.human_token,
        )
        self.session_manager.create()
        self.agent_service = AgentService(
            self.database,
            agent_id_factory=lambda: "agent-handoff00000000000001",
            clock=self.clock,
        )
        self.agent = self.agent_service.register("handoff-agent")
        self.authorizer = Authorizer(
            self.database,
            session_manager=self.session_manager,
        )
        self.human_identity = self.authorizer.authenticate_human(
            self.human_token
        )
        self.agent_identity = self.authorizer.authenticate_agent(
            self.agent.credential
        )
        self._insert_key(
            key_id="alpha-id",
            key_name="alpha-key",
            lifecycle_state="personal",
        )
        self._insert_key(
            key_id="beta-id",
            key_name="beta-key",
            lifecycle_state="personal",
        )

    def _insert_key(
        self,
        *,
        key_id: str,
        key_name: str,
        lifecycle_state: str,
    ) -> None:
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, 'Example', 1, ?, 1, ?, ?, NULL, NULL,
                        'manual', ?)
                """,
                (
                    key_id,
                    key_name,
                    lifecycle_state,
                    f"keychain-{key_id}",
                    self.clock.current.isoformat(),
                    json.dumps({"label": key_name, "aliases": []}),
                ),
            )
            connection.commit()

    def _set_agent_policy(
        self,
        scope_type: str,
        scope_value: str,
        actions: tuple[str, ...],
    ) -> None:
        self.agent_service.set_policy(
            self.agent.agent.agent_id,
            (
                PolicyRule(
                    scope_type=scope_type,
                    scope_value=scope_value,
                    allowed_actions=actions,
                ),
            ),
        )

    def _service(
        self,
        *,
        reference_factory=None,
    ) -> HandoffService:
        return HandoffService(
            self.database,
            authorizer=self.authorizer,
            clock=self.clock,
            secret_reference_factory=reference_factory,
        )

    def _invoke(
        self,
        argv: list[str],
        *,
        environment: dict[str, str],
        service: HandoffService | None = None,
    ) -> tuple[int, dict[str, object], str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch(
            "keyrotator.cli.commands.authz.Authorizer",
            return_value=self.authorizer,
        ):
            code = run_access_command(
                argv,
                prog="keyrotator",
                service=service,
                environ=environment,
                stdin=io.StringIO(),
                stdout=stdout,
                stderr=stderr,
            )
        payload = json.loads(stdout.getvalue()) if stdout.getvalue() else {}
        return code, payload, stdout.getvalue(), stderr.getvalue()

    def assert_code_absent(self, code: str, value: object) -> None:
        text = (
            value.decode("utf-8", errors="ignore")
            if isinstance(value, bytes)
            else str(value)
        )
        if code in text:
            self.fail("handoff code appeared in protected output")

    def test_human_and_authorized_agent_can_issue_for_exact_key(self) -> None:
        human_codes: list[str] = []
        human_record = self._service().issue(
            self.human_identity,
            selector="alpha-key",
            code_sink=human_codes.append,
        )
        self.assertEqual(human_record.key_id, "alpha-id")
        self.assertEqual(human_record.issuer_type, "human")
        self.assertEqual(human_record.issuer_id, "local-user")
        self.assertEqual(len(human_codes), 1)
        self.assertEqual(
            datetime.fromisoformat(human_record.expires_at)
            - datetime.fromisoformat(human_record.created_at),
            timedelta(seconds=DEFAULT_HANDOFF_TTL_SECONDS),
        )

        self._set_agent_policy(
            "personal",
            "alpha-key",
            ("handoff_issue",),
        )
        agent_codes: list[str] = []
        agent_record = self._service().issue(
            self.agent_identity,
            selector="alpha-key",
            code_sink=agent_codes.append,
        )
        self.assertEqual(agent_record.key_id, "alpha-id")
        self.assertEqual(agent_record.issuer_type, "agent")
        self.assertEqual(
            agent_record.issuer_id,
            self.agent.agent.agent_id,
        )
        self.assertEqual(len(agent_codes), 1)

    def test_agent_requires_handoff_issue_permission_for_the_resolved_key(
        self,
    ) -> None:
        self._set_agent_policy(
            "personal",
            "alpha-key",
            ("inventory",),
        )
        delivered: list[str] = []

        with self.assertRaises(KeyNotAvailableError):
            self._service().issue(
                self.agent_identity,
                selector="alpha-key",
                code_sink=delivered.append,
            )
        with self.assertRaises(KeyNotAvailableError):
            self._service().issue(
                self.agent_identity,
                selector="beta-key",
                code_sink=delivered.append,
            )
        self.assertEqual(delivered, [])

    def test_agent_management_is_limited_to_keys_it_can_handoff(self) -> None:
        self._set_agent_policy(
            "personal",
            "alpha-key",
            ("handoff_issue",),
        )
        alpha_codes: list[str] = []
        alpha = self._service().issue(
            self.agent_identity,
            selector="alpha-key",
            code_sink=alpha_codes.append,
        )
        beta_codes: list[str] = []
        beta = self._service().issue(
            self.human_identity,
            selector="beta-key",
            code_sink=beta_codes.append,
        )

        service = self._service()
        self.assertEqual(
            [record.code_id for record in service.list_codes(
                self.agent_identity
            )],
            [alpha.code_id],
        )
        self.assertEqual(
            service.inspect(
                self.agent_identity,
                code_id=alpha.code_id,
            ).code_id,
            alpha.code_id,
        )
        with self.assertRaises(HandoffManagementForbiddenError):
            service.inspect(
                self.agent_identity,
                code_id=beta.code_id,
            )

    def test_cli_issue_uses_a_dedicated_fd_and_stores_hash_only(self) -> None:
        read_fd, write_fd = os.pipe()
        try:
            code, payload, stdout, stderr = self._invoke(
                [
                    "issue",
                    "--key",
                    "alpha-key",
                    "--code-fd",
                    str(write_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ],
                environment={HUMAN_SESSION_TOKEN_ENV: self.human_token},
            )
        finally:
            os.close(write_fd)
        try:
            issued_code = os.read(read_fd, 4096).decode("ascii").strip()
        finally:
            os.close(read_fd)

        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(issued_code.startswith("krh1."))
        self.assert_code_absent(issued_code, stdout)
        self.assertFalse(payload["code_delivery"]["code_included"])
        self.assertNotIn("code", payload["handoff_code"])
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT code_id, code_hash, key_id, issuer_type, issuer_id,
                       created_at, expires_at, revoked_at, last_used_at
                FROM handoff_codes
                """
            ).fetchone()
            audit_rows = connection.execute(
                "SELECT metadata_json FROM audit_events"
            ).fetchall()
            index_rows = connection.execute(
                "PRAGMA index_list(handoff_codes)"
            ).fetchall()
            unique_index_columns = []
            for index in index_rows:
                if not index["unique"]:
                    continue
                columns = connection.execute(
                    f"PRAGMA index_info({index['name']})"
                ).fetchall()
                unique_index_columns.append(
                    tuple(str(column["name"]) for column in columns)
                )
        self.assertEqual(row["code_hash"], handoff_code_hash(issued_code))
        self.assertEqual(
            row["code_hash"],
            hashlib.sha256(issued_code.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(row["key_id"], "alpha-id")
        self.assertIsNone(row["revoked_at"])
        self.assertIsNone(row["last_used_at"])
        self.assertIn(("code_hash",), unique_index_columns)
        self.assert_code_absent(
            issued_code,
            self.database.read_bytes(),
        )
        self.assert_code_absent(
            issued_code,
            " ".join(str(item["metadata_json"]) for item in audit_rows),
        )

    def test_cli_and_fd_validation_reject_primary_and_terminal_outputs(
        self,
    ) -> None:
        code, payload, stdout, stderr = self._invoke(
            [
                "issue",
                "--key",
                "alpha-key",
                "--code-fd",
                "1",
                "--db",
                str(self.database),
                "--json",
            ],
            environment={HUMAN_SESSION_TOKEN_ENV: self.human_token},
        )
        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(
            payload["error"],
            "HANDOFF_CODE_SINK_INVALID",
        )
        self.assert_code_absent("krh1.", stdout)

        tty_mode = os.stat_result(
            (stat.S_IFCHR | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        )
        with (
            patch(
                "keyrotator.access.handoff.os.fstat",
                return_value=tty_mode,
            ),
            patch(
                "keyrotator.access.handoff.os.isatty",
                return_value=True,
            ),
        ):
            with self.assertRaises(HandoffCodeSinkInvalidError):
                validate_handoff_code_output_fd(3)

    def test_cli_requires_a_sink_and_failed_delivery_rolls_back(self) -> None:
        code, payload, stdout, stderr = self._invoke(
            [
                "issue",
                "--key",
                "alpha-key",
                "--db",
                str(self.database),
                "--json",
            ],
            environment={HUMAN_SESSION_TOKEN_ENV: self.human_token},
        )
        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(
            payload["error"],
            "HANDOFF_CODE_SINK_REQUIRED",
        )
        self.assert_code_absent("krh1.", stdout)

        def reject_delivery(_code: str) -> None:
            raise HandoffCodeSinkInvalidError(
                "the handoff code output descriptor rejected data"
            )

        with self.assertRaises(HandoffCodeSinkInvalidError):
            self._service().issue(
                self.human_identity,
                selector="alpha-key",
                code_sink=reject_delivery,
            )
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM handoff_codes"
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_ttl_is_configurable_and_list_inspect_return_metadata_only(
        self,
    ) -> None:
        captured: list[str] = []
        service = self._service()
        record = service.issue(
            self.human_identity,
            selector="alpha-key",
            ttl_seconds=90,
            code_sink=captured.append,
        )
        self.assertEqual(
            datetime.fromisoformat(record.expires_at)
            - datetime.fromisoformat(record.created_at),
            timedelta(seconds=90),
        )

        code, listed, stdout, stderr = self._invoke(
            [
                "list",
                "--db",
                str(self.database),
                "--json",
            ],
            environment={HUMAN_SESSION_TOKEN_ENV: self.human_token},
            service=service,
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(listed["handoff_codes"][0]["code_id"], record.code_id)
        self.assert_code_absent(captured[0], stdout)

        code, inspected, stdout, stderr = self._invoke(
            [
                "inspect",
                record.code_id,
                "--db",
                str(self.database),
                "--json",
            ],
            environment={HUMAN_SESSION_TOKEN_ENV: self.human_token},
            service=service,
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(
            inspected["handoff_code"]["bound_key"]["key_id"],
            "alpha-id",
        )
        self.assert_code_absent(captured[0], stdout)


if __name__ == "__main__":
    unittest.main()
