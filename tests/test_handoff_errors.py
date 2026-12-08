from __future__ import annotations

import io
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from keyrotator.access.authorizer import Authorizer
from keyrotator.access.handoff import HandoffService
from keyrotator.auth.agents import AgentService
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV, SessionManager
from keyrotator.cli.commands.access import run_access_command
from keyrotator.errors import (
    HandoffCodeExpiredError,
    HandoffCodeInvalidError,
    HandoffCodeKeyUnavailableError,
    HandoffCodeKeyUnresolvedError,
    HandoffCodeRevokedError,
    HandoffManagementForbiddenError,
)
from keyrotator.state.agents import PolicyRule
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database


class MutableClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 8, 10, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class HandoffErrorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.clock = MutableClock()
        self.token = "handoff-errors-" + ("e" * 40)
        self.session_manager = SessionManager(
            self.database,
            clock=self.clock,
            token_factory=lambda: self.token,
        )
        self.session_manager.create()
        self.authorizer = Authorizer(
            self.database,
            session_manager=self.session_manager,
        )
        self.identity = self.authorizer.authenticate_human(self.token)
        self.agent_service = AgentService(
            self.database,
            clock=self.clock,
            agent_id_factory=lambda: "agent-handoff-errors-000001",
        )
        self.agent = self.agent_service.register("handoff-errors-agent")
        self.agent_identity = self.authorizer.authenticate_agent(
            self.agent.credential
        )
        self._insert_key()
        self.agent_service.set_policy(
            self.agent.agent.agent_id,
            (
                PolicyRule(
                    scope_type="personal",
                    scope_value="alpha-key",
                    allowed_actions=("handoff_issue",),
                ),
            ),
        )

    def _insert_key(self) -> None:
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES ('alpha-id', 'alpha-key', 'Example', 1, 'personal',
                        1, 'keychain-alpha', ?, NULL, NULL, 'manual',
                        ?)
                """,
                (
                    self.clock.current.isoformat(),
                    json.dumps({"label": "alpha-key"}),
                ),
            )
            connection.commit()

    def _service(self) -> HandoffService:
        return HandoffService(
            self.database,
            authorizer=self.authorizer,
            clock=self.clock,
        )

    def _issue(
        self,
        *,
        ttl_seconds: int = 3600,
        identity=None,
    ) -> tuple[str, str]:
        captured: list[str] = []
        record = self._service().issue(
            identity or self.identity,
            selector="alpha-key",
            ttl_seconds=ttl_seconds,
            code_sink=captured.append,
        )
        return record.code_id, captured[0]

    def assert_code_absent(self, code: str, value: object) -> None:
        text = (
            value.decode("utf-8", errors="ignore")
            if isinstance(value, bytes)
            else str(value)
        )
        if code in text:
            self.fail("handoff code appeared in protected output")

    def _audit_text(self) -> str:
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT actor_type, actor_id, action, result, reason_code,
                       key_id, code_id, request_id, metadata_json
                FROM audit_events
                """
            ).fetchall()
        return json.dumps([dict(row) for row in rows], sort_keys=True)

    def _invoke(
        self,
        argv: list[str],
        *,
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
                environ={HUMAN_SESSION_TOKEN_ENV: self.token},
                stdin=io.StringIO(),
                stdout=stdout,
                stderr=stderr,
            )
        payload = json.loads(stdout.getvalue()) if stdout.getvalue() else {}
        return code, payload, stdout.getvalue(), stderr.getvalue()

    def test_redemption_failures_have_independent_stable_codes(self) -> None:
        service = self._service()
        invalid_code = "krh1." + ("x" * 43)
        with self.assertRaises(HandoffCodeInvalidError) as invalid:
            service.redeem(invalid_code)
        self.assertEqual(invalid.exception.code, "ACCESS_CODE_INVALID")

        expired_id, expired_code = self._issue(ttl_seconds=1)
        self.clock.advance(2)
        with self.assertRaises(HandoffCodeExpiredError) as expired:
            service.redeem(expired_code)
        self.assertEqual(expired.exception.code, "ACCESS_CODE_EXPIRED")

        revoked_id, revoked_code = self._issue()
        service.revoke(self.identity, code_id=revoked_id)
        with self.assertRaises(HandoffCodeRevokedError) as revoked:
            service.redeem(revoked_code)
        self.assertEqual(revoked.exception.code, "ACCESS_CODE_REVOKED")

        _, unavailable_code = self._issue()
        _, unresolved_code = self._issue()
        with database_connection(self.database) as connection:
            connection.execute(
                "UPDATE keys SET enabled = 0 WHERE key_id = 'alpha-id'"
            )
            connection.commit()
        with self.assertRaises(
            HandoffCodeKeyUnavailableError
        ) as unavailable:
            service.redeem(unavailable_code)
        self.assertEqual(
            unavailable.exception.code,
            "ACCESS_CODE_KEY_UNAVAILABLE",
        )

        with database_connection(self.database) as connection:
            connection.execute("PRAGMA foreign_keys = OFF")
            connection.execute("DELETE FROM keys WHERE key_id = 'alpha-id'")
            connection.commit()
        with self.assertRaises(
            HandoffCodeKeyUnresolvedError
        ) as unresolved:
            service.redeem(unresolved_code)
        self.assertEqual(
            unresolved.exception.code,
            "ACCESS_CODE_KEY_UNRESOLVED",
        )

        records = (
            (invalid_code, invalid.exception),
            (expired_code, expired.exception),
            (revoked_code, revoked.exception),
            (unavailable_code, unavailable.exception),
            (unresolved_code, unresolved.exception),
        )
        for code, error in records:
            with self.subTest(error=error.code):
                self.assert_code_absent(code, str(error))
                self.assert_code_absent(code, repr(error))
                self.assert_code_absent(
                    code,
                    json.dumps(error.as_dict(), sort_keys=True),
                )
                self.assert_code_absent(code, self._audit_text())

    def test_human_revoke_is_audited_and_blocks_future_redemption(self) -> None:
        code_id, code = self._issue()
        code_result, payload, stdout, stderr = self._invoke(
            [
                "revoke",
                code_id,
                "--db",
                str(self.database),
                "--json",
            ]
        )
        self.assertEqual((code_result, stderr), (0, ""))
        self.assertEqual(
            payload["handoff_code"]["status"],
            "revoked",
        )
        self.assert_code_absent(code, stdout)
        with self.assertRaises(HandoffCodeRevokedError):
            self._service().redeem(code)

        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            event = connection.execute(
                """
                SELECT actor_type, actor_id, result, code_id, metadata_json
                FROM audit_events
                WHERE action = 'access.handoff.revoke'
                """
            ).fetchone()
        self.assertEqual(event["actor_type"], "human")
        self.assertEqual(event["actor_id"], "local-user")
        self.assertEqual(event["result"], "success")
        self.assertEqual(event["code_id"], code_id)
        self.assert_code_absent(code, event["metadata_json"])

    def test_agent_can_revoke_its_own_code_but_not_another_issuer(self) -> None:
        agent_code_id, agent_code = self._issue(
            identity=self.agent_identity
        )
        human_code_id, _human_code = self._issue()
        service = self._service()

        revoked = service.revoke(
            self.agent_identity,
            code_id=agent_code_id,
        )
        self.assertEqual(revoked.code_id, agent_code_id)
        self.assertIsNotNone(revoked.revoked_at)
        with self.assertRaises(HandoffCodeRevokedError):
            service.redeem(agent_code)

        with self.assertRaises(HandoffManagementForbiddenError):
            service.revoke(
                self.agent_identity,
                code_id=human_code_id,
            )

    def test_list_inspect_and_failure_outputs_never_contain_the_code(
        self,
    ) -> None:
        code_id, code = self._issue()
        service = self._service()

        list_code, _listed, list_stdout, list_stderr = self._invoke(
            ["list", "--db", str(self.database), "--json"],
            service=service,
        )
        inspect_code, _inspected, inspect_stdout, inspect_stderr = (
            self._invoke(
                [
                    "inspect",
                    code_id,
                    "--db",
                    str(self.database),
                    "--json",
                ],
                service=service,
            )
        )

        self.assertEqual((list_code, list_stderr), (0, ""))
        self.assertEqual((inspect_code, inspect_stderr), (0, ""))
        self.assert_code_absent(code, list_stdout)
        self.assert_code_absent(code, inspect_stdout)
        self.assert_code_absent(code, self._audit_text())
        self.assert_code_absent(code, self.database.read_bytes())


if __name__ == "__main__":
    unittest.main()
