from __future__ import annotations

import hmac
import io
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from keyrotator.auth.agents import AgentService
from keyrotator.auth.credentials import (
    AGENT_CREDENTIAL_ENV,
    AgentCredentialInvalidError,
    AgentCredentialRevokedError,
    read_agent_credential,
    verify_agent_credential,
)
from keyrotator.state.db import database_connection


class FixedClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        from datetime import timedelta

        self.current += timedelta(seconds=seconds)


class AgentCredentialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        self.clock = FixedClock()
        self.service = AgentService(
            self.database,
            clock=self.clock,
            agent_id_factory=lambda: "agent-test000000000000000001",
        )

    def test_register_stores_only_random_salt_and_scrypt_hash(self) -> None:
        issued = self.service.register("codex-test")

        self.assertRegex(
            issued.credential,
            r"^kra1\.agent-test000000000000000001\.[A-Za-z0-9_-]{32,}$",
        )
        self.assertNotIn(issued.credential, repr(issued))
        with database_connection(self.database, read_only=True) as connection:
            row = connection.execute(
                """
                SELECT agent_id, name, credential_salt, credential_hash, status
                FROM agents
                """
            ).fetchone()
            audit = connection.execute(
                """
                SELECT action, result, metadata_json
                FROM audit_events
                WHERE action = 'agents.register'
                """
            ).fetchone()

        self.assertEqual(row["agent_id"], issued.agent.agent_id)
        self.assertEqual(row["name"], "codex-test")
        self.assertEqual(row["status"], "active")
        self.assertEqual(len(row["credential_salt"]), 64)
        self.assertEqual(len(row["credential_hash"]), 64)
        bytes.fromhex(row["credential_salt"])
        bytes.fromhex(row["credential_hash"])
        self.assertTrue(
            verify_agent_credential(
                issued.credential,
                salt=row["credential_salt"],
                credential_hash=row["credential_hash"],
            )
        )
        self.assertEqual(
            (audit["action"], audit["result"]),
            ("agents.register", "success"),
        )
        self.assertNotIn(issued.credential, audit["metadata_json"])
        self.assertNotIn(
            issued.credential.encode("utf-8"),
            self.database.read_bytes(),
        )

    def test_verification_uses_constant_time_compare(self) -> None:
        issued = self.service.register("constant-time")
        rows = self.service.agent_repository.get(issued.agent.agent_id)
        calls: list[tuple[bytes, bytes]] = []
        original = hmac.compare_digest

        def compare(left: bytes, right: bytes) -> bool:
            calls.append((left, right))
            return original(left, right)

        with patch(
            "keyrotator.auth.credentials.hmac.compare_digest",
            side_effect=compare,
        ):
            authenticated = self.service.authenticate(issued.credential)
            invalid = verify_agent_credential(
                issued.credential[:-1] + "x",
                salt=rows.credential_salt,
                credential_hash=rows.credential_hash,
            )

        self.assertEqual(authenticated.agent_id, issued.agent.agent_id)
        self.assertFalse(invalid)
        self.assertEqual(len(calls), 2)

    def test_rotate_invalidates_old_credential_immediately(self) -> None:
        first = self.service.register("rotate-test")
        self.clock.advance(30)
        second = self.service.rotate(first.agent.agent_id)

        with self.assertRaises(AgentCredentialInvalidError):
            self.service.authenticate(first.credential)
        authenticated = self.service.authenticate(second.credential)

        self.assertEqual(authenticated.agent_id, first.agent.agent_id)
        self.assertNotEqual(first.credential, second.credential)
        self.assertNotIn(
            first.credential.encode("utf-8"),
            self.database.read_bytes(),
        )
        self.assertNotIn(
            second.credential.encode("utf-8"),
            self.database.read_bytes(),
        )
        with database_connection(self.database, read_only=True) as connection:
            row = connection.execute(
                "SELECT status, rotated_at FROM agents"
            ).fetchone()
        self.assertEqual(row["status"], "active")
        self.assertIsNotNone(row["rotated_at"])

    def test_revoke_blocks_credential_and_is_metadata_only(self) -> None:
        issued = self.service.register("revoke-test")
        revoked = self.service.revoke(issued.agent.agent_id)

        self.assertEqual(revoked.status, "revoked")
        with self.assertRaises(AgentCredentialRevokedError):
            self.service.authenticate(issued.credential)
        with database_connection(self.database, read_only=True) as connection:
            event = connection.execute(
                """
                SELECT action, result, metadata_json
                FROM audit_events
                WHERE action = 'agents.revoke'
                """
            ).fetchone()
        self.assertEqual(
            (event["action"], event["result"]),
            ("agents.revoke", "success"),
        )
        self.assertNotIn(issued.credential, event["metadata_json"])
        self.assertNotIn(
            issued.credential.encode("utf-8"),
            self.database.read_bytes(),
        )

    def test_credential_errors_do_not_echo_plaintext(self) -> None:
        issued = self.service.register("error-test")
        invalid = issued.credential[:-1] + "x"

        with self.assertRaises(AgentCredentialInvalidError) as caught:
            self.service.authenticate(invalid)

        error = caught.exception
        rendered = json.dumps(error.as_dict(), sort_keys=True)
        self.assertNotIn(invalid, str(error))
        self.assertNotIn(invalid, repr(error))
        self.assertNotIn(invalid, rendered)
        with database_connection(self.database, read_only=True) as connection:
            failures = connection.execute(
                """
                SELECT reason_code, metadata_json
                FROM audit_events
                WHERE action = 'agents.credential.verify'
                  AND result = 'failure'
                """
            ).fetchall()
        self.assertTrue(failures)
        self.assertTrue(
            all(invalid not in row["metadata_json"] for row in failures)
        )

    def test_environment_stdin_and_secure_fd_inputs(self) -> None:
        issued = self.service.register("input-test")

        environment_value = read_agent_credential(
            environ={AGENT_CREDENTIAL_ENV: issued.credential}
        )
        stdin_value = read_agent_credential(
            stdin=io.StringIO(issued.credential + "\n"),
            use_stdin=True,
        )
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, issued.credential.encode("ascii") + b"\n")
        finally:
            os.close(write_fd)
        try:
            fd_value = read_agent_credential(credential_fd=read_fd)
        finally:
            os.close(read_fd)

        self.assertEqual(environment_value, issued.credential)
        self.assertEqual(stdin_value, issued.credential)
        self.assertEqual(fd_value, issued.credential)


if __name__ == "__main__":
    unittest.main()
