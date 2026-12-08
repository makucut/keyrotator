from __future__ import annotations

import inspect
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from keyrotator.access.authorizer import Authorizer
from keyrotator.access.handoff import HandoffService
from keyrotator.auth.session import SessionManager
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database


class MutableClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class HandoffRedeemTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.clock = MutableClock()
        self.token = "handoff-redeem-" + ("r" * 40)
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
        self._insert_key(
            key_id="alpha-id",
            key_name="alpha-key",
            active_version=1,
        )
        self._insert_key(
            key_id="beta-id",
            key_name="beta-key",
            active_version=1,
        )

    def _insert_key(
        self,
        *,
        key_id: str,
        key_name: str,
        active_version: int,
    ) -> None:
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, 'Example', 1, 'active', ?, ?, ?, NULL, NULL,
                        'manual', ?)
                """,
                (
                    key_id,
                    key_name,
                    active_version,
                    f"keychain-{key_id}",
                    self.clock.current.isoformat(),
                    json.dumps({"label": key_name}),
                ),
            )
            connection.execute(
                """
                INSERT INTO rotation_versions (
                    key_id, version, provider_resource_id, state,
                    created_at, verified_at, activated_at, retired_at,
                    rollback_until
                )
                VALUES (?, ?, NULL, 'active', ?, ?, ?, NULL, NULL)
                """,
                (
                    key_id,
                    active_version,
                    self.clock.current.isoformat(),
                    self.clock.current.isoformat(),
                    self.clock.current.isoformat(),
                ),
            )
            connection.commit()

    def _service(
        self,
        references: list[tuple[str, int]],
    ) -> HandoffService:
        def reference_factory(key):
            references.append((key.key_id, int(key.active_version)))
            return f"fake-secret-reference:{key.key_id}:{key.active_version}"

        return HandoffService(
            self.database,
            authorizer=self.authorizer,
            clock=self.clock,
            secret_reference_factory=reference_factory,
        )

    def _issue(self, service: HandoffService) -> tuple[str, str]:
        captured: list[str] = []
        record = service.issue(
            self.identity,
            selector="alpha-key",
            code_sink=captured.append,
        )
        return record.code_id, captured[0]

    def _rotate(self, key_id: str, version: int) -> None:
        with database_connection(self.database) as connection:
            connection.execute(
                """
                UPDATE rotation_versions
                SET state = 'retired', retired_at = ?
                WHERE key_id = ? AND state = 'active'
                """,
                (self.clock.current.isoformat(), key_id),
            )
            connection.execute(
                """
                INSERT INTO rotation_versions (
                    key_id, version, provider_resource_id, state,
                    created_at, verified_at, activated_at, retired_at,
                    rollback_until
                )
                VALUES (?, ?, NULL, 'active', ?, ?, ?, NULL, NULL)
                """,
                (
                    key_id,
                    version,
                    self.clock.current.isoformat(),
                    self.clock.current.isoformat(),
                    self.clock.current.isoformat(),
                ),
            )
            connection.execute(
                """
                UPDATE keys
                SET active_version = ?, rotated_at = ?
                WHERE key_id = ?
                """,
                (
                    version,
                    self.clock.current.isoformat(),
                    key_id,
                ),
            )
            connection.commit()

    def _last_used(self, code_id: str) -> str | None:
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            row = connection.execute(
                "SELECT last_used_at FROM handoff_codes WHERE code_id = ?",
                (code_id,),
            ).fetchone()
        return str(row["last_used_at"]) if row["last_used_at"] else None

    def assert_code_absent(self, code: str, value: object) -> None:
        text = (
            value.decode("utf-8", errors="ignore")
            if isinstance(value, bytes)
            else str(value)
        )
        if code in text:
            self.fail("handoff code appeared in protected output")

    def test_code_is_bound_to_one_key_and_returns_current_rotated_version(
        self,
    ) -> None:
        references: list[tuple[str, int]] = []
        service = self._service(references)
        code_id, code = self._issue(service)

        first = service.redeem(code)
        self.assertEqual(first.record.code.code_id, code_id)
        self.assertEqual(first.record.key.key_id, "alpha-id")
        self.assertEqual(first.access_context.key_id, "alpha-id")
        self.assertEqual(first.access_context.active_version, 1)
        self.assertEqual(references[-1], ("alpha-id", 1))

        self.clock.advance(60)
        self._rotate("alpha-id", 2)
        second = service.redeem(code)

        self.assertEqual(second.record.key.key_id, "alpha-id")
        self.assertNotEqual(second.record.key.key_id, "beta-id")
        self.assertEqual(second.access_context.active_version, 2)
        self.assertEqual(references[-1], ("alpha-id", 2))
        self.assertEqual(
            second.access_context.secret_reference,
            "fake-secret-reference:alpha-id:2",
        )

    def test_same_code_is_reusable_and_updates_last_used_with_audit(
        self,
    ) -> None:
        references: list[tuple[str, int]] = []
        service = self._service(references)
        code_id, code = self._issue(service)

        self.clock.advance(5)
        service.redeem(code)
        first_used = self._last_used(code_id)
        self.assertEqual(first_used, self.clock.current.isoformat())

        self.clock.advance(7)
        service.redeem(code)
        second_used = self._last_used(code_id)
        self.assertEqual(second_used, self.clock.current.isoformat())
        self.assertNotEqual(first_used, second_used)

        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT result, reason_code, key_id, code_id, metadata_json
                FROM audit_events
                WHERE action = 'access.handoff.redeem'
                ORDER BY occurred_at, rowid
                """
            ).fetchall()
        successful = [row for row in rows if row["result"] == "success"]
        self.assertEqual(len(successful), 2)
        for row in successful:
            self.assertEqual(row["key_id"], "alpha-id")
            self.assertEqual(row["code_id"], code_id)
            self.assert_code_absent(code, row["metadata_json"])
        self.assert_code_absent(code, self.database.read_bytes())

    def test_redeem_api_accepts_only_the_code_and_returns_no_code_value(
        self,
    ) -> None:
        parameters = list(inspect.signature(HandoffService.redeem).parameters)
        self.assertEqual(parameters, ["self", "code"])

        references: list[tuple[str, int]] = []
        service = self._service(references)
        _code_id, code = self._issue(service)
        redemption = service.redeem(code)
        payload = redemption.metadata(now=self.clock.current)

        self.assert_code_absent(code, json.dumps(payload, sort_keys=True))
        self.assert_code_absent(code, repr(redemption))
        self.assertIn("access_context", payload)
        self.assertEqual(
            payload["access_context"]["capability"],
            "single-key-handoff",
        )
        with self.assertRaises(TypeError):
            service.redeem(code, selector="beta-key")


if __name__ == "__main__":
    unittest.main()
