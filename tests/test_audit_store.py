from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from keyrotator.errors import (
    AuditMetadataUnsafeError,
    AuditRetentionInvalidError,
    MetadataValidationError,
)
from keyrotator.state.audit import (
    AUTH_ACTOR_ID,
    AUTH_ACTOR_TYPE,
    AuditService,
    recent_events,
)
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database
from keyrotator.state.schema import metadata_json
from makucut_keys.state import StateStore


class AuditStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "state" / "state.db"
        initialize_database(self.database)
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        self.service = AuditService(
            self.database,
            clock=lambda: self.now,
        )

    def append(
        self,
        event_id: str,
        occurred_at: str,
        *,
        action: str = "access.get",
    ) -> None:
        self.service.append(
            event_id=event_id,
            occurred_at=occurred_at,
            actor_type="agent",
            actor_id="agent-audit-test",
            action=action,
            result="success",
            key_id="example-key",
            metadata={
                "key_id": "example-key",
                "env_var": "EXAMPLE_API_KEY",
                "session_id": "human-session-example",
                "code_id": "code-example",
                "scope_value": "example",
            },
        )

    def test_tail_uses_stable_order_and_bounded_limit(self) -> None:
        self.append("event-1", "2026-12-08T10:00:00+00:00")
        self.append("event-2", "2026-12-08T11:00:00+00:00")
        self.append("event-3", "2026-12-08T12:00:00+00:00")

        events = self.service.tail(2)

        self.assertEqual(
            [event["event_id"] for event in events],
            ["event-3", "event-2"],
        )
        self.assertEqual(
            set(events[0]),
            {
                "event_id",
                "occurred_at",
                "actor_type",
                "actor_id",
                "action",
                "key_id",
                "code_id",
                "result",
                "reason_code",
                "request_id",
                "metadata",
            },
        )

    def test_purge_preserves_retention_and_restores_delete_trigger(self) -> None:
        self.append("event-old", "2026-01-01T00:00:00+00:00")
        self.append("event-recent", "2026-12-01T00:00:00+00:00")

        result = self.service.purge(
            older_than_days=90,
            actor_id="human-session-audit-purge",
        )

        self.assertEqual(result.deleted_count, 1)
        self.assertEqual(result.retention_days, 90)
        events = self.service.tail(10)
        self.assertEqual(
            {event["event_id"] for event in events},
            {"event-recent", result.purge_event_id},
        )
        purge_event = next(
            event for event in events if event["event_id"] == result.purge_event_id
        )
        self.assertEqual(purge_event["action"], "audit.purge")
        self.assertEqual(
            purge_event["actor_id"],
            "human-session-audit-purge",
        )
        self.assertEqual(
            purge_event["metadata"]["deleted_count"],
            1,
        )

        with database_connection(self.database) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE audit_events SET result = 'failure'"
                )
            connection.rollback()
        with database_connection(self.database) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM audit_events")

    def test_purge_refuses_window_shorter_than_retention(self) -> None:
        self.append("event-old", "2026-01-01T00:00:00+00:00")

        with self.assertRaises(AuditRetentionInvalidError):
            self.service.purge(older_than_days=89)
        with self.assertRaises(AuditRetentionInvalidError):
            AuditService(self.database, retention_days=30)

        self.assertEqual(self.service.tail(10)[0]["event_id"], "event-old")

    def test_metadata_validator_allows_identifiers_and_scope_metadata(self) -> None:
        encoded = metadata_json(
            {
                "key_id": "key-example",
                "code_id": "code-example",
                "env_var": "EXAMPLE_API_KEY",
                "session_id": "human-session-example",
                "scope_value": "provider:example",
            }
        )

        self.assertEqual(
            json.loads(encoded)["key_id"],
            "key-example",
        )

    def test_prohibited_fields_never_echo_the_submitted_value(self) -> None:
        submitted = "not-a-real-provider-value-1234"
        for field in (
            "secret",
            "value",
            "credential",
            "code",
            "token",
            "api_key",
            "apiKey",
            "accessToken",
        ):
            with self.subTest(field=field):
                with self.assertRaises(MetadataValidationError) as caught:
                    metadata_json({"outer": {field: submitted}})
                self.assertNotIn(submitted, str(caught.exception))

    def test_bare_credential_like_values_are_rejected_without_echo(self) -> None:
        values = (
            "kra1.agent-abcdefgh." + ("A1b2C3d4" * 4),
            "krh1." + ("A1b2C3d4" * 6),
            "sk-live-A1b2C3d4E5f6G7h8",
            "credential-A1b2C3d4E5f6",
            "Bearer A1b2C3d4E5f6G7h8",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
            "A1b2C3d4" * 5,
            "-----BEGIN PRIVATE KEY-----\nA1b2\n-----END PRIVATE KEY-----",
        )
        for value in values:
            with self.subTest(prefix=value[:8]):
                with self.assertRaises(MetadataValidationError) as caught:
                    metadata_json({"note": value})
                self.assertNotIn(value, str(caught.exception))

    def test_compatibility_state_store_uses_same_metadata_contract(self) -> None:
        credential_like = "krh1." + ("A1b2C3d4" * 6)
        with StateStore(self.database) as store:
            with self.assertRaises(MetadataValidationError) as caught:
                store.record(
                    "rotation",
                    "success",
                    {"note": credential_like},
                )
        self.assertNotIn(credential_like, str(caught.exception))

    def test_tail_fails_closed_for_unsafe_legacy_metadata(self) -> None:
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
                    "2026-12-08T11:00:00+00:00",
                    AUTH_ACTOR_TYPE,
                    AUTH_ACTOR_ID,
                    "access.get",
                    "success",
                    json.dumps({"note": unsafe_value}),
                ),
            )
            connection.commit()

        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            with self.assertRaises(AuditMetadataUnsafeError) as caught:
                recent_events(connection)
        self.assertNotIn(unsafe_value, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
