from __future__ import annotations

import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keyrotator.access.authorizer import AuthorizationIdentity
from keyrotator.rotation.adapters import AdapterCredentialStore
from keyrotator.rotation.scheduler import RotationScheduler
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database
from keyrotator.state.rotation_adapters import RotationAdapterRepository


class MemoryKeychain:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def exists(self, service: str) -> bool:
        return service in self.values

    def get_password(self, service: str) -> str:
        return self.values[service]

    def set_password(
        self,
        service: str,
        value: str,
        *,
        label: str,
        comment: str,
    ) -> None:
        del label, comment
        self.values[service] = value

    def delete_password(self, service: str) -> None:
        self.values.pop(service, None)


class RotationStub:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.plan_calls: list[dict[str, object]] = []
        self.apply_calls: list[dict[str, object]] = []

    def plan(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        backend_name: str,
    ) -> dict[str, object]:
        self.plan_calls.append(
            {
                "identity": identity,
                "selector": selector,
                "backend": backend_name,
            }
        )
        if self.fail:
            raise RuntimeError("provider unavailable")
        return {
            "plan_digest": "sha256:" + "a" * 64,
            "backend": {"name": backend_name},
        }

    def apply(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        backend_name: str,
        plan_digest: str,
        idempotency_id: str,
    ) -> dict[str, object]:
        self.apply_calls.append(
            {
                "identity": identity,
                "selector": selector,
                "backend": backend_name,
                "plan_digest": plan_digest,
                "idempotency_id": idempotency_id,
            }
        )
        return {
            "state": "completed",
            "cleanup_state": "revoked",
        }


class RotationSchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.clock_value = datetime(2026, 12, 10, 8, 0, tzinfo=UTC)
        self.keychain = MemoryKeychain()
        self.adapters = RotationAdapterRepository(self.database)

    def now(self) -> datetime:
        return self.clock_value

    def add_key(
        self,
        key_id: str,
        *,
        due: str = "2026-12-10T07:00:00Z",
        binding_mode: str | None = "automatic",
        adapter_id: str | None = "adapter_" + "1" * 16,
        interval_days: int = 30,
    ) -> None:
        metadata = {
            "operator": {
                "rotation_interval_days": interval_days,
            }
        }
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled,
                    lifecycle_state, active_version, storage_service,
                    created_at, rotated_at, next_due,
                    rotation_capability, metadata_json
                )
                VALUES (?, ?, 'openrouter', 1, 'active', 1, NULL,
                        '2026-12-10T00:00:00Z', NULL, ?, ?, ?)
                """,
                (
                    key_id,
                    key_id,
                    due,
                    "automatic" if binding_mode == "automatic" else "manual",
                    json.dumps(metadata),
                ),
            )
            connection.commit()
        if binding_mode is not None and adapter_id is not None:
            self.adapters.upsert_binding(
                key_id=key_id,
                adapter_id=adapter_id,
                mode=binding_mode,
                verified_at="2026-12-10T00:00:00Z",
                updated_at="2026-12-10T00:00:00Z",
            )

    def add_adapter(
        self,
        adapter_id: str = "adapter_" + "1" * 16,
        *,
        credential: str | None = "management-test",
    ) -> str:
        service = f"keyrotator.rotation-adapter.{adapter_id}"
        if credential is not None:
            self.keychain.values[service] = credential
        self.adapters.create(
            adapter_id=adapter_id,
            adapter_name=f"name-{adapter_id}",
            provider_preset="openrouter",
            credential_service=service,
            metadata={"provider_id": "openrouter"},
            created_at="2026-12-10T00:00:00Z",
            last_verified_at="2026-12-10T00:00:00Z",
        )
        return service

    def scheduler(
        self,
        rotation: Any,
    ) -> RotationScheduler:
        return RotationScheduler(
            self.database,
            rotation_service=rotation,
            store_factory=lambda service: AdapterCredentialStore(
                credential_service=service,
                keychain=self.keychain,
            ),
            clock=self.now,
        )

    def test_due_automatic_key_rotates_and_advances_due_date(self) -> None:
        self.add_adapter()
        self.add_key("due-key")
        rotation = RotationStub()

        result = self.scheduler(rotation).run_due(
            AuthorizationIdentity(principal_type="human")
        )

        self.assertEqual(result["attempted"], 1)
        self.assertEqual(len(result["rotated"]), 1)
        self.assertEqual(len(rotation.plan_calls), 1)
        self.assertEqual(len(rotation.apply_calls), 1)
        self.assertRegex(
            rotation.apply_calls[0]["idempotency_id"],
            r"^due-[0-9a-f]{40}$",
        )
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            next_due = connection.execute(
                "SELECT next_due FROM keys WHERE key_id = 'due-key'"
            ).fetchone()["next_due"]
        self.assertEqual(next_due, "2027-01-09T08:00:00Z")

    def test_manual_due_key_only_produces_a_reminder(self) -> None:
        self.add_adapter()
        self.add_key("manual-key", binding_mode="manual")
        rotation = RotationStub()

        result = self.scheduler(rotation).run_due(
            AuthorizationIdentity(principal_type="human")
        )

        self.assertEqual(result["attempted"], 0)
        self.assertEqual(result["rotated"], [])
        self.assertEqual(
            result["manual_reminders"][0]["reason_code"],
            "manual-due",
        )
        self.assertEqual(rotation.plan_calls, [])
        self.assertEqual(rotation.apply_calls, [])

    def test_unavailable_adapter_falls_back_to_manual_without_provider_call(
        self,
    ) -> None:
        self.add_adapter(credential=None)
        self.add_key("fallback-key")
        rotation = RotationStub()

        result = self.scheduler(rotation).run_due(
            AuthorizationIdentity(principal_type="human")
        )

        self.assertEqual(result["attempted"], 0)
        self.assertEqual(
            result["fallbacks"][0]["reason_code"],
            "adapter-credential-missing",
        )
        self.assertEqual(rotation.plan_calls, [])
        binding = self.adapters.binding_for_key("fallback-key")
        self.assertIsNotNone(binding)
        self.assertEqual(binding.mode, "manual")
        self.assertEqual(
            binding.last_error_code,
            "adapter-credential-missing",
        )

    def test_rotation_failure_falls_back_to_manual_and_preserves_key(self) -> None:
        self.add_adapter()
        self.add_key("failure-key")
        rotation = RotationStub(fail=True)

        result = self.scheduler(rotation).run_due(
            AuthorizationIdentity(principal_type="human")
        )

        self.assertEqual(result["attempted"], 1)
        self.assertEqual(result["rotated"], [])
        self.assertEqual(
            result["fallbacks"][0]["reason_code"],
            "ROTATION_FAILED",
        )
        binding = self.adapters.binding_for_key("failure-key")
        self.assertIsNotNone(binding)
        self.assertEqual(binding.mode, "manual")
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            active_version = connection.execute(
                "SELECT active_version FROM keys WHERE key_id = 'failure-key'"
            ).fetchone()["active_version"]
        self.assertEqual(active_version, 1)

    def test_dry_run_does_not_call_provider_or_change_binding(self) -> None:
        self.add_adapter()
        self.add_key("dry-key")
        rotation = RotationStub()

        result = self.scheduler(rotation).run_due(
            AuthorizationIdentity(principal_type="human"),
            dry_run=True,
        )

        self.assertEqual(len(result["would_rotate"]), 1)
        self.assertEqual(rotation.plan_calls, [])
        self.assertEqual(
            self.adapters.binding_for_key("dry-key").mode,
            "automatic",
        )
