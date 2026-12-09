from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from keyrotator.auth.agents import AgentService
from keyrotator.auth.credentials import AGENT_CREDENTIAL_ENV
from keyrotator.cli.commands.contract import run_contract_command
from keyrotator.cli.commands.keys import run_keys_command
from keyrotator.cli.commands.rotate import run_rotation_command
from keyrotator.providers.models import CreateOutcome, OutcomeStatus
from keyrotator.rotation.backends import (
    SYNTHETIC_MATERIAL_MARKER,
    BackendRegistration,
    SyntheticRotationBackend,
)
from keyrotator.rotation.service import RotationService
from keyrotator.state.agents import PolicyRule
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database


PROFILE = "generic-integration.v1"
KEY_SELECTOR = "generic/local/example"
BACKEND = "generic-fixture"


class FailingCreateBackend(SyntheticRotationBackend):
    def create(self, request: Any) -> CreateOutcome:
        del request
        return CreateOutcome(status=OutcomeStatus.FAILED)


class GenericIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.agent_service = AgentService(
            self.database,
            agent_id_factory=lambda: "agent-generic000000000001",
        )
        self.issued = self.agent_service.register("generic-agent")
        self.set_policy(
            ("inventory", "rotation_plan", "rotation_apply")
        )
        self._insert_key()

    def set_policy(self, actions: tuple[str, ...]) -> None:
        self.agent_service.set_policy(
            self.issued.agent.agent_id,
            (
                PolicyRule(
                    scope_type="all",
                    scope_value="*",
                    allowed_actions=actions,
                ),
            ),
        )

    def _insert_key(self) -> None:
        timestamp = "2026-12-09T00:00:00+00:00"
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, 'generic-fixture', 1, 'active', 1, NULL, ?,
                        NULL, NULL, 'automatic', ?)
                """,
                (
                    "key-local-fixture",
                    KEY_SELECTOR,
                    timestamp,
                    json.dumps(
                        {
                            "label": KEY_SELECTOR,
                            "aliases": [],
                        }
                    ),
                ),
            )
            connection.execute(
                """
                INSERT INTO rotation_versions (
                    key_id, version, provider_resource_id, state,
                    created_at, verified_at, activated_at, retired_at,
                    rollback_until
                )
                VALUES (?, 1, 'key-local-fixture-v1', 'active', ?, ?, ?,
                        NULL, NULL)
                """,
                (
                    "key-local-fixture",
                    timestamp,
                    timestamp,
                    timestamp,
                ),
            )
            connection.execute(
                """
                INSERT INTO key_scope_memberships (
                    key_id, scope_type, scope_value
                )
                VALUES (?, 'provider', 'generic-fixture')
                """,
                ("key-local-fixture",),
            )
            connection.commit()

    def invoke_contract(
        self,
        argv: list[str],
    ) -> tuple[int, dict[str, Any], str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_contract_command(
            argv,
            prog="keyrotator",
            stdout=stdout,
            stderr=stderr,
        )
        payload = json.loads(stdout.getvalue()) if stdout.getvalue() else {}
        return code, payload, stdout.getvalue(), stderr.getvalue()

    def invoke_rotation(
        self,
        argv: list[str],
        *,
        service: RotationService | None = None,
        environment: dict[str, str] | None = None,
        stdin_text: str = "",
    ) -> tuple[int, dict[str, Any], str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_rotation_command(
            argv,
            prog="keyrotator",
            service=service,
            environ=(
                {AGENT_CREDENTIAL_ENV: self.issued.credential}
                if environment is None
                else environment
            ),
            stdin=io.StringIO(stdin_text),
            stdout=stdout,
            stderr=stderr,
        )
        payload = json.loads(stdout.getvalue()) if stdout.getvalue() else {}
        return code, payload, stdout.getvalue(), stderr.getvalue()

    def plan(
        self,
        *,
        service: RotationService | None = None,
    ) -> tuple[int, dict[str, Any], str, str]:
        return self.invoke_rotation(
            [
                "plan",
                "--profile",
                PROFILE,
                "--key",
                KEY_SELECTOR,
                "--backend",
                BACKEND,
                "--db",
                str(self.database),
                "--json",
            ],
            service=service,
        )

    def apply(
        self,
        *,
        plan_digest: str,
        idempotency_id: str = "idem-generic-0001",
        service: RotationService | None = None,
    ) -> tuple[int, dict[str, Any], str, str]:
        return self.invoke_rotation(
            [
                "apply",
                "--profile",
                PROFILE,
                "--key",
                KEY_SELECTOR,
                "--backend",
                BACKEND,
                "--plan-digest",
                plan_digest,
                "--idempotency-stdin",
                "--db",
                str(self.database),
                "--json",
            ],
            service=service,
            stdin_text=idempotency_id,
        )

    def audit_text(self) -> str:
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT action, result, reason_code, metadata_json
                FROM audit_events
                ORDER BY occurred_at, rowid
                """
            ).fetchall()
        return json.dumps([dict(row) for row in rows], sort_keys=True)

    def test_profile_discovery_success_and_unsupported_profile(self) -> None:
        code, payload, _stdout, stderr = self.invoke_contract(
            [
                "describe",
                "--profile",
                PROFILE,
                "--json",
            ]
        )
        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(payload["ok"])
        data = payload["data"]
        self.assertEqual(
            data["profile"],
            {
                "contract_version": 1,
                "contract_revision": 2,
                "contract_profile": PROFILE,
            },
        )
        self.assertEqual(
            {
                "contract_describe",
                "inventory_v1",
                "which_v1",
                "protected_get_v1",
                "protected_exec_v1",
                "rotation_plan",
                "rotation_apply",
            },
            {
                name
                for name, enabled in data["capabilities"].items()
                if enabled
            },
        )
        self.assertFalse(data["capabilities"]["resolve"])
        self.assertNotIn("resolve", data["schemas"])
        for digest in data["schemas"].values():
            self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")

        unsupported_code, unsupported, unsupported_stdout, unsupported_stderr = (
            self.invoke_contract(
                [
                    "describe",
                    "--profile",
                    "unknown-profile.v1",
                    "--json",
                ]
            )
        )
        self.assertEqual((unsupported_code, unsupported_stderr), (3, ""))
        self.assertFalse(unsupported["ok"])
        self.assertEqual(
            unsupported["error"]["code"],
            "PROFILE_UNSUPPORTED",
        )
        self.assertNotIn("data", unsupported)
        self.assertNotIn("Traceback", unsupported_stdout)

    def test_successful_rotation_plan_uses_protected_credential_stdin(
        self,
    ) -> None:
        code, payload, stdout, stderr = self.invoke_rotation(
            [
                "plan",
                "--profile",
                PROFILE,
                "--key",
                KEY_SELECTOR,
                "--backend",
                BACKEND,
                "--credential-stdin",
                "--db",
                str(self.database),
                "--json",
            ],
            environment={},
            stdin_text=self.issued.credential,
        )

        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(payload["ok"])
        data = payload["data"]
        self.assertEqual(data["profile"]["contract_version"], 1)
        self.assertEqual(data["profile"]["contract_revision"], 2)
        self.assertEqual(data["profile"]["contract_profile"], PROFILE)
        self.assertEqual(data["mode"], "automatic")
        self.assertEqual(data["rollback_kind"], "previous-key")
        self.assertEqual(data["backend"], {
            "name": BACKEND,
            "kind": "fake-local",
        })
        self.assertEqual(data["secret_values"], "never_returned")
        self.assertRegex(
            data["plan_digest"],
            r"^sha256:[0-9a-f]{64}$",
        )
        self.assertNotIn(self.issued.credential, stdout)

    def test_successful_rotation_apply_updates_metadata_only_state(self) -> None:
        plan_code, plan_payload, _plan_stdout, plan_stderr = self.plan()
        self.assertEqual((plan_code, plan_stderr), (0, ""))
        digest = plan_payload["data"]["plan_digest"]

        code, payload, stdout, stderr = self.apply(plan_digest=digest)

        self.assertEqual((code, stderr), (0, ""))
        self.assertTrue(payload["ok"])
        data = payload["data"]
        self.assertEqual(data["state"], "completed")
        self.assertTrue(data["verified"])
        self.assertEqual(data["plan_digest"], digest)
        self.assertEqual(data["idempotency_id"], "idem-generic-0001")
        self.assertEqual(data["secret_values"], "never_returned")
        self.assertIn("checkpoint_id", data)
        self.assertIn("rollback_ref", data)
        self.assertNotIn(self.issued.credential, stdout)
        self.assertNotIn(SYNTHETIC_MATERIAL_MARKER, stdout)

        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            key = connection.execute(
                """
                SELECT active_version, rotated_at
                FROM keys
                WHERE key_id = 'key-local-fixture'
                """
            ).fetchone()
            versions = connection.execute(
                """
                SELECT version, state
                FROM rotation_versions
                WHERE key_id = 'key-local-fixture'
                ORDER BY version
                """
            ).fetchall()
        self.assertEqual(key["active_version"], 2)
        self.assertIsNotNone(key["rotated_at"])
        self.assertEqual(
            [(row["version"], row["state"]) for row in versions],
            [(1, "retired"), (2, "active")],
        )

    def test_idempotent_apply_replay_returns_the_same_result(self) -> None:
        plan_code, plan_payload, _stdout, plan_stderr = self.plan()
        self.assertEqual((plan_code, plan_stderr), (0, ""))
        digest = plan_payload["data"]["plan_digest"]

        first = self.apply(plan_digest=digest)
        second = self.apply(plan_digest=digest)

        self.assertEqual((first[0], first[3]), (0, ""))
        self.assertEqual((second[0], second[3]), (0, ""))
        self.assertEqual(first[1]["data"], second[1]["data"])
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM rotation_idempotency"
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_idempotency_identifier_conflict_is_rejected(self) -> None:
        first_plan_code, first_plan, _stdout, first_plan_stderr = self.plan()
        self.assertEqual((first_plan_code, first_plan_stderr), (0, ""))
        first_apply = self.apply(
            plan_digest=first_plan["data"]["plan_digest"],
            idempotency_id="idem-generic-conflict",
        )
        self.assertEqual((first_apply[0], first_apply[3]), (0, ""))

        second_plan_code, second_plan, _stdout, second_plan_stderr = self.plan()
        self.assertEqual((second_plan_code, second_plan_stderr), (0, ""))
        second_apply = self.apply(
            plan_digest=second_plan["data"]["plan_digest"],
            idempotency_id="idem-generic-conflict",
        )

        self.assertEqual((second_apply[0], second_apply[3]), (4, ""))
        self.assertEqual(
            second_apply[1]["error"]["code"],
            "IDEMPOTENCY_CONFLICT",
        )
        self.assertNotIn("data", second_apply[1])

    def test_stale_plan_digest_is_rejected_after_key_change(self) -> None:
        plan_code, plan_payload, _stdout, plan_stderr = self.plan()
        self.assertEqual((plan_code, plan_stderr), (0, ""))
        digest = plan_payload["data"]["plan_digest"]

        changed_digest = digest[:-1] + (
            "0" if digest[-1] != "0" else "1"
        )
        changed_code, changed, changed_stdout, changed_stderr = self.apply(
            plan_digest=changed_digest,
            idempotency_id="idem-changed-digest",
        )
        self.assertEqual((changed_code, changed_stderr), (4, ""))
        self.assertEqual(changed["error"]["code"], "STALE_PLAN")
        self.assertNotIn("data", changed)
        self.assertNotIn("Traceback", changed_stdout)

        with database_connection(self.database) as connection:
            connection.execute(
                """
                UPDATE keys
                SET active_version = 2
                WHERE key_id = 'key-local-fixture'
                """
            )
            connection.commit()

        code, payload, stdout, stderr = self.apply(plan_digest=digest)

        self.assertEqual((code, stderr), (4, ""))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "STALE_PLAN")
        self.assertNotIn("data", payload)
        self.assertNotIn("Traceback", stdout)

    def test_backend_failure_returns_metadata_only_failure(self) -> None:
        registry = {
            BACKEND: BackendRegistration(
                name=BACKEND,
                kind="fake-local",
                adapter=FailingCreateBackend(),
            )
        }
        service = RotationService(
            self.database,
            backends=registry,
        )
        plan_code, plan_payload, _stdout, plan_stderr = self.plan(
            service=service
        )
        self.assertEqual((plan_code, plan_stderr), (0, ""))
        digest = plan_payload["data"]["plan_digest"]

        code, payload, stdout, stderr = self.apply(
            plan_digest=digest,
            service=service,
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "BACKEND_FAILED")
        self.assertNotIn("data", payload)
        self.assertNotIn(self.issued.credential, stdout)
        self.assertNotIn(SYNTHETIC_MATERIAL_MARKER, stdout)

    def test_authorization_failure_is_stable_and_metadata_only(self) -> None:
        self.set_policy(("inventory",))

        code, payload, stdout, stderr = self.plan()

        self.assertEqual((code, stderr), (3, ""))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "KEY_ACCESS_DENIED")
        self.assertNotIn("data", payload)
        self.assertNotIn(self.issued.credential, stdout)
        self.assertNotIn("Traceback", stdout)

    def test_plan_apply_and_audit_never_emit_secret_material(self) -> None:
        plan_code, plan_payload, plan_stdout, plan_stderr = self.plan()
        self.assertEqual((plan_code, plan_stderr), (0, ""))
        apply_code, _apply_payload, apply_stdout, apply_stderr = self.apply(
            plan_digest=plan_payload["data"]["plan_digest"]
        )
        self.assertEqual((apply_code, apply_stderr), (0, ""))
        combined = plan_stdout + apply_stdout + self.audit_text()

        self.assertNotIn(self.issued.credential, combined)
        self.assertNotIn(SYNTHETIC_MATERIAL_MARKER, combined)
        self.assertNotRegex(combined, r"\bkra1\.")
        self.assertNotRegex(combined, r"\bsk-[A-Za-z0-9_-]{12,}")
        self.assertIn("rotation.plan", self.audit_text())
        self.assertIn("rotation.apply", self.audit_text())
        self.assertIn("never_returned", combined)

    def test_inventory_and_which_keep_the_raw_contract_v1_shapes(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        inventory_code = run_keys_command(
            ["--db", str(self.database), "--json"],
            command="inventory",
            prog="keyrotator",
            environ={AGENT_CREDENTIAL_ENV: self.issued.credential},
            stdin=io.StringIO(),
            stdout=stdout,
            stderr=stderr,
        )
        inventory = json.loads(stdout.getvalue())
        self.assertEqual((inventory_code, stderr.getvalue()), (0, ""))
        self.assertEqual(
            set(inventory),
            {"ok", "keys", "count", "secret_values"},
        )
        self.assertNotIn("schema_version", inventory)
        self.assertNotIn("warnings", inventory)

        stdout = io.StringIO()
        stderr = io.StringIO()
        which_code = run_keys_command(
            [
                "--key",
                KEY_SELECTOR,
                "--db",
                str(self.database),
                "--json",
            ],
            command="which",
            prog="keyrotator",
            environ={AGENT_CREDENTIAL_ENV: self.issued.credential},
            stdin=io.StringIO(),
            stdout=stdout,
            stderr=stderr,
        )
        selected = json.loads(stdout.getvalue())
        self.assertEqual((which_code, stderr.getvalue()), (0, ""))
        self.assertEqual(
            set(selected),
            {"ok", "key", "secret_values"},
        )
        self.assertNotIn("schema_version", selected)
        self.assertNotIn("warnings", selected)


if __name__ == "__main__":
    unittest.main()
