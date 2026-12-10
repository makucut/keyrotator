from __future__ import annotations

import hashlib
import http.client
import io
import inspect
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Mapping
from unittest.mock import patch

from keyrotator.auth.human import HumanAuthenticationResult
from keyrotator.auth.credentials import AGENT_CREDENTIAL_ENV
from keyrotator.auth.session import SessionManager
from keyrotator.access.authorizer import Authorizer
from keyrotator.cli.commands.agents import run_agents_command
from keyrotator.cli.commands.exec import run_exec_command
from keyrotator.cli.commands.operator import run_operator_command
from keyrotator.cli.main import main
from keyrotator.errors import HandoffDescriptionInvalidError
from keyrotator.operator.server import (
    REQUEST_MARKER,
    SESSION_COOKIE,
    make_operator_server,
    serve_operator,
)
from keyrotator.operator.management import (
    OPENROUTER_MANAGEMENT_KEYCHAIN_SERVICE,
    OpenRouterManagementKeyStore,
)
from keyrotator.operator.service import (
    LocalOperatorService,
    OperatorInputInvalidError,
    OperatorKeyConflictError,
    OpenRouterManagementKeyInvalidError,
    RotationAdapterConflictError,
    RotationAdapterInvalidError,
    RotationBindingInvalidError,
)
from keyrotator.providers.models import SecretMaterial
from keyrotator.providers.openrouter import (
    OPENROUTER_MANAGEMENT_KEY_ENV,
    OpenRouterCredentialInspection,
    OpenRouterRotationAdapter,
    ProviderCredentialInvalidError,
    ProviderHttpResponse,
)
from keyrotator.state.db import database_connection
from keyrotator.state.handoff import HandoffCodeRepository


class MutableClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, *, days: int = 0) -> None:
        self.current += timedelta(days=days)


class MemorySecretStore:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def write(
        self,
        *,
        storage_service: str,
        version: int,
        value: str,
    ) -> None:
        self.values[f"{storage_service}.v{version}"] = value

    def delete(
        self,
        *,
        storage_service: str,
        version: int,
    ) -> None:
        self.values.pop(f"{storage_service}.v{version}", None)

    def read(
        self,
        *,
        storage_service: str,
        active_version: int,
    ) -> str:
        return self.values[f"{storage_service}.v{active_version}"]

    def exists(self, service: str) -> bool:
        return service in self.values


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


class SuccessfulAuthenticator:
    def __init__(self) -> None:
        self.calls = 0

    def authenticate(self, reason: str) -> HumanAuthenticationResult:
        self.calls += 1
        self.last_reason = reason
        return HumanAuthenticationResult(
            authenticated=True,
            reason_code="HUMAN_AUTH_SUCCEEDED",
        )


class MemoryManagementKeyStore:
    def __init__(self) -> None:
        self.page_value: str | None = None

    def source(self) -> str | None:
        if self.page_value:
            return "page-keychain"
        if os.environ.get(OPENROUTER_MANAGEMENT_KEY_ENV, "").strip():
            return "environment"
        return None

    def credential(self) -> SecretMaterial | None:
        value = self.page_value or os.environ.get(
            OPENROUTER_MANAGEMENT_KEY_ENV,
            "",
        )
        return SecretMaterial(value) if value else None

    def set(self, value: str) -> None:
        self.page_value = value

    def remove(self) -> None:
        self.page_value = None


class MemoryAdapterStoreFactory:
    def __init__(self) -> None:
        self.stores: dict[str, MemoryManagementKeyStore] = {}

    def __call__(self, service: str) -> MemoryManagementKeyStore:
        return self.stores.setdefault(service, MemoryManagementKeyStore())


class StaticManagementKeyValidator:
    def __init__(
        self,
        *,
        count: int = 3,
        error: Exception | None = None,
    ) -> None:
        self.count = count
        self.error = error
        self.calls = 0

    def validate_management_credential(
        self,
        credential: SecretMaterial,
    ) -> int:
        self.calls += 1
        if self.error is not None:
            raise self.error
        if not credential.reveal():
            raise ProviderCredentialInvalidError("empty")
        return self.count


class StaticKeyInspector:
    def __init__(self) -> None:
        self.calls = 0

    def inspect_credential(
        self,
        credential: SecretMaterial,
    ) -> OpenRouterCredentialInspection:
        self.calls += 1
        if credential.reveal().startswith("management"):
            raise ProviderCredentialInvalidError("management key")
        return OpenRouterCredentialInspection(
            resource_id="provider-resource-" + "a" * 32,
            provider_name="OpenRouter test key",
            metadata={
                "expires_at": "2027-12-09T00:00:00Z",
                "limit": 25.0,
                "limit_remaining": 24.0,
                "usage": 1.0,
                "workspace_id": "workspace-test",
            },
        )


class RotationStub:
    def __init__(self) -> None:
        self.plan_calls: list[dict[str, object]] = []
        self.apply_calls: list[dict[str, object]] = []

    def plan(
        self,
        identity: Any,
        *,
        selector: str,
        backend_name: str,
    ) -> dict[str, object]:
        self.plan_calls.append(
            {
                "identity": identity,
                "selector": selector,
                "backend_name": backend_name,
            }
        )
        return {
            "key_id": selector,
            "key_name": "openrouter-production",
            "provider_id": "openrouter",
            "plan_digest": "sha256:" + "b" * 64,
            "backend": {"name": backend_name, "kind": "provider-api"},
            "mode": "automatic",
            "capability": "automatic",
            "rollback_kind": "previous-key",
            "expires_at": "2026-12-09T08:15:00Z",
            "steps": [
                {
                    "operation": "create",
                    "description": "create replacement",
                    "requires_human": False,
                }
            ],
            "previous_key_id": "must-not-return",
        }

    def apply(
        self,
        identity: Any,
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
                "backend_name": backend_name,
                "plan_digest": plan_digest,
                "idempotency_id": idempotency_id,
            }
        )
        return {
            "key_id": selector,
            "key_name": "openrouter-production",
            "state": "completed",
            "verified": True,
            "cleanup_state": "revoked",
            "rollback_kind": "previous-key",
            "plan_digest": plan_digest,
            "previous_key_id": "must-not-return",
            "next_key_id": "must-not-return-either",
            "secret_values": "never_returned",
        }


class OperatorServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        self.clock = MutableClock()
        self.token = "operator-human-session-" + ("h" * 40)
        self.session_manager = SessionManager(
            self.database,
            clock=self.clock,
            token_factory=lambda: self.token,
        )
        self.secrets = MemorySecretStore()
        self.management_keys = MemoryManagementKeyStore()
        self.adapter_stores = MemoryAdapterStoreFactory()
        self.management_validator = StaticManagementKeyValidator()
        self.inspector = StaticKeyInspector()
        self.rotation = RotationStub()
        self.authenticator = SuccessfulAuthenticator()
        self.management_patch = patch.dict(
            os.environ,
            {OPENROUTER_MANAGEMENT_KEY_ENV: "synthetic-management-key"},
        )
        self.management_patch.start()
        self.addCleanup(self.management_patch.stop)
        self.service = LocalOperatorService(
            self.database,
            authenticator=self.authenticator,
            session_manager=self.session_manager,
            secret_store=self.secrets,
            keychain=self.secrets,
            management_key_store=self.management_keys,
            adapter_store_factory=self.adapter_stores,
            management_key_validator=self.management_validator,
            key_inspector=self.inspector,
            rotation_service=self.rotation,
            platform_name="Darwin",
            clock=self.clock,
        )
        self.service.session_ttl_seconds = 10 * 24 * 60 * 60
        login_token, _session = self.service.login()
        self.assertEqual(login_token, self.token)
        created_adapter = self.service.create_rotation_adapter(
            self.token,
            adapter_name="openrouter-test",
            provider_preset_id="openrouter",
            secret_value="management-" + "d" * 32,
        )
        self.adapter_id = created_adapter["adapter"]["adapter_id"]

    def add_openrouter_key(self, secret: str | None = None) -> dict[str, object]:
        return self.service.add_key(
            self.token,
            key_name="openrouter-production",
            provider_id="openrouter",
            adapter_id=self.adapter_id,
            secret_value=secret or ("sk-or-v1-" + "s" * 32),
            env_var="OPENROUTER_API_KEY",
            due_in_days=30,
        )

    def test_add_key_is_write_only_and_metadata_only(self) -> None:
        secret = "sk-or-v1-" + "a" * 32
        result = self.add_openrouter_key(secret)
        summary = self.service.summary(self.token)

        encoded = json.dumps(
            {"result": result, "summary": summary},
            sort_keys=True,
        )
        self.assertNotIn(secret, encoded)
        self.assertEqual(result["key"]["active_version"], 1)
        self.assertTrue(result["key"]["provider_resource_linked"])
        self.assertTrue(result["key"]["rotation_ready"])
        self.assertEqual(summary["counts"]["total"], 1)
        self.assertEqual(summary["counts"]["available"], 1)
        self.assertEqual(summary["counts"]["rotation_ready"], 1)
        self.assertEqual(summary["counts"]["due"], 0)
        with patch.dict(
            os.environ,
            {OPENROUTER_MANAGEMENT_KEY_ENV: ""},
            clear=False,
        ):
            unavailable = self.service.summary(self.token)
        self.assertTrue(unavailable["counts"]["rotation_ready"])
        self.assertEqual(
            unavailable["keys"][0]["rotation_reason"],
            "ready",
        )
        self.assertEqual(
            summary["keys"][0]["provider_metadata"]["limit"],
            25.0,
        )
        self.assertIn(secret, self.secrets.values.values())
        self.assertNotIn(secret.encode(), self.database.read_bytes())

        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            key = connection.execute(
                "SELECT next_due, rotation_capability FROM keys"
            ).fetchone()
            version = connection.execute(
                """
                SELECT provider_resource_id, verified_at
                FROM rotation_versions
                """
            ).fetchone()
            audit_rows = connection.execute(
                "SELECT metadata_json FROM audit_events"
            ).fetchall()
        self.assertEqual(
            key["next_due"],
            "2027-01-08T08:00:00Z",
        )
        self.assertEqual(key["rotation_capability"], "automatic")
        self.assertTrue(version["provider_resource_id"])
        self.assertEqual(version["verified_at"], "2026-12-09T08:00:00Z")
        self.assertNotIn(secret, " ".join(row["metadata_json"] for row in audit_rows))

    def test_add_key_without_adapter_remains_manual(self) -> None:
        secret = "sk-or-v1-" + "u" * 32
        result = self.service.add_key(
            self.token,
            key_name="openrouter-manual",
            provider_id="openrouter",
            secret_value=secret,
            due_in_days=30,
        )
        summary = self.service.summary(self.token)
        item = next(
            key
            for key in summary["keys"]
            if key["key_name"] == "openrouter-manual"
        )
        self.assertEqual(
            result["key"]["rotation_capability"],
            "manual",
        )
        self.assertFalse(result["key"]["rotation_ready"])
        self.assertIsNone(result["key"]["rotation_binding"])
        self.assertFalse(item["rotation_ready"])
        self.assertEqual(item["rotation_reason"], "adapter-not-bound")
        self.assertNotIn(secret, json.dumps(summary))

    def test_duplicate_environment_bindings_are_allowed(self) -> None:
        first = self.add_openrouter_key()
        second = self.service.add_key(
            self.token,
            key_name="openrouter-secondary",
            provider_id="openrouter",
            secret_value="sk-or-v1-" + "e" * 32,
            env_var="OPENROUTER_API_KEY",
            due_in_days=30,
        )
        summary = self.service.summary(self.token)
        bindings = {
            key["key_id"]: [
                binding["env_var"] for binding in key["bindings"]
            ]
            for key in summary["keys"]
        }
        self.assertEqual(
            bindings[first["key"]["key_id"]],
            ["OPENROUTER_API_KEY"],
        )
        self.assertEqual(
            bindings[second["key"]["key_id"]],
            ["OPENROUTER_API_KEY"],
        )
        self.assertNotIn("sk-or-v1-" + "e" * 32, json.dumps(summary))

    def test_delete_key_removes_local_state_without_provider_effect(self) -> None:
        added = self.add_openrouter_key()
        key_id = added["key"]["key_id"]
        self.service.stage_standby_key(
            self.token,
            selector=key_id,
            secret_value="sk-or-v1-" + "f" * 32,
            note="standby",
        )
        issued = self.service.issue_handoff_code(
            self.token,
            selector=key_id,
            description="delete fixture",
            ttl="30m",
        )
        self.assertTrue(issued["code"].startswith("krh1."))

        result = self.service.delete_key(
            self.token,
            selector=key_id,
            confirm=True,
        )

        self.assertTrue(result["ok"])
        self.assertEqual(result["secret_versions_deleted"], 2)
        self.assertEqual(result["provider_side_effect"], "none")
        self.assertEqual(result["secret_cleanup_state"], "deleted")
        summary = self.service.summary(self.token)
        self.assertEqual(summary["counts"]["total"], 0)
        self.assertEqual(self.secrets.values, {})
        self.assertEqual(
            summary["rotation_adapters"][0]["bound_key_count"], 0
        )
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            key_count = connection.execute(
                "SELECT COUNT(*) AS count FROM keys"
            ).fetchone()["count"]
            handoff_count = connection.execute(
                "SELECT COUNT(*) AS count FROM handoff_codes"
            ).fetchone()["count"]
            binding_count = connection.execute(
                "SELECT COUNT(*) AS count FROM key_rotation_bindings"
            ).fetchone()["count"]
            audit = connection.execute(
                """
                SELECT metadata_json
                FROM audit_events
                WHERE action = 'key.delete'
                ORDER BY rowid DESC
                LIMIT 1
                """
            ).fetchone()
        self.assertEqual(key_count, 0)
        self.assertEqual(handoff_count, 0)
        self.assertEqual(binding_count, 0)
        self.assertEqual(
            json.loads(audit["metadata_json"])["provider_side_effect"],
            "none",
        )

    def test_delete_requires_confirmation_and_available_key(self) -> None:
        with self.assertRaises(OperatorInputInvalidError):
            self.service.delete_key(
                self.token,
                selector="openrouter-production",
                confirm=False,
            )
        self.assertEqual(self.secrets.values, {})

    def test_edit_binds_existing_key_and_detaches_to_manual(self) -> None:
        added = self.service.add_key(
            self.token,
            key_name="openrouter-edit-bind",
            provider_id="openrouter",
            secret_value="sk-or-v1-" + "v" * 32,
            due_in_days=30,
        )
        key_id = added["key"]["key_id"]
        bound = self.service.update_key_metadata(
            self.token,
            selector=key_id,
            key_name="openrouter-edit-bind",
            label="bound",
            env_var="",
            adapter_id=self.adapter_id,
        )
        self.assertEqual(
            bound["rotation_binding"]["adapter_id"],
            self.adapter_id,
        )
        summary = self.service.summary(self.token)
        item = next(
            key for key in summary["keys"] if key["key_id"] == key_id
        )
        self.assertTrue(item["rotation_ready"])
        self.assertEqual(
            item["rotation_binding"]["adapter_id"],
            self.adapter_id,
        )

        detached = self.service.update_key_metadata(
            self.token,
            selector=key_id,
            key_name="openrouter-edit-bind",
            label="manual",
            env_var="",
            adapter_id="",
        )
        self.assertIsNone(detached["rotation_binding"])
        summary = self.service.summary(self.token)
        item = next(
            key for key in summary["keys"] if key["key_id"] == key_id
        )
        self.assertFalse(item["rotation_ready"])
        self.assertEqual(item["rotation_reason"], "adapter-not-bound")
        self.assertEqual(item["rotation_capability"], "manual")

    def test_binding_rejects_mismatched_provider_and_invalid_adapter(self) -> None:
        with self.assertRaises(RotationBindingInvalidError):
            self.service.add_key(
                self.token,
                key_name="wrong-provider",
                provider_id="cloudflare",
                secret_value="cfat_" + "w" * 32,
                adapter_id=self.adapter_id,
                due_in_days=30,
            )
        with self.assertRaises(RotationBindingInvalidError):
            self.service.add_key(
                self.token,
                key_name="missing-adapter",
                provider_id="openrouter",
                secret_value="sk-or-v1-" + "x" * 32,
                adapter_id="adapter_" + "0" * 16,
                due_in_days=30,
            )

    def test_adapter_creation_and_removal_are_metadata_only(self) -> None:
        self.add_openrouter_key()
        with self.assertRaises(RotationAdapterConflictError):
            self.service.remove_rotation_adapter(
                self.token,
                adapter_id=self.adapter_id,
            )
        management_secret = "management-" + "n" * 32
        created = self.service.create_rotation_adapter(
            self.token,
            adapter_name="openrouter-secondary",
            provider_preset_id="openrouter",
            secret_value=management_secret,
        )
        adapter_id = created["adapter"]["adapter_id"]
        self.assertNotIn(management_secret, json.dumps(created))
        summary = self.service.summary(self.token)
        self.assertNotIn(management_secret, json.dumps(summary))
        self.assertIn(
            adapter_id,
            {
                adapter["adapter_id"]
                for adapter in summary["rotation_adapters"]
            },
        )

        with self.assertRaises(RotationAdapterConflictError):
            self.service.create_rotation_adapter(
                self.token,
                adapter_name="openrouter-secondary",
                provider_preset_id="openrouter",
                secret_value="management-" + "o" * 32,
            )

        removed = self.service.remove_rotation_adapter(
            self.token,
            adapter_id=adapter_id,
        )
        self.assertTrue(removed["removed"])
        self.assertFalse(self.adapter_stores.stores[
            f"keyrotator.rotation-adapter.{adapter_id}"
        ].page_value)

    def test_invalid_adapter_management_key_is_not_stored(self) -> None:
        self.management_validator.error = ProviderCredentialInvalidError(
            "invalid"
        )
        with self.assertRaises(RotationAdapterInvalidError):
            self.service.create_rotation_adapter(
                self.token,
                adapter_name="openrouter-invalid",
                provider_preset_id="openrouter",
                secret_value="management-" + "i" * 32,
            )
        self.assertNotIn(
            "management-" + "i" * 32,
            {
                store.page_value
                for store in self.adapter_stores.stores.values()
            },
        )

    def test_cli_import_source_is_recorded_without_secret(self) -> None:
        secret = "synthetic-provider-secret-" + ("c" * 32)
        result = self.service.add_key(
            self.token,
            key_name="cli-import-key",
            provider_id="example",
            secret_value=secret,
            env_var="EXAMPLE_API_KEY",
            due_in_days=30,
            source="cli-import",
        )

        self.assertNotIn(secret, json.dumps(result))
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            key = connection.execute(
                "SELECT metadata_json FROM keys WHERE key_name = ?",
                ("cli-import-key",),
            ).fetchone()
            audit = connection.execute(
                """
                SELECT metadata_json
                FROM audit_events
                WHERE action = 'key.import'
                ORDER BY rowid DESC
                LIMIT 1
                """
            ).fetchone()

        metadata = json.loads(key["metadata_json"])
        audit_metadata = json.loads(audit["metadata_json"])
        self.assertEqual(metadata["operator"]["source"], "cli-import")
        self.assertEqual(audit_metadata["source"], "cli-import")
        self.assertNotIn(secret, key["metadata_json"])
        self.assertNotIn(secret, audit["metadata_json"])

    def test_duplicate_key_rolls_back_without_storing_second_secret(self) -> None:
        self.add_openrouter_key()
        second_secret = "sk-or-v1-" + "b" * 32
        with self.assertRaises(OperatorKeyConflictError):
            self.service.add_key(
                self.token,
                key_name="openrouter-production",
                provider_id="openrouter",
                secret_value=second_secret,
                env_var=None,
                due_in_days=30,
            )
        self.assertEqual(len(self.secrets.values), 1)
        self.assertNotIn(second_secret, self.secrets.values.values())

    def test_management_key_is_validated_stored_and_removed_without_output(
        self,
    ) -> None:
        self.add_openrouter_key()
        management_secret = "management-" + "m" * 32
        with patch.dict(
            os.environ,
            {OPENROUTER_MANAGEMENT_KEY_ENV: ""},
            clear=False,
        ):
            result = self.service.set_openrouter_management_key(
                self.token,
                secret_value=management_secret,
            )
            summary = self.service.summary(self.token)
            self.assertEqual(
                summary["openrouter_management_key_source"],
                "page-keychain",
            )
            self.assertTrue(summary["counts"]["rotation_ready"])
            self.assertEqual(
                self.management_keys.page_value,
                management_secret,
            )
            self.assertNotIn(management_secret, json.dumps(result))
            self.assertNotIn(management_secret, json.dumps(summary))
            self.assertNotIn(
                management_secret.encode(),
                self.database.read_bytes(),
            )
            removed = self.service.remove_openrouter_management_key(
                self.token
            )
        self.assertFalse(
            removed["openrouter_management_key_present"]
        )
        self.assertIsNone(removed["openrouter_management_key_source"])
        self.assertIsNone(self.management_keys.page_value)

    def test_invalid_management_key_is_not_stored(self) -> None:
        self.management_validator.error = ProviderCredentialInvalidError(
            "invalid"
        )
        with self.assertRaises(OpenRouterManagementKeyInvalidError):
            self.service.set_openrouter_management_key(
                self.token,
                secret_value="management-" + "x" * 32,
            )
        self.assertIsNone(self.management_keys.page_value)

    def test_manual_standby_is_staged_and_activated_with_cleanup_warning(self) -> None:
        first_secret = "manual-provider-" + "a" * 24
        second_secret = "manual-provider-" + "b" * 24
        self.service.add_key(
            self.token,
            key_name="manual-production",
            provider_id="example-provider",
            secret_value=first_secret,
            env_var="EXAMPLE_API_KEY",
            due_in_days=1,
        )
        self.clock.advance(days=2)
        self.assertEqual(
            self.service.summary(self.token)["counts"]["due"],
            1,
        )

        staged = self.service.stage_standby_key(
            self.token,
            selector="manual-production",
            secret_value=second_secret,
            note="replace before the Provider console cleanup",
        )
        self.assertEqual(staged["standby"]["version"], 2)
        summary = self.service.summary(self.token)
        self.assertEqual(summary["keys"][0]["standby"]["version"], 2)
        self.assertEqual(
            summary["keys"][0]["standby"]["note"],
            "replace before the Provider console cleanup",
        )
        self.assertNotIn(second_secret, json.dumps(summary))

        activated = self.service.activate_standby_key(
            self.token,
            selector="manual-production",
        )
        self.assertEqual(activated["rotation"]["active_version"], 2)
        self.assertEqual(
            activated["rotation"]["cleanup_state"],
            "provider-delete-required",
        )
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            key = connection.execute(
                "SELECT active_version, next_due FROM keys"
            ).fetchone()
            states = connection.execute(
                """
                SELECT version, state
                FROM rotation_versions
                ORDER BY version
                """
            ).fetchall()
        self.assertEqual(key["active_version"], 2)
        self.assertEqual(key["next_due"], "2026-12-12T08:00:00Z")
        self.assertEqual(
            [(row["version"], row["state"]) for row in states],
            [(1, "manual-retired"), (2, "active")],
        )

    def test_due_scan_reminds_manual_key_without_rotation(self) -> None:
        self.service.add_key(
            self.token,
            key_name="manual-due",
            provider_id="example-provider",
            secret_value="manual-due-" + "d" * 24,
            due_in_days=1,
        )
        self.clock.advance(days=2)

        result = self.service.run_due_rotations(
            self.token,
            limit=5,
            dry_run=False,
        )

        self.assertEqual(result["attempted"], 0)
        self.assertEqual(result["rotated"], [])
        self.assertEqual(
            result["manual_reminders"][0]["reason_code"],
            "manual-due",
        )
        self.assertEqual(self.rotation.plan_calls, [])
        self.assertEqual(self.rotation.apply_calls, [])

    def test_key_metadata_edit_updates_name_label_and_binding(
        self,
    ) -> None:
        alpha = self.service.add_key(
            self.token,
            key_name="editable-alpha",
            provider_id="alpha-provider",
            secret_value="edit-" + "a" * 32,
            env_var="EDIT_ALPHA_KEY",
            due_in_days=30,
        )
        beta = self.service.add_key(
            self.token,
            key_name="editable-beta",
            provider_id="beta-provider",
            secret_value="edit-" + "b" * 32,
            env_var="EDIT_BETA_KEY",
            due_in_days=30,
        )
        key_id = alpha["key"]["key_id"]
        updated = self.service.update_key_metadata(
            self.token,
            selector=key_id,
            key_name="editable-renamed",
            label="生产环境",
            env_var="EDIT_PROD_KEY",
        )
        self.assertEqual(updated["key"]["key_name"], "editable-renamed")
        summary = self.service.summary(self.token)
        item = next(
            key for key in summary["keys"] if key["key_id"] == key_id
        )
        self.assertEqual(item["key_name"], "editable-renamed")
        self.assertEqual(item["label"], "生产环境")
        self.assertEqual(
            [binding["env_var"] for binding in item["bindings"]],
            ["EDIT_PROD_KEY"],
        )

        with self.assertRaises(OperatorKeyConflictError):
            self.service.update_key_metadata(
                self.token,
                selector=key_id,
                key_name="editable-beta",
                label="生产环境",
                env_var="EDIT_PROD_KEY",
            )

        removed = self.service.update_key_metadata(
            self.token,
            selector=key_id,
            key_name="editable-renamed",
            label="生产环境",
            env_var="",
        )
        self.assertIsNone(removed["key"]["env_var"])
        summary = self.service.summary(self.token)
        item = next(
            key for key in summary["keys"] if key["key_id"] == key_id
        )
        self.assertEqual(item["bindings"], [])

    def test_described_handoff_code_is_hash_only_and_revocable(self) -> None:
        self.add_openrouter_key()
        issued = self.service.issue_handoff_code(
            self.token,
            selector="openrouter-production",
            description="交给 makucut-keys 做零费用联调，仅限本次任务",
            ttl="30m",
        )
        code = str(issued["code"])
        self.assertTrue(code.startswith("krh1."))
        self.assertEqual(
            issued["code_delivery"]["state"],
            "shown-once",
        )
        summary = self.service.summary(self.token)
        encoded_summary = json.dumps(summary, sort_keys=True)
        self.assertNotIn(code, encoded_summary)
        self.assertEqual(
            summary["handoff_codes"][0]["description"],
            "交给 makucut-keys 做零费用联调，仅限本次任务",
        )
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            code_row = connection.execute(
                "SELECT code_id, code_hash FROM handoff_codes"
            ).fetchone()
            description_row = connection.execute(
                "SELECT description FROM handoff_code_descriptions"
            ).fetchone()
        self.assertEqual(
            code_row["code_hash"],
            hashlib.sha256(code.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(
            description_row["description"],
            "交给 makucut-keys 做零费用联调，仅限本次任务",
        )
        stored_record = HandoffCodeRepository(self.database).list()[0]
        self.assertNotIn("description", stored_record.metadata())
        self.assertNotIn(code.encode(), self.database.read_bytes())

        revoked = self.service.revoke_handoff_code(
            self.token,
            code_id=code_row["code_id"],
        )
        self.assertEqual(revoked["handoff_code"]["status"], "revoked")
        self.assertNotIn(
            code,
            json.dumps(self.service.summary(self.token), sort_keys=True),
        )

    def test_rotation_output_omits_resource_ids_and_refreshes_due(
        self,
    ) -> None:
        self.add_openrouter_key()
        plan = self.service.plan_rotation(
            self.token,
            selector="openrouter-production",
        )
        self.assertNotIn("previous_key_id", json.dumps(plan))
        digest = plan["plan"]["plan_digest"]
        applied = self.service.apply_rotation(
            self.token,
            selector="openrouter-production",
            plan_digest=digest,
            idempotency_id="operator-test-0001",
        )
        encoded = json.dumps(applied)
        self.assertNotIn("must-not-return", encoded)
        self.assertEqual(applied["rotation"]["cleanup_state"], "revoked")
        self.assertEqual(
            applied["rotation"]["next_due"],
            "2027-01-08T08:00:00Z",
        )

    def test_description_rejects_obvious_credential_content(self) -> None:
        self.add_openrouter_key()
        with self.assertRaises(HandoffDescriptionInvalidError):
            self.service.issue_handoff_code(
                self.token,
                selector="openrouter-production",
                description="sk-or-v1-" + "x" * 32,
                ttl="30m",
            )


class FakeProviderTransport:
    def __init__(
        self,
        responses: Mapping[
            tuple[str, str],
            list[ProviderHttpResponse],
        ],
    ) -> None:
        self.responses = {
            key: list(value) for key, value in responses.items()
        }
        self.calls: list[tuple[str, str]] = []

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Mapping[str, object] | None = None,
    ) -> ProviderHttpResponse:
        del headers, body
        path = url.removeprefix("https://openrouter.ai/api/v1")
        self.calls.append((method, path))
        return self.responses[(method, path)].pop(0)


class OpenRouterInspectionTests(unittest.TestCase):
    def test_management_credential_validation_returns_metadata_only_count(
        self,
    ) -> None:
        transport = FakeProviderTransport(
            {
                ("GET", "/keys"): [
                    ProviderHttpResponse(
                        status=200,
                        body={
                            "data": [
                                {"hash": "one"},
                                {"hash": "two"},
                                {"hash": "three"},
                            ]
                        },
                    )
                ],
            }
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            management_credential=lambda: None,
        )
        self.assertEqual(
            adapter.validate_management_credential(
                SecretMaterial("management-key-value")
            ),
            3,
        )

    def test_credentials_are_verified_and_resource_link_is_non_secret(self) -> None:
        transport = FakeProviderTransport(
            {
                ("GET", "/key"): [
                    ProviderHttpResponse(
                        status=200,
                        body={
                            "data": {
                                "is_management_key": False,
                                "is_provisioning_key": False,
                                "label": "sk-or-v1-prefix...suffix",
                                "limit": 20,
                                "limit_remaining": 19,
                                "usage": 1,
                                "workspace_id": "workspace-test",
                            }
                        },
                    )
                ],
                ("GET", "/keys"): [
                    ProviderHttpResponse(
                        status=200,
                        body={
                            "data": [
                                {
                                    "hash": "provider-resource-hash",
                                    "label": "sk-or-v1-prefix...suffix",
                                    "name": "Production",
                                    "workspace_id": "workspace-test",
                                }
                            ]
                        },
                    )
                ],
            }
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            management_credential=lambda: SecretMaterial(
                "synthetic-management-key"
            ),
        )
        inspection = adapter.inspect_credential(
            SecretMaterial("sk-or-v1-" + "s" * 32)
        )
        self.assertEqual(
            inspection.resource_id,
            "provider-resource-hash",
        )
        self.assertEqual(inspection.provider_name, "Production")
        self.assertNotIn("label", inspection.metadata)
        self.assertEqual(transport.calls, [("GET", "/key"), ("GET", "/keys")])

    def test_management_key_cannot_be_imported_as_a_regular_key(self) -> None:
        transport = FakeProviderTransport(
            {
                ("GET", "/key"): [
                    ProviderHttpResponse(
                        status=200,
                        body={
                            "data": {
                                "is_management_key": True,
                                "is_provisioning_key": False,
                            }
                        },
                    )
                ]
            }
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            management_credential=lambda: None,
        )
        with self.assertRaises(ProviderCredentialInvalidError):
            adapter.inspect_credential(
                SecretMaterial("management-key-value")
            )


class ManagementKeyStoreTests(unittest.TestCase):
    def test_page_key_precedes_environment_and_falls_back_after_removal(
        self,
    ) -> None:
        keychain = MemoryKeychain()
        store = OpenRouterManagementKeyStore(
            keychain=keychain,
            environ={
                OPENROUTER_MANAGEMENT_KEY_ENV: "environment-management-key"
            },
        )
        self.assertEqual(store.source(), "environment")
        self.assertEqual(
            store.credential().reveal(),
            "environment-management-key",
        )

        store.set("page-management-key")
        self.assertEqual(store.source(), "page-keychain")
        self.assertEqual(
            store.credential().reveal(),
            "page-management-key",
        )
        self.assertIn(
            OPENROUTER_MANAGEMENT_KEYCHAIN_SERVICE,
            keychain.values,
        )

        store.remove()
        self.assertEqual(store.source(), "environment")
        self.assertEqual(
            store.credential().reveal(),
            "environment-management-key",
        )


class OperatorHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        self.clock = MutableClock()
        self.token = "http-operator-session-" + ("h" * 40)
        self.secrets = MemorySecretStore()
        self.management_keys = MemoryManagementKeyStore()
        self.adapter_stores = MemoryAdapterStoreFactory()
        self.management_validator = StaticManagementKeyValidator()
        self.inspector = StaticKeyInspector()
        self.session_manager = SessionManager(
            self.database,
            clock=self.clock,
            token_factory=lambda: self.token,
        )
        self.service = LocalOperatorService(
            self.database,
            authenticator=SuccessfulAuthenticator(),
            session_manager=self.session_manager,
            secret_store=self.secrets,
            keychain=self.secrets,
            management_key_store=self.management_keys,
            adapter_store_factory=self.adapter_stores,
            management_key_validator=self.management_validator,
            key_inspector=self.inspector,
            rotation_service=RotationStub(),
            platform_name="Darwin",
            clock=self.clock,
        )
        self.server = make_operator_server(self.service, port=0)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        self.thread.start()
        self.port = int(self.server.server_address[1])

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(
        self,
        method: str,
        path: str,
        *,
        body: object | None = None,
        cookie: str | None = None,
        origin: bool = True,
        marker: bool = True,
    ) -> tuple[int, Mapping[str, str], str]:
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=5,
        )
        headers: dict[str, str] = {}
        if origin:
            headers["Origin"] = f"http://127.0.0.1:{self.port}"
        if marker:
            headers[REQUEST_MARKER] = "1"
        if cookie:
            headers["Cookie"] = cookie
        encoded: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            encoded = json.dumps(body).encode("utf-8")
        try:
            connection.request(method, path, body=encoded, headers=headers)
            response = connection.getresponse()
            data = response.read().decode("utf-8")
            return response.status, dict(response.getheaders()), data
        finally:
            connection.close()

    def login_cookie(self) -> str:
        status, headers, body = self.request(
            "POST",
            "/api/session/login",
            body={},
        )
        self.assertEqual(status, 200)
        self.assertNotIn(self.token, body)
        cookie = SimpleCookie(headers["Set-Cookie"])[SESSION_COOKIE]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Strict")
        return f"{SESSION_COOKIE}={cookie.value}"

    def test_page_and_write_flow_are_loopback_only_and_secret_safe(self) -> None:
        status, headers, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Keyrotator 本机控制台", page)
        self.assertIn("交接码", page)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

        status, _headers, body = self.request("GET", "/api/summary")
        self.assertEqual(status, 401)
        self.assertIn("AUTH_REQUIRED", body)
        status, _headers, body = self.request("GET", "/api/session")
        self.assertEqual(status, 401)
        self.assertIn("HUMAN_SESSION_REQUIRED", body)

        cookie = self.login_cookie()
        secret = "sk-or-v1-" + "q" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/keys",
            body={
                "key_name": "openrouter-http",
                "provider_id": "openrouter",
                "secret_value": secret,
                "env_var": "OPENROUTER_API_KEY",
                "due_in_days": 30,
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        self.assertNotIn(secret, body)

        status, _headers, body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        self.assertEqual(json.loads(body)["counts"]["total"], 1)

        second_secret = "sk-or-v1-" + "r" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/keys",
            body={
                "key_name": "cross-origin",
                "provider_id": "openrouter",
                "secret_value": second_secret,
                "due_in_days": 30,
            },
            cookie=cookie,
            origin=False,
        )
        self.assertEqual(status, 403)
        self.assertNotIn(second_secret, body)
        self.assertEqual(len(self.secrets.values), 1)

    def test_handoff_code_can_be_issued_and_revoked_from_page(
        self,
    ) -> None:
        cookie = self.login_cookie()
        self.service.add_key(
            self.token,
            key_name="openrouter-handoff",
            provider_id="openrouter",
            secret_value="sk-or-v1-" + "t" * 32,
            due_in_days=30,
        )
        status, _headers, body = self.request(
            "POST",
            "/api/handoffs",
            body={
                "selector": "openrouter-handoff",
                "description": "交给受委托 Agent 做一次联调",
                "ttl": "30m",
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        payload = json.loads(body)
        code = payload["code"]
        code_id = payload["handoff_code"]["code_id"]
        self.assertTrue(code.startswith("krh1."))
        self.assertEqual(
            payload["handoff_code"]["description"],
            "交给受委托 Agent 做一次联调",
        )

        status, _headers, summary_body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(code, summary_body)
        self.assertEqual(
            json.loads(summary_body)["handoff_codes"][0]["description"],
            "交给受委托 Agent 做一次联调",
        )

        status, _headers, body = self.request(
            "POST",
            "/api/handoffs/revoke",
            body={"code_id": code_id},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body)["handoff_code"]["status"],
            "revoked",
        )

    def test_management_key_setup_and_removal_through_page_api(self) -> None:
        cookie = self.login_cookie()
        secret = "management-" + "p" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/management/openrouter",
            body={"secret_value": secret},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        payload = json.loads(body)
        self.assertEqual(payload["management_key_count"], 3)
        self.assertEqual(
            payload["openrouter_management_key_source"],
            "page-keychain",
        )

        status, _headers, summary_body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(secret, summary_body)
        self.assertEqual(
            json.loads(summary_body)[
                "openrouter_management_key_source"
            ],
            "page-keychain",
        )

        status, _headers, body = self.request(
            "POST",
            "/api/management/openrouter/remove",
            body={},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        self.assertFalse(
            json.loads(body)["openrouter_management_key_present"]
        )

    def test_rotation_adapter_and_key_binding_through_page_api(self) -> None:
        cookie = self.login_cookie()
        management_secret = "management-" + "a" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/rotation/adapters",
            body={
                "adapter_name": "openrouter-http-adapter",
                "provider_preset_id": "openrouter",
                "secret_value": management_secret,
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        self.assertNotIn(management_secret, body)
        adapter_id = json.loads(body)["adapter"]["adapter_id"]

        key_secret = "sk-or-v1-" + "a" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/keys",
            body={
                "key_name": "openrouter-bound-http",
                "provider_id": "openrouter",
                "adapter_id": adapter_id,
                "secret_value": key_secret,
                "due_in_days": 30,
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        self.assertNotIn(key_secret, body)
        payload = json.loads(body)
        self.assertTrue(payload["key"]["rotation_ready"])

        status, _headers, summary_body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        summary = json.loads(summary_body)
        self.assertNotIn(management_secret, summary_body)
        self.assertNotIn(key_secret, summary_body)
        self.assertEqual(
            summary["keys"][0]["rotation_binding"]["adapter_id"],
            adapter_id,
        )
        self.assertEqual(summary["counts"]["rotation_ready"], 1)

        with database_connection(self.database) as connection:
            connection.execute(
                """
                UPDATE keys
                SET next_due = '2026-12-09T07:00:00Z'
                WHERE key_name = 'openrouter-bound-http'
                """
            )
            connection.commit()
        status, _headers, body = self.request(
            "POST",
            "/api/rotation/run-due",
            body={"limit": 5, "dry_run": False},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["attempted"], 1)
        self.assertEqual(len(result["rotated"]), 1)
        self.assertNotIn(management_secret, body)
        self.assertNotIn(key_secret, body)

    def test_key_delete_through_page_api(self) -> None:
        cookie = self.login_cookie()
        secret = "sk-or-v1-" + "b" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/keys",
            body={
                "key_name": "delete-through-http",
                "provider_id": "openrouter",
                "secret_value": secret,
                "due_in_days": 30,
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        key_id = json.loads(body)["key"]["key_id"]

        status, _headers, body = self.request(
            "POST",
            "/api/keys/delete",
            body={"selector": key_id, "confirm": True},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        self.assertEqual(
            json.loads(body)["provider_side_effect"],
            "none",
        )

        status, _headers, body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        self.assertEqual(json.loads(body)["counts"]["total"], 0)

    def test_agent_registration_group_authorization_and_revocation(
        self,
    ) -> None:
        cookie = self.login_cookie()
        alpha = self.service.add_key(
            self.token,
            key_name="group-alpha",
            provider_id="alpha-provider",
            secret_value="alpha-" + "a" * 32,
            env_var="ALPHA_API_KEY",
            due_in_days=30,
        )
        beta = self.service.add_key(
            self.token,
            key_name="group-beta",
            provider_id="beta-provider",
            secret_value="beta-" + "b" * 32,
            env_var="BETA_API_KEY",
            due_in_days=30,
        )

        status, _headers, body = self.request(
            "POST",
            "/api/agents/register",
            body={"name": "group-worker"},
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        registered = json.loads(body)
        credential = registered["credential"]
        self.assertNotIn(
            credential.encode(),
            self.database.read_bytes(),
        )

        status, _headers, body = self.request(
            "POST",
            "/api/groups",
            body={
                "name": "makucut-dev",
                "key_ids": [
                    alpha["key"]["key_id"],
                    beta["key"]["key_id"],
                ],
            },
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body)["group"]["key_count"],
            2,
        )

        status, _headers, body = self.request(
            "POST",
            "/api/agents/authorize",
            body={
                "agent_name": "group-worker",
                "group_name": "makucut-dev",
                "allowed_actions": ["inventory", "exec"],
            },
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(credential, body)

        authorizer = Authorizer(self.database)
        identity = authorizer.authenticate_agent(credential)
        inventory = authorizer.inventory(identity)
        self.assertEqual(inventory["count"], 2)
        self.assertEqual(
            {key["key_name"] for key in inventory["keys"]},
            {"group-alpha", "group-beta"},
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_exec_command(
            [
                "--key",
                "group-alpha",
                "--key",
                "group-beta",
                "--",
                sys.executable,
                "-c",
                (
                    "import json,os;"
                    "print(json.dumps({"
                    "'alpha': bool(os.environ.get('ALPHA_API_KEY')),"
                    "'beta': bool(os.environ.get('BETA_API_KEY'))"
                    "}))"
                ),
            ],
            prog="keyrotator",
            authorizer=authorizer,
            secret_store=self.secrets,
            environ={AGENT_CREDENTIAL_ENV: credential},
            stdout=stdout,
            stderr=stderr,
        )
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {"alpha": True, "beta": True},
        )

        status, _headers, body = self.request(
            "POST",
            "/api/agents/authorize/clear",
            body={"agent_name": "group-worker"},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(authorizer.inventory(identity)["count"], 0)

        status, _headers, body = self.request(
            "POST",
            "/api/agents/authorize",
            body={
                "agent_name": "group-worker",
                "group_name": "makucut-dev",
                "allowed_actions": ["inventory", "exec"],
            },
            cookie=cookie,
        )
        self.assertEqual(status, 200)

        status, _headers, summary_body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(credential, summary_body)
        summary = json.loads(summary_body)
        self.assertEqual(summary["groups"][0]["name"], "makucut-dev")
        self.assertEqual(summary["agents"][0]["name"], "group-worker")

        status, _headers, body = self.request(
            "POST",
            "/api/groups/delete",
            body={"name": "makucut-dev"},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body)["group"]["agent_count_revoked"],
            1,
        )
        self.assertEqual(authorizer.inventory(identity)["count"], 0)

    def test_group_namespace_does_not_expose_or_delete_project_scope(
        self,
    ) -> None:
        cookie = self.login_cookie()
        alpha = self.service.add_key(
            self.token,
            key_name="namespace-alpha",
            provider_id="alpha-provider",
            secret_value="namespace-" + "a" * 32,
            env_var="NAMESPACE_API_KEY",
            due_in_days=30,
        )
        key_id = alpha["key"]["key_id"]
        with database_connection(self.database) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO key_scope_memberships (
                    key_id, scope_type, scope_value
                )
                VALUES (?, 'project', 'existing-project')
                """,
                (key_id,),
            )
            connection.commit()

        status, _headers, body = self.request(
            "POST",
            "/api/groups",
            body={"name": "visual-group", "key_ids": [key_id]},
            cookie=cookie,
        )
        self.assertEqual(status, 200)

        status, _headers, summary_body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        summary = json.loads(summary_body)
        self.assertEqual(
            {group["name"] for group in summary["groups"]},
            {"visual-group"},
        )

        status, _headers, _body = self.request(
            "POST",
            "/api/groups/delete",
            body={"name": "visual-group"},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            preserved = connection.execute(
                """
                SELECT 1
                FROM key_scope_memberships
                WHERE key_id = ?
                  AND scope_type = 'project'
                  AND scope_value = 'existing-project'
                """,
                (key_id,),
            ).fetchone()
        self.assertIsNotNone(preserved)

    def test_agent_authorization_handoff_is_on_demand_and_rotates(
        self,
    ) -> None:
        self.clock.current = datetime.now(UTC)
        cookie = self.login_cookie()
        alpha = self.service.add_key(
            self.token,
            key_name="auth-handoff-alpha",
            provider_id="alpha-provider",
            secret_value="auth-" + "a" * 32,
            env_var="AUTH_HANDOFF_KEY",
            due_in_days=30,
        )
        beta = self.service.add_key(
            self.token,
            key_name="auth-handoff-beta",
            provider_id="beta-provider",
            secret_value="auth-" + "b" * 32,
            env_var="AUTH_HANDOFF_BETA_KEY",
            due_in_days=30,
        )
        status, _headers, body = self.request(
            "POST",
            "/api/groups",
            body={
                "name": "auth-handoff",
                "key_ids": [
                    alpha["key"]["key_id"],
                    beta["key"]["key_id"],
                ],
            },
            cookie=cookie,
        )
        self.assertEqual(status, 200)

        status, _headers, body = self.request(
            "POST",
            "/api/agents/enrollments",
            body={
                "agent_name": "auth-worker",
                "group_name": "auth-handoff",
                "allowed_actions": ["inventory", "get", "exec"],
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201, body)
        created = json.loads(body)
        enrollment_id = created["enrollment"]["enrollment_id"]
        self.assertNotIn("receive_code", created)
        self.assertEqual(created["enrollment"]["status"], "created")
        self.assertFalse(created["enrollment"]["receive_code_issued"])

        status, _headers, body = self.request(
            "POST",
            "/api/agents/enrollments/receive-code",
            body={"enrollment_id": enrollment_id, "ttl_seconds": 600},
            cookie=cookie,
        )
        self.assertEqual(status, 201, body)
        receive_code = json.loads(body)["receive_code"]
        self.assertTrue(receive_code.startswith("kre1."))
        self.assertNotIn(receive_code.encode(), self.database.read_bytes())

        read_fd, write_fd = os.pipe()
        try:
            code = run_agents_command(
                [
                    "redeem",
                    "--receive-code-stdin",
                    "--credential-fd",
                    str(write_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ],
                prog="keyrotator",
                stdin=io.StringIO(receive_code + "\n"),
            )
        finally:
            os.close(write_fd)
        try:
            first_credential = (
                os.read(read_fd, 4096).decode("ascii").strip()
            )
        finally:
            os.close(read_fd)
        self.assertEqual(code, 0)
        authorizer = Authorizer(self.database)
        identity = authorizer.authenticate_agent(first_credential)
        self.assertEqual(authorizer.inventory(identity)["count"], 2)

        status, _headers, body = self.request(
            "POST",
            "/api/agents/credentials/handoff",
            body={"agent_name": "auth-worker", "ttl_seconds": 600},
            cookie=cookie,
        )
        self.assertEqual(status, 201, body)
        handoff_code = json.loads(body)["receive_code"]
        self.assertTrue(handoff_code.startswith("kre1."))

        broken_read, broken_write = os.pipe()
        os.close(broken_read)
        try:
            code = run_agents_command(
                [
                    "redeem",
                    "--receive-code-stdin",
                    "--credential-fd",
                    str(broken_write),
                    "--db",
                    str(self.database),
                    "--json",
                ],
                prog="keyrotator",
                stdin=io.StringIO(handoff_code + "\n"),
            )
        finally:
            os.close(broken_write)
        self.assertEqual(code, 1)
        self.assertEqual(
            authorizer.authenticate_agent(first_credential).agent_id,
            identity.agent_id,
        )

        read_fd, write_fd = os.pipe()
        try:
            code = run_agents_command(
                [
                    "redeem",
                    "--receive-code-stdin",
                    "--credential-fd",
                    str(write_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ],
                prog="keyrotator",
                stdin=io.StringIO(handoff_code + "\n"),
            )
        finally:
            os.close(write_fd)
        try:
            second_credential = (
                os.read(read_fd, 4096).decode("ascii").strip()
            )
        finally:
            os.close(read_fd)
        self.assertEqual(code, 0)
        self.assertNotEqual(second_credential, first_credential)
        with self.assertRaises(Exception):
            authorizer.authenticate_agent(first_credential)
        rotated_identity = authorizer.authenticate_agent(second_credential)
        inventory = authorizer.inventory(rotated_identity)
        self.assertEqual(inventory["count"], 2)

        summary = self.service.summary(self.token)
        self.assertNotIn(handoff_code, json.dumps(summary))
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            redeemed = connection.execute(
                """
                SELECT redeemed_at
                FROM agent_authorization_codes
                WHERE receive_code_hash = ?
                """,
                (hashlib.sha256(handoff_code.encode("ascii")).hexdigest(),),
            ).fetchone()
        self.assertIsNotNone(redeemed["redeemed_at"])

    def test_host_header_and_request_size_are_rejected(self) -> None:
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=5,
        )
        try:
            connection.putrequest("GET", "/", skip_host=True)
            connection.putheader("Host", "example.com")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode("utf-8")
        finally:
            connection.close()
        self.assertEqual(response.status, 403)
        self.assertIn("OPERATOR_LOOPBACK_ONLY", body)

        cookie = self.login_cookie()
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=5,
        )
        try:
            connection.putrequest("POST", "/api/keys")
            connection.putheader(
                "Origin",
                f"http://127.0.0.1:{self.port}",
            )
            connection.putheader(REQUEST_MARKER, "1")
            connection.putheader("Cookie", cookie)
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", "70000")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode("utf-8")
        finally:
            connection.close()
        self.assertEqual(response.status, 413)
        self.assertIn("OPERATOR_REQUEST_TOO_LARGE", body)


class OperatorCommandTests(unittest.TestCase):
    def test_default_operator_address_uses_stable_port(self) -> None:
        default = inspect.signature(serve_operator).parameters["port"].default
        self.assertEqual(default, 8766)

    def test_help_lists_operator_without_restoring_dashboard(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("operator", stdout.getvalue())

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            dashboard_code = main(["dashboard", "--json"])
        self.assertEqual(dashboard_code, 69)
        self.assertIn(
            "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED",
            stdout.getvalue(),
        )

    def test_auto_rotate_flags_are_forwarded_to_server(self) -> None:
        service = object()
        with patch(
            "keyrotator.cli.commands.operator.serve_operator",
            return_value=0,
        ) as serve:
            code = run_operator_command(
                [
                    "serve",
                    "--auto-rotate",
                    "--auto-rotate-interval-seconds",
                    "60",
                ],
                prog="keyrotator",
                service=service,
            )
        self.assertEqual(code, 0)
        self.assertTrue(serve.call_args.kwargs["auto_rotate"])
        self.assertEqual(
            serve.call_args.kwargs["auto_rotate_interval_seconds"],
            60,
        )


if __name__ == "__main__":
    unittest.main()
