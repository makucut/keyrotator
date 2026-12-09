from __future__ import annotations

import json
import tempfile
import unittest
from collections import defaultdict, deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

from keyrotator.access.authorizer import AuthorizationIdentity
from keyrotator.auth.agents import AgentService
from keyrotator.providers.models import (
    CreateRequest,
    ProviderKeyReference,
    ProviderResource,
    RevokeRequest,
    SecretMaterial,
    VerifyRequest,
)
from keyrotator.providers.openrouter import (
    OpenRouterRotationAdapter,
    ProviderHttpResponse,
)
from keyrotator.rotation.backends import BackendRegistration
from keyrotator.rotation.service import RotationService
from keyrotator.state.agents import PolicyRule
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database


BASE_URL = "https://provider.test/api/v1"
MANAGEMENT_SECRET = "synthetic-management-credential"
REPLACEMENT_SECRET = "sk-or-v1-synthetic-replacement-material"
OLD_RESOURCE = "a" * 64
NEW_RESOURCE = "b" * 64


class FakeProviderTransport:
    def __init__(
        self,
        responses: Mapping[
            tuple[str, str],
            deque[ProviderHttpResponse | Exception],
        ],
    ) -> None:
        self.responses = {
            key: deque(values) for key, values in responses.items()
        }
        self.calls: list[
            tuple[str, str, Mapping[str, str], Mapping[str, object] | None]
        ] = []

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Mapping[str, object] | None = None,
    ) -> ProviderHttpResponse:
        path = urlsplit(url).path
        self.calls.append((method, path, dict(headers), dict(body or {})))
        values = self.responses.get((method, path))
        if not values:
            raise AssertionError(f"unexpected Provider request {method} {path}")
        value = values.popleft()
        if isinstance(value, Exception):
            raise value
        return value


class FakeSecretStore:
    def __init__(self) -> None:
        self.values: dict[tuple[str, int], str] = {}

    def write(
        self,
        *,
        storage_service: str,
        version: int,
        value: str,
    ) -> None:
        self.values[(storage_service, version)] = value

    def delete(
        self,
        *,
        storage_service: str,
        version: int,
    ) -> None:
        self.values.pop((storage_service, version), None)


class FailingSecretStore(FakeSecretStore):
    def write(
        self,
        *,
        storage_service: str,
        version: int,
        value: str,
    ) -> None:
        del storage_service, version, value
        raise OSError("synthetic secure store failure")


def _responses(
    responses: Mapping[
        tuple[str, str],
        list[ProviderHttpResponse | Exception],
    ],
) -> dict[tuple[str, str], deque[ProviderHttpResponse | Exception]]:
    return {
        key: deque(values)
        for key, values in responses.items()
    }


class OpenRouterAdapterTests(unittest.TestCase):
    def test_create_copies_safe_key_policy_and_redacts_secret(self) -> None:
        transport = FakeProviderTransport(
            _responses(
                {
                    ("GET", f"/api/v1/keys/{OLD_RESOURCE}"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "include_byok_in_limit": True,
                                    "limit": 25.0,
                                    "limit_reset": "monthly",
                                    "workspace_id": "workspace-test",
                                }
                            },
                        )
                    ],
                    ("POST", "/api/v1/keys"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "key": REPLACEMENT_SECRET,
                                    "hash": NEW_RESOURCE,
                                }
                            },
                        )
                    ],
                }
            )
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            base_url=BASE_URL,
            management_credential=lambda: SecretMaterial(
                MANAGEMENT_SECRET
            ),
        )
        target = ProviderKeyReference(
            provider_id="openrouter",
            key_id="key-openrouter",
            current_resource_id=OLD_RESOURCE,
            current_version=1,
        )

        outcome = adapter.create(
            CreateRequest(
                target=target,
                request_id="idem-openrouter-0001",
            )
        )

        self.assertTrue(outcome.succeeded)
        self.assertEqual(outcome.resource.resource_id, NEW_RESOURCE)
        self.assertEqual(
            outcome.secret.reveal(),
            REPLACEMENT_SECRET,
        )
        self.assertNotIn(REPLACEMENT_SECRET, repr(outcome))
        self.assertNotIn(MANAGEMENT_SECRET, repr(outcome))
        create_call = transport.calls[-1]
        self.assertEqual(create_call[3], {
            "include_byok_in_limit": True,
            "limit": 25.0,
            "limit_reset": "monthly",
            "name": create_call[3]["name"],
            "workspace_id": "workspace-test",
        })
        self.assertNotIn(
            MANAGEMENT_SECRET,
            json.dumps(
                {
                    "resource": outcome.resource.resource_id,
                    "metadata": dict(outcome.resource.metadata),
                }
            ),
        )

    def test_verify_uses_replacement_key_and_rejects_management_key(self) -> None:
        candidate = SecretMaterial(REPLACEMENT_SECRET)
        target = ProviderKeyReference(
            provider_id="openrouter",
            key_id="key-openrouter",
        )
        transport = FakeProviderTransport(
            _responses(
                {
                    ("GET", "/api/v1/key"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "is_management_key": False,
                                    "label": "sk-or-v1-redacted",
                                }
                            },
                        )
                    ]
                }
            )
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            base_url=BASE_URL,
            management_credential=lambda: None,
        )

        outcome = adapter.verify(
            VerifyRequest(
                target=target,
                candidate=candidate,
                resource=ProviderResource(resource_id=NEW_RESOURCE),
            )
        )

        self.assertTrue(outcome.succeeded)
        self.assertTrue(outcome.verified)
        self.assertEqual(
            transport.calls[0][2]["Authorization"],
            f"Bearer {REPLACEMENT_SECRET}",
        )

    def test_revoke_is_idempotent_for_absent_resource(self) -> None:
        transport = FakeProviderTransport(
            _responses(
                {
                    ("DELETE", f"/api/v1/keys/{OLD_RESOURCE}"): [
                        ProviderHttpResponse(status=404, body={})
                    ]
                }
            )
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            base_url=BASE_URL,
            management_credential=lambda: SecretMaterial(
                MANAGEMENT_SECRET
            ),
        )
        target = ProviderKeyReference(
            provider_id="openrouter",
            key_id="key-openrouter",
        )
        outcome = adapter.revoke(
            RevokeRequest(
                target=target,
                resource=ProviderResource(resource_id=OLD_RESOURCE),
            )
        )

        self.assertTrue(outcome.succeeded)
        self.assertTrue(outcome.revoked)

    def test_create_fails_closed_when_existing_metadata_is_unavailable(
        self,
    ) -> None:
        transport = FakeProviderTransport(
            _responses(
                {
                    ("GET", f"/api/v1/keys/{OLD_RESOURCE}"): [
                        ProviderHttpResponse(status=404, body={})
                    ]
                }
            )
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            base_url=BASE_URL,
            management_credential=lambda: SecretMaterial(
                MANAGEMENT_SECRET
            ),
        )
        target = ProviderKeyReference(
            provider_id="openrouter",
            key_id="key-openrouter",
            current_resource_id=OLD_RESOURCE,
            current_version=1,
        )

        outcome = adapter.create(
            CreateRequest(
                target=target,
                request_id="idem-openrouter-missing-source",
            )
        )

        self.assertFalse(outcome.succeeded)
        self.assertEqual(
            [call[:2] for call in transport.calls],
            [("GET", f"/api/v1/keys/{OLD_RESOURCE}")],
        )


class OpenRouterRotationServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.database = root / "state.db"
        initialize_database(self.database)
        self.agent_service = AgentService(
            self.database,
            agent_id_factory=lambda: "agent-openrouter00000001",
        )
        self.issued = self.agent_service.register("openrouter-agent")
        self.agent_service.set_policy(
            self.issued.agent.agent_id,
            (
                PolicyRule(
                    scope_type="all",
                    scope_value="*",
                    allowed_actions=(
                        "inventory",
                        "rotation_plan",
                        "rotation_apply",
                    ),
                ),
            ),
        )
        self.storage_service = "keyrotator.test.openrouter"
        self._seed_key()
        self.secret_store = FakeSecretStore()

    def _seed_key(self) -> None:
        timestamp = "2026-12-09T00:00:00+00:00"
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, 'openrouter', 1, 'active', 1, ?, ?, NULL,
                        NULL, 'automatic', ?)
                """,
                (
                    "key-openrouter",
                    "openrouter/production",
                    self.storage_service,
                    timestamp,
                    json.dumps({"label": "openrouter production"}),
                ),
            )
            connection.execute(
                """
                INSERT INTO rotation_versions (
                    key_id, version, provider_resource_id, state,
                    created_at, verified_at, activated_at, retired_at,
                    rollback_until
                )
                VALUES (?, 1, ?, 'active', ?, ?, ?, NULL, NULL)
                """,
                (
                    "key-openrouter",
                    OLD_RESOURCE,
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
                VALUES (?, 'provider', 'openrouter')
                """,
                ("key-openrouter",),
            )
            connection.commit()

    def _service(
        self,
        transport: FakeProviderTransport,
    ) -> RotationService:
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            base_url=BASE_URL,
            management_credential=lambda: SecretMaterial(
                MANAGEMENT_SECRET
            ),
        )
        return RotationService(
            self.database,
            backends={
                "openrouter": BackendRegistration(
                    name="openrouter",
                    kind="provider-api",
                    adapter=adapter,
                    persist_secret=True,
                )
            },
            secret_store=self.secret_store,
            clock=lambda: datetime(2026, 12, 9, 1, tzinfo=UTC),
        )

    def identity(self) -> AuthorizationIdentity:
        return AuthorizationIdentity(
            principal_type="agent",
            agent_id=self.issued.agent.agent_id,
        )

    def test_apply_stores_secret_activates_local_key_and_cleans_old(self) -> None:
        transport = FakeProviderTransport(
            _responses(
                {
                    ("GET", f"/api/v1/keys/{OLD_RESOURCE}"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "limit": 10.0,
                                    "limit_reset": "daily",
                                    "workspace_id": "workspace-test",
                                }
                            },
                        )
                    ],
                    ("POST", "/api/v1/keys"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "key": REPLACEMENT_SECRET,
                                    "hash": NEW_RESOURCE,
                                }
                            },
                        )
                    ],
                    ("GET", "/api/v1/key"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "is_management_key": False,
                                    "label": "sk-or-v1-redacted",
                                }
                            },
                        )
                    ],
                    ("DELETE", f"/api/v1/keys/{OLD_RESOURCE}"): [
                        ProviderHttpResponse(
                            status=200,
                            body={"deleted": True},
                        )
                    ],
                }
            )
        )
        service = self._service(transport)
        planned = service.plan(
            self.identity(),
            selector="openrouter/production",
            backend_name="openrouter",
        )

        result = service.apply(
            self.identity(),
            selector="openrouter/production",
            backend_name="openrouter",
            plan_digest=str(planned["plan_digest"]),
            idempotency_id="idem-openrouter-apply-0001",
        )

        self.assertEqual(result["state"], "completed")
        self.assertEqual(result["cleanup_state"], "revoked")
        self.assertEqual(result["previous_key_id"], OLD_RESOURCE)
        self.assertEqual(result["next_key_id"], NEW_RESOURCE)
        self.assertEqual(
            self.secret_store.values[(self.storage_service, 2)],
            REPLACEMENT_SECRET,
        )
        self.assertNotIn(
            REPLACEMENT_SECRET,
            json.dumps(result, sort_keys=True),
        )
        self.assertNotIn(
            MANAGEMENT_SECRET,
            json.dumps(result, sort_keys=True),
        )
        self.assertEqual(
            [call[:2] for call in transport.calls],
            [
                ("GET", f"/api/v1/keys/{OLD_RESOURCE}"),
                ("POST", "/api/v1/keys"),
                ("GET", "/api/v1/key"),
                ("DELETE", f"/api/v1/keys/{OLD_RESOURCE}"),
            ],
        )
        with database_connection(self.database, read_only=True) as connection:
            key = connection.execute(
                """
                SELECT active_version
                FROM keys
                WHERE key_id = 'key-openrouter'
                """
            ).fetchone()
            versions = connection.execute(
                """
                SELECT version, provider_resource_id, state
                FROM rotation_versions
                WHERE key_id = 'key-openrouter'
                ORDER BY version
                """
            ).fetchall()
            audit = connection.execute(
                """
                SELECT action, result, metadata_json
                FROM audit_events
                ORDER BY occurred_at, rowid
                """
            ).fetchall()
        self.assertEqual(key["active_version"], 2)
        self.assertEqual(
            [
                (
                    row["version"],
                    row["provider_resource_id"],
                    row["state"],
                )
                for row in versions
            ],
            [
                (1, OLD_RESOURCE, "retired"),
                (2, NEW_RESOURCE, "active"),
            ],
        )
        audit_text = json.dumps(
            [dict(row) for row in audit],
            sort_keys=True,
        )
        self.assertIn("rotation.cleanup", audit_text)
        self.assertNotIn(REPLACEMENT_SECRET, audit_text)
        self.assertNotIn(MANAGEMENT_SECRET, audit_text)

    def test_verify_failure_revokes_candidate_and_keeps_old_version(self) -> None:
        transport = FakeProviderTransport(
            _responses(
                {
                    ("GET", f"/api/v1/keys/{OLD_RESOURCE}"): [
                        ProviderHttpResponse(
                            status=200,
                            body={"data": {"workspace_id": "workspace-test"}},
                        )
                    ],
                    ("POST", "/api/v1/keys"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "key": REPLACEMENT_SECRET,
                                    "hash": NEW_RESOURCE,
                                }
                            },
                        )
                    ],
                    ("GET", "/api/v1/key"): [
                        ProviderHttpResponse(
                            status=401,
                            body={
                                "error": {
                                    "code": 401,
                                    "message": "invalid",
                                }
                            },
                        )
                    ],
                    ("DELETE", f"/api/v1/keys/{NEW_RESOURCE}"): [
                        ProviderHttpResponse(
                            status=200,
                            body={"deleted": True},
                        )
                    ],
                }
            )
        )
        service = self._service(transport)
        planned = service.plan(
            self.identity(),
            selector="openrouter/production",
            backend_name="openrouter",
        )

        with self.assertRaises(Exception) as raised:
            service.apply(
                self.identity(),
                selector="openrouter/production",
                backend_name="openrouter",
                plan_digest=str(planned["plan_digest"]),
                idempotency_id="idem-openrouter-verify-fail",
            )

        self.assertIn("could not be verified", str(raised.exception))
        self.assertEqual(self.secret_store.values, {})
        self.assertEqual(
            transport.calls[-1][:2],
            ("DELETE", f"/api/v1/keys/{NEW_RESOURCE}"),
        )
        with database_connection(self.database, read_only=True) as connection:
            active_version = connection.execute(
                """
                SELECT active_version
                FROM keys
                WHERE key_id = 'key-openrouter'
                """
            ).fetchone()[0]
        self.assertEqual(active_version, 1)

    def test_storage_failure_revokes_candidate_and_keeps_old_version(self) -> None:
        transport = FakeProviderTransport(
            _responses(
                {
                    ("GET", f"/api/v1/keys/{OLD_RESOURCE}"): [
                        ProviderHttpResponse(
                            status=200,
                            body={"data": {"workspace_id": "workspace-test"}},
                        )
                    ],
                    ("POST", "/api/v1/keys"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "key": REPLACEMENT_SECRET,
                                    "hash": NEW_RESOURCE,
                                }
                            },
                        )
                    ],
                    ("GET", "/api/v1/key"): [
                        ProviderHttpResponse(
                            status=200,
                            body={
                                "data": {
                                    "is_management_key": False,
                                }
                            },
                        )
                    ],
                    ("DELETE", f"/api/v1/keys/{NEW_RESOURCE}"): [
                        ProviderHttpResponse(
                            status=200,
                            body={"deleted": True},
                        )
                    ],
                }
            )
        )
        service = self._service(transport)
        service.secret_store = FailingSecretStore()
        planned = service.plan(
            self.identity(),
            selector="openrouter/production",
            backend_name="openrouter",
        )

        with self.assertRaises(Exception):
            service.apply(
                self.identity(),
                selector="openrouter/production",
                backend_name="openrouter",
                plan_digest=str(planned["plan_digest"]),
                idempotency_id="idem-openrouter-store-fail",
            )

        self.assertEqual(
            transport.calls[-1][:2],
            ("DELETE", f"/api/v1/keys/{NEW_RESOURCE}"),
        )
        with database_connection(self.database, read_only=True) as connection:
            active_version = connection.execute(
                """
                SELECT active_version
                FROM keys
                WHERE key_id = 'key-openrouter'
                """
            ).fetchone()[0]
        self.assertEqual(active_version, 1)


if __name__ == "__main__":
    unittest.main()
