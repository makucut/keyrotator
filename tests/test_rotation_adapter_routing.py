from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from keyrotator.providers.models import (
    ProviderKeyReference,
    ProviderResource,
    RevokeRequest,
)
from keyrotator.providers.openrouter import (
    OpenRouterRotationAdapter,
    ProviderHttpResponse,
)
from keyrotator.rotation.adapters import (
    AdapterCredentialStore,
    BoundOpenRouterAdapter,
)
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


class RecordingTransport:
    def __init__(self) -> None:
        self.headers: list[dict[str, str]] = []

    def request(self, *, method, url, headers, body=None):
        del url, body
        self.headers.append(dict(headers))
        if method != "DELETE":
            raise AssertionError("only delete is expected")
        return ProviderHttpResponse(
            status=200,
            body={"deleted": True},
        )


class BoundOpenRouterAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.keychain = MemoryKeychain()
        self.repository = RotationAdapterRepository(self.database)

    def add_key(self, key_id: str) -> None:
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
                        '2026-12-10T00:00:00Z', NULL, NULL,
                        'automatic', '{}')
                """,
                (key_id, key_id),
            )
            connection.commit()

    def add_adapter(self, adapter_id: str, credential: str) -> str:
        service = f"keyrotator.rotation-adapter.{adapter_id}"
        self.keychain.values[service] = credential
        self.repository.create(
            adapter_id=adapter_id,
            adapter_name=f"name-{adapter_id}",
            provider_preset="openrouter",
            credential_service=service,
            metadata={"provider_id": "openrouter"},
            created_at="2026-12-10T00:00:00Z",
            last_verified_at="2026-12-10T00:00:00Z",
        )
        return service

    def test_revoke_uses_the_explicit_key_adapter_credential(self) -> None:
        self.add_key("key-one")
        self.add_key("key-two")
        self.add_adapter(
            "adapter_" + "1" * 16,
            "management-one",
        )
        self.add_adapter(
            "adapter_" + "2" * 16,
            "management-two",
        )
        self.repository.upsert_binding(
            key_id="key-one",
            adapter_id="adapter_" + "1" * 16,
            mode="automatic",
            verified_at="2026-12-10T00:00:00Z",
            updated_at="2026-12-10T00:00:00Z",
        )
        self.repository.upsert_binding(
            key_id="key-two",
            adapter_id="adapter_" + "2" * 16,
            mode="automatic",
            verified_at="2026-12-10T00:00:00Z",
            updated_at="2026-12-10T00:00:00Z",
        )
        transport = RecordingTransport()

        bound = BoundOpenRouterAdapter(
            self.database,
            store_factory=lambda service: AdapterCredentialStore(
                credential_service=service,
                keychain=self.keychain,
            ),
        )
        with patch(
            "keyrotator.rotation.adapters.build_openrouter_adapter",
            side_effect=lambda provider: OpenRouterRotationAdapter(
                transport=transport,
                management_credential=provider,
            ),
        ):
            for key_id, resource_id in (
                ("key-one", "old-one"),
                ("key-two", "old-two"),
            ):
                outcome = bound.revoke(
                    RevokeRequest(
                        target=ProviderKeyReference(
                            provider_id="openrouter",
                            key_id=key_id,
                        ),
                        resource=ProviderResource(resource_id),
                    )
                )
                self.assertTrue(outcome.revoked)

        self.assertEqual(
            transport.headers[0]["Authorization"],
            "Bearer management-one",
        )
        self.assertEqual(
            transport.headers[1]["Authorization"],
            "Bearer management-two",
        )

    def test_manual_binding_cannot_use_automatic_adapter(self) -> None:
        self.add_key("key-manual")
        self.add_adapter("adapter_" + "3" * 16, "management-three")
        self.repository.upsert_binding(
            key_id="key-manual",
            adapter_id="adapter_" + "3" * 16,
            mode="manual",
            verified_at="2026-12-10T00:00:00Z",
            updated_at="2026-12-10T00:00:00Z",
        )
        bound = BoundOpenRouterAdapter(
            self.database,
            store_factory=lambda service: AdapterCredentialStore(
                credential_service=service,
                keychain=self.keychain,
            ),
        )
        with self.assertRaisesRegex(RuntimeError, "automatic rotation"):
            bound.revoke(
                RevokeRequest(
                    target=ProviderKeyReference(
                        provider_id="openrouter",
                        key_id="key-manual",
                    ),
                    resource=ProviderResource("old-manual"),
                )
            )
