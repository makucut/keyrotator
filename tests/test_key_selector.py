from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from keyrotator.access.resolver import KeyResolver
from keyrotator.errors import KeyAmbiguousError, KeyNotAvailableError
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database


class KeySelectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.resolver = KeyResolver(self.database)

    def insert_key(
        self,
        *,
        key_id: str,
        key_name: str,
        aliases: list[str] | None = None,
        provider: str = "Example",
        enabled: bool = True,
        lifecycle_state: str = "active",
        active_version: int | None = 1,
    ) -> None:
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL,
                        'manual', ?)
                """,
                (
                    key_id,
                    key_name,
                    provider,
                    1 if enabled else 0,
                    lifecycle_state,
                    active_version,
                    "2026-12-08T00:00:00+00:00",
                    json.dumps(
                        {
                            "label": key_name,
                            "aliases": aliases or [],
                            "display_note": "metadata-only",
                        }
                    ),
                ),
            )
            connection.commit()

    def test_canonical_name_and_identity_aliases_resolve_same_key(self) -> None:
        self.insert_key(
            key_id="legacy-id",
            key_name="canonical-name",
            aliases=["metadata-alias"],
        )

        canonical = self.resolver.resolve("canonical-name")
        identity = self.resolver.resolve("legacy-id")
        alias = self.resolver.resolve("metadata-alias")

        self.assertEqual(canonical.key_id, "legacy-id")
        self.assertEqual(identity.key_id, canonical.key_id)
        self.assertEqual(alias.key_id, canonical.key_id)
        self.assertEqual(
            canonical.aliases,
            ("legacy-id", "metadata-alias"),
        )
        self.assertEqual(
            canonical.as_dict()["key_name"],
            "canonical-name",
        )
        self.assertNotIn("metadata_json", canonical.as_dict())

    def test_metadata_alias_is_not_a_provider_or_profile_selector(self) -> None:
        self.insert_key(
            key_id="provider-key",
            key_name="canonical-provider-key",
            provider="OpenRouter",
            aliases=["known-alias"],
        )

        self.assertEqual(
            self.resolver.resolve("known-alias").key_name,
            "canonical-provider-key",
        )
        with self.assertRaises(KeyNotAvailableError) as caught:
            self.resolver.resolve("openrouter")
        self.assertEqual(caught.exception.code, "KEY_NOT_AVAILABLE")

    def test_alias_collision_is_ambiguous(self) -> None:
        self.insert_key(
            key_id="first-id",
            key_name="first-name",
            aliases=["shared-alias"],
        )
        self.insert_key(
            key_id="second-id",
            key_name="second-name",
            aliases=["shared-alias"],
        )

        with self.assertRaises(KeyAmbiguousError) as caught:
            self.resolver.resolve("shared-alias")

        self.assertEqual(caught.exception.code, "KEY_AMBIGUOUS")
        self.assertNotIn("first-name", str(caught.exception))
        self.assertNotIn("second-name", str(caught.exception))

    def test_alias_colliding_with_another_canonical_name_is_ambiguous(self) -> None:
        self.insert_key(
            key_id="alias-owner",
            key_name="alias-owner-name",
            aliases=["taken-name"],
        )
        self.insert_key(
            key_id="name-owner",
            key_name="taken-name",
        )

        with self.assertRaises(KeyAmbiguousError):
            self.resolver.resolve("taken-name")

    def test_missing_and_blank_selectors_share_not_available(self) -> None:
        for selector in ("missing-key", "   "):
            with self.subTest(selector=selector):
                with self.assertRaises(KeyNotAvailableError) as caught:
                    self.resolver.resolve(selector)
                self.assertEqual(
                    caught.exception.as_dict(),
                    {
                        "ok": False,
                        "error": "KEY_NOT_AVAILABLE",
                        "message": "the selected key is not available",
                    },
                )

    def test_disabled_deleted_and_missing_active_versions_are_unavailable(
        self,
    ) -> None:
        self.insert_key(
            key_id="disabled-id",
            key_name="disabled-key",
            enabled=False,
        )
        self.insert_key(
            key_id="deleted-id",
            key_name="deleted-key",
            lifecycle_state="deleted",
        )
        self.insert_key(
            key_id="no-version-id",
            key_name="no-version-key",
            active_version=None,
        )

        cases = {
            "disabled-key": "disabled",
            "deleted-key": "deleted",
            "no-version-key": "no-active-version",
        }
        for selector, reason in cases.items():
            with self.subTest(selector=selector):
                key = self.resolver.resolve(selector)
                self.assertFalse(key.available)
                self.assertEqual(key.unavailable_reason, reason)


if __name__ == "__main__":
    unittest.main()
