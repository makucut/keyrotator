from __future__ import annotations

import tempfile
import unittest
from datetime import date
from pathlib import Path

from makucut_keys.registry import (
    enrich_registry,
    load_registry,
    mark_rotated,
    set_channel_enabled,
    enrich_extra_keys,
    register_extra_key,
    set_extra_enabled,
)


class RegistryTests(unittest.TestCase):
    def test_enriches_rotation_status(self) -> None:
        registry = {
            "rotation_days": 30,
            "keys": [
                {
                    "id": "ok",
                    "last_rotated": "2026-12-01",
                    "next_due": "2026-12-31",
                    "lifecycle": "active",
                },
                {
                    "id": "soon",
                    "last_rotated": "2026-11-10",
                    "next_due": "2026-12-10",
                    "lifecycle": "active",
                },
                {
                    "id": "late",
                    "last_rotated": "2026-10-01",
                    "next_due": "2026-10-31",
                    "lifecycle": "active",
                },
                {
                    "id": "unknown",
                    "last_rotated": None,
                    "next_due": None,
                    "lifecycle": "active",
                },
                {
                    "id": "personal",
                    "last_rotated": "2026-12-06",
                    "next_due": None,
                    "lifecycle": "personal",
                },
            ],
        }
        enriched = enrich_registry(registry, today=date(2026, 12, 6))
        statuses = {item["id"]: item["rotation_status"] for item in enriched["keys"]}
        self.assertEqual(statuses["ok"], "ok")
        self.assertEqual(statuses["soon"], "due_soon")
        self.assertEqual(statuses["late"], "overdue")
        self.assertEqual(statuses["unknown"], "unknown")
        self.assertEqual(statuses["personal"], "personal")

    def test_disabled_channels_are_counted_separately(self) -> None:
        registry = {
            "rotation_days": 30,
            "keys": [
                {"id": "active", "last_rotated": None, "enabled": True},
                {"id": "disabled", "last_rotated": None, "enabled": False},
                {"id": "default-enabled", "last_rotated": "2026-12-01"},
            ],
        }
        enriched = enrich_registry(registry, today=date(2026, 12, 6))
        self.assertEqual(enriched["counts"]["total"], 3)
        self.assertEqual(enriched["counts"]["disabled"], 1)
        self.assertEqual(enriched["counts"]["unknown"], 1)
        self.assertEqual(enriched["counts"]["ok"], 1)
        self.assertEqual(enriched["keys"][1]["rotation_status"], "disabled")

    def test_mark_rotated_updates_dates(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "registry.json"
            path.write_text(
                '{"rotation_days":30,"keys":[{"id":"x","last_rotated":null,"next_due":null}]}',
                encoding="utf-8",
            )
            mark_rotated(path, "x", today=date(2026, 12, 6))
            registry = load_registry(path)
        self.assertEqual(registry["keys"][0]["last_rotated"], "2026-12-06")
        self.assertEqual(registry["keys"][0]["next_due"], "2027-01-05")

    def test_set_channel_enabled_persists_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "registry.json"
            path.write_text(
                '{"keys":[{"id":"x","enabled":true},{"id":"y","enabled":true}]}',
                encoding="utf-8",
            )
            set_channel_enabled(path, "x", False)
            registry = load_registry(path)
        self.assertFalse(registry["keys"][0]["enabled"])
        self.assertTrue(registry["keys"][1]["enabled"])

    def test_set_channel_enabled_updates_extra_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "registry.json"
            path.write_text(
                '{"keys":[{"id":"main"}],"extra_keys":[{"id":"extra","enabled":false}]}',
                encoding="utf-8",
            )
            set_channel_enabled(path, "extra", True)
            registry = load_registry(path)
        self.assertTrue(registry["extra_keys"][0]["enabled"])

    def test_register_and_toggle_extra_key(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "registry.json"
            path.write_text('{"keys":[{"id":"main"}]}', encoding="utf-8")
            item = register_extra_key(
                path,
                {
                    "id": "other",
                    "provider": "Other",
                    "label": "OTHER_API_KEY",
                    "env_var": "OTHER_API_KEY",
                    "profiles": ["local"],
                    "console_url": "https://example.com/keys",
                    "action_hint": "Reserved",
                },
            )
            self.assertFalse(item["enabled"])
            set_extra_enabled(path, "other", True)
            registry = load_registry(path)
            enriched = enrich_extra_keys(registry)
        self.assertEqual(len(registry["extra_keys"]), 1)
        self.assertTrue(registry["extra_keys"][0]["enabled"])
        self.assertEqual(enriched[0]["status"], "enabled")

    def test_register_extra_rejects_duplicate_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "registry.json"
            path.write_text(
                '{"keys":[{"id":"main"}],"extra_keys":[{"id":"other"}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                register_extra_key(
                    path,
                    {
                        "id": "other",
                        "provider": "Other",
                        "label": "x",
                        "env_var": "X",
                        "profiles": ["local"],
                    },
                )
            with self.assertRaises(ValueError):
                register_extra_key(
                    path,
                    {
                        "id": "new",
                        "provider": "Other",
                        "label": "x",
                        "env_var": "X",
                        "profiles": "local",
                    },
                )


if __name__ == "__main__":
    unittest.main()

