from __future__ import annotations

import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from makucut_keys.dashboard import dashboard_registry


class DashboardRegistryTests(unittest.TestCase):
    def test_manual_items_expose_input_state_and_console_link(self) -> None:
        registry = {
            "rotation_days": 30,
            "keys": [
                {
                    "id": "volces-shared",
                    "provider": "Volces",
                    "label": "API Key",
                    "profiles": ["cn", "local"],
                    "last_rotated": None,
                    "next_due": None,
                    "automation": "volces-shared",
                    "console_url": "https://console.volcengine.com/example",
                },
                {
                    "id": "deepseek-site",
                    "provider": "DeepSeek",
                    "label": "Website Key",
                    "profiles": ["cn"],
                    "last_rotated": "2026-12-06",
                    "next_due": "2027-01-05",
                    "automation": "deepseek_site",
                    "console_url": "https://platform.deepseek.com/api_keys",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.json"
            path.write_text(json.dumps(registry), encoding="utf-8")
            with (
                patch("makucut_keys.dashboard.REGISTRY_PATH", path),
                patch("makucut_keys.dashboard.action_ready", return_value=False),
            ):
                result = dashboard_registry()

        items = {item["id"]: item for item in result["keys"]}
        volces = items["volces-shared"]
        deepseek = items["deepseek-site"]
        self.assertTrue(volces["can_stage"])
        self.assertTrue(volces["needs_key_input"])
        self.assertEqual(volces["console_url"], "https://console.volcengine.com/example")
        self.assertIn("return here to paste it", volces["action_hint"])
        self.assertNotIn("security add-generic-password", volces["action_hint"])
        self.assertTrue(deepseek["can_stage"])
        self.assertFalse(deepseek["needs_key_input"])

    def test_disabled_channel_hides_rotation_and_input(self) -> None:
        registry = {
            "rotation_days": 30,
            "keys": [{
                "id": "volces-shared",
                "provider": "Volces",
                "label": "API Key",
                "profiles": ["cn"],
                "last_rotated": None,
                "next_due": None,
                "automation": "volces-shared",
                "enabled": False,
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.json"
            path.write_text(json.dumps(registry), encoding="utf-8")
            with (
                patch("makucut_keys.dashboard.REGISTRY_PATH", path),
                patch("makucut_keys.dashboard.action_ready", return_value=True),
            ):
                result = dashboard_registry()
        item = result["keys"][0]
        self.assertEqual(item["rotation_status"], "disabled")
        self.assertFalse(item["enabled"])
        self.assertFalse(item["can_rotate"])
        self.assertFalse(item["can_stage"])
        self.assertFalse(item["needs_key_input"])

    def test_extra_keys_merge_as_non_mandatory(self) -> None:
        registry = {
            "rotation_days": 30,
            "keys": [{
                "id": "deepseek-site",
                "automation": "deepseek_site",
                "enabled": True,
                "last_rotated": None,
            }],
            "extra_keys": [{
                "id": "other-key",
                "provider": "Other",
                "label": "OTHER_KEY",
                "profiles": ["local"],
                "env_var": "OTHER_KEY",
                "enabled": False,
                "action_hint": "Reserved.",
            }],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "registry.json"
            path.write_text(json.dumps(registry), encoding="utf-8")
            with (
                patch("makucut_keys.dashboard.REGISTRY_PATH", path),
                patch("makucut_keys.dashboard.action_ready", return_value=True),
            ):
                result = dashboard_registry()
        items = {item["id"]: item for item in result["keys"]}
        optional = items["other-key"]
        self.assertFalse(optional["enabled"])
        self.assertFalse(optional["mandatory"])
        self.assertEqual(optional["rotation_status"], "optional")
        self.assertFalse(optional["can_rotate"])
        self.assertFalse(optional["can_stage"])
        self.assertFalse(optional["needs_key_input"])
        self.assertEqual(result["counts"]["optional"], 1)

if __name__ == "__main__":
    unittest.main()
