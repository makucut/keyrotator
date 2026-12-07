from __future__ import annotations

import stat
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from makucut_keys.actions import action_ready
from makucut_keys.actions import rotate_standby_key, validate_standby_key
from makucut_keys.actions import _find_dashscope_key
from makucut_keys.actions import rotate_dashscope
from makucut_keys.actions import HttpStatusError
from makucut_keys.actions import _gemini_resource
from makucut_keys.actions import rotate_tokenhub
from makucut_keys.actions import MANUAL_STANDBY_ACTIONS
from makucut_keys.actions import stage_standby_secret


class FakeKeychain:
    def __init__(self, present: set[str]) -> None:
        self.present = present
        self.values: dict[str, str] = dict.fromkeys(present, "fake-password")

    def exists(self, service: str) -> bool:
        return service in self.present

    def get_password(self, service: str) -> str:
        return self.values[service]

    def set_password(self, service: str, value: str, **_: object) -> None:
        self.values[service] = value

    def delete_password(self, service: str) -> None:
        self.values.pop(service, None)


class ActionReadinessTests(unittest.TestCase):
    def test_openrouter_requires_management_key(self) -> None:
        service = "io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY"
        self.assertTrue(action_ready("openrouter_business", FakeKeychain({service})))
        self.assertFalse(action_ready("openrouter_business", FakeKeychain(set())))

    def test_cloudflare_requires_cf_and_policy(self) -> None:
        with patch("makucut_keys.actions.shutil.which", return_value="/opt/cf"):
            self.assertTrue(action_ready("cloudflare_ai"))
        with patch("makucut_keys.actions.shutil.which", return_value=None):
            self.assertFalse(action_ready("cloudflare_ai"))

    def test_unknown_action_is_not_ready(self) -> None:
        self.assertFalse(action_ready("unknown", FakeKeychain(set())))

    def test_dashscope_ready_when_standby_exists(self) -> None:
        with patch("makucut_keys.actions.shutil.which", return_value="/opt/aliyun"):
            self.assertTrue(action_ready("dashscope_auto"))
        with patch("makucut_keys.actions.shutil.which", return_value=None):
            self.assertFalse(action_ready("dashscope_auto"))

    def test_gemini_ready_with_gcloud(self) -> None:
        with patch("makucut_keys.actions.shutil.which", return_value="/opt/gcloud"):
            self.assertTrue(action_ready("gemini_auto"))
        with patch("makucut_keys.actions.shutil.which", return_value=None):
            self.assertFalse(action_ready("gemini_auto"))

    def test_tokenhub_ready_with_tccli(self) -> None:
        with patch("makucut_keys.actions.shutil.which", return_value="/opt/tccli"):
            self.assertTrue(action_ready("tokenhub_auto"))
        with patch("makucut_keys.actions.shutil.which", return_value=None):
            self.assertFalse(action_ready("tokenhub_auto"))

    def test_tokenhub_rotation_updates_env_and_deletes_old_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for profile in ("cn", "local"):
                env_file = root / f".env.{profile}"
                env_file.write_text("TOKENHUB_API_KEY=old-key\n", encoding="utf-8")
                env_file.chmod(0o600)

            calls: list[list[str]] = []

            def fake_tccli(arguments: list[str]) -> dict[str, object]:
                calls.append(arguments)
                action = arguments[0]
                if action == "DescribeApiKey" and "--ApiKey" in arguments:
                    return {
                        "ApiKeyId": "old-id",
                        "Status": "enable",
                        "BindType": "all",
                    }
                if action == "DescribeApiKey":
                    return {
                        "ApiKeyId": "new-id",
                        "Status": "enable",
                        "BindType": "all",
                        "ApiKey": "new-key",
                    }
                if action == "CreateApiKey":
                    return {"ApiKeyId": "new-id"}
                return {"RequestId": "ok"}

            keychain = FakeKeychain(set())
            with (
                patch("makucut_keys.actions.makucut_root", return_value=root),
                patch(
                    "makucut_keys.actions.shutil.which",
                    return_value="/opt/tccli",
                ),
                patch(
                    "makucut_keys.actions._tccli_call",
                    side_effect=fake_tccli,
                ),
                patch(
                    "makucut_keys.actions._tokenhub_models",
                    side_effect=lambda token: (
                        (_ for _ in ()).throw(HttpStatusError(401, "disabled"))
                        if token == "old-key"
                        else None
                    ),
                ) as probe,
            ):
                result = rotate_tokenhub(keychain=keychain)  # type: ignore[arg-type]

            self.assertIn("new-id", result)
            self.assertIn("old-id", result)
            self.assertGreaterEqual(probe.call_count, 3)
            self.assertTrue(
                any(
                    arguments[0] == "DeleteApiKey" and "old-id" in arguments
                    for arguments in calls
                )
            )
            self.assertFalse(
                any(
                    arguments[0] == "DeleteApiKey" and "new-id" in arguments
                    for arguments in calls
                )
            )
            for profile in ("cn", "local"):
                env_file = root / f".env.{profile}"
                self.assertIn("TOKENHUB_API_KEY=new-key\n", env_file.read_text())
                recovery_service = (
                    f"io.keyrotator.makucut.{profile}.TOKENHUB_API_KEY"
                )
                self.assertEqual(keychain.values[recovery_service], "new-key")
            self.assertNotIn(
                "io.keyrotator.makucut.cn.TOKENHUB_API_KEY.pending",
                keychain.values,
            )

    def test_stage_standby_secret_writes_verified_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for profile in ("cn", "local"):
                env_file = root / f".env.{profile}"
                env_file.write_text("VOLCES_API_KEY=active-key\n", encoding="utf-8")
            service = "io.keyrotator.makucut.cn.VOLCES_API_KEY.standby"
            keychain = FakeKeychain(set())
            with patch("makucut_keys.actions.makucut_root", return_value=root):
                result = stage_standby_secret(
                    "volces-shared",
                    "  dashboard-secret-value  ",
                    keychain=keychain,
                )
            self.assertEqual(result, service)
            self.assertEqual(keychain.values[service], "dashboard-secret-value")

    def test_stage_standby_secret_rejects_active_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / ".env.cn"
            env_file.write_text("DEEPSEEK_API_KEY=duplicate-secret\n", encoding="utf-8")
            service = "io.keyrotator.makucut.deepseek.standby"
            keychain = FakeKeychain(set())
            with patch("makucut_keys.actions.makucut_root", return_value=root):
                with self.assertRaisesRegex(RuntimeError, "differ"):
                    stage_standby_secret(
                        "deepseek_site",
                        "duplicate-secret",
                        keychain=keychain,
                    )
            self.assertNotIn(service, keychain.values)

    def test_stage_standby_secret_rejects_unsupported_or_short_key(self) -> None:
        keychain = FakeKeychain(set())
        with self.assertRaises(KeyError):
            stage_standby_secret("dashscope_auto", "not-applicable", keychain=keychain)
        with self.assertRaises(ValueError):
            stage_standby_secret("volces-shared", "short", keychain=keychain)

    def test_gemini_resource_lookup_uses_project_and_metadata(self) -> None:
        responses = {
            "lookup": {"name": "projects/test-project/locations/global/keys/x"},
            "describe": {"restrictions": {"apiTargets": []}},
        }

        def fake_gcloud(arguments: list[str]) -> dict[str, object]:
            if arguments[:3] == ["services", "api-keys", "lookup"]:
                return responses["lookup"]
            return responses["describe"]

        with patch("makucut_keys.actions._gcloud_call", side_effect=fake_gcloud):
            resource, project, metadata = _gemini_resource("fake-key")
        self.assertEqual(resource, "projects/test-project/locations/global/keys/x")
        self.assertEqual(project, "test-project")
        self.assertIn("restrictions", metadata)

    def test_finds_single_enabled_dashscope_key(self) -> None:
        listed = {
            "apiKeys": [
                {"apiKeyId": 2, "disabled": 0},
                {"apiKeyId": 1, "disabled": 1},
            ]
        }
        self.assertEqual(
            _find_dashscope_key("sk-abcd", listed)["apiKeyId"],
            2,
        )

    def test_dashscope_rotation_updates_env_and_deletes_old_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for profile in ("cn", "local"):
                env_file = root / f".env.{profile}"
                env_file.write_text("DASHSCOPE_API_KEY=old-key\n", encoding="utf-8")
                env_file.chmod(0o600)

            calls: list[list[str]] = []

            def fake_aliyun(arguments: list[str]) -> dict[str, object]:
                calls.append(arguments)
                action = arguments[0]
                if action == "ListApiKeys":
                    return {"apiKeys": [{"apiKeyId": 11, "disabled": 0}]}
                if action == "CreateApiKey":
                    return {
                        "apiKey": {
                            "apiKeyId": 22,
                            "apiKeyValue": "new-key",
                            "workspaceId": "ws-test",
                        }
                    }
                if action == "GetApiKey":
                    return {
                        "apiKey": {
                            "apiKeyId": 22,
                            "disabled": 0,
                            "workspaceId": "ws-test",
                        }
                    }
                return {"success": True}

            keychain = FakeKeychain(set())
            with (
                patch("makucut_keys.actions.makucut_root", return_value=root),
                patch(
                    "makucut_keys.actions.shutil.which",
                    return_value="/opt/aliyun",
                ),
                patch(
                    "makucut_keys.actions._aliyun_call",
                    side_effect=fake_aliyun,
                ),
                patch(
                    "makucut_keys.actions._dashscope_models",
                side_effect=lambda token: (
                    (_ for _ in ()).throw(HttpStatusError(401, "disabled"))
                    if token == "old-key"
                    else None
                ),
            ) as probe,
            ):
                result = rotate_dashscope(keychain=keychain)  # type: ignore[arg-type]

            self.assertIn("old API key 11", result)
            self.assertGreaterEqual(probe.call_count, 2)
            self.assertTrue(
                any(arguments[0] == "DeleteApiKey" and "--apiKeyId" in arguments and "11" in arguments for arguments in calls)
            )
            self.assertFalse(
                any(arguments[0] == "DeleteApiKey" and "22" in arguments for arguments in calls)
            )
            for profile in ("cn", "local"):
                env_file = root / f".env.{profile}"
                self.assertIn("DASHSCOPE_API_KEY=new-key\n", env_file.read_text())
                recovery_service = (
                    f"io.keyrotator.makucut.{profile}.DASHSCOPE_API_KEY"
                )
                self.assertEqual(keychain.values[recovery_service], "new-key")

    def test_standby_swap_updates_env_and_keychain(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for profile in ("cn", "local"):
                env_file = root / f".env.{profile}"
                env_file.write_text("VOLCES_API_KEY=old-key\n", encoding="utf-8")
                env_file.chmod(0o600)

            service = "io.keyrotator.makucut.cn.VOLCES_API_KEY.standby"
            keychain = FakeKeychain({service})
            keychain.values[service] = "new-key"
            with patch("makucut_keys.actions.makucut_root", return_value=root):
                self.assertEqual(
                    validate_standby_key("volces-shared", keychain=keychain),
                    service,
                )
                result = rotate_standby_key("volces-shared", keychain=keychain)

            self.assertIn("VOLCES_API_KEY", result)
            for profile in ("cn", "local"):
                env_file = root / f".env.{profile}"
                self.assertIn("VOLCES_API_KEY=new-key\n", env_file.read_text())
                self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)

            recovery_services = {
                "io.keyrotator.makucut.cn.VOLCES_API_KEY",
                "io.keyrotator.makucut.local.VOLCES_API_KEY",
            }
            for recovery_service in recovery_services:
                self.assertEqual(keychain.values[recovery_service], "new-key")
            self.assertEqual(len(keychain.values), 4)
            retired = [
                service for service in keychain.values if ".retired." in service
            ]
            self.assertEqual(len(retired), 2)
            self.assertNotIn(
                "io.keyrotator.makucut.cn.VOLCES_API_KEY.standby",
                keychain.values,
            )

    def test_standby_swap_rejects_duplicate_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / ".env.intl"
            env_file.write_text("MINIMAX_API_KEY=same-key\n", encoding="utf-8")
            service = "io.keyrotator.makucut.intl.MINIMAX_API_KEY.standby"
            keychain = FakeKeychain({service})
            keychain.values[service] = "same-key"
            with patch("makucut_keys.actions.makucut_root", return_value=root):
                with self.assertRaisesRegex(RuntimeError, "differ"):
                    validate_standby_key("minimax-intl", keychain=keychain)


if __name__ == "__main__":
    unittest.main()

