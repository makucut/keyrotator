from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from keyrotator.access.inventory import inventory, resolve_which
from makucut_keys.cli import main


ROOT = Path(__file__).resolve().parents[1]
SECRET_SENTINEL = "synthetic-env-secret-not-real"
REGISTRY = {
    "rotation_days": 30,
    "keys": [
        {
            "id": "openrouter-business",
            "provider": "OpenRouter",
            "label": "Business Key",
            "profiles": ["cn", "intl"],
            "env_var": "OPENROUTER_API_KEY",
            "last_rotated": None,
            "next_due": None,
        },
        {
            "id": "missing-key",
            "provider": "Gemini",
            "label": "Gemini Key",
            "profiles": ["intl"],
            "env_var": "GEMINI_API_KEY",
            "last_rotated": None,
            "next_due": None,
        },
    ],
    "extra_keys": [],
}


class MetadataKeychain:
    _stored_services = {
        "io.keyrotator.makucut.cn.OPENROUTER_API_KEY",
    }

    def exists(self, service: str) -> bool:
        return service in self._stored_services

    def get_password(self, _service: str) -> str:
        raise AssertionError("inventory must not read Keychain values")


class FailingKeychain(MetadataKeychain):
    def exists(self, service: str) -> bool:
        raise OSError("synthetic Keychain probe failure")


class MetadataOnlyInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.registry_path = self.root / "registry.json"
        self.registry_path.write_text(json.dumps(REGISTRY), encoding="utf-8")
        self.env_root = self.root / "makucut"
        self.env_root.mkdir()
        for profile in ("cn", "local", "intl"):
            (self.env_root / f".env.{profile}").write_text(
                f"OPENROUTER_API_KEY={SECRET_SENTINEL}\n",
                encoding="utf-8",
            )

    def test_inventory_and_which_never_read_env_or_keychain_values(self) -> None:
        with (
            patch(
                "keyrotator.access.inventory.load_registry",
                return_value=REGISTRY,
            ),
            patch.object(
                Path,
                "read_text",
                side_effect=AssertionError("file read attempted"),
            ),
            patch.object(
                Path,
                "read_bytes",
                side_effect=AssertionError("file read attempted"),
            ),
            patch(
                "makucut_keys.envfile.read_key_status",
                side_effect=AssertionError("read_key_status must not be called"),
            ),
            patch(
                "makucut_keys.envfile.read_value",
                side_effect=AssertionError("read_value must not be called"),
            ),
        ):
            payload = inventory(
                self.registry_path,
                keychain=MetadataKeychain(),
            )
            selected = resolve_which(
                provider="openrouter",
                profile="intl",
                registry_path=self.registry_path,
                keychain=MetadataKeychain(),
            )

        self.assertEqual(payload["keys"][0]["availability"]["cn"], "stored")
        self.assertEqual(
            payload["keys"][0]["availability"]["intl"],
            "not-stored",
        )
        self.assertEqual(selected["key_id"], "openrouter-business")
        self.assertEqual(selected["selected_env_var"], "OPENROUTER_API_KEY")
        self.assertNotIn(SECRET_SENTINEL, json.dumps(payload))
        self.assertNotIn(SECRET_SENTINEL, json.dumps(selected))
        self.assertEqual(payload["secret_values"], "never_returned")

    def test_keychain_probe_failure_is_unknown(self) -> None:
        payload = inventory(
            self.registry_path,
            keychain=FailingKeychain(),
        )
        self.assertEqual(
            {
                value
                for item in payload["keys"]
                for value in item["availability"].values()
            },
            {"unknown"},
        )

    def test_env_check_is_deprecated_and_only_checks_file_presence(self) -> None:
        stdout = io.StringIO()
        with (
            patch("makucut_keys.cli.makucut_root", return_value=self.env_root),
            patch.object(
                Path,
                "read_text",
                side_effect=AssertionError("env-check must not read file contents"),
            ),
            patch.object(
                Path,
                "read_bytes",
                side_effect=AssertionError("env-check must not read file contents"),
            ),
            redirect_stdout(stdout),
        ):
            exit_code = main(["env-check", "--json"], prog="keyrotator")

        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertTrue(payload["deprecated"])
        self.assertEqual(
            set(payload["files"]),
            {"cn", "local", "intl"},
        )
        self.assertTrue(
            all(item["exists"] for item in payload["files"].values())
        )
        self.assertNotIn(SECRET_SENTINEL, stdout.getvalue())

    def test_legacy_source_entry_inventory_from_outside_repo(self) -> None:
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        security_log = self.root / "security.log"
        security = fake_bin / "security"
        security.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SECURITY_LOG\"\nexit 1\n",
            encoding="utf-8",
        )
        security.chmod(0o755)
        environment = {
            "HOME": str(self.root / "home"),
            "KEYROTATOR_REGISTRY": str(self.registry_path),
            "MAKUCUT_ROOT": str(self.env_root),
            "PATH": os.pathsep.join([str(fake_bin), os.environ.get("PATH", "")]),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT / "src"),
            "SECURITY_LOG": str(security_log),
        }
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "makucut_keys",
                "inventory",
                "--json",
            ],
            cwd=self.root,
            env=environment,
            check=False,
            text=True,
            capture_output=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["count"], 2)
        self.assertNotIn(SECRET_SENTINEL, result.stdout)
        self.assertNotIn(SECRET_SENTINEL, result.stderr)
        calls = security_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(calls)
        self.assertTrue(
            all(
                "find-generic-password" in call and " -w" not in call
                for call in calls
            )
        )


if __name__ == "__main__":
    unittest.main()
