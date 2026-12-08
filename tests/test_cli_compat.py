from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from keyrotator.cli.main import legacy_main, main


ROOT = Path(__file__).resolve().parents[1]


class LegacyMigrationShimTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.registry = self.root / "rotation-registry.json"
        self.registry.write_text(
            json.dumps(
                {
                    "version": 1,
                    "keys": [
                        {
                            "id": "example-provider",
                            "provider": "Example",
                            "profiles": ["intl"],
                            "env_var": "EXAMPLE_API_KEY",
                        }
                    ],
                    "extra_keys": [
                        {
                            "id": "example-extra",
                            "provider": "Example Extra",
                            "profiles": ["local"],
                            "env_var": "EXAMPLE_EXTRA_KEY",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.registry_bytes = self.registry.read_bytes()

    def run_shim(
        self,
        arguments: list[str],
        *,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        environment = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT / "src"),
        }
        return subprocess.run(
            [sys.executable, "-m", "makucut_keys", *arguments],
            cwd=cwd or self.root,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_keyrotator_does_not_execute_removed_makucut_commands(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = legacy_main(["grant", "--json"])

        payload = json.loads(stdout.getvalue())
        self.assertEqual(code, 69)
        self.assertFalse(payload["ok"])
        self.assertEqual(
            payload["error"],
            "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED",
        )
        self.assertEqual(payload["legacy_command"], "grant")
        self.assertEqual(payload["secret_values"], "never_returned")
        self.assertEqual(stderr.getvalue(), "")

    def test_keyrotator_unknown_surface_gives_replacement_diagnostic(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["dashboard", "--json"])

        payload = json.loads(stdout.getvalue())
        self.assertEqual(code, 69)
        self.assertEqual(payload["error"], "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED")
        self.assertIn("makucut-keys", payload["replacement"])
        self.assertNotIn("http://127.0.0.1:8787", stdout.getvalue())

    def test_module_shim_refuses_legacy_command_with_stable_error(self) -> None:
        result = self.run_shim(["doctor", "--json"])

        self.assertEqual(result.returncode, 69)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["error"], "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED")
        self.assertEqual(payload["legacy_command"], "doctor")
        self.assertNotIn("Keychain", result.stdout)

    def test_shim_inspects_nonsecret_registry_metadata_without_writing(self) -> None:
        result = self.run_shim(["migrate", "--registry", str(self.registry), "--json"])

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["key_count"], 1)
        self.assertEqual(payload["key_ids"], ["example-provider"])
        self.assertEqual(payload["extra_key_count"], 1)
        self.assertEqual(payload["profiles"], ["intl", "local"])
        self.assertEqual(payload["env_vars"], ["EXAMPLE_API_KEY", "EXAMPLE_EXTRA_KEY"])
        self.assertTrue(payload["source_unchanged"])
        self.assertEqual(payload["secret_values"], "never_returned")
        self.assertEqual(self.registry.read_bytes(), self.registry_bytes)

    def test_shim_corrupt_registry_is_a_metadata_only_diagnostic(self) -> None:
        corrupt = self.root / "corrupt.json"
        corrupt.write_text("{", encoding="utf-8")
        corrupt_bytes = corrupt.read_bytes()
        result = self.run_shim(["migrate", "--registry", str(corrupt), "--json"])

        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["error"], "LEGACY_REGISTRY_UNREADABLE")
        self.assertEqual(corrupt.read_bytes(), corrupt_bytes)

    def test_keyrotator_has_one_makucut_console_entry_owner(self) -> None:
        keyrotator = tomllib.loads((ROOT / "pyproject.toml").read_text())
        independent = tomllib.loads(
            (ROOT.parent / "makucut-keys" / "pyproject.toml").read_text()
        )
        self.assertNotIn("makucut-keys", keyrotator["project"]["scripts"])
        self.assertEqual(
            independent["project"]["scripts"]["makucut-keys"],
            "makucut_keys.cli:main",
        )
        self.assertEqual(
            keyrotator["tool"]["setuptools"]["packages"]["find"]["include"],
            ["keyrotator*"],
        )

    def test_generic_source_has_no_makucut_imports(self) -> None:
        offenders: list[str] = []
        for path in (ROOT / "src" / "keyrotator").rglob("*.py"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.startswith(("from makucut_keys.", "import makucut_keys")):
                    offenders.append(f"{path}: {line}")
        self.assertEqual(offenders, [])

    def test_retired_runtime_modules_are_not_present(self) -> None:
        retired = (
            "access.py",
            "actions.py",
            "balances.py",
            "config.py",
            "coverage.py",
            "dashboard.py",
            "envfile.py",
            "keychain.py",
            "registry.py",
            "state.py",
            "sync.py",
        )
        existing = [
            name
            for name in retired
            if (ROOT / "src" / "makucut_keys" / name).exists()
        ]
        self.assertEqual(existing, [])


if __name__ == "__main__":
    unittest.main()
