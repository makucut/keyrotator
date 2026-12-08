from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import keyrotator.paths as runtime_paths
from keyrotator.resources import (
    DASHBOARD_RESOURCE,
    REGISTRY_RESOURCE,
    REQUIRED_RESOURCES,
    read_resource_bytes,
    read_resource_text,
    resource_exists,
)
from makucut_keys.cli import _doctor_payload, _entry_status, cmd_doctor, main


ROOT = Path(__file__).resolve().parents[1]
PATH_ENV_VARS = {
    "KEYROTATOR_CONFIG_DIR",
    "KEYROTATOR_STATE_DIR",
    "KEYROTATOR_CACHE_DIR",
    "KEYROTATOR_LOG_DIR",
    "KEYROTATOR_LOCK_DIR",
    "KEYROTATOR_REGISTRY",
    "MAKUCUT_KEYROTATOR_STATE_DIR",
    "MAKUCUT_KEYROTATOR_GRANTS_FILE",
}


def clean_path_environment(home: Path) -> dict[str, str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in PATH_ENV_VARS
    }
    environment["HOME"] = str(home)
    return environment


class RuntimePathTests(unittest.TestCase):
    def test_default_paths_are_user_scoped_and_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with patch.dict(
                os.environ,
                clean_path_environment(home),
                clear=True,
            ):
                paths = runtime_paths.ensure_runtime_directories()
                file_path = runtime_paths.write_private_file_exclusive(
                    paths.state / "probe",
                    b"metadata\n",
                )
                self.assertEqual(
                    paths.config,
                    home / ".config" / "keyrotator",
                )
                self.assertEqual(
                    paths.state,
                    home / ".local" / "state" / "keyrotator",
                )
                self.assertEqual(
                    paths.cache,
                    home / "Library" / "Caches" / "keyrotator",
                )
                self.assertEqual(
                    paths.log,
                    home / "Library" / "Logs" / "keyrotator",
                )
                self.assertEqual(paths.lock, paths.state / "lock")
                self.assertEqual(
                    paths.registry,
                    paths.config / "rotation-registry.json",
                )
                for path in (
                    paths.config,
                    paths.state,
                    paths.cache,
                    paths.log,
                    paths.lock,
                ):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                self.assertEqual(file_path.stat().st_mode & 0o777, 0o600)

    def test_environment_overrides_and_blank_values(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            overrides = {
                "KEYROTATOR_CONFIG_DIR": str(root / "config"),
                "KEYROTATOR_STATE_DIR": str(root / "state"),
                "KEYROTATOR_CACHE_DIR": str(root / "cache"),
                "KEYROTATOR_LOG_DIR": str(root / "log"),
                "KEYROTATOR_LOCK_DIR": str(root / "lock"),
                "KEYROTATOR_REGISTRY": str(root / "registry.json"),
            }
            with patch.dict(os.environ, overrides, clear=True):
                paths = runtime_paths.runtime_paths()
                self.assertEqual(paths.config, root / "config")
                self.assertEqual(paths.state, root / "state")
                self.assertEqual(paths.cache, root / "cache")
                self.assertEqual(paths.log, root / "log")
                self.assertEqual(paths.lock, root / "lock")
                self.assertEqual(paths.registry, root / "registry.json")

            with patch.dict(
                os.environ,
                {"KEYROTATOR_CONFIG_DIR": "   "},
                clear=True,
            ):
                with self.assertRaisesRegex(ValueError, "must not be blank"):
                    runtime_paths.config_dir()

    def test_legacy_registry_override_is_loaded_by_old_package(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            registry = Path(directory) / "legacy-registry.json"
            environment = clean_path_environment(Path(directory))
            environment.update(
                {
                    "PYTHONPATH": str(ROOT / "src"),
                    "KEYROTATOR_REGISTRY": str(registry),
                }
            )
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "from makucut_keys.config import REGISTRY_PATH; "
                        "print(REGISTRY_PATH)"
                    ),
                ],
                cwd=directory,
                env=environment,
                check=False,
                text=True,
                capture_output=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(registry))


class PackagedResourceTests(unittest.TestCase):
    def test_keyrotator_does_not_install_legacy_makucut_keys_entry(self) -> None:
        metadata = tomllib.loads(
            (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(
            metadata["project"]["scripts"],
            {"keyrotator": "keyrotator.cli.main:main"},
        )

    def test_registry_resource_name_is_not_gitignored(self) -> None:
        self.assertEqual(
            REGISTRY_RESOURCE,
            "examples/rotation-registry.example.json",
        )

    def test_required_runtime_resources_are_packaged(self) -> None:
        for relative in REQUIRED_RESOURCES:
            with self.subTest(relative=relative):
                self.assertTrue(resource_exists(relative))
                self.assertTrue(read_resource_bytes(relative))

        dashboard = read_resource_text(DASHBOARD_RESOURCE)
        self.assertIn("<!", dashboard.lower())
        registry = json.loads(read_resource_text(REGISTRY_RESOURCE))
        self.assertIn("keys", registry)

    def test_init_creates_private_registry_without_overwriting(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with patch.dict(
                os.environ,
                clean_path_environment(home),
                clear=True,
            ):
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    exit_code = main(["init", "--json"], prog="keyrotator")
                payload = json.loads(stdout.getvalue())
                registry = Path(payload["registry"])
                self.assertEqual(exit_code, 0)
                self.assertTrue(payload["created"])
                self.assertEqual(
                    registry.read_bytes(),
                    read_resource_bytes(REGISTRY_RESOURCE),
                )
                self.assertEqual(registry.stat().st_mode & 0o777, 0o600)

                registry.write_text('{"sentinel": true}\n', encoding="utf-8")
                registry.chmod(0o644)
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    exit_code = main(["init", "--json"], prog="keyrotator")
                payload = json.loads(stdout.getvalue())
                self.assertEqual(exit_code, 0)
                self.assertFalse(payload["created"])
                self.assertEqual(
                    registry.read_text(encoding="utf-8"),
                    '{"sentinel": true}\n',
                )
                self.assertEqual(registry.stat().st_mode & 0o777, 0o600)

    def test_migrate_paths_dry_run_does_not_create_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with patch.dict(
                os.environ,
                clean_path_environment(home),
                clear=True,
            ):
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    exit_code = main(
                        ["migrate", "paths", "--dry-run", "--json"],
                        prog="keyrotator",
                    )
                payload = json.loads(stdout.getvalue())
            self.assertEqual(exit_code, 0)
            self.assertTrue(payload["dry_run"])
            self.assertFalse(payload["changed"])
            self.assertFalse((home / ".config" / "keyrotator").exists())
            self.assertFalse(
                (home / ".local" / "state" / "keyrotator").exists()
            )


class DoctorTests(unittest.TestCase):
    def _entry_status(self, name: str) -> dict[str, object]:
        return {
            "name": name,
            "path": f"/tmp/{name}",
            "target": f"/tmp/{name}",
            "ok": True,
            "error": None,
        }

    def test_doctor_reports_missing_package_resource_as_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with patch.dict(
                os.environ,
                clean_path_environment(home),
                clear=True,
            ):
                with (
                    patch(
                        "makucut_keys.cli._entry_status",
                        side_effect=self._entry_status,
                    ),
                    patch(
                        "makucut_keys.cli.resource_exists",
                        side_effect=lambda relative: (
                            False if relative == DASHBOARD_RESOURCE else True
                        ),
                    ),
                ):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        exit_code = cmd_doctor(
                            SimpleNamespace(json=True)
                        )
                payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 1)
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["checks"]["package_resources"])
        self.assertFalse(payload["package_resources"][DASHBOARD_RESOURCE])

    def test_console_entry_prefers_installed_sibling_over_stale_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            venv_bin = root / "venv" / "bin"
            stale_bin = root / "stale" / "bin"
            venv_bin.mkdir(parents=True)
            stale_bin.mkdir(parents=True)
            keyrotator = venv_bin / "keyrotator"
            legacy = venv_bin / "makucut-keys"
            keyrotator.write_text("#!/bin/sh\n", encoding="utf-8")
            legacy.write_text("#!/bin/sh\n", encoding="utf-8")
            keyrotator.chmod(0o755)
            legacy.chmod(0o755)
            (stale_bin / "makucut-keys").symlink_to(
                root / "missing" / "makucut-keys"
            )
            with (
                patch.object(sys, "argv", [str(keyrotator), "doctor"]),
                patch(
                    "makucut_keys.cli.os.get_exec_path",
                    return_value=[str(stale_bin)],
                ),
            ):
                status = _entry_status("makucut-keys")
        self.assertTrue(status["ok"])
        self.assertEqual(status["path"], str(legacy))

    def test_doctor_succeeds_with_private_empty_runtime_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with patch.dict(
                os.environ,
                clean_path_environment(home),
                clear=True,
            ):
                with patch(
                    "makucut_keys.cli._entry_status",
                    side_effect=self._entry_status,
                ):
                    payload = _doctor_payload()
        self.assertTrue(payload["ok"])
        self.assertTrue(all(payload["checks"].values()))
        self.assertFalse(payload["paths"]["registry"]["exists"])

    def test_doctor_rejects_non_private_registry_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with patch.dict(
                os.environ,
                clean_path_environment(home),
                clear=True,
            ):
                paths = runtime_paths.ensure_runtime_directories()
                paths.registry.write_text("{}\n", encoding="utf-8")
                paths.registry.chmod(0o644)
                with patch(
                    "makucut_keys.cli._entry_status",
                    side_effect=self._entry_status,
                ):
                    payload = _doctor_payload()
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["paths"]["registry"]["ok"])
        self.assertEqual(payload["paths"]["registry"]["mode"], "0644")


if __name__ == "__main__":
    unittest.main()
