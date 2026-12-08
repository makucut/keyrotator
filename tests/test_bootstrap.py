from __future__ import annotations

import json
import os
import py_compile
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class BootstrapTests(unittest.TestCase):
    def test_bootstrap_configuration_is_valid(self) -> None:
        config = json.loads(
            (ROOT / "config" / "bootstrap.example.json").read_text(encoding="utf-8")
        )
        self.assertEqual(config["min_python"], "3.11")
        self.assertIn("gcloud-cli", config["homebrew_casks"])
        self.assertIn("tccli", config["pipx_packages"])

    def test_bootstrap_and_sync_scripts_compile(self) -> None:
        for name in (
            "scripts/bootstrap.py",
            "scripts/onepassword-export.py",
            "scripts/onepassword-import.py",
        ):
            py_compile.compile(str(ROOT / name), doraise=True)

    def test_bootstrap_check_only_is_safe(self) -> None:
        result = subprocess.run(
            [str(ROOT / "scripts" / "bootstrap.sh"), "--check-only", "--skip-tests"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Next: complete cloud CLI logins", result.stdout)

    def test_link_only_repairs_stale_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            bin_dir = home / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            stale = bin_dir / "makucut-keys"
            stale.symlink_to(home / "missing-checkout" / "bin" / "makucut-keys")
            environment = {
                **os.environ,
                "HOME": str(home),
                "MAKUCUT_PYTHON": sys.executable,
            }
            result = subprocess.run(
                [str(ROOT / "scripts" / "bootstrap.sh"), "--link-only"],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                stale.resolve(),
                (ROOT / "bin" / "makucut-keys").resolve(),
            )
            self.assertEqual(
                (bin_dir / "keyrotator").resolve(),
                (ROOT / "bin" / "keyrotator").resolve(),
            )

    def test_link_only_refuses_regular_file_collision(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            bin_dir = home / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            collision = bin_dir / "keyrotator"
            collision.write_text("not a symlink\n", encoding="utf-8")
            environment = {
                **os.environ,
                "HOME": str(home),
                "MAKUCUT_PYTHON": sys.executable,
            }
            result = subprocess.run(
                [str(ROOT / "scripts" / "bootstrap.sh"), "--link-only"],
                cwd=ROOT,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("refusing to replace existing command", result.stderr)
            self.assertFalse(collision.is_symlink())
            self.assertEqual(
                collision.read_text(encoding="utf-8"),
                "not a symlink\n",
            )

    def test_bin_entry_runs_through_symlink_from_other_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workdir = Path(directory)
            link = workdir / "keyrotator"
            link.symlink_to(ROOT / "bin" / "keyrotator")
            result = subprocess.run(
                [str(link), "--version"],
                cwd=workdir,
                env={
                    **os.environ,
                    "HOME": str(workdir / "home"),
                    "MAKUCUT_PYTHON": sys.executable,
                },
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "0.1.0")

