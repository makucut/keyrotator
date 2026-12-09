from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from keyrotator import __version__


ROOT = Path(__file__).resolve().parents[1]


class LauncherTests(unittest.TestCase):
    def test_bin_entry_runs_through_symlink_from_another_directory(self) -> None:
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
                    "KEYROTATOR_PYTHON": sys.executable,
                },
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            f"keyrotator {__version__}",
        )

    def test_launcher_and_package_have_no_legacy_setup_assets(self) -> None:
        launcher = (ROOT / "bin" / "keyrotator").read_text(encoding="utf-8")
        self.assertNotIn("MAKUCUT_PYTHON", launcher)
        for relative in (
            "config/bootstrap.example.json",
            "config/local.env.example",
            "scripts/bootstrap.py",
            "scripts/bootstrap.sh",
            "scripts/onepassword-export.py",
            "scripts/onepassword-import.py",
            "src/keyrotator/resources/examples/bootstrap.json",
            "src/keyrotator/resources/examples/rotation-registry.example.json",
        ):
            self.assertFalse((ROOT / relative).exists(), relative)
