from __future__ import annotations

import json
import py_compile
import subprocess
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

