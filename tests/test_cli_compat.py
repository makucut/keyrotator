from __future__ import annotations

import io
import json
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from keyrotator.cli.main import legacy_main, main


ROOT = Path(__file__).resolve().parents[1]


class RemovedMakucutSurfaceTests(unittest.TestCase):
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

    def test_keyrotator_owns_only_its_console_entry(self) -> None:
        keyrotator = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertEqual(
            keyrotator["project"]["scripts"],
            {"keyrotator": "keyrotator.cli.main:main"},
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

    def test_source_only_makucut_shim_is_removed(self) -> None:
        self.assertFalse((ROOT / "src" / "makucut_keys").exists())
        self.assertFalse((ROOT / "src" / "makucut-keys.py").exists())

    def test_contract_v1_documents_fail_closed_legacy_surface(self) -> None:
        contract = (
            ROOT / "docs" / "product" / "keyrotator-contract-v1.md"
        ).read_text(encoding="utf-8")

        self.assertIn(
            "does not implement the retired\n"
            "`makucut-keys` audit, grant, or deployment surfaces",
            contract,
        )
        self.assertIn("MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED", contract)
        self.assertIn("exit `69`", contract)
        self.assertNotIn(
            "legacy `makucut-keys audit tail --json` command remains available",
            contract,
        )
        self.assertNotIn(
            "legacy grant path remains an implementation bridge",
            contract,
        )


if __name__ == "__main__":
    unittest.main()
