from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_uvx.sh"


class UvxDistributionTests(unittest.TestCase):
    def test_uvx_script_checks_local_and_combined_launch_paths(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('uvx --from "$ROOT" keyrotator --version', text)
        self.assertIn('uvx --from "$ROOT" keyrotator --help', text)
        self.assertIn(
            'uvx --from "$makucut_root" --with "$ROOT"',
            text,
        )
        self.assertIn("MAKUCUT_KEYS_ROOT", text)
        self.assertIn("keyrotator-cli", text)
        self.assertIn("tomllib", text)
        self.assertIn("PYTHON_BIN", text)
        self.assertIn("python3.11", text)
        self.assertNotIn("keyrotator 0.2.1", text)
        self.assertNotIn("curl", text)
        self.assertNotIn("api_key", text.lower())


if __name__ == "__main__":
    unittest.main()
