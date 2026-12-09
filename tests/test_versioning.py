from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class VersioningTests(unittest.TestCase):
    def test_package_version_matches_source_and_changelog(self) -> None:
        project = tomllib.loads(
            (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        )
        version = project["project"]["version"]
        source = (ROOT / "src" / "keyrotator" / "__init__.py").read_text(
            encoding="utf-8"
        )
        source_version = re.search(
            r'__version__\s*=\s*"([^"]+)"',
            source,
        )
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

        self.assertIsNotNone(source_version)
        self.assertEqual(source_version.group(1), version)
        self.assertIn(f"## [{version}]", changelog)


if __name__ == "__main__":
    unittest.main()
