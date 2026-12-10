from __future__ import annotations

import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PUBLISH = ROOT / ".github/workflows/publish.yml"
VERIFY = ROOT / "scripts/verify_release_version.py"


class ReleaseWorkflowTests(unittest.TestCase):
    def test_publish_workflow_runs_only_from_verified_version_tags(self) -> None:
        workflow = PUBLISH.read_text(encoding="utf-8")

        self.assertIn('tags:\n      - "v*"', workflow)
        self.assertNotIn("workflow_dispatch:", workflow)
        self.assertIn('fetch-depth: 0', workflow)
        self.assertIn(
            'git merge-base --is-ancestor "$GITHUB_SHA" origin/main',
            workflow,
        )
        self.assertIn(
            'python scripts/verify_release_version.py "$GITHUB_REF_NAME"',
            workflow,
        )
        self.assertIn("python -m unittest discover -s tests -v", workflow)
        self.assertIn("needs: verify", workflow)
        self.assertIn("environment: mac", workflow)
        self.assertIn("id-token: write", workflow)
        self.assertIn("contents: write", workflow)
        self.assertIn("uses: pypa/gh-action-pypi-publish@release/v1", workflow)
        self.assertIn("packages-dir: dist/", workflow)
        self.assertIn("skip-existing: true", workflow)
        self.assertIn("Create or update GitHub Release", workflow)
        self.assertIn("gh release create", workflow)
        self.assertIn("gh release upload", workflow)

    def test_release_version_matches_current_package(self) -> None:
        with (ROOT / "pyproject.toml").open("rb") as handle:
            version = tomllib.load(handle)["project"]["version"]

        result = subprocess.run(
            [sys.executable, str(VERIFY), f"v{version}"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout.strip(), f"release_version={version}")

    def test_release_notes_are_extracted_from_changelog(self) -> None:
        with (ROOT / "pyproject.toml").open("rb") as handle:
            version = tomllib.load(handle)["project"]["version"]
        with tempfile.TemporaryDirectory() as directory:
            notes = Path(directory) / "release-notes.md"
            result = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY),
                    f"v{version}",
                    "--notes-file",
                    str(notes),
                ],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertEqual((result.returncode, result.stderr), (0, ""))
            self.assertIn("release_notes=", result.stdout)
            text = notes.read_text(encoding="utf-8")
            self.assertIn("### ", text)
            self.assertNotIn(f"## [{version}]", text)

    def test_invalid_tag_fails_without_running_build(self) -> None:
        result = subprocess.run(
            [sys.executable, str(VERIFY), "release-current"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("vMAJOR.MINOR.PATCH", result.stderr)


if __name__ == "__main__":
    unittest.main()
