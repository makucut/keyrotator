from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from keyrotator.resources import SKILL_RESOURCE, read_resource_bytes


ROOT = Path(__file__).resolve().parents[1]


def _ignore_artifacts(
    _directory: str,
    names: list[str],
) -> set[str]:
    return {
        name
        for name in names
        if name in {".git", "build", "dist", ".venv", "__pycache__"}
        or name.endswith(".egg-info")
    }


class PackageArtifactTests(unittest.TestCase):
    def test_published_skill_matches_packaged_skill(self) -> None:
        published = (ROOT / "skills/keyrotator-secrets/SKILL.md").read_bytes()
        packaged = read_resource_bytes(SKILL_RESOURCE)

        self.assertEqual(published, packaged)

    @unittest.skipUnless(shutil.which("uv"), "uv is required for package checks")
    def test_clean_build_excludes_python_caches_and_cross_project_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            dist = root / "dist"
            shutil.copytree(ROOT, source, ignore=_ignore_artifacts)
            cache = source / "src/keyrotator/resources/__pycache__"
            cache.mkdir(parents=True)
            (cache / "sentinel.cpython-313.pyc").write_bytes(b"cache")
            dist.mkdir()
            environment = os.environ.copy()
            environment.pop("PYTHONPATH", None)
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            result = subprocess.run(
                [
                    "uv",
                    "build",
                    "--out-dir",
                    str(dist),
                    "--no-create-gitignore",
                ],
                cwd=source,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            wheel = next(dist.glob("keyrotator-*.whl"))
            with zipfile.ZipFile(wheel) as archive:
                wheel_names = archive.namelist()
            sdist = next(dist.glob("keyrotator-*.tar.gz"))
            with tarfile.open(sdist, "r:gz") as archive:
                sdist_names = archive.getnames()

        for names in (wheel_names, sdist_names):
            offenders = [
                name
                for name in names
                if "__pycache__" in name
                or name.endswith((".pyc", ".pyo", ".pyd"))
                or "makucut_keys" in name
            ]
            self.assertEqual(offenders, [])

        self.assertEqual(
            sorted(
                name
                for name in wheel_names
                if name.startswith("keyrotator/")
                and name.count("/") == 1
                and name.endswith(".py")
            ),
            sorted(
                [
                    "keyrotator/__init__.py",
                    "keyrotator/__main__.py",
                    "keyrotator/errors.py",
                    "keyrotator/generic_profile.py",
                    "keyrotator/keychain.py",
                    "keyrotator/models.py",
                    "keyrotator/paths.py",
                ]
            ),
        )


if __name__ == "__main__":
    unittest.main()
