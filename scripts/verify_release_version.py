#!/usr/bin/env python3
from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tomllib


ROOT = pathlib.Path(__file__).resolve().parents[1]
RELEASE_TAG = re.compile(r"^v(?P<version>\d+\.\d+\.\d+)$")
SOURCE_VERSION = re.compile(r'__version__\s*=\s*"(?P<version>[^"]+)"')


def release_notes(version: str) -> str:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    pattern = re.compile(
        rf"^## \[{re.escape(version)}\][^\n]*\n(?P<body>.*?)(?=^## \[|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(changelog)
    if match is None:
        raise ValueError(f"CHANGELOG.md does not contain version {version}")
    notes = match.group("body").strip()
    if not notes:
        raise ValueError(f"CHANGELOG.md version {version} has no release notes")
    return notes + "\n"


def verify(tag: str) -> tuple[str, str]:
    match = RELEASE_TAG.fullmatch(tag)
    if match is None:
        raise ValueError("release tag must match vMAJOR.MINOR.PATCH")
    expected = match.group("version")

    with (ROOT / "pyproject.toml").open("rb") as handle:
        package_version = tomllib.load(handle)["project"]["version"]
    source = (ROOT / "src/keyrotator/__init__.py").read_text(encoding="utf-8")
    source_match = SOURCE_VERSION.search(source)
    if source_match is None:
        raise ValueError("source version is missing")
    source_version = source_match.group("version")

    if package_version != expected:
        raise ValueError(
            f"tag version {expected} does not match pyproject {package_version}"
        )
    if source_version != expected:
        raise ValueError(
            f"tag version {expected} does not match source {source_version}"
        )

    return expected, release_notes(expected)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    parser.add_argument("--notes-file", type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        version, notes = verify(args.tag)
        if args.notes_file is not None:
            args.notes_file.parent.mkdir(parents=True, exist_ok=True)
            args.notes_file.write_text(notes, encoding="utf-8")
    except (OSError, ValueError, KeyError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(f"release_version={version}")
    if args.notes_file is not None:
        print(f"release_notes={args.notes_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
