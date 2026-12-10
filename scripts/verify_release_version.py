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


def verify(tag: str) -> str:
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

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## [{expected}]" not in changelog:
        raise ValueError(f"CHANGELOG.md does not contain version {expected}")
    return expected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    args = parser.parse_args(argv)
    try:
        version = verify(args.tag)
    except (OSError, ValueError, KeyError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(f"release_version={version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
