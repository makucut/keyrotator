"""Static resources and resource loading for the keyrotator wheel."""

from __future__ import annotations

from contextlib import contextmanager
from importlib.resources import as_file, files
from pathlib import Path, PurePosixPath
from typing import Iterator


RESOURCE_PACKAGE = "keyrotator.resources"

SKILL_RESOURCE = "skills/keyrotator-secrets/SKILL.md"
REGISTRY_RESOURCE = "examples/rotation-registry.example.json"
ASSET_REGISTRY_RESOURCE = "examples/asset-registry.json"
CLOUDFLARE_POLICY_RESOURCE = "cloudflare/workers-ai-policy.json"
SCHEMA_RESOURCE = "schema.json"

REQUIRED_RESOURCES = (
    SKILL_RESOURCE,
    REGISTRY_RESOURCE,
    ASSET_REGISTRY_RESOURCE,
    CLOUDFLARE_POLICY_RESOURCE,
    SCHEMA_RESOURCE,
)


def _resolve_resource(relative: str):
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError(f"invalid package resource path: {relative}")
    return files(RESOURCE_PACKAGE).joinpath(*path.parts)


def resource_exists(relative: str) -> bool:
    return _resolve_resource(relative).is_file()


@contextmanager
def resource_path(relative: str) -> Iterator[Path]:
    resource = _resolve_resource(relative)
    if not resource.is_file():
        raise FileNotFoundError(f"packaged resource is missing: {relative}")
    with as_file(resource) as path:
        yield Path(path)


def read_resource_bytes(relative: str) -> bytes:
    with resource_path(relative) as path:
        return path.read_bytes()


def read_resource_text(relative: str) -> str:
    with resource_path(relative) as path:
        return path.read_text(encoding="utf-8")
