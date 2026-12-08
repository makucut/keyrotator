from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Protocol

from makucut_keys.config import REGISTRY_PATH
from makucut_keys.keychain import KeychainClient
from makucut_keys.registry import (
    enrich_extra_keys,
    enrich_registry,
    load_registry,
)


AVAILABILITY_STORED = "stored"
AVAILABILITY_NOT_STORED = "not-stored"
AVAILABILITY_UNKNOWN = "unknown"


class KeychainMetadataStore(Protocol):
    def exists(self, service: str) -> bool:
        """Return whether a Keychain service exists without reading its value."""


def normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", value.strip().lower()).strip("-")


def keychain_service(profile: str, env_var: str) -> str:
    return f"io.keyrotator.makucut.{profile}.{env_var}"


def _managed_entries(
    registry_path: Path = REGISTRY_PATH,
) -> list[dict[str, Any]]:
    registry = load_registry(registry_path)
    enriched = enrich_registry(registry)
    optional: list[dict[str, Any]] = []
    for raw in enrich_extra_keys(registry):
        item = dict(raw)
        item.update(
            {
                "rotation_status": (
                    "optional" if item["enabled"] else "disabled"
                ),
                "enabled": bool(item.get("enabled", False)),
                "last_rotated": None,
                "next_due": None,
                "age_days": None,
                "days_left": None,
            }
        )
        optional.append(item)
    return [*enriched["keys"], *optional]


def provider_aliases(item: dict[str, Any]) -> set[str]:
    return {
        normalized
        for normalized in (
            normalize(str(item.get("id", ""))),
            normalize(str(item.get("provider", ""))),
            normalize(str(item.get("label", ""))),
        )
        if normalized
    }


def matches_provider(item: dict[str, Any], requested: str) -> bool:
    wanted = normalize(requested)
    if not wanted:
        return False
    return any(
        alias == wanted or alias.startswith(wanted) or wanted.startswith(alias)
        for alias in provider_aliases(item)
    )


def _availability(
    item: dict[str, Any],
    *,
    keychain: KeychainMetadataStore | None = None,
) -> dict[str, str]:
    client = keychain or KeychainClient()
    result: dict[str, str] = {}
    env_var = str(item.get("env_var", ""))
    for profile in item.get("profiles", []):
        service = keychain_service(str(profile), env_var)
        try:
            exists = bool(client.exists(service))
        except Exception:
            availability = AVAILABILITY_UNKNOWN
        else:
            availability = (
                AVAILABILITY_STORED if exists else AVAILABILITY_NOT_STORED
            )
        result[str(profile)] = availability
    return result


def _inventory_entry(
    item: dict[str, Any],
    *,
    keychain: KeychainMetadataStore | None,
) -> dict[str, Any]:
    return {
        "key_id": str(item.get("id")),
        "provider": str(item.get("provider")),
        "label": str(item.get("label")),
        "profiles": list(item.get("profiles", [])),
        "env_var": str(item.get("env_var", "")),
        "enabled": bool(item.get("enabled", True)),
        "rotation_status": str(item.get("rotation_status", "unknown")),
        "last_rotated": item.get("last_rotated"),
        "next_due": item.get("next_due"),
        "age_days": item.get("age_days"),
        "days_left": item.get("days_left"),
        "availability": _availability(item, keychain=keychain),
    }


def inventory(
    registry_path: Path = REGISTRY_PATH,
    *,
    keychain: KeychainMetadataStore | None = None,
) -> dict[str, Any]:
    entries = [
        _inventory_entry(item, keychain=keychain)
        for item in _managed_entries(registry_path)
    ]
    return {
        "keys": entries,
        "count": len(entries),
        "secret_values": "never_returned",
    }


def _select_access(
    entries: list[dict[str, Any]],
    *,
    provider: str,
    profile: str,
) -> tuple[dict[str, Any], str]:
    if profile not in {"cn", "local", "intl"}:
        raise ValueError("profile must be cn, local, or intl")
    candidates = [
        item
        for item in entries
        if profile in item.get("profiles", [])
        and matches_provider(item, provider)
    ]
    if not candidates:
        raise KeyError("no registered provider matches this profile")
    if len(candidates) > 1:
        names = ", ".join(str(item.get("id")) for item in candidates)
        raise ValueError(f"provider is ambiguous: {names}")
    item = candidates[0]
    env_var = str(item.get("env_var", ""))
    if not env_var:
        raise ValueError("registered key has no environment variable")
    return item, env_var


def resolve_access(
    *,
    provider: str,
    profile: str,
    registry_path: Path = REGISTRY_PATH,
) -> tuple[dict[str, Any], str]:
    return _select_access(
        _managed_entries(registry_path),
        provider=provider,
        profile=profile,
    )


def resolve_which(
    *,
    provider: str,
    profile: str,
    registry_path: Path = REGISTRY_PATH,
    keychain: KeychainMetadataStore | None = None,
) -> dict[str, Any]:
    item, env_var = _select_access(
        _managed_entries(registry_path),
        provider=provider,
        profile=profile,
    )
    payload = _inventory_entry(item, keychain=keychain)
    payload["selected_profile"] = profile
    payload["selected_env_var"] = env_var
    return payload
