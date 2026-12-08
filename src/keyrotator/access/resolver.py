from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from keyrotator.errors import KeyAmbiguousError, KeyNotAvailableError
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import default_database_path, initialize_database


@dataclass(frozen=True)
class KeyBindingMetadata:
    binding_type: str
    target_name: str
    env_var: str
    enabled: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "binding_type": self.binding_type,
            "target_name": self.target_name,
            "env_var": self.env_var,
            "enabled": self.enabled,
        }


@dataclass(frozen=True)
class ManagedKey:
    key_id: str
    key_name: str
    provider_id: str
    enabled: bool
    lifecycle_state: str
    active_version: int | None
    storage_service: str | None
    created_at: str
    rotated_at: str | None
    next_due: str | None
    rotation_capability: str
    label: str
    aliases: tuple[str, ...]
    bindings: tuple[KeyBindingMetadata, ...]

    @property
    def unavailable_reason(self) -> str | None:
        if not self.enabled:
            return "disabled"
        if self.lifecycle_state.casefold() in {
            "deleted",
            "deleting",
            "disabled",
            "revoked",
        }:
            return self.lifecycle_state.casefold()
        if self.active_version is None or self.active_version <= 0:
            return "no-active-version"
        return None

    @property
    def available(self) -> bool:
        return self.unavailable_reason is None

    def as_dict(self) -> dict[str, object]:
        return {
            "key_id": self.key_id,
            "key_name": self.key_name,
            "provider": self.provider_id,
            "label": self.label,
            "aliases": list(self.aliases),
            "enabled": self.enabled,
            "lifecycle_state": self.lifecycle_state,
            "active_version": self.active_version,
            "available": self.available,
            "unavailable_reason": self.unavailable_reason,
            "created_at": self.created_at,
            "rotated_at": self.rotated_at,
            "next_due": self.next_due,
            "rotation_capability": self.rotation_capability,
            "bindings": [binding.as_dict() for binding in self.bindings],
        }


def _metadata_fields(
    metadata_json: str,
    *,
    key_id: str,
) -> tuple[str, tuple[str, ...]]:
    try:
        value = json.loads(metadata_json)
    except (TypeError, json.JSONDecodeError):
        value = {}
    metadata = value if isinstance(value, dict) else {}
    raw_aliases = metadata.get("aliases", [])
    if not isinstance(raw_aliases, list):
        raw_aliases = []

    aliases: list[str] = []
    for candidate in [key_id, *raw_aliases]:
        if (
            isinstance(candidate, str)
            and candidate
            and candidate not in aliases
        ):
            aliases.append(candidate)
    label = metadata.get("label")
    return (
        label if isinstance(label, str) and label else key_id,
        tuple(aliases),
    )


def _binding_from_row(row: sqlite3.Row) -> KeyBindingMetadata:
    return KeyBindingMetadata(
        binding_type=str(row["binding_type"]),
        target_name=str(row["target_name"]),
        env_var=str(row["env_var"]),
        enabled=bool(row["enabled"]),
    )


def _key_from_row(
    row: sqlite3.Row,
    *,
    bindings: tuple[KeyBindingMetadata, ...],
) -> ManagedKey:
    key_id = str(row["key_id"])
    label, aliases = _metadata_fields(
        str(row["metadata_json"]),
        key_id=key_id,
    )
    return ManagedKey(
        key_id=key_id,
        key_name=str(row["key_name"]),
        provider_id=str(row["provider_id"]),
        enabled=bool(row["enabled"]),
        lifecycle_state=str(row["lifecycle_state"]),
        active_version=(
            int(row["active_version"])
            if row["active_version"] is not None
            else None
        ),
        storage_service=(
            str(row["storage_service"])
            if row["storage_service"] is not None
            else None
        ),
        created_at=str(row["created_at"]),
        rotated_at=(
            str(row["rotated_at"])
            if row["rotated_at"] is not None
            else None
        ),
        next_due=(
            str(row["next_due"]) if row["next_due"] is not None else None
        ),
        rotation_capability=str(row["rotation_capability"]),
        label=label,
        aliases=aliases,
        bindings=bindings,
    )


class KeyResolver:
    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or default_database_path()

    def list_keys(self) -> tuple[ManagedKey, ...]:
        initialize_database(self.database_path)
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            key_rows = connection.execute(
                """
                SELECT key_id, key_name, provider_id, enabled,
                       lifecycle_state, active_version, storage_service,
                       created_at,
                       rotated_at, next_due, rotation_capability,
                       metadata_json
                FROM keys
                ORDER BY key_name, key_id
                """
            ).fetchall()
            binding_rows = connection.execute(
                """
                SELECT key_id, binding_type, target_name, env_var, enabled
                FROM key_bindings
                ORDER BY key_id, binding_type, target_name, env_var
                """
            ).fetchall()

        bindings_by_key: dict[str, list[KeyBindingMetadata]] = {}
        for row in binding_rows:
            bindings_by_key.setdefault(str(row["key_id"]), []).append(
                _binding_from_row(row)
            )
        return tuple(
            _key_from_row(
                row,
                bindings=tuple(
                    bindings_by_key.get(str(row["key_id"]), ())
                ),
            )
            for row in key_rows
        )

    def resolve(self, selector: str) -> ManagedKey:
        requested = selector.strip()
        if not requested:
            raise KeyNotAvailableError("the selected key is not available")
        candidates = [
            key
            for key in self.list_keys()
            if requested == key.key_name
            or requested == key.key_id
            or requested in key.aliases
        ]
        if not candidates:
            raise KeyNotAvailableError("the selected key is not available")
        identities = {key.key_id for key in candidates}
        if len(identities) > 1:
            raise KeyAmbiguousError("the key selector is ambiguous")
        return candidates[0]
