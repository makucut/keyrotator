from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from importlib import import_module
from typing import Any

from keyrotator.errors import MigrationInputError
from keyrotator.models import Migration


INITIAL_MIGRATION: Migration = import_module(
    ".migrations.001_initial",
    package=__package__,
).INITIAL_MIGRATION
MIGRATIONS: tuple[Migration, ...] = (INITIAL_MIGRATION,)
CURRENT_SCHEMA_VERSION = max(migration.version for migration in MIGRATIONS)
REQUIRED_TABLES = (
    "schema_migrations",
    "keys",
    "key_bindings",
    "key_scope_memberships",
    "agents",
    "agent_policy_rules",
    "human_sessions",
    "handoff_codes",
    "rotation_versions",
    "audit_events",
    "sync_targets",
    "legacy_grants",
    "operations",
)

_PROHIBITED_METADATA_KEYS = frozenset(
    {
        "secret",
        "secret_value",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "password",
        "credential",
        "credential_value",
        "handoff_code",
        "private_key",
        "authorization",
        "bearer",
        "cookie",
    }
)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_utc_timestamp(value: str | None) -> str | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat()


def validate_metadata(value: Any, *, path: str = "metadata") -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            key_text = str(key)
            normalized = re.sub(r"[^a-z0-9]+", "_", key_text.lower()).strip("_")
            sensitive_suffix = (
                normalized.endswith("_secret")
                or normalized.endswith("_token")
                or normalized.endswith("_password")
                or normalized.endswith("_api_key")
            )
            if normalized in _PROHIBITED_METADATA_KEYS or sensitive_suffix:
                raise MigrationInputError(
                    f"prohibited metadata field at {path}.{key_text}"
                )
            validate_metadata(nested, path=f"{path}.{key_text}")
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            validate_metadata(nested, path=f"{path}[{index}]")


def metadata_json(value: dict[str, Any]) -> str:
    validate_metadata(value)
    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def migration_by_version() -> dict[int, Migration]:
    return {migration.version: migration for migration in MIGRATIONS}
