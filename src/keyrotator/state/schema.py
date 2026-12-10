from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from importlib import import_module
from typing import Any

from keyrotator.errors import MetadataValidationError
from keyrotator.models import Migration


INITIAL_MIGRATION: Migration = import_module(
    ".migrations.001_initial",
    package=__package__,
).INITIAL_MIGRATION
GENERIC_ROTATION_MIGRATION: Migration = import_module(
    ".migrations.002_generic_rotation",
    package=__package__,
).INITIAL_MIGRATION
HANDOFF_DESCRIPTION_MIGRATION: Migration = import_module(
    ".migrations.003_handoff_descriptions",
    package=__package__,
).INITIAL_MIGRATION
AGENT_ENROLLMENT_MIGRATION: Migration = import_module(
    ".migrations.004_agent_enrollments",
    package=__package__,
).INITIAL_MIGRATION
AGENT_AUTHORIZATION_CODE_MIGRATION: Migration = import_module(
    ".migrations.005_agent_authorization_handoffs",
    package=__package__,
).INITIAL_MIGRATION
ROTATION_ADAPTER_MIGRATION: Migration = import_module(
    ".migrations.006_rotation_adapters",
    package=__package__,
).INITIAL_MIGRATION
MIGRATIONS: tuple[Migration, ...] = (
    INITIAL_MIGRATION,
    GENERIC_ROTATION_MIGRATION,
    HANDOFF_DESCRIPTION_MIGRATION,
    AGENT_ENROLLMENT_MIGRATION,
    AGENT_AUTHORIZATION_CODE_MIGRATION,
    ROTATION_ADAPTER_MIGRATION,
)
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
    "handoff_code_descriptions",
    "agent_enrollments",
    "agent_authorization_codes",
    "rotation_versions",
    "rotation_plans",
    "rotation_idempotency",
    "rotation_adapters",
    "key_rotation_bindings",
    "audit_events",
    "sync_targets",
    "legacy_grants",
    "operations",
)

_PROHIBITED_METADATA_KEYS = frozenset(
    {
        "secret",
        "secret_reference",
        "secret_value",
        "value",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "password",
        "credential",
        "credential_value",
        "access_code",
        "authorization_code",
        "code",
        "code_hash",
        "handoff_code",
        "verification_code",
        "private_key",
        "authorization",
        "bearer",
        "cookie",
    }
)
_SENSITIVE_METADATA_TOKENS = frozenset(
    {
        "secret",
        "value",
        "credential",
        "token",
        "password",
        "authorization",
        "bearer",
        "cookie",
    }
)
_SAFE_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "code_id",
        "env_var",
        "key_id",
        "scope_value",
        "session_id",
    }
)
_BARE_CREDENTIAL_PATTERNS = (
    re.compile(r"^(?:kra1|krh1)\.[A-Za-z0-9._-]{8,}$"),
    re.compile(r"^sk-[A-Za-z0-9_-]{12,}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{10,}$"),
    re.compile(r"^AIza[A-Za-z0-9_-]{20,}$"),
    re.compile(r"^(?:credential|secret|token)[._-][A-Za-z0-9_-]{8,}$"),
    re.compile(r"^(?:bearer|basic)\s+\S+$", re.IGNORECASE),
    re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"),
)
_OPAQUE_VALUE = re.compile(r"^[A-Za-z0-9_-]{40,}$")
_SAFE_OPAQUE_PREFIXES = (
    "agent-",
    "binding-",
    "code-",
    "event-",
    "human-session-",
    "key-",
    "operation-",
    "policy-",
    "request-",
    "session-",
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


def _normalized_field_name(value: object) -> str:
    separated = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(value))
    return re.sub(r"[^a-z0-9]+", "_", separated.lower()).strip("_")


def _field_name_is_prohibited(value: object) -> bool:
    normalized = _normalized_field_name(value)
    if normalized in _SAFE_SENSITIVE_FIELD_NAMES:
        return False
    if normalized in _PROHIBITED_METADATA_KEYS:
        return True
    tokens = tuple(token for token in normalized.split("_") if token)
    if any(token in _SENSITIVE_METADATA_TOKENS for token in tokens):
        return True
    return False


def _looks_like_bare_credential(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    if any(pattern.fullmatch(stripped) for pattern in _BARE_CREDENTIAL_PATTERNS):
        return True
    if "-----BEGIN " in stripped and "PRIVATE KEY-----" in stripped:
        return True
    if _OPAQUE_VALUE.fullmatch(stripped) is None:
        return False
    if stripped.lower().startswith(_SAFE_OPAQUE_PREFIXES):
        return False
    character_classes = sum(
        (
            any(character.islower() for character in stripped),
            any(character.isupper() for character in stripped),
            any(character.isdigit() for character in stripped),
        )
    )
    return character_classes >= 2


def _safe_path_segment(value: object) -> str:
    text = str(value)
    if (
        re.fullmatch(r"[A-Za-z0-9_]{1,64}", text) is not None
        and not _looks_like_bare_credential(text)
    ):
        return text
    return "field"


def validate_metadata(value: Any, *, path: str = "metadata") -> None:
    if isinstance(value, dict):
        for key, nested in value.items():
            key_text = str(key)
            if _field_name_is_prohibited(key_text):
                raise MetadataValidationError(
                    f"prohibited metadata field inside {path}"
                )
            validate_metadata(
                nested,
                path=f"{path}.{_safe_path_segment(key_text)}",
            )
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            validate_metadata(nested, path=f"{path}[{index}]")
    elif isinstance(value, str) and _looks_like_bare_credential(value):
        raise MetadataValidationError(
            f"credential-like metadata value inside {path}"
        )


def metadata_json(value: dict[str, Any]) -> str:
    validate_metadata(value)
    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def migration_by_version() -> dict[int, Migration]:
    return {migration.version: migration for migration in MIGRATIONS}
