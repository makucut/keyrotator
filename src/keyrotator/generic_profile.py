from __future__ import annotations

import hashlib
import json
from typing import Any

from keyrotator.errors import KeyrotatorError


CONTRACT_VERSION = 1
CONTRACT_REVISION = 2
CONTRACT_PROFILE = "generic-integration.v1"
ENVELOPE_SCHEMA_VERSION = "1.0"
PROFILE_SCHEMA_VERSION = "keyrotator.generic-integration.profile.v1"
ROTATION_SCHEMA_VERSION = "keyrotator.generic-integration.rotation.v1"
ROTATION_RESULT_SCHEMA_VERSION = (
    "keyrotator.generic-integration.rotation-result.v1"
)

_SCHEMA_DOCUMENTS: dict[str, dict[str, Any]] = {
    "contract-describe": {
        "type": "object",
        "required": ["schema_version", "ok", "warnings", "error", "data"],
        "properties": {
            "schema_version": {"const": ENVELOPE_SCHEMA_VERSION},
            "data.profile.contract_version": {"const": CONTRACT_VERSION},
            "data.profile.contract_revision": {"const": CONTRACT_REVISION},
            "data.profile.contract_profile": {"const": CONTRACT_PROFILE},
        },
    },
    "inventory": {
        "type": "object",
        "required": ["ok", "keys", "count", "secret_values"],
        "properties": {
            "ok": {"const": True},
            "keys": {"type": "array"},
            "count": {"type": "integer"},
            "secret_values": {"const": "never_returned"},
        },
    },
    "which": {
        "type": "object",
        "required": ["ok", "key", "secret_values"],
        "properties": {
            "ok": {"const": True},
            "key": {"type": "object"},
            "secret_values": {"const": "never_returned"},
        },
    },
    "rotation": {
        "type": "object",
        "required": ["schema_version", "ok", "warnings", "error", "data"],
        "properties": {
            "schema_version": {"const": ENVELOPE_SCHEMA_VERSION},
            "data.profile": {"type": "object"},
            "data.plan_digest": {"pattern": "^sha256:[0-9a-f]{64}$"},
        },
    },
}

_ERROR_EXIT_CODES = {
    "PROFILE_UNSUPPORTED": 3,
    "PROFILE_MISMATCH": 3,
    "AGENT_CREDENTIAL_REQUIRED": 3,
    "AGENT_CREDENTIAL_INVALID": 3,
    "AGENT_CREDENTIAL_REVOKED": 3,
    "KEY_ACCESS_DENIED": 3,
    "BACKEND_UNAVAILABLE": 3,
    "MANUAL_ACTION_REQUIRED": 4,
    "STALE_PLAN": 4,
    "IDEMPOTENCY_CONFLICT": 4,
}

_RETRYABLE_ERRORS = frozenset(
    {
        "BACKEND_FAILED",
        "BACKEND_UNAVAILABLE",
        "ROTATION_FAILED",
        "ROTATION_VERIFY_FAILED",
    }
)


def profile_identity() -> dict[str, object]:
    return {
        "contract_version": CONTRACT_VERSION,
        "contract_revision": CONTRACT_REVISION,
        "contract_profile": CONTRACT_PROFILE,
    }


def _schema_digest(value: dict[str, Any]) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def describe_profile() -> dict[str, object]:
    return {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "profile": profile_identity(),
        "capabilities": {
            "contract_describe": True,
            "inventory_v1": True,
            "which_v1": True,
            "protected_get_v1": True,
            "protected_exec_v1": True,
            "rotation_plan": True,
            "rotation_apply": True,
            "multi_key_exec": False,
            "metadata_inventory_reads_secret_files": False,
            "resolve": False,
        },
        "schemas": {
            name: _schema_digest(schema)
            for name, schema in _SCHEMA_DOCUMENTS.items()
        },
        "errors": {
            "PROFILE_UNSUPPORTED": 3,
            "AGENT_CREDENTIAL_INVALID": 3,
            "KEY_ACCESS_DENIED": 3,
            "MANUAL_ACTION_REQUIRED": 4,
            "STALE_PLAN": 4,
        },
    }


def success_envelope(
    data: dict[str, object],
    *,
    warnings: list[object] | None = None,
) -> dict[str, object]:
    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "ok": True,
        "warnings": list(warnings or []),
        "error": None,
        "data": data,
    }


def failure_envelope(
    code: str,
    message: str,
    *,
    retryable: bool | None = None,
    warnings: list[object] | None = None,
) -> dict[str, object]:
    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "ok": False,
        "warnings": list(warnings or []),
        "error": {
            "code": code,
            "message": message,
            "retryable": (
                code in _RETRYABLE_ERRORS
                if retryable is None
                else retryable
            ),
        },
    }


def error_envelope(error: Exception) -> dict[str, object]:
    if isinstance(error, KeyrotatorError):
        return failure_envelope(error.code, error.message)
    return failure_envelope(
        "ROTATION_FAILED",
        "the rotation command failed",
    )


def error_exit_code(error: Exception) -> int:
    if isinstance(error, KeyrotatorError):
        return _ERROR_EXIT_CODES.get(error.code, 1)
    return 1
