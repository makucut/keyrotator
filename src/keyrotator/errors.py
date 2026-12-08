from __future__ import annotations

from typing import Any


class KeyrotatorError(Exception):
    """Base error with a stable machine-readable code."""

    code = "KEYROTATOR_ERROR"

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error": self.code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


class MigrationError(KeyrotatorError):
    code = "MIGRATION_FAILED"


class MigrationInputError(MigrationError):
    code = "MIGRATION_INPUT_INVALID"


class MigrationChecksumError(MigrationError):
    code = "MIGRATION_CHECKSUM_MISMATCH"


class UnsupportedSchemaError(MigrationError):
    code = "MIGRATION_SCHEMA_UNSUPPORTED"


class RollbackBlockedError(MigrationError):
    code = "MIGRATION_ROLLBACK_BLOCKED"


class AuthorizationRequiredError(KeyrotatorError):
    code = "AUTH_REQUIRED"


class KeyNotAvailableError(KeyrotatorError):
    code = "KEY_NOT_AVAILABLE"


class KeyAmbiguousError(KeyrotatorError):
    code = "KEY_AMBIGUOUS"


class KeyUnavailableError(KeyrotatorError):
    code = "KEY_UNAVAILABLE"
