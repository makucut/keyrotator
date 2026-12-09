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


class SecretReadError(KeyrotatorError):
    code = "SECRET_READ_FAILED"


class KeyEnvironmentBindingError(KeyrotatorError):
    code = "KEY_ENV_BINDING_INVALID"


class ChildCommandRequiredError(KeyrotatorError):
    code = "CHILD_COMMAND_REQUIRED"


class AccessCodeInputError(KeyrotatorError):
    code = "ACCESS_CODE_INPUT_INVALID"


class HandoffCodeError(KeyrotatorError):
    code = "HANDOFF_CODE_ERROR"


class HandoffCodeInvalidError(HandoffCodeError):
    code = "ACCESS_CODE_INVALID"


class HandoffCodeExpiredError(HandoffCodeError):
    code = "ACCESS_CODE_EXPIRED"


class HandoffCodeRevokedError(HandoffCodeError):
    code = "ACCESS_CODE_REVOKED"


class HandoffCodeKeyUnavailableError(HandoffCodeError):
    code = "ACCESS_CODE_KEY_UNAVAILABLE"


class HandoffCodeKeyUnresolvedError(HandoffCodeError):
    code = "ACCESS_CODE_KEY_UNRESOLVED"


class HandoffCodeNotFoundError(HandoffCodeError):
    code = "ACCESS_CODE_NOT_FOUND"


class HandoffManagementForbiddenError(HandoffCodeError):
    code = "ACCESS_CODE_MANAGEMENT_FORBIDDEN"


class HandoffCodeSinkRequiredError(HandoffCodeError):
    code = "HANDOFF_CODE_SINK_REQUIRED"


class HandoffCodeSinkInvalidError(HandoffCodeError):
    code = "HANDOFF_CODE_SINK_INVALID"


class HandoffCodeTTLInvalidError(HandoffCodeError):
    code = "HANDOFF_CODE_TTL_INVALID"


class HandoffDescriptionInvalidError(HandoffCodeError):
    code = "HANDOFF_DESCRIPTION_INVALID"


class MetadataValidationError(MigrationInputError):
    code = "AUDIT_METADATA_INVALID"


class AuditError(KeyrotatorError):
    code = "AUDIT_ERROR"


class AuditLimitInvalidError(AuditError):
    code = "AUDIT_LIMIT_INVALID"


class AuditRetentionInvalidError(AuditError):
    code = "AUDIT_RETENTION_INVALID"


class AuditConfirmationRequiredError(AuditError):
    code = "AUDIT_CONFIRMATION_REQUIRED"


class AuditMetadataUnsafeError(AuditError):
    code = "AUDIT_METADATA_UNSAFE"


class ProfileUnsupportedError(KeyrotatorError):
    code = "PROFILE_UNSUPPORTED"


class ProfileMismatchError(KeyrotatorError):
    code = "PROFILE_MISMATCH"


class KeyAccessDeniedError(KeyrotatorError):
    code = "KEY_ACCESS_DENIED"


class BackendUnavailableError(KeyrotatorError):
    code = "BACKEND_UNAVAILABLE"


class BackendFailedError(KeyrotatorError):
    code = "BACKEND_FAILED"


class ManualActionRequiredError(KeyrotatorError):
    code = "MANUAL_ACTION_REQUIRED"


class StalePlanError(KeyrotatorError):
    code = "STALE_PLAN"


class IdempotencyConflictError(KeyrotatorError):
    code = "IDEMPOTENCY_CONFLICT"


class IdempotencyInputInvalidError(KeyrotatorError):
    code = "IDEMPOTENCY_INPUT_INVALID"


class RotationFailedError(KeyrotatorError):
    code = "ROTATION_FAILED"


class RotationVerifyFailedError(KeyrotatorError):
    code = "ROTATION_VERIFY_FAILED"
