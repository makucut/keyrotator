from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Mapping


class ProviderCapability(str, Enum):
    AUTOMATIC = "automatic"
    ASSISTED = "assisted"
    MANUAL = "manual"


Capability = ProviderCapability


class ProviderOperation(str, Enum):
    PLAN = "plan"
    CREATE = "create"
    VERIFY = "verify"
    ACTIVATE = "activate"
    REVOKE = "revoke"
    ROLLBACK = "rollback"


Operation = ProviderOperation


class OutcomeStatus(str, Enum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"
    MANUAL_ACTION_REQUIRED = "manual-action-required"


def _metadata(
    values: Mapping[str, object] | None,
) -> Mapping[str, object]:
    return MappingProxyType(dict(values or {}))


class SecretMaterial:
    """Transient provider secret with a deliberately redacted representation.

    Adapters return secret material only to the rotation service. The service
    may pass it to a secure local store or provider verification operation, but
    adapters must not persist it in Keychain, SQLite, dotenv files, rotation
    registries, audit records, or logs.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("secret material must be a non-empty string")
        self._value = value

    def reveal(self) -> str:
        """Return the secret only at the explicit secure-use boundary."""

        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return "SecretMaterial(<redacted>)"

    def __str__(self) -> str:
        return "<redacted>"


@dataclass(frozen=True)
class ProviderKeyReference:
    """Metadata-only identity for one concrete key."""

    provider_id: str
    key_id: str
    profile: str = ""
    current_resource_id: str | None = None
    current_version: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not self.provider_id.strip():
            raise ValueError("provider_id must not be empty")
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise ValueError("key_id must not be empty")
        if not isinstance(self.profile, str):
            raise ValueError("profile must be a string")
        if self.current_version < 0:
            raise ValueError("current_version must not be negative")


@dataclass(frozen=True)
class AdapterRequest:
    """Metadata-only input shared by all adapter lifecycle operations."""

    target: ProviderKeyReference
    request_id: str = ""
    parameters: Mapping[str, object] = field(default_factory=dict)

    @property
    def operation(self) -> ProviderOperation:
        raise NotImplementedError

    def __post_init__(self) -> None:
        object.__setattr__(self, "parameters", _metadata(self.parameters))


@dataclass(frozen=True)
class PlanRequest(AdapterRequest):
    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.PLAN


@dataclass(frozen=True)
class CreateRequest(AdapterRequest):
    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.CREATE


@dataclass(frozen=True)
class VerifyRequest(AdapterRequest):
    candidate: SecretMaterial | None = None
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.VERIFY


@dataclass(frozen=True)
class ActivateRequest(AdapterRequest):
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.ACTIVATE


@dataclass(frozen=True)
class RevokeRequest(AdapterRequest):
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.REVOKE


@dataclass(frozen=True)
class RollbackRequest(AdapterRequest):
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.ROLLBACK


@dataclass(frozen=True)
class PlanStep:
    """One provider-side lifecycle step proposed by an adapter."""

    operation: ProviderOperation
    description: str
    requires_human: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("plan step description must not be empty")


@dataclass(frozen=True)
class ProviderResource:
    """Metadata-only provider resource handle; it never contains secret text."""

    resource_id: str
    metadata: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.resource_id, str) or not self.resource_id.strip():
            raise ValueError("resource_id must not be empty")
        object.__setattr__(self, "metadata", _metadata(self.metadata))


@dataclass(frozen=True)
class OperationOutcome:
    """Base lifecycle result returned by a provider adapter.

    Adapters may change provider-side state through the documented operation,
    but they must not write local Keychain, SQLite, dotenv, rotation-registry,
    audit, or other keyrotator state. The rotation service owns those effects.
    """

    status: OutcomeStatus
    message: str = ""
    metadata: Mapping[str, object] = field(default_factory=dict)

    @property
    def operation(self) -> ProviderOperation:
        raise NotImplementedError

    @property
    def succeeded(self) -> bool:
        return self.status is OutcomeStatus.SUCCEEDED

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _metadata(self.metadata))


@dataclass(frozen=True)
class PlanOutcome(OperationOutcome):
    capability: ProviderCapability = ProviderCapability.MANUAL
    steps: tuple[PlanStep, ...] = ()

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.PLAN

    @property
    def requires_human(self) -> bool:
        return self.capability is not ProviderCapability.AUTOMATIC or any(
            step.requires_human for step in self.steps
        )


@dataclass(frozen=True)
class CreateOutcome(OperationOutcome):
    resource: ProviderResource | None = None
    secret: SecretMaterial | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.CREATE


@dataclass(frozen=True)
class VerifyOutcome(OperationOutcome):
    verified: bool = False
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.VERIFY


@dataclass(frozen=True)
class ActivateOutcome(OperationOutcome):
    activated: bool = False
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.ACTIVATE


@dataclass(frozen=True)
class RevokeOutcome(OperationOutcome):
    revoked: bool = False
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.REVOKE


@dataclass(frozen=True)
class RollbackOutcome(OperationOutcome):
    restored: bool = False
    resource: ProviderResource | None = None

    @property
    def operation(self) -> ProviderOperation:
        return ProviderOperation.ROLLBACK
