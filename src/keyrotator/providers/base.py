from __future__ import annotations

from typing import Protocol, runtime_checkable

from keyrotator.providers.models import (
    ActivateOutcome,
    ActivateRequest,
    CreateOutcome,
    CreateRequest,
    PlanOutcome,
    PlanRequest,
    ProviderCapability,
    RevokeOutcome,
    RevokeRequest,
    RollbackOutcome,
    RollbackRequest,
    VerifyOutcome,
    VerifyRequest,
)


@runtime_checkable
class ProviderAdapter(Protocol):
    """Provider-side lifecycle contract consumed by the rotation service.

    Implementations may call Provider APIs or CLIs and may change Provider-side
    resources. They must not write Keychain values, SQLite state, dotenv files,
    rotation-registry files, audit records, or other local keyrotator state.
    The rotation service is the sole owner of local persistence, secret
    activation, rollback bookkeeping, and audit.

    Results carry metadata and resource handles. A newly created secret is
    represented only by ``SecretMaterial`` and must never be logged or stored
    by the adapter.
    """

    @property
    def provider_id(self) -> str:
        """Stable Provider identifier used for dispatch and metadata."""

    @property
    def capability(self) -> ProviderCapability:
        """Best supported lifecycle capability for this Provider."""

    def plan(self, request: PlanRequest) -> PlanOutcome:
        """Describe the lifecycle operations needed for the target key."""

    def create(self, request: CreateRequest) -> CreateOutcome:
        """Create a Provider-side replacement resource without local writes."""

    def verify(self, request: VerifyRequest) -> VerifyOutcome:
        """Verify a candidate resource and its permitted use."""

    def activate(self, request: ActivateRequest) -> ActivateOutcome:
        """Activate the Provider-side replacement resource."""

    def revoke(self, request: RevokeRequest) -> RevokeOutcome:
        """Revoke or retire a Provider-side resource."""

    def rollback(self, request: RollbackRequest) -> RollbackOutcome:
        """Restore the previous Provider-side resource after a failed rotation."""
