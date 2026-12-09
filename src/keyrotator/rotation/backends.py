from __future__ import annotations

import hashlib
from dataclasses import dataclass

from keyrotator.providers.base import ProviderAdapter
from keyrotator.providers.models import (
    ActivateOutcome,
    ActivateRequest,
    CreateOutcome,
    CreateRequest,
    OutcomeStatus,
    PlanOutcome,
    PlanRequest,
    PlanStep,
    ProviderCapability,
    ProviderOperation,
    ProviderResource,
    RevokeOutcome,
    RevokeRequest,
    RollbackOutcome,
    RollbackRequest,
    SecretMaterial,
    VerifyOutcome,
    VerifyRequest,
)
from keyrotator.providers.openrouter import OpenRouterRotationAdapter


SYNTHETIC_MATERIAL_MARKER = "synthetic-nonsecret-fixture-material"


@dataclass(frozen=True)
class BackendRegistration:
    name: str
    kind: str
    adapter: ProviderAdapter
    persist_secret: bool = False


class SyntheticRotationBackend:
    """Deterministic local backend used only by fake contract tests."""

    @property
    def provider_id(self) -> str:
        return "generic-fixture"

    @property
    def capability(self) -> ProviderCapability:
        return ProviderCapability.AUTOMATIC

    def plan(self, request: PlanRequest) -> PlanOutcome:
        del request
        return PlanOutcome(
            status=OutcomeStatus.SUCCEEDED,
            capability=ProviderCapability.AUTOMATIC,
            steps=(
                PlanStep(
                    ProviderOperation.CREATE,
                    "create a synthetic replacement resource",
                ),
                PlanStep(
                    ProviderOperation.VERIFY,
                    "verify the synthetic replacement",
                ),
                PlanStep(
                    ProviderOperation.ACTIVATE,
                    "activate the synthetic replacement",
                ),
                PlanStep(
                    ProviderOperation.REVOKE,
                    "retire the previous synthetic resource",
                ),
            ),
        )

    @staticmethod
    def _resource_id(prefix: str, request_id: str) -> str:
        digest = hashlib.sha256(request_id.encode("utf-8")).hexdigest()
        return f"{prefix}-{digest[:20]}"

    def create(self, request: CreateRequest) -> CreateOutcome:
        resource = ProviderResource(
            resource_id=self._resource_id(
                "resource",
                request.request_id,
            )
        )
        return CreateOutcome(
            status=OutcomeStatus.SUCCEEDED,
            resource=resource,
            secret=SecretMaterial(SYNTHETIC_MATERIAL_MARKER),
        )

    def verify(self, request: VerifyRequest) -> VerifyOutcome:
        verified = bool(request.candidate and request.resource)
        return VerifyOutcome(
            status=(
                OutcomeStatus.SUCCEEDED
                if verified
                else OutcomeStatus.FAILED
            ),
            verified=verified,
            resource=request.resource,
        )

    def activate(self, request: ActivateRequest) -> ActivateOutcome:
        activated = request.resource is not None
        checkpoint = (
            ProviderResource(
                resource_id=self._resource_id(
                    "checkpoint",
                    request.resource.resource_id,
                )
            )
            if request.resource is not None
            else None
        )
        return ActivateOutcome(
            status=(
                OutcomeStatus.SUCCEEDED
                if activated
                else OutcomeStatus.FAILED
            ),
            activated=activated,
            resource=checkpoint,
        )

    def revoke(self, request: RevokeRequest) -> RevokeOutcome:
        return RevokeOutcome(
            status=OutcomeStatus.SUCCEEDED,
            revoked=True,
            resource=request.resource,
        )

    def rollback(self, request: RollbackRequest) -> RollbackOutcome:
        return RollbackOutcome(
            status=OutcomeStatus.SUCCEEDED,
            restored=True,
            resource=request.resource,
        )


class FailingSyntheticRotationBackend(SyntheticRotationBackend):
    """Synthetic backend that fails only at replacement creation."""

    def create(self, request: CreateRequest) -> CreateOutcome:
        del request
        return CreateOutcome(status=OutcomeStatus.FAILED)


def default_backend_registry() -> dict[str, BackendRegistration]:
    return {
        "generic-fixture": BackendRegistration(
            name="generic-fixture",
            kind="fake-local",
            adapter=SyntheticRotationBackend(),
        ),
        "generic-fixture-failing": BackendRegistration(
            name="generic-fixture-failing",
            kind="fake-local",
            adapter=FailingSyntheticRotationBackend(),
        ),
        "openrouter": BackendRegistration(
            name="openrouter",
            kind="provider-api",
            adapter=OpenRouterRotationAdapter(),
            persist_secret=True,
        ),
    }
