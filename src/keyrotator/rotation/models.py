from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping

from keyrotator.providers.models import (
    PlanOutcome,
    PlanStep,
    ProviderCapability,
    ProviderKeyReference,
)


class RotationPhase(str, Enum):
    CURRENT = "current"
    DUE = "due"
    ROTATING = "rotating"
    REPLACEMENT_CREATED = "replacement-created"
    STORED = "stored"
    VERIFIED = "verified"
    ACTIVATED = "activated"
    CLEANUP = "cleanup"
    ROLLBACK = "rollback"
    MANUAL_ACTION_REQUIRED = "manual-action-required"
    COMPROMISED = "compromised"


RotationTarget = ProviderKeyReference


@dataclass(frozen=True)
class RotationPlan:
    """A provider plan plus rotation metadata owned by the service."""

    target: RotationTarget
    capability: ProviderCapability
    steps: tuple[PlanStep, ...] = ()
    message: str = ""

    @classmethod
    def from_outcome(
        cls,
        target: RotationTarget,
        outcome: PlanOutcome,
    ) -> RotationPlan:
        return cls(
            target=target,
            capability=outcome.capability,
            steps=outcome.steps,
            message=outcome.message,
        )

    @property
    def requires_human(self) -> bool:
        return self.capability is not ProviderCapability.AUTOMATIC or any(
            step.requires_human for step in self.steps
        )

    def metadata(self) -> Mapping[str, object]:
        return {
            "provider": self.target.provider_id,
            "key_id": self.target.key_id,
            "profile": self.target.profile,
            "capability": self.capability.value,
            "step_count": len(self.steps),
            "requires_human": self.requires_human,
        }
