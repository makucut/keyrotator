from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from keyrotator.keychain import KeychainClient
from keyrotator.providers.base import ProviderAdapter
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
    SecretMaterial,
    VerifyOutcome,
    VerifyRequest,
)
from keyrotator.providers.openrouter import OpenRouterRotationAdapter
from keyrotator.state.rotation_adapters import RotationAdapterRepository


_ADAPTER_ID = re.compile(r"^adapter_[0-9a-f]{16}$")


@dataclass(frozen=True)
class RotationProviderPreset:
    preset_id: str
    provider_id: str
    display_name: str
    backend_name: str
    credential_label: str
    credential_hint: str

    def as_dict(self) -> dict[str, str]:
        return {
            "preset_id": self.preset_id,
            "provider_id": self.provider_id,
            "display_name": self.display_name,
            "backend_name": self.backend_name,
            "credential_label": self.credential_label,
            "credential_hint": self.credential_hint,
        }


OPENROUTER_PRESET = RotationProviderPreset(
    preset_id="openrouter",
    provider_id="openrouter",
    display_name="OpenRouter",
    backend_name="openrouter",
    credential_label="Management Key",
    credential_hint=(
        "使用有 Key 创建和删除权限的 OpenRouter Management Key"
    ),
)

_PRESETS: dict[str, RotationProviderPreset] = {
    OPENROUTER_PRESET.preset_id: OPENROUTER_PRESET,
}


def list_provider_presets() -> tuple[RotationProviderPreset, ...]:
    return tuple(_PRESETS[name] for name in sorted(_PRESETS))


def provider_preset(preset_id: str) -> RotationProviderPreset | None:
    return _PRESETS.get(preset_id)


def validate_adapter_id(adapter_id: str) -> bool:
    return _ADAPTER_ID.fullmatch(adapter_id) is not None


def adapter_credential_service(adapter_id: str) -> str:
    if not validate_adapter_id(adapter_id):
        raise ValueError("rotation adapter identifier is invalid")
    return f"keyrotator.rotation-adapter.{adapter_id}"


class AdapterCredentialStore:
    """Store one adapter instance credential outside SQLite and logs."""

    def __init__(
        self,
        *,
        credential_service: str,
        keychain: KeychainClient | None = None,
    ) -> None:
        self.credential_service = credential_service
        self._keychain = keychain or KeychainClient()

    def source(self) -> str | None:
        try:
            return (
                "keychain"
                if self._keychain.exists(self.credential_service)
                else None
            )
        except Exception:
            return None

    def credential(self) -> SecretMaterial | None:
        try:
            value = self._keychain.get_password(
                self.credential_service
            ).strip()
        except Exception:
            value = ""
        return SecretMaterial(value) if value else None

    def set(self, value: str) -> None:
        if not value:
            raise ValueError("adapter management credential is required")
        self._keychain.set_password(
            self.credential_service,
            value,
            label="keyrotator rotation adapter credential",
            comment="Managed by the keyrotator local operator page",
        )

    def remove(self) -> None:
        self._keychain.delete_password(self.credential_service)


def build_openrouter_adapter(
    credential_provider: Callable[[], SecretMaterial | None],
) -> OpenRouterRotationAdapter:
    return OpenRouterRotationAdapter(
        management_credential=credential_provider,
    )


AdapterStoreFactory = Callable[[str], AdapterCredentialStore]


class BoundOpenRouterAdapter:
    """Route each rotation operation to the Key's explicit adapter instance."""

    def __init__(
        self,
        database_path: Path,
        *,
        store_factory: AdapterStoreFactory | None = None,
    ) -> None:
        self.database_path = database_path
        self._repository = RotationAdapterRepository(database_path)
        self._store_factory = store_factory or (
            lambda service: AdapterCredentialStore(
                credential_service=service,
            )
        )

    @property
    def provider_id(self) -> str:
        return OPENROUTER_PRESET.provider_id

    @property
    def capability(self) -> ProviderCapability:
        return ProviderCapability.AUTOMATIC

    def _adapter_for_key(self, key_id: str) -> ProviderAdapter:
        binding = self._repository.binding_for_key(key_id)
        if binding is None or binding.mode != "automatic" or not binding.enabled:
            raise RuntimeError("the Key has no automatic rotation binding")
        adapter = self._repository.get(binding.adapter_id)
        if (
            adapter is None
            or adapter.status != "ready"
            or adapter.provider_preset != OPENROUTER_PRESET.preset_id
        ):
            raise RuntimeError("the rotation adapter is unavailable")
        store = self._store_factory(adapter.credential_service)
        if store.credential() is None:
            raise RuntimeError(
                "the rotation adapter management credential is unavailable"
            )
        return build_openrouter_adapter(store.credential)

    def plan(self, request: PlanRequest) -> PlanOutcome:
        return self._adapter_for_key(request.target.key_id).plan(request)

    def create(self, request: CreateRequest) -> CreateOutcome:
        return self._adapter_for_key(request.target.key_id).create(request)

    def verify(self, request: VerifyRequest) -> VerifyOutcome:
        return self._adapter_for_key(request.target.key_id).verify(request)

    def activate(self, request: ActivateRequest) -> ActivateOutcome:
        return self._adapter_for_key(request.target.key_id).activate(request)

    def revoke(self, request: RevokeRequest) -> RevokeOutcome:
        return self._adapter_for_key(request.target.key_id).revoke(request)

    def rollback(self, request: RollbackRequest) -> RollbackOutcome:
        return self._adapter_for_key(request.target.key_id).rollback(request)
