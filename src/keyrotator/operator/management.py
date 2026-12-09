from __future__ import annotations

import os

from keyrotator.keychain import KeychainClient
from keyrotator.providers.models import SecretMaterial
from keyrotator.providers.openrouter import OPENROUTER_MANAGEMENT_KEY_ENV


OPENROUTER_MANAGEMENT_KEYCHAIN_SERVICE = (
    "keyrotator.operator.openrouter-management-key"
)


class OpenRouterManagementKeyStore:
    """Store one operator-managed credential outside SQLite and logs."""

    def __init__(
        self,
        *,
        keychain: KeychainClient | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._keychain = keychain or KeychainClient()
        self._environ = environ if environ is not None else os.environ

    def source(self) -> str | None:
        try:
            if self._keychain.exists(
                OPENROUTER_MANAGEMENT_KEYCHAIN_SERVICE
            ):
                return "page-keychain"
        except Exception:
            pass
        if self._environ.get(OPENROUTER_MANAGEMENT_KEY_ENV, "").strip():
            return "environment"
        return None

    def credential(self) -> SecretMaterial | None:
        try:
            value = self._keychain.get_password(
                OPENROUTER_MANAGEMENT_KEYCHAIN_SERVICE
            ).strip()
        except Exception:
            value = ""
        if value:
            return SecretMaterial(value)
        environment_value = self._environ.get(
            OPENROUTER_MANAGEMENT_KEY_ENV,
            "",
        ).strip()
        return (
            SecretMaterial(environment_value)
            if environment_value
            else None
        )

    def set(self, value: str) -> None:
        if not value:
            raise ValueError("management key is required")
        self._keychain.set_password(
            OPENROUTER_MANAGEMENT_KEYCHAIN_SERVICE,
            value,
            label="keyrotator OpenRouter management key",
            comment="Managed by the keyrotator local operator page",
        )

    def remove(self) -> None:
        self._keychain.delete_password(
            OPENROUTER_MANAGEMENT_KEYCHAIN_SERVICE
        )
