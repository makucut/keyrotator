from __future__ import annotations

import re
from typing import Protocol

from keyrotator.errors import SecretReadError
from makucut_keys.keychain import KeychainClient


_VERSIONED_SERVICE = re.compile(r"^(?P<base>.+)\.v(?P<version>[1-9][0-9]*)$")


class SecretRead(Protocol):
    def read(
        self,
        *,
        storage_service: str,
        active_version: int,
    ) -> str:
        """Read one versioned secret without persisting or logging it."""
        ...


def keychain_secret_service(
    storage_service: str,
    active_version: int,
) -> str:
    service = storage_service.strip()
    if not service or active_version <= 0:
        raise SecretReadError("the selected key content is unavailable")
    versioned = _VERSIONED_SERVICE.fullmatch(service)
    if versioned is not None:
        if int(versioned.group("version")) != active_version:
            raise SecretReadError("the selected key content is unavailable")
        return service
    return f"{service}.v{active_version}"


class MacOSKeychainSecretStore:
    def __init__(self, *, keychain: KeychainClient | None = None) -> None:
        self._keychain = keychain or KeychainClient()

    def read(
        self,
        *,
        storage_service: str,
        active_version: int,
    ) -> str:
        service = keychain_secret_service(storage_service, active_version)
        try:
            value = self._keychain.get_password(service)
        except Exception:
            raise SecretReadError(
                "the selected key content is unavailable"
            ) from None
        if not value:
            raise SecretReadError("the selected key content is unavailable")
        return value
