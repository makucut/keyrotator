from __future__ import annotations

import re
from typing import Protocol

from keyrotator.errors import SecretReadError
from keyrotator.keychain import KeychainClient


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


class SecretWrite(Protocol):
    def write(
        self,
        *,
        storage_service: str,
        version: int,
        value: str,
    ) -> None:
        """Persist one version of a secret without logging it."""
        ...

    def delete(
        self,
        *,
        storage_service: str,
        version: int,
    ) -> None:
        """Delete one versioned secret when a failed rotation created it."""
        ...


def keychain_base_service(storage_service: str) -> str:
    service = storage_service.strip()
    if not service:
        raise SecretReadError("the selected key content is unavailable")
    versioned = _VERSIONED_SERVICE.fullmatch(service)
    return versioned.group("base") if versioned is not None else service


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

    def write(
        self,
        *,
        storage_service: str,
        version: int,
        value: str,
    ) -> None:
        if version <= 0 or not value:
            raise SecretReadError("the selected key content is unavailable")
        base_service = keychain_base_service(storage_service)
        service = f"{base_service}.v{version}"
        self._keychain.set_password(
            service,
            value,
            label=f"keyrotator {base_service} v{version}",
            comment="Managed by keyrotator rotation",
        )

    def delete(
        self,
        *,
        storage_service: str,
        version: int,
    ) -> None:
        if version <= 0:
            raise SecretReadError("the selected key content is unavailable")
        base_service = keychain_base_service(storage_service)
        self._keychain.delete_password(f"{base_service}.v{version}")
