"""Metadata-only and guarded macOS Keychain access."""

from __future__ import annotations

import subprocess
from collections.abc import Callable


class KeychainClient:
    def __init__(
        self,
        binary: str = "security",
        runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        self.binary = binary
        self._runner = runner

    def exists(self, service: str) -> bool:
        result = self._runner(
            [self.binary, "find-generic-password", "-s", service],
            check=False,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        if result.returncode == 0:
            return True
        stderr = (result.stderr or "").lower()
        if result.returncode == 44 or "could not be found" in stderr:
            return False
        raise RuntimeError("Keychain existence probe failed")

    def get_password(self, service: str) -> str:
        result = self._runner(
            [self.binary, "find-generic-password", "-s", service, "-w"],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return result.stdout.rstrip("\n")

    def set_password(
        self,
        service: str,
        value: str,
        *,
        label: str,
        comment: str,
    ) -> None:
        hex_value = value.encode("utf-8").hex()
        command = (
            f'add-generic-password -U -a "keyrotator" -s "{service}" '
            f'-l "{label}" -j "{comment}" -X "{hex_value}"\n'
        )
        result = self._runner(
            [self.binary, "-i"],
            input=command,
            check=False,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Keychain write failed for {service}")

    def delete_password(self, service: str) -> None:
        self._runner(
            [self.binary, "delete-generic-password", "-s", service],
            check=False,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
