from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from keyrotator.paths import ensure_private_directory

from .config import KEYCHAIN_SERVICES, REGISTRY_PATH
from .keychain import KeychainClient


# Only sync model API keys; IAM/CLI/cert/billing credentials are out of scope.
# These must be explicitly included via --include-service.
EXCLUDED_PREFIXES = (
    "io.keyrotator.aliyun",
    "io.keyrotator.tencent",
    "io.keyrotator.volcengine",
    "io.keyrotator.cloudflare.billing-credits",
)

SERVICE_KEY_IDS = {
    "io.keyrotator.cloudflare.workers-ai": "cloudflare-ai",
    "io.keyrotator.makucut.deepseek.active": "deepseek-site",
    "io.keyrotator.makucut.deepseek.personal": "deepseek-personal",
    "io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY": "openrouter-business",
    "io.keyrotator.makucut.intl.OPENROUTER_API_KEY": "openrouter-business",
}

PROVIDER_PATTERN = "io.keyrotator.makucut."


def _registry_profile_services(registry_path: Path) -> dict[str, list[str]]:
    """Map key_id to its profile-specific Keychain services."""
    if not registry_path.exists():
        return {}
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    result: dict[str, list[str]] = {}
    for entry in registry.get("keys", []):
        key_id = entry.get("id", "")
        env_var = entry.get("env_var", "")
        profiles = entry.get("profiles", [])
        if key_id and env_var and profiles:
            result[key_id] = [
                f"io.keyrotator.makucut.{p}.{env_var}" for p in profiles
            ]
    return result

EXCLUDED_SERVICE_PATTERNS = (".retired.", ".pending", ".standby")


def _discover_keychain_services(runner: Any = subprocess.run) -> set[str]:
    """List all io.keyrotator.* services from the local Keychain."""
    try:
        result = runner(
            ["security", "dump-keychain"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        return set()
    import re
    services = set()
    for match in re.finditer(r'"svce"<blob>="(io\.keyrotator\.[^"]+)"', result.stdout):
        services.add(match.group(1))
    return services


def _filter_syncable(services: set[str]) -> set[str]:
    """Exclude retired/pending/standby entries from sync (they are transitional)."""
    return {
        s for s in services
        if not any(p in s for p in EXCLUDED_SERVICE_PATTERNS)
    }


@dataclass(frozen=True)
class SyncAction:
    service: str
    direction: str  # "push" | "pull" | "same" | "skip" | "pushed" | "pulled"
    reason: str


def _parse_rotation_date(value: Any) -> date | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def _rotation_dates_from_registry(registry: dict[str, Any]) -> dict[str, date]:
    result: dict[str, date] = {}
    for entry in registry.get("keys", []):
        key_id = entry.get("id", "")
        parsed = _parse_rotation_date(entry.get("last_rotated"))
        if key_id and parsed:
            result[key_id] = parsed
    for entry in registry.get("extra_keys", []):
        key_id = entry.get("id", "")
        parsed = _parse_rotation_date(entry.get("last_rotated"))
        if key_id and parsed:
            result[key_id] = parsed
    return result


def _merge_registry(
    local: dict[str, Any],
    remote: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    merged = json.loads(json.dumps(local))
    changes: list[str] = []
    for section in ("keys", "extra_keys"):
        remote_by_id = {entry.get("id", ""): entry for entry in remote.get(section, [])}
        for local_entry in merged.get(section, []):
            key_id = local_entry.get("id", "")
            remote_entry = remote_by_id.get(key_id)
            if not remote_entry:
                continue
            local_date = _parse_rotation_date(local_entry.get("last_rotated"))
            remote_date = _parse_rotation_date(remote_entry.get("last_rotated"))
            if remote_date and (not local_date or remote_date > local_date):
                for field in ("last_rotated", "next_due"):
                    if field in remote_entry:
                        local_entry[field] = remote_entry[field]
                changes.append(f"{key_id}: pulled {remote_entry.get('last_rotated')}")
    return merged, changes


class SyncRunner:
    def __init__(
        self,
        host: str,
        keychain: KeychainClient | None = None,
        registry_path: Path | None = None,
        *,
        ssh_binary: str = "ssh",
        runner: Any = subprocess.run,
    ) -> None:
        self.host = host
        self.keychain = keychain or KeychainClient()
        self.registry_path = registry_path or REGISTRY_PATH
        self._ssh = ssh_binary
        self._runner = runner
        self._remote_is_linux: bool | None = None

    def _check_remote_os(self) -> bool:
        if self._remote_is_linux is None:
            self._remote_is_linux = self._remote_os() == "linux"
        return self._remote_is_linux

    def _filter_by_scope(
        self,
        services: set[str],
        *,
        scope: str,
        key_id: str | None,
        profile: str | None,
    ) -> set[str]:
        """Filter services by scope: all | provider | profile."""
        registry_services = _registry_profile_services(self.registry_path)
        if scope == "provider" and key_id:
            allowed = set(registry_services.get(key_id, []))
            allowed |= {
                s for s in services
                if SERVICE_KEY_IDS.get(s) == key_id
            }
            return services.intersection(allowed)
        if scope == "profile" and profile:
            suffix = f".{profile}."
            return {
                s for s in services
                if PROVIDER_PATTERN in s and suffix in s
            }
        return services

    def _ssh_run(self, command: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        full_command = [self._ssh, self.host, *command]
        return self._runner(
            full_command,
            check=False,
            text=True,
            input=input_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def _remote_os(self) -> str:
        result = self._ssh_run(["uname", "-s"])
        return result.stdout.strip().lower() if result.returncode == 0 else "unknown"

    def _linux_secret_path(self) -> str:
        return "~/.config/keyrotator/secrets.json"

    def _linux_read_all(self) -> dict[str, str]:
        result = self._ssh_run(["cat", self._linux_secret_path()])
        if result.returncode != 0:
            return {}
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return {}

    def _linux_write_all(self, data: dict[str, str]) -> bool:
        content = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        commands = [
            ["mkdir", "-p", "~/.config/keyrotator"],
            ["tee", self._linux_secret_path()],
            ["chmod", "600", self._linux_secret_path()],
        ]
        mkdir_result = self._ssh_run(commands[0])
        if mkdir_result.returncode != 0:
            return False
        write_result = self._ssh_run(commands[1], input_text=content)
        if write_result.returncode != 0:
            return False
        self._ssh_run(commands[2])
        return True

    def _read_remote_password(self, service: str) -> str | None:
        if self._check_remote_os():
            secrets = self._linux_read_all()
            return secrets.get(service)
        result = self._ssh_run(
            ["security", "find-generic-password", "-s", service, "-w"],
        )
        if result.returncode != 0:
            return None
        return result.stdout.rstrip("\n")

    def _write_remote_password(self, service: str, value: str, label: str) -> bool:
        if self._check_remote_os():
            secrets = self._linux_read_all()
            secrets[service] = value
            return self._linux_write_all(secrets)
        # macOS: pass value via stdin; security reads from interactive prompt.
        prompt_input = value + "\n"
        command = [
            "security", "add-generic-password",
            "-U", "-a", "makucut",
            "-s", service,
            "-l", label,
            "-j", "synced by keyrotator",
            "-w",
        ]
        result = self._ssh_run(command, input_text=prompt_input)
        return result.returncode == 0

    def _read_local_registry(self) -> dict[str, Any]:
        if not self.registry_path.exists():
            return {"version": 1, "keys": [], "extra_keys": []}
        return json.loads(self.registry_path.read_text(encoding="utf-8"))

    def _read_remote_registry(self) -> dict[str, Any] | None:
        result = self._ssh_run(["cat", str(self.registry_path)])
        if result.returncode != 0:
            return None
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return None

    def _write_local_registry(self, data: dict[str, Any]) -> None:
        ensure_private_directory(self.registry_path.parent)
        self.registry_path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        self.registry_path.chmod(0o600)

    def _push_remote_registry(self, data: dict[str, Any]) -> bool:
        content = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        result = self._ssh_run(["tee", str(self.registry_path)], input_text=content)
        return result.returncode == 0

    def _services(self) -> set[str]:
        local = _filter_syncable(_discover_keychain_services())
        # Only sync model API keys: exclude IAM/CLI/cert/billing prefixes
        filtered = {
            s for s in local
            if not any(s.startswith(p) for p in EXCLUDED_PREFIXES)
        }
        return sorted(filtered)

    def plan(
        self,
        *,
        direction: str = "auto",
        scope: str = "all",
        key_id: str | None = None,
        profile: str | None = None,
    ) -> list[SyncAction]:
        registry = self._read_local_registry()
        dates = _rotation_dates_from_registry(registry)
        services = set(self._services())
        services = self._filter_by_scope(
            services, scope=scope, key_id=key_id, profile=profile,
        )
        is_linux = self._check_remote_os()
        actions: list[SyncAction] = []
        for service in sorted(services):
            local_value: str | None = None
            remote_value: str | None = None
            if self.keychain.exists(service):
                local_value = self.keychain.get_password(service)
            remote_value = self._read_remote_password(service)

            if local_value == remote_value:
                actions.append(SyncAction(service, "same", "values match"))
                continue

            if local_value is None and remote_value is not None:
                actions.append(SyncAction(service, "pull", "only on remote"))
                continue
            if local_value is not None and remote_value is None:
                actions.append(SyncAction(service, "push", "only local"))
                continue

            key_id = SERVICE_KEY_IDS.get(service, "")
            local_date = dates.get(key_id) if key_id else None
            if direction == "push":
                actions.append(SyncAction(service, "push", "forced push"))
            elif direction == "pull":
                actions.append(SyncAction(service, "pull", "forced pull"))
            elif local_date:
                actions.append(SyncAction(service, "push", f"registry date {local_date.isoformat()}"))
            else:
                actions.append(SyncAction(service, "skip", "no registry date; use --push or --pull"))
        return actions

    def execute(
        self,
        actions: list[SyncAction],
        *,
        dry_run: bool = False,
    ) -> list[SyncAction]:
        applied: list[SyncAction] = []
        registry = self._read_local_registry()
        remote_registry = self._read_remote_registry()

        merged_registry = registry
        registry_changes: list[str] = []
        if remote_registry:
            merged_registry, registry_changes = _merge_registry(registry, remote_registry)

        for action in actions:
            if action.direction in ("same", "skip"):
                applied.append(action)
                continue
            if dry_run:
                applied.append(action)
                continue

            if action.direction == "push":
                value = self.keychain.get_password(action.service)
                ok = self._write_remote_password(action.service, value, "makucut synced")
                if ok:
                    applied.append(SyncAction(action.service, "pushed", action.reason))
                else:
                    applied.append(SyncAction(action.service, "skip", "remote write failed"))
            elif action.direction == "pull":
                value = self._read_remote_password(action.service)
                if value is not None:
                    self.keychain.set_password(
                        action.service,
                        value,
                        label="makucut synced",
                        comment="synced from remote",
                    )
                    applied.append(SyncAction(action.service, "pulled", action.reason))
                else:
                    applied.append(SyncAction(action.service, "skip", "remote read failed"))

        if not dry_run and remote_registry and registry_changes:
            self._write_local_registry(merged_registry)
            self._push_remote_registry(merged_registry)

        return applied

    def run(
        self,
        *,
        direction: str = "auto",
        dry_run: bool = False,
        scope: str = "all",
        key_id: str | None = None,
        profile: str | None = None,
    ) -> dict[str, Any]:
        plan = self.plan(
            direction=direction, scope=scope, key_id=key_id, profile=profile,
        )
        applied = self.execute(plan, dry_run=dry_run)
        return {
            "host": self.host,
            "direction": direction,
            "dry_run": dry_run,
            "plan": [
                {
                    "service": a.service,
                    "direction": a.direction,
                    "reason": a.reason,
                }
                for a in applied
            ],
        }
