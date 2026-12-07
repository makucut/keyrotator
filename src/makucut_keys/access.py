from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from .config import makucut_root
from .envfile import read_key_status
from .keychain import KeychainClient
from .registry import enrich_extra_keys, enrich_registry, load_registry
from .state import StateStore


REGISTRY_PATH = Path(__file__).resolve().parents[2] / "rotation-registry.json"
GRANT_FILE_NAME = "grants.json"
SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")
TTL_PATTERN = re.compile(r"^(?P<value>[1-9][0-9]*)(?P<unit>[mhd])$")


def normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", value.strip().lower()).strip("-")


def state_directory() -> Path:
    base = Path(
        os.environ.get(
            "MAKUCUT_KEYROTATOR_STATE_DIR",
            "~/.local/state/makucut-key-rotator",
        )
    ).expanduser()
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    base.chmod(0o700)
    return base


def grants_path() -> Path:
    return Path(
        os.environ.get(
            "MAKUCUT_KEYROTATOR_GRANTS_FILE",
            str(state_directory() / GRANT_FILE_NAME),
        )
    ).expanduser()


def keychain_service(profile: str, env_var: str) -> str:
    return f"io.keyrotator.makucut.{profile}.{env_var}"


def _managed_entries(registry_path: Path = REGISTRY_PATH) -> list[dict[str, Any]]:
    registry = load_registry(registry_path)
    enriched = enrich_registry(registry)
    optional = []
    for raw in enrich_extra_keys(registry):
        item = dict(raw)
        item.update({
            "rotation_status": "disabled" if not item["enabled"] else "optional",
            "enabled": bool(item.get("enabled", False)),
            "last_rotated": None,
            "next_due": None,
            "age_days": None,
            "days_left": None,
        })
        optional.append(item)
    return [*enriched["keys"], *optional]


def provider_aliases(item: dict[str, Any]) -> set[str]:
    return {
        normalized
        for normalized in (
            normalize(str(item.get("id", ""))),
            normalize(str(item.get("provider", ""))),
            normalize(str(item.get("label", ""))),
        )
        if normalized
    }


def matches_provider(item: dict[str, Any], requested: str) -> bool:
    wanted = normalize(requested)
    if not wanted:
        return False
    return any(
        alias == wanted or alias.startswith(wanted) or wanted.startswith(alias)
        for alias in provider_aliases(item)
    )


def _availability(
    item: dict[str, Any],
    *,
    keychain: KeychainClient | None = None,
) -> dict[str, str]:
    client = keychain or KeychainClient()
    result: dict[str, str] = {}
    for profile in item.get("profiles", []):
        env_var = str(item.get("env_var", ""))
        service = keychain_service(profile, env_var)
        in_keychain = client.exists(service)
        status = read_key_status(
            makucut_root() / f".env.{profile}",
            [env_var],
        )[env_var]
        result[profile] = "keychain" if in_keychain else ("env" if status else "missing")
    return result


def inventory(
    registry_path: Path = REGISTRY_PATH,
    *,
    keychain: KeychainClient | None = None,
) -> dict[str, Any]:
    entries = []
    for item in _managed_entries(registry_path):
        entries.append({
            "key_id": str(item.get("id")),
            "provider": str(item.get("provider")),
            "label": str(item.get("label")),
            "profiles": list(item.get("profiles", [])),
            "env_var": str(item.get("env_var", "")),
            "enabled": bool(item.get("enabled", True)),
            "rotation_status": str(item.get("rotation_status", "unknown")),
            "last_rotated": item.get("last_rotated"),
            "next_due": item.get("next_due"),
            "age_days": item.get("age_days"),
            "days_left": item.get("days_left"),
            "availability": _availability(item, keychain=keychain),
        })
    return {
        "keys": entries,
        "count": len(entries),
        "secret_values": "never_returned",
    }


def resolve_access(
    *,
    provider: str,
    profile: str,
    registry_path: Path = REGISTRY_PATH,
) -> tuple[dict[str, Any], str]:
    if profile not in {"cn", "local", "intl"}:
        raise ValueError("profile must be cn, local, or intl")
    candidates = [
        item
        for item in _managed_entries(registry_path)
        if profile in item.get("profiles", [])
        and matches_provider(item, provider)
    ]
    if not candidates:
        raise KeyError("no registered provider matches this profile")
    if len(candidates) > 1:
        names = ", ".join(str(item.get("id")) for item in candidates)
        raise ValueError(f"provider is ambiguous: {names}")
    item = candidates[0]
    env_var = str(item.get("env_var", ""))
    if not env_var:
        raise ValueError("registered key has no environment variable")
    return item, env_var


def read_secret(
    item: dict[str, Any],
    profile: str,
    env_var: str,
    *,
    keychain: KeychainClient | None = None,
) -> tuple[str, str]:
    service = keychain_service(profile, env_var)
    client = keychain or KeychainClient()
    secret = client.get_password(service)
    if not secret:
        raise RuntimeError(
            f"key is unavailable in Keychain service {service}; "
            "run makucut-keys backup on the source machine"
        )
    return secret, service


def parse_ttl(value: str) -> timedelta:
    match = TTL_PATTERN.fullmatch(value.strip().lower())
    if not match:
        raise ValueError("ttl must be formatted like 30m, 2h, or 1d")
    amount = int(match.group("value"))
    unit = match.group("unit")
    return timedelta(
        minutes=amount if unit == "m" else amount * 60 if unit == "h" else amount * 1440
    )


def _load_grants(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    entries = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise ValueError("grant store must be a JSON array")
    return entries


def _save_grants(path: Path, entries: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(entries, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.chmod(temporary, 0o600)
    temporary.replace(path)


def create_grant(
    *,
    agent: str,
    profile: str,
    providers: list[str],
    ttl: str,
    allowed_commands: list[str] | None = None,
    path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if not agent or len(agent) > 80:
        raise ValueError("agent name is required")
    if profile not in {"cn", "local", "intl"}:
        raise ValueError("profile must be cn, local, or intl")
    normalized_providers = sorted({normalize(provider) for provider in providers if provider})
    if not normalized_providers:
        raise ValueError("at least one provider is required")
    lifetime = parse_ttl(ttl)
    current = now or datetime.now(UTC)
    commands = allowed_commands or []
    grant = {
        "grant_id": f"grant-{uuid.uuid4().hex[:12]}",
        "agent": agent,
        "profile": profile,
        "providers": normalized_providers,
        "allowed_commands": commands,
        "created_at": current.isoformat(),
        "expires_at": (current + lifetime).isoformat(),
        "revoked_at": None,
    }
    target = path or grants_path()
    entries = _load_grants(target)
    entries.append(grant)
    _save_grants(target, entries)
    return grant


def get_grant(
    grant_id: str,
    *,
    path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or datetime.now(UTC)
    grants = _load_grants(path or grants_path())
    grant = next(
        (entry for entry in grants if entry.get("grant_id") == grant_id),
        None,
    )
    if grant is None:
        raise KeyError("grant not found")
    if grant.get("revoked_at"):
        raise PermissionError("grant has been revoked")
    expires_at = datetime.fromisoformat(str(grant["expires_at"]))
    if current >= expires_at:
        raise PermissionError("grant has expired")
    return grant


def revoke_grant(
    grant_id: str,
    *,
    path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or datetime.now(UTC)
    target = path or grants_path()
    grants = _load_grants(target)
    grant = next(
        (entry for entry in grants if entry.get("grant_id") == grant_id),
        None,
    )
    if grant is None:
        raise KeyError("grant not found")
    grant["revoked_at"] = current.isoformat()
    _save_grants(target, grants)
    return grant


def _authorize_grant(
    grant: dict[str, Any],
    *,
    profile: str,
    provider: str,
    command: list[str],
) -> None:
    normalized = normalize(provider)
    if profile != grant.get("profile"):
        raise PermissionError("grant does not cover this profile")
    if normalized not in grant.get("providers", []):
        raise PermissionError("grant does not cover this provider")
    allowed = grant.get("allowed_commands") or []
    if not allowed:
        return
    requested = shutil.which(command[0])
    if not requested:
        raise PermissionError("command executable was not found")
    requested_path = Path(requested).resolve()
    allowed_paths = {Path(item).expanduser().resolve() for item in allowed}
    if requested_path not in allowed_paths:
        raise PermissionError("command is not in the grant whitelist")


def redact_command(
    command: list[str],
    secret: str,
) -> list[str]:
    return [
        "<redacted:key>" if secret.encode("utf-8") in value.encode("utf-8") else value
        for value in command
    ]


def _is_tty() -> bool:
    return hasattr(sys.stdin, "isatty") and sys.stdin.isatty()


def _minimal_environment(env_var: str, secret: str) -> dict[str, str]:
    """Build a minimal env: only safe vars + the target key."""
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SHELL", "TERM")
    env = {k: v for k, v in os.environ.items() if k in keep}
    env[env_var] = secret
    return env


def run_with_secret(
    *,
    provider: str,
    profile: str,
    command: list[str],
    grant_id: str | None = None,
    agent: str = "human",
    registry_path: Path = REGISTRY_PATH,
    grant_path: Path | None = None,
    keychain: KeychainClient | None = None,
    store: Any | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    force_grant: bool = False,
) -> int:
    if not command:
        raise ValueError("a child command is required")
    item, env_var = resolve_access(
        provider=provider,
        profile=profile,
        registry_path=registry_path,
    )
    grant = None
    if grant_id:
        grant = get_grant(grant_id, path=grant_path)
        _authorize_grant(
            grant,
            profile=profile,
            provider=provider,
            command=command,
        )
    elif not force_grant and not _is_tty():
        raise PermissionError(
            "exec requires --grant-id for non-interactive calls; "
            "use makucut-keys grant to create one first"
        )
    secret, service = read_secret(item, profile, env_var, keychain=keychain)
    environment = _minimal_environment(env_var, secret)
    session_id = uuid.uuid4().hex
    audit_command = redact_command(command, secret)
    audit_metadata = {
        "key_id": str(item.get("id")),
        "provider": str(item.get("provider")),
        "profile": profile,
        "env_var": env_var,
        "source": "keychain",
        "command": audit_command,
        "session_id": session_id,
        "grant_id": grant_id,
        "agent": grant.get("agent") if grant else agent,
    }

    execute = runner or (
        lambda cmd, env: subprocess.run(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    )
    try:
        result = execute(command, environment)
        exit_code = int(result.returncode)
        stdout = result.stdout or b""
        stderr = result.stderr or b""
        encoded_secret = secret.encode("utf-8")
        import base64
        import urllib.parse
        scan_patterns = [
            encoded_secret,
            base64.b64encode(encoded_secret),
            encoded_secret.hex().encode("ascii"),
            urllib.parse.quote(secret).encode("utf-8"),
        ]
        leaked = any(p in stdout or p in stderr for p in scan_patterns)
        if leaked:
            exit_code = 126
            stderr = b"output suppressed: child output contained the key value\n"
            stdout = b""
            audit_metadata["output_suppressed"] = True
    except FileNotFoundError as error:
        exit_code = 127
        stdout = b""
        stderr = str(error).encode("utf-8") + b"\n"
        audit_metadata["error"] = "command_not_found"

    audit_metadata["exit_code"] = exit_code
    store = store or StateStore()
    store.record("secret-exec", "success" if exit_code == 0 else "failed", audit_metadata)
    if stdout:
        sys.stdout.buffer.write(stdout)
        sys.stdout.buffer.flush()
    if stderr:
        sys.stderr.buffer.write(stderr)
        sys.stderr.buffer.flush()
    return exit_code
