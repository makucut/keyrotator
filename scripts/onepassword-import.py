#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")


def _read_op_reference(reference: str) -> str:
    result = subprocess.run(
        ["op", "read", "--no-newline", reference],
        check=True,
        text=True,
        capture_output=True,
    )
    return result.stdout.rstrip("\r\n")


def _require_op_signin() -> None:
    result = subprocess.run(
        ["op", "account", "list", "--format", "json"],
        check=False,
        text=True,
        capture_output=True,
    )
    if result.returncode:
        raise SystemExit("1Password CLI is not signed in; run op signin")
    try:
        accounts = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as error:
        raise SystemExit("could not read 1Password account list") from error
    if not accounts:
        raise SystemExit("1Password CLI is not signed in; run op signin")


def _write_keychain(service: str, account: str, secret: str) -> None:
    hex_value = secret.encode("utf-8").hex()
    command = (
        f'add-generic-password -U -a "{account}" -s "{service}" '
        f'-l "Makucut handoff {service}" -j "Restored from 1Password" -X "{hex_value}"\n'
    )
    subprocess.run(["security", "-i"], input=command, check=True, text=True)
    verification = subprocess.run(
        ["security", "find-generic-password", "-s", service, "-w"],
        check=True,
        text=True,
        capture_output=True,
    )
    if verification.stdout.rstrip("\r\n") != secret:
        raise SystemExit(f"Keychain verification failed: {service}")


def _restore_env(profile: str, env_key: str, secret: str, makucut_root: Path) -> None:
    from makucut_keys.envfile import replace_value

    env_path = makucut_root / f".env.{profile}"
    env_path.parent.mkdir(parents=True, exist_ok=True)
    if not env_path.exists():
        env_path.touch()
        env_path.chmod(0o600)
    backup = replace_value(env_path, env_key, secret)
    print(f"updated_env profile={profile} env={env_key} backup={backup.name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Restore 1Password API-key entries into this machine's Keychain and Makucut .env files",
    )
    parser.add_argument("--manifest", type=Path, required=True, help="non-secret JSON manifest from export")
    parser.add_argument("--makucut-root", type=Path, help="defaults to MAKUCUT_ROOT or ~/makucut")
    parser.add_argument("--apply", action="store_true", help="write Keychain and env; omit for a dry run")
    parser.add_argument("--include-operators", action="store_true", help="also restore cloud operator AccessKeys")
    args = parser.parse_args(argv)

    if sys.platform != "darwin":
        raise SystemExit("import targets macOS Keychain; Linux is not supported yet")
    missing = [command for command in ("op", "security") if not shutil.which(command)]
    if missing:
        raise SystemExit(f"required command missing: {', '.join(missing)}")
    if args.apply:
        _require_op_signin()
    if not args.manifest.is_file():
        raise SystemExit(f"manifest not found: {args.manifest}")
    mode = args.manifest.stat().st_mode & 0o777
    if mode & 0o077:
        raise SystemExit(f"manifest permissions are too broad: {oct(mode)}; use 600")

    entries: list[dict[str, Any]] = json.loads(args.manifest.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise SystemExit("manifest root must be a JSON array")
    makucut_root = args.makucut_root or Path(os.environ.get("MAKUCUT_ROOT", "~/makucut")).expanduser()

    for entry in entries:
        service = str(entry.get("service", ""))
        reference = str(entry.get("op_ref", ""))
        account = str(entry.get("account") or "makucut")
        profile = str(entry.get("profile") or "")
        env_key = str(entry.get("env_key") or "")
        if not SAFE_ID.fullmatch(service) or not reference:
            raise SystemExit(f"invalid manifest entry: {service or '<empty>'}")
        if not SAFE_ID.fullmatch(account) or not reference.startswith("op://"):
            raise SystemExit(f"unsafe manifest identity or reference: {service}")
        if not args.include_operators and not (profile and env_key):
            print(f"skip_operator {service}")
            continue
        if not args.apply:
            print(
                f"would_restore {service} profile={profile or '-'} "
                f"env={env_key or '-'} account={account}"
            )
            continue
        secret = _read_op_reference(reference)
        if not secret:
            print(f"skip_empty {service}")
            continue
        _write_keychain(service, account, secret)
        print(f"restored_keychain {service}")
        if profile and env_key:
            _restore_env(profile, env_key, secret, makucut_root)

    print("restore complete; run ./bin/makucut-keys env-check and keychain-check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
