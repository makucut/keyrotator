#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config" / "bootstrap.json"
SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")


def _keychain_secret(service: str) -> str:
    result = subprocess.run(
        ["security", "find-generic-password", "-s", service, "-w"],
        check=False,
        text=True,
        capture_output=True,
    )
    if result.returncode:
        return ""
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


def _keychain_account(service: str) -> str:
    result = subprocess.run(
        ["security", "find-generic-password", "-s", service],
        check=False,
        text=True,
        capture_output=True,
    )
    if result.returncode:
        return "makucut"
    match = re.search(r'"acct"<blob>=(?:0x[0-9A-Fa-f]+\s+)?"([^"]+)"', result.stdout)
    return match.group(1) if match else "makucut"


def _entries(config: dict[str, Any], *, include_operators: bool) -> list[dict[str, str]]:
    onepassword = config["onepassword"]
    entries: list[dict[str, str]] = []
    for profile in onepassword["profiles"]:
        for env_key in onepassword["env_keys"]:
            entries.append({
                "service": f"io.keyrotator.makucut.{profile}.{env_key}",
                "account": "makucut",
                "profile": profile,
                "env_key": env_key,
            })
    entries.extend({
        "service": service,
        "account": "",
        "profile": "",
        "env_key": "",
    } for service in onepassword["local_services"])
    if include_operators:
        entries.extend({
            "service": service,
            "account": "",
            "profile": "",
            "env_key": "",
        } for service in onepassword["operator_services"])
    return entries


def _write_manifest(path: Path, entries: list[dict[str, str]], vault: str) -> None:
    payload = []
    for entry in entries:
        if not SAFE_ID.fullmatch(entry["service"]):
            raise SystemExit(f"unsafe keychain service name: {entry['service']}")
        payload.append({
            **entry,
            "op_ref": f"op://{vault}/{entry['service']}/password",
        })
    handle, temporary = tempfile.mkstemp(prefix=path.name, dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as output:
            json.dump(payload, output, indent=2, ensure_ascii=False)
            output.write("\n")
        os.chmod(temporary, 0o600)
        Path(temporary).replace(path)
    except Exception:
        Path(temporary).unlink(missing_ok=True)
        raise


def _op_create(entry: dict[str, str], secret: str, vault: str, tags: list[str]) -> None:
    template = {
        "category": "Password",
        "title": entry["service"],
        "fields": [{
            "id": "password",
            "type": "CONCEALED",
            "purpose": "PASSWORD",
            "label": "password",
            "value": secret,
        }],
        "notesPlain": (
            f"Makucut Key Rotator handoff; profile={entry['profile'] or '-'}; "
            f"env={entry['env_key'] or '-'}"
        ),
        "tags": tags,
    }
    subprocess.run(
        ["op", "item", "create", "--vault", vault, "-"],
        input=json.dumps(template, ensure_ascii=False),
        check=True,
        text=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Copy local Keychain API keys into 1Password and emit non-secret restore references",
    )
    parser.add_argument("--vault", help="target 1Password vault; defaults to config value")
    parser.add_argument("--manifest", type=Path, required=True, help="output non-secret restore manifest")
    parser.add_argument("--apply", action="store_true", help="create 1Password items; omit for a plan")
    parser.add_argument("--update", action="store_true", help="update an existing item password")
    parser.add_argument("--manifest-only", action="store_true", help="only emit op:// references")
    parser.add_argument("--include-operators", action="store_true", help="include cloud operator AccessKeys")
    args = parser.parse_args(argv)

    if sys.platform != "darwin":
        raise SystemExit("export reads macOS Keychain and targets macOS")
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    onepassword = config["onepassword"]
    vault = args.vault or onepassword["default_vault"]
    entries = _entries(config, include_operators=args.include_operators)

    if not args.manifest_only:
        missing = [command for command in ("op", "security") if not shutil.which(command)]
        if missing:
            raise SystemExit(f"required command missing: {', '.join(missing)}")
        if args.apply:
            _require_op_signin()

    for entry in entries:
        if args.manifest_only or not args.apply:
            print(
                f"would_export {entry['service']} profile={entry['profile'] or '-'} "
                f"env={entry['env_key'] or '-'}"
            )
            continue
        secret = _keychain_secret(entry["service"])
        if not secret:
            print(f"skip_empty {entry['service']}")
            continue
        probe = subprocess.run(
            ["op", "item", "get", entry["service"], "--vault", vault],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if probe.returncode == 0 and not args.update:
            raise SystemExit(
                f"1Password item already exists: {entry['service']}; use --update to replace its password"
            )
        if probe.returncode == 0:
            subprocess.run(
                ["op", "item", "edit", entry["service"], "--vault", vault, "--password", secret],
                check=True,
                text=True,
            )
            print(f"updated {entry['service']}")
        else:
            _op_create(entry, secret, vault, onepassword["tags"])
            print(f"created {entry['service']}")

    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    _write_manifest(args.manifest, entries, vault)
    print(f"manifest={args.manifest}")
    print("manifest contains op:// references only; keep it out of Git")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
