"""Stable diagnostics for the retired ``makucut-keys`` command surface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from makucut_keys import __version__


REMOVED_COMMANDS = frozenset(
    {
        "audit",
        "backup",
        "dashboard",
        "deepseek",
        "doctor",
        "env-check",
        "exec",
        "grant",
        "history",
        "hints",
        "install-skill",
        "inventory",
        "keychain",
        "register",
        "revoke",
        "standby",
        "sync",
        "which",
    }
)


def _emit_json(value: Mapping[str, Any]) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True))


def _migration_payload(command: str | None) -> dict[str, Any]:
    return {
        "ok": False,
        "error": "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED",
        "legacy_command": command,
        "message": (
            "keyrotator no longer contains Makucut deployment logic; use the "
            "independent makucut-keys package"
        ),
        "replacement": "uvx --from /path/to/makucut-keys makucut-keys",
        "docs": "makucut-keys/docs/migration.md",
        "secret_values": "never_returned",
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="makucut-keys (keyrotator migration shim)",
        description="Diagnose the retired legacy surface; do not deploy keys.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    migrate = parser.add_subparsers(dest="command")
    command = migrate.add_parser(
        "migrate",
        help="inspect non-secret legacy registry metadata",
    )
    command.add_argument(
        "--registry",
        required=True,
        help="path to the old rotation-registry.json metadata file",
    )
    command.add_argument("--json", action="store_true")
    return parser


def inspect_registry(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError("legacy registry metadata is unreadable") from None
    if not isinstance(document, dict):
        raise ValueError("legacy registry metadata must be a JSON object")
    keys = document.get("keys", [])
    extra_keys = document.get("extra_keys", [])
    if not isinstance(keys, list) or not isinstance(extra_keys, list):
        raise ValueError("legacy registry keys must be arrays")
    key_ids = [str(item.get("id", "")) for item in keys if isinstance(item, dict)]
    extra_ids = [
        str(item.get("id", "")) for item in extra_keys if isinstance(item, dict)
    ]
    profiles = sorted(
        {
            str(profile)
            for item in [*keys, *extra_keys]
            if isinstance(item, dict)
            for profile in item.get("profiles", [])
            if isinstance(profile, str)
        }
    )
    env_vars = sorted(
        {
            str(item.get("env_var", ""))
            for item in [*keys, *extra_keys]
            if isinstance(item, dict) and item.get("env_var")
        }
    )
    return {
        "ok": True,
        "registry_path": str(path),
        "key_count": len(keys),
        "key_ids": key_ids,
        "extra_key_count": len(extra_keys),
        "extra_key_ids": extra_ids,
        "profiles": profiles,
        "env_vars": env_vars,
        "source_unchanged": True,
        "secret_values": "never_returned",
        "next_step": "follow makucut-keys/docs/migration.md",
    }


def main(
    argv: Sequence[str] | None = None,
    *,
    prog: str = "makucut-keys",
) -> int:
    del prog  # Compatibility with the old main signature.
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    legacy_command = next(
        (argument for argument in arguments if not argument.startswith("-")),
        None,
    )
    if (
        legacy_command in REMOVED_COMMANDS
    ):
        _emit_json(_migration_payload(legacy_command))
        return 69
    try:
        parsed = parser.parse_args(arguments)
    except SystemExit as error:
        return int(error.code or 0)
    if parsed.command == "migrate":
        try:
            payload = inspect_registry(Path(parsed.registry).expanduser())
        except ValueError as error:
            result = {
                "ok": False,
                "error": "LEGACY_REGISTRY_UNREADABLE",
                "message": str(error),
                "secret_values": "never_returned",
            }
            if parsed.json:
                _emit_json(result)
            else:
                print(f"makucut-keys: {result['message']}", file=sys.stderr)
            return 2
        if parsed.json:
            _emit_json(payload)
        else:
            print(
                f"legacy registry metadata: {payload['key_count']} keys, "
                f"{payload['extra_key_count']} extra keys; original unchanged"
            )
        return 0
    command = legacy_command
    if command is not None and command not in REMOVED_COMMANDS:
        print(
            "makucut-keys: unrecognized legacy command; use the independent "
            "makucut-keys package",
            file=sys.stderr,
        )
        return 64
    _emit_json(_migration_payload(command))
    return 69
