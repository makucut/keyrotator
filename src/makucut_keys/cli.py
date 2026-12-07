from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .access import (
    create_grant,
    get_grant,
    inventory,
    resolve_access,
    revoke_grant,
    run_with_secret,
)
from .config import (
    PROJECT_ROOT,
    CLI_TOOLS,
    ENV_PROFILES,
    FILES_TO_CHECK,
    KEYCHAIN_SERVICES,
    MANAGED_ENV_KEYS,
    REGISTRY_PATH,
    SCRIPTS,
    makucut_root,
)
from .envfile import read_key_status
from .keychain import KeychainClient
from .registry import enrich_extra_keys, enrich_registry, load_registry, register_extra_key
from .state import StateStore


def _emit_json(value: Any) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True))


def _env_status() -> dict[str, dict[str, bool]]:
    root = makucut_root()
    return {
        profile: read_key_status(root / filename, MANAGED_ENV_KEYS)
        for profile, filename in ENV_PROFILES.items()
    }


def _keychain_status() -> dict[str, bool]:
    client = KeychainClient()
    return {
        name: client.exists(service)
        for name, service in KEYCHAIN_SERVICES.items()
    }


def _run_script(action: str, script: Path, extra: list[str]) -> int:
    if not script.is_file():
        print(f"missing script: {script}", file=sys.stderr)
        return 1

    store = StateStore()
    try:
        result = subprocess.run(
            ["bash", str(script), *extra],
            check=False,
            text=True,
        )
    except OSError:
        store.record(action, "failed", {"reason": "script_not_found"})
        return 1
    store.record(action, "success" if result.returncode == 0 else "failed")
    return result.returncode


def cmd_doctor(args: argparse.Namespace) -> int:
    root = makucut_root()
    tools = {name: shutil.which(name) is not None for name in CLI_TOOLS}
    files = {str(path): path.is_file() for path in FILES_TO_CHECK}
    env_files = {
        profile: (root / filename).is_file()
        for profile, filename in ENV_PROFILES.items()
    }
    payload = {
        "version": __version__,
        "makucut_root": str(root),
        "tools": tools,
        "files": files,
        "env_files": env_files,
    }
    if args.json:
        _emit_json(payload)
    else:
        print(f"makucut-key-rotator {__version__}")
        print(f"Makucut root: {root}")
        print("Tools:")
        for name, ok in tools.items():
            print(f"  {'OK' if ok else 'MISSING':7} {name}")
        print("Environment files:")
        for profile, ok in env_files.items():
            print(f"  {'OK' if ok else 'MISSING':7} {profile}")
    return 0 if all(env_files.values()) else 1


def cmd_env_check(args: argparse.Namespace) -> int:
    status = _env_status()
    if args.json:
        _emit_json(status)
        return 0
    for profile, values in status.items():
        print(f"[{profile}]")
        for key, present in values.items():
            if present:
                print(f"  SET   {key}")
    return 0


def cmd_keychain_check(args: argparse.Namespace) -> int:
    status = _keychain_status()
    if args.json:
        _emit_json(status)
    else:
        for name, present in status.items():
            print(f"{'OK' if present else 'MISSING':7} {name}")
    return 0 if all(status.values()) else 1


def cmd_backup(args: argparse.Namespace) -> int:
    extra = ["--dry-run"] if args.dry_run else []
    return _run_script("backup-makucut-secrets", SCRIPTS["backup"], extra)


def cmd_deepseek_switch(args: argparse.Namespace) -> int:
    extra = [] if args.apply else ["--dry-run"]
    return _run_script("deepseek-switch", SCRIPTS["deepseek-switch"], extra)


def cmd_standby_swap(args: argparse.Namespace) -> int:
    from .actions import rotate_standby_key, validate_standby_key

    try:
        if args.apply:
            output = rotate_standby_key(args.key_id)
            print(output)
            return 0
        service = validate_standby_key(args.key_id)
        print(f"standby_switch_dry_run_ok service={service}")
        return 0
    except (
        KeyError,
        OSError,
        RuntimeError,
        subprocess.CalledProcessError,
    ) as error:
        print(str(error), file=sys.stderr)
        return 1


def _inventory_payload() -> dict[str, object]:
    return inventory(REGISTRY_PATH)


def cmd_inventory(args: argparse.Namespace) -> int:
    payload = _inventory_payload()
    if args.json:
        _emit_json(payload)
    else:
        for item in payload["keys"]:
            availability = ",".join(
                f"{profile}:{source}"
                for profile, source in item["availability"].items()
            )
            print(
                f"{item['key_id']} provider={item['provider']} "
                f"profiles={','.join(item['profiles'])} env={item['env_var']} "
                f"status={item['rotation_status']} availability={availability}"
            )
    return 0


def cmd_which(args: argparse.Namespace) -> int:
    try:
        item, env_var = resolve_access(
            provider=args.provider,
            profile=args.profile,
            registry_path=REGISTRY_PATH,
        )
    except (KeyError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    entries = inventory(REGISTRY_PATH)["keys"]
    payload = next(
        entry for entry in entries if entry["key_id"] == item.get("id")
    )
    payload["selected_profile"] = args.profile
    payload["selected_env_var"] = env_var
    if args.json:
        _emit_json(payload)
    else:
        availability = payload["availability"][args.profile]
        print(
            f"{payload['key_id']} profile={args.profile} env={env_var} "
            f"status={payload['rotation_status']} availability={availability}"
        )
    return 0



def _require_human(action: str) -> bool:
    """Require TTY + explicit confirmation for destructive/authorized commands."""
    if not (hasattr(sys.stdin, "isatty") and sys.stdin.isatty()):
        print(f"{action} requires an interactive terminal for confirmation.", file=sys.stderr)
        return False
    answer = input(f"Confirm {action}? [y/N] ").strip().lower()
    return answer in ("y", "yes")


def cmd_grant(args: argparse.Namespace) -> int:
    if not _require_human("grant"):
        return 1
    try:
        grant = create_grant(
            agent=args.agent,
            profile=args.profile,
            providers=[
                provider.strip()
                for provider in args.providers.split(",")
                if provider.strip()
            ],
            ttl=args.ttl,
            allowed_commands=args.allow_command,
        )
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    _emit_json(grant)
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    if not _require_human("revoke"):
        return 1
    try:
        grant = revoke_grant(args.grant_id)
    except (KeyError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    _emit_json(grant)
    return 0


def cmd_exec(args: argparse.Namespace) -> int:
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    try:
        return run_with_secret(
            provider=args.provider,
            profile=args.profile,
            command=command,
            grant_id=args.grant_id,
            force_grant=getattr(args, "force_grant", False),
            registry_path=REGISTRY_PATH,
        )
    except (
        KeyError,
        OSError,
        PermissionError,
        RuntimeError,
        subprocess.CalledProcessError,
        ValueError,
    ) as error:
        print(str(error), file=sys.stderr)
        return 1


def cmd_audit_tail(args: argparse.Namespace) -> int:
    records = StateStore().recent(args.limit)
    if not args.all:
        records = [
            record for record in records if record["action"] == "secret-exec"
        ]
    if args.json:
        _emit_json(records)
    else:
        for record in records:
            metadata = record["metadata"]
            command = metadata.get("command")
            printable = " ".join(command) if isinstance(command, list) else ""
            print(
                f"{record['id']} {record['finished_at']} "
                f"{record['action']} {record['status']} "
                f"{metadata.get('key_id', '')} {printable}"
            )
    return 0


def cmd_install_skill(args: argparse.Namespace) -> int:
    source = PROJECT_ROOT / "skills" / "keyrotator-secrets" / "SKILL.md"
    target = Path(args.target or "~/.config/opencode/skills/keyrotator-secrets/SKILL.md").expanduser()
    if not source.is_file():
        print(f"skill source missing: {source}", file=sys.stderr)
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(target, 0o600)
    print(f"installed skill={target}")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    records = StateStore().recent(args.limit)
    if args.json:
        _emit_json(records)
    else:
        for record in records:
            print(
                f"{record['id']:>4} {record['finished_at']} "
                f"{record['status']:7} {record['action']}"
            )
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    from .dashboard import serve

    return serve(host=args.host, port=args.port)



def cmd_sync(args: argparse.Namespace) -> int:
    from .sync import SyncRunner
    if not args.dry_run and not _require_human("sync"):
        return 1

    registry_path = Path(args.registry_path) if args.registry_path else REGISTRY_PATH
    runner = SyncRunner(args.remote_host, registry_path=registry_path)
    if args.scope == "provider" and not args.key_id:
        print("--key-id is required when --scope=provider", file=sys.stderr)
        return 1
    if args.scope == "profile" and not args.profile:
        print("--profile is required when --scope=profile", file=sys.stderr)
        return 1
    result = runner.run(
        direction=args.direction,
        dry_run=args.dry_run,
        scope=args.scope,
        key_id=args.key_id,
        profile=args.profile,
    )
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"sync target: {result['host']} ({result['direction']})")
        for item in result["plan"]:
            mark = {
                "pushed": "+",
                "pulled": "<",
                "same": "=",
                "skip": "!",
            }.get(item["direction"], "?")
            print(f"  {mark} {item['service']}: {item['direction']} ({item['reason']})")
    return 0

def _hint_payload() -> dict[str, object]:
    registry = load_registry(REGISTRY_PATH)
    main = enrich_registry(registry)
    extras = enrich_extra_keys(registry)
    main_records = []
    for item in main["keys"]:
        command = "./bin/makucut-keys dashboard"
        if item["automation"] in {
            "volces-shared",
            "minimax-cn",
            "minimax-intl",
            "deepseek_site",
        }:
            command = (
                "./bin/makucut-keys standby-swap "
                f"--key-id {item['id']} --apply"
            )
        main_records.append({
            **item,
            "hint_command": command,
        })
    extra_records = [{
        **item,
        "hint_command": f"./bin/makucut-keys hints --key-id {item['id']}",
    } for item in extras]
    return {
        "generated_on": main["generated_on"],
        "keys": main_records,
        "extra_keys": extra_records,
    }


def _print_hint_record(item: dict[str, object]) -> None:
    profiles = ",".join(item.get("profiles", []))
    status = str(item.get("rotation_status") or item.get("status"))
    print(f"{item.get('id')}: {item.get('provider')} {item.get('label')} [{profiles}] {status}")
    hint = item.get("action_hint")
    if hint:
        print(f"  hint: {hint}")
    due = item.get("days_left")
    if due is not None:
        print(f"  due: {due} days")
    print(f"  command: {item.get('hint_command')}")


def cmd_hints(args: argparse.Namespace) -> int:
    payload = _hint_payload()
    if args.json:
        _emit_json(payload)
        return
    if args.key_id:
        records = [
            record
            for record in [*payload["keys"], *payload["extra_keys"]]
            if record["id"] == args.key_id
        ]
        if not records:
            print(f"unknown key id: {args.key_id}", file=sys.stderr)
            raise SystemExit(1)
        for record in records:
            _print_hint_record(record)
        return 0
    print("Main rotation keys")
    for record in payload["keys"]:
        _print_hint_record(record)
    print("\nReserved and other keys")
    for record in payload["extra_keys"]:
        _print_hint_record(record)
    return 0


def cmd_register_extra(args: argparse.Namespace) -> int:
    try:
        item = register_extra_key(
            REGISTRY_PATH,
            {
                "id": args.key_id,
                "provider": args.provider,
                "label": args.label,
                "env_var": args.env_var,
                "profiles": [profile.strip() for profile in args.profiles.split(",") if profile.strip()],
                "console_url": args.console_url,
                "action_hint": args.hint,
                "enabled": args.enabled,
            },
        )
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(f"registered_extra_key id={item['id']} enabled={str(item['enabled']).lower()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="makucut-keys")
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command")

    doctor = subparsers.add_parser("doctor", help="check local prerequisites")
    doctor.add_argument("--json", action="store_true")
    doctor.set_defaults(func=cmd_doctor)

    inventory_parser = subparsers.add_parser(
        "inventory",
        help="list managed keys and metadata without values",
    )
    inventory_parser.add_argument("--json", action="store_true")
    inventory_parser.set_defaults(func=cmd_inventory)

    which = subparsers.add_parser(
        "which",
        help="show one provider/profile mapping without values",
    )
    which.add_argument("--provider", required=True)
    which.add_argument("--profile", required=True)
    which.add_argument("--json", action="store_true")
    which.set_defaults(func=cmd_which)

    grant = subparsers.add_parser(
        "grant",
        help="create a temporary no-secret authorization for an agent",
    )
    grant.add_argument("--agent", required=True)
    grant.add_argument("--profile", required=True)
    grant.add_argument("--providers", required=True, help="comma-separated providers")
    grant.add_argument("--ttl", default="2h")
    grant.add_argument(
        "--allow-command",
        action="append",
        default=[],
        help="optional executable whitelist; repeat for each command",
    )
    grant.set_defaults(func=cmd_grant)

    revoke = subparsers.add_parser("revoke", help="revoke a temporary grant")
    revoke.add_argument("--grant-id", required=True)
    revoke.set_defaults(func=cmd_revoke)

    exec_parser = subparsers.add_parser(
        "exec",
        help="run a child command with one key injected as an environment variable",
    )
    exec_parser.add_argument("--grant-id")
    exec_parser.add_argument("--force-grant", action="store_true", help="allow TTY exec without grant")
    exec_parser.add_argument("--profile", required=True)
    exec_parser.add_argument("--provider", required=True)
    exec_parser.add_argument("command", nargs=argparse.REMAINDER)
    exec_parser.set_defaults(func=cmd_exec)

    audit = subparsers.add_parser("audit", help="inspect no-secret access audit")
    audit_subparsers = audit.add_subparsers(dest="audit_command")
    audit_tail = audit_subparsers.add_parser("tail", help="show recent access events")
    audit_tail.add_argument("--limit", type=int, default=20)
    audit_tail.add_argument("--all", action="store_true", help="include non-secret-exec events")
    audit_tail.add_argument("--json", action="store_true")
    audit_tail.set_defaults(func=cmd_audit_tail)

    install_skill = subparsers.add_parser(
        "install-skill",
        help="install the OpenCode keyrotator-secrets skill",
    )
    install_skill.add_argument("--target")
    install_skill.set_defaults(func=cmd_install_skill)

    env_check = subparsers.add_parser(
        "env-check",
        help="show whether managed variables are set",
    )
    env_check.add_argument("--json", action="store_true")
    env_check.set_defaults(func=cmd_env_check)

    keychain = subparsers.add_parser(
        "keychain-check",
        help="show whether managed Keychain services exist",
    )
    keychain.add_argument("--json", action="store_true")
    keychain.set_defaults(func=cmd_keychain_check)

    backup = subparsers.add_parser(
        "backup",
        help="back up Makucut secrets to Keychain",
    )
    backup.add_argument("--dry-run", action="store_true")
    backup.set_defaults(func=cmd_backup)

    deepseek = subparsers.add_parser(
        "deepseek-switch",
        help="switch the website DeepSeek key",
    )
    deepseek.add_argument(
        "--apply",
        action="store_true",
        help="apply the switch; omit for dry-run",
    )
    deepseek.set_defaults(func=cmd_deepseek_switch)

    standby = subparsers.add_parser(
        "standby-swap",
        help="switch a pre-created standby API key",
    )
    standby.add_argument("--key-id", required=True)
    standby.add_argument(
        "--apply",
        action="store_true",
        help="apply the switch; omit for dry-run",
    )
    standby.set_defaults(func=cmd_standby_swap)

    hints = subparsers.add_parser(
        "hints",
        help="show non-secret rotation hints and commands",
    )
    hints.add_argument("--key-id")
    hints.add_argument("--json", action="store_true")
    hints.set_defaults(func=cmd_hints)

    register = subparsers.add_parser(
        "register-extra",
        help="register another key as a reserved metadata-only channel",
    )
    register.add_argument("--key-id", required=True)
    register.add_argument("--provider", required=True)
    register.add_argument("--label", required=True)
    register.add_argument("--env-var", required=True)
    register.add_argument("--profiles", required=True, help="comma-separated: cn,local,intl")
    register.add_argument("--console-url", default="")
    register.add_argument("--hint", default="")
    register.add_argument("--enabled", action="store_true")
    register.set_defaults(func=cmd_register_extra)

    history = subparsers.add_parser(
        "history",
        help="show recent local operation audit",
    )
    history.add_argument("--limit", type=int, default=20)
    history.add_argument("--json", action="store_true")
    history.set_defaults(func=cmd_history)

    dashboard = subparsers.add_parser(
        "dashboard",
        help="serve the local rotation dashboard",
    )
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=8787)
    dashboard.set_defaults(func=cmd_dashboard)

    sync_parser = subparsers.add_parser(
        "sync",
        help="sync Keychain entries with another Mac over SSH",
    )
    sync_parser.add_argument("remote_host", help="SSH host (e.g. user@other-mac)")
    sync_parser.add_argument(
        "--direction",
        choices=("auto", "push", "pull"),
        default="auto",
        help="auto uses registry dates; push/pull force direction",
    )
    sync_parser.add_argument(
        "--scope",
        choices=("all", "provider", "profile"),
        default="all",
        help="sync all keys, one provider, or one profile",
    )
    sync_parser.add_argument("--key-id", default=None, help="required when scope=provider")
    sync_parser.add_argument("--profile", default=None, help="required when scope=profile")
    sync_parser.add_argument("--dry-run", action="store_true")
    sync_parser.add_argument("--json", action="store_true")
    sync_parser.add_argument("--registry-path", default=None)
    sync_parser.set_defaults(func=cmd_sync)
    return parser



def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))

