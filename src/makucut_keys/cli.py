from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from keyrotator.paths import (
    ensure_private_directory,
    ensure_runtime_directories,
    is_private_mode,
    runtime_paths,
    write_private_file_exclusive,
)
from keyrotator.resources import (
    REGISTRY_RESOURCE,
    REQUIRED_RESOURCES,
    SCHEMA_RESOURCE,
    SKILL_RESOURCE,
    read_resource_bytes,
    read_resource_text,
    resource_exists,
    resource_path,
)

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


def _run_script(action: str, script: str, extra: list[str]) -> int:
    if not resource_exists(script):
        print(f"missing packaged script: {script}", file=sys.stderr)
        return 1

    store = StateStore()
    try:
        with resource_path(script) as script_path:
            result = subprocess.run(
                ["bash", str(script_path), *extra],
                check=False,
                text=True,
            )
    except OSError:
        store.record(action, "failed", {"reason": "resource_not_readable"})
        return 1
    store.record(action, "success" if result.returncode == 0 else "failed")
    return result.returncode


def _entry_status(name: str) -> dict[str, object]:
    candidates: list[Path] = []
    invoked_path = Path(sys.argv[0]) if sys.argv[0] else None
    invoked_name = invoked_path.name if invoked_path else ""
    if invoked_name == name and invoked_path:
        candidates.append(invoked_path)
    if invoked_path and invoked_name in {"keyrotator", "makucut-keys"}:
        sibling = invoked_path.with_name(name)
        if sibling not in candidates:
            candidates.append(sibling)
    for directory in os.get_exec_path():
        candidate = Path(directory) / name
        if candidate not in candidates:
            candidates.append(candidate)

    dangling: dict[str, object] | None = None
    for candidate in candidates:
        if candidate.is_symlink() and not candidate.exists():
            if dangling is None:
                dangling = {
                    "name": name,
                    "path": str(candidate),
                    "target": None,
                    "ok": False,
                    "error": "dangling_symlink",
                }
            continue
        if not candidate.is_file():
            continue
        try:
            target = candidate.resolve(strict=True)
        except OSError as error:
            return {
                "name": name,
                "path": str(candidate),
                "target": None,
                "ok": False,
                "error": str(error),
            }
        return {
            "name": name,
            "path": str(candidate),
            "target": str(target),
            "ok": os.access(target, os.X_OK),
            "error": None if os.access(target, os.X_OK) else "not_executable",
        }
    if dangling is not None:
        return dangling
    return {
        "name": name,
        "path": None,
        "target": None,
        "ok": False,
        "error": "not_found",
    }


def _directory_status(path: Path) -> dict[str, object]:
    try:
        ensure_private_directory(path)
    except OSError as error:
        return {
            "path": str(path),
            "exists": path.is_dir(),
            "mode": None,
            "private": False,
            "ok": False,
            "error": str(error),
        }
    mode = path.stat().st_mode & 0o777
    return {
        "path": str(path),
        "exists": True,
        "mode": f"{mode:04o}",
        "private": is_private_mode(path),
        "ok": is_private_mode(path),
        "error": None,
    }


def _schema_status() -> dict[str, object]:
    if not resource_exists(SCHEMA_RESOURCE):
        return {
            "ok": False,
            "registry_version": None,
            "state_version": None,
            "error": "missing_schema_resource",
        }
    try:
        schema = json.loads(read_resource_text(SCHEMA_RESOURCE))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        return {
            "ok": False,
            "registry_version": None,
            "state_version": None,
            "error": str(error),
        }
    return {
        "ok": schema.get("registry_version") == 1,
        "registry_version": schema.get("registry_version"),
        "state_version": schema.get("state_version"),
        "error": None,
    }


def _file_status(path: Path, expected_mode: int) -> dict[str, object]:
    exists = path.is_file()
    if not exists:
        return {
            "path": str(path),
            "exists": False,
            "mode": None,
            "ok": True,
        }
    mode = path.stat().st_mode & 0o777
    return {
        "path": str(path),
        "exists": True,
        "mode": f"{mode:04o}",
        "ok": mode == expected_mode,
    }


def _doctor_payload() -> dict[str, object]:
    paths = ensure_runtime_directories()
    ensure_private_directory(paths.registry.parent)
    path_status = {
        "config": _directory_status(paths.config),
        "state": _directory_status(paths.state),
        "cache": _directory_status(paths.cache),
        "log": _directory_status(paths.log),
        "lock": _directory_status(paths.lock),
    }
    registry = _file_status(paths.registry, 0o600)
    registry["parent_private"] = is_private_mode(paths.registry.parent)
    registry["ok"] = bool(registry["ok"]) and bool(
        registry["parent_private"]
    )
    state_file = _file_status(paths.state / "state.db", 0o600)
    resources = {
        resource: resource_exists(resource)
        for resource in REQUIRED_RESOURCES
    }
    entries = {
        "keyrotator": _entry_status("keyrotator"),
        "makucut-keys": _entry_status("makucut-keys"),
    }
    schema = _schema_status()
    python_ok = sys.version_info >= (3, 11)
    checks = {
        "python": python_ok,
        "console_entry": all(
            bool(entry["ok"])
            for entry in entries.values()
        ),
        "package_resources": all(resources.values()),
        "paths": all(status["ok"] for status in path_status.values())
        and bool(registry["ok"])
        and bool(state_file["ok"]),
        "schema": bool(schema["ok"]),
    }
    root = makucut_root()
    tools = {name: shutil.which(name) is not None for name in CLI_TOOLS}
    env_files = {
        profile: (root / filename).is_file()
        for profile, filename in ENV_PROFILES.items()
    }
    return {
        "ok": all(checks.values()),
        "version": __version__,
        "python": {
            "version": ".".join(str(part) for part in sys.version_info[:3]),
            "required": "3.11",
            "ok": python_ok,
        },
        "checks": checks,
        "console_entries": entries,
        "package_resources": resources,
        "paths": {
            "directories": path_status,
            "registry": registry,
            "state_file": state_file,
        },
        "schema": schema,
        "makucut_root": str(root),
        "tools": tools,
        "env_files": env_files,
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    try:
        payload = _doctor_payload()
    except (OSError, ValueError) as error:
        payload = {
            "ok": False,
            "version": __version__,
            "error": str(error),
        }
    if args.json:
        _emit_json(payload)
    else:
        print(f"makucut-key-rotator {__version__}")
        if "checks" not in payload:
            print(f"doctor failed: {payload['error']}", file=sys.stderr)
            return 1
        for name, ok in payload["checks"].items():
            print(f"  {'OK' if ok else 'FAILED':7} {name}")
        print("Package resources:")
        for name, ok in payload["package_resources"].items():
            print(f"  {'OK' if ok else 'MISSING':7} {name}")
        print("Paths:")
        for name, status in payload["paths"]["directories"].items():
            print(f"  {'OK' if status['ok'] else 'FAILED':7} {name}: {status['path']}")
    return 0 if payload["ok"] else 1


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
    target = Path(args.target or "~/.config/opencode/skills/keyrotator-secrets/SKILL.md").expanduser()
    if not resource_exists(SKILL_RESOURCE):
        print(
            f"packaged skill is missing: {SKILL_RESOURCE}",
            file=sys.stderr,
        )
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(read_resource_bytes(SKILL_RESOURCE))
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


def _cmd_init(argv: list[str], prog: str) -> int:
    parser = argparse.ArgumentParser(prog=f"{prog} init")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        paths = ensure_runtime_directories()
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 2
    try:
        created = False
        if not paths.registry.exists():
            write_private_file_exclusive(
                paths.registry,
                read_resource_bytes(REGISTRY_RESOURCE),
            )
            created = True
        elif paths.registry.is_dir():
            print(
                f"registry path is a directory: {paths.registry}",
                file=sys.stderr,
            )
            return 1
        else:
            os.chmod(paths.registry, 0o600)
    except FileExistsError:
        created = False
    except OSError as error:
        print(str(error), file=sys.stderr)
        return 1

    payload = {
        "ok": True,
        "created": created,
        "registry": str(paths.registry),
        "config_dir": str(paths.config),
        "state_dir": str(paths.state),
        "cache_dir": str(paths.cache),
        "log_dir": str(paths.log),
        "lock_dir": str(paths.lock),
    }
    if args.json:
        _emit_json(payload)
    else:
        state = "created" if created else "kept existing"
        print(f"{state} registry: {paths.registry}")
        print(f"config: {paths.config}")
        print(f"state: {paths.state}")
    return 0


def _cmd_migrate_paths(argv: list[str], prog: str) -> int:
    parser = argparse.ArgumentParser(prog=f"{prog} migrate paths")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not args.dry_run:
        print(
            "migrate paths requires --dry-run in this release",
            file=sys.stderr,
        )
        return 2

    try:
        paths = runtime_paths()
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    legacy_registry = PROJECT_ROOT / "rotation-registry.json"
    legacy_state = Path("~/.local/state/makucut-key-rotator").expanduser()
    actions = [
        {
            "kind": "registry",
            "source": str(legacy_registry),
            "target": str(paths.registry),
            "source_exists": legacy_registry.is_file(),
            "action": "copy-if-present",
        },
        {
            "kind": "state",
            "source": str(legacy_state),
            "target": str(paths.state),
            "source_exists": legacy_state.is_dir(),
            "action": "inspect-only",
        },
    ]
    payload = {
        "dry_run": True,
        "changed": False,
        "actions": actions,
    }
    if args.json:
        _emit_json(payload)
    else:
        print("migration preview only; no files were changed")
        for action in actions:
            print(
                f"  {action['kind']}: {action['source']} -> "
                f"{action['target']} ({action['action']})"
            )
    return 0


def _run_extension_command(
    argv: list[str],
    *,
    prog: str,
) -> int | None:
    if not argv:
        return None
    if argv[0] == "init":
        return _cmd_init(argv[1:], prog)
    if argv[0] == "migrate":
        if len(argv) < 2 or argv[1] != "paths":
            print(f"{prog} migrate supports only the paths command", file=sys.stderr)
            return 2
        return _cmd_migrate_paths(argv[2:], prog)
    return None


def build_parser(prog: str = "makucut-keys") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog)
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



def main(
    argv: list[str] | None = None,
    *,
    prog: str = "makucut-keys",
) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    extension_result = _run_extension_command(arguments, prog=prog)
    if extension_result is not None:
        return extension_result
    parser = build_parser(prog=prog)
    args = parser.parse_args(arguments)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))

