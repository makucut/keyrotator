from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from keyrotator.auth.session import (
    HumanSessionError,
    authorize_human_or_legacy_tty,
)
from keyrotator.errors import KeyrotatorError
from keyrotator.paths import runtime_paths
from keyrotator.state.migrate import (
    MigrationService,
    default_backup_dir,
    default_database_path,
    default_grants_path,
    default_legacy_state_dir,
)


def _emit_json(value: Any) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True))


def _add_common_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", type=Path)
    parser.add_argument("--session-db", type=Path)
    parser.add_argument("--session-stdin", action="store_true")
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--grants", type=Path)
    parser.add_argument("--legacy-state", type=Path)
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--json", action="store_true")


def _authorize_destructive_migration(
    args: argparse.Namespace,
    *,
    action: str,
) -> int | None:
    database_path = (
        args.session_db.expanduser()
        if getattr(args, "session_db", None)
        else default_database_path()
    )
    try:
        authorize_human_or_legacy_tty(
            action=action,
            database_path=database_path,
            use_stdin=bool(getattr(args, "session_stdin", False)),
        )
    except HumanSessionError as error:
        if args.json:
            _emit_json(error.as_dict())
        else:
            print(error.message, file=sys.stderr)
        return 1
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        output = (
            error.as_dict()
            if isinstance(error, KeyrotatorError)
            else {
                "ok": False,
                "error": "HUMAN_AUTH_FAILED",
                "message": "human authorization failed",
            }
        )
        if args.json:
            _emit_json(output)
        else:
            print(str(output["message"]), file=sys.stderr)
        return 1
    return None


def _service(args: argparse.Namespace) -> MigrationService:
    legacy_state = (
        args.legacy_state.expanduser()
        if getattr(args, "legacy_state", None)
        else default_legacy_state_dir()
    )
    return MigrationService(
        database_path=(
            args.db.expanduser()
            if getattr(args, "db", None)
            else default_database_path()
        ),
        backup_dir=(
            args.backup_dir.expanduser()
            if getattr(args, "backup_dir", None)
            else None
        ),
        registry_path_value=(
            args.registry.expanduser()
            if getattr(args, "registry", None)
            else None
        ),
        grants_path_value=(
            args.grants.expanduser()
            if getattr(args, "grants", None)
            else default_grants_path(legacy_state)
        ),
        legacy_state_dir=legacy_state,
    )


def _paths_payload(dry_run: bool) -> dict[str, Any]:
    paths = runtime_paths()
    project_root = Path(__file__).resolve().parents[4]
    legacy_registry = project_root / "rotation-registry.json"
    legacy_state = default_legacy_state_dir()
    database = paths.state / "state.db"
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
    return {
        "dry_run": dry_run,
        "changed": False,
        "actions": actions,
        "database": str(database),
        "backup_dir": str(default_backup_dir(database)),
        "legacy_grants": str(default_grants_path(legacy_state)),
    }


def _cmd_paths(argv: list[str], prog: str) -> int:
    parser = argparse.ArgumentParser(prog=f"{prog} migrate paths")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        payload = _paths_payload(args.dry_run)
    except (KeyrotatorError, OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 2
    if args.json:
        _emit_json(payload)
    else:
        print("migration preview only; no files were changed")
        for action in payload["actions"]:
            print(
                f"  {action['kind']}: {action['source']} -> "
                f"{action['target']} ({action['action']})"
            )
        print(f"database: {payload['database']}")
        print(f"backups: {payload['backup_dir']}")
    return 0


def _cmd_inspect(argv: list[str], prog: str) -> int:
    parser = argparse.ArgumentParser(prog=f"{prog} migrate inspect")
    _add_common_paths(parser)
    args = parser.parse_args(argv)
    try:
        payload = _service(args).inspect().as_dict()
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        if isinstance(error, KeyrotatorError):
            output = error.as_dict()
        else:
            output = {
                "ok": False,
                "error": "MIGRATION_INSPECTION_FAILED",
                "message": str(error),
            }
        if args.json:
            _emit_json(output)
        else:
            print(output["message"], file=sys.stderr)
        return 1
    payload["dry_run"] = True
    payload["changed"] = False
    if args.json:
        _emit_json(payload)
    else:
        database = payload["database"]
        print(
            f"database={database['path']} "
            f"user_version={database['user_version']} "
            f"pending={','.join(map(str, database['pending_versions']))}"
        )
        inputs = payload["inputs"]
        print(
            f"registry={inputs['registry']['path']} "
            f"keys={inputs['registry']['keys']} "
            f"extra_keys={inputs['registry']['extra_keys']}"
        )
        print(
            f"grants={inputs['grants']['path']} "
            f"legacy_grants={inputs['grants']['legacy_grants']}"
        )
        print("secret sources accessed: none")
    return 0


def _cmd_apply(argv: list[str], prog: str) -> int:
    parser = argparse.ArgumentParser(prog=f"{prog} migrate apply")
    _add_common_paths(parser)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if not args.dry_run:
        authorization_error = _authorize_destructive_migration(
            args,
            action="migration apply",
        )
        if authorization_error is not None:
            return authorization_error
    try:
        result = _service(args).apply(dry_run=args.dry_run)
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        if isinstance(error, KeyrotatorError):
            output = error.as_dict()
        else:
            output = {
                "ok": False,
                "error": "MIGRATION_FAILED",
                "message": str(error),
            }
        if args.json:
            _emit_json(output)
        else:
            print(output["message"], file=sys.stderr)
        return 1
    payload = result.as_dict()
    if args.json:
        _emit_json(payload)
    else:
        action = "previewed" if args.dry_run else "applied"
        print(
            f"migration {action} database={result.database_path} "
            f"versions={','.join(map(str, result.applied_versions)) or 'none'}"
        )
        if result.backup_path:
            print(f"backup={result.backup_path}")
        if result.imported:
            print(
                "imported="
                + ",".join(
                    f"{name}:{count}"
                    for name, count in sorted(result.imported.items())
                )
            )
    return 0


def _cmd_rollback(argv: list[str], prog: str) -> int:
    parser = argparse.ArgumentParser(prog=f"{prog} migrate rollback")
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--db", type=Path)
    parser.add_argument("--session-db", type=Path)
    parser.add_argument("--session-stdin", action="store_true")
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    authorization_error = _authorize_destructive_migration(
        args,
        action="migration rollback",
    )
    if authorization_error is not None:
        return authorization_error
    service_args = argparse.Namespace(
        db=args.db,
        backup_dir=args.backup_dir,
        registry=None,
        grants=None,
        legacy_state=None,
    )
    try:
        restored = _service(service_args).rollback(args.backup.expanduser())
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        if isinstance(error, KeyrotatorError):
            output = error.as_dict()
        else:
            output = {
                "ok": False,
                "error": "MIGRATION_ROLLBACK_FAILED",
                "message": str(error),
            }
        if args.json:
            _emit_json(output)
        else:
            print(output["message"], file=sys.stderr)
        return 1
    payload = {
        "ok": True,
        "changed": True,
        "restored": str(restored),
        "backup": str(args.backup.expanduser()),
    }
    if args.json:
        _emit_json(payload)
    else:
        print(f"restored database={restored} from backup={args.backup}")
    return 0


def run_migrate_command(argv: list[str], *, prog: str) -> int:
    if not argv:
        print(
            f"{prog} migrate requires one of: inspect, apply, paths, rollback",
            file=sys.stderr,
        )
        return 2
    if argv[0] in {"-h", "--help"}:
        print(
            f"usage: {prog} migrate "
            "{inspect,apply,paths,rollback} ..."
        )
        return 0
    command = argv[0]
    remaining = argv[1:]
    if command == "paths":
        return _cmd_paths(remaining, prog)
    if command == "inspect":
        return _cmd_inspect(remaining, prog)
    if command == "apply":
        return _cmd_apply(remaining, prog)
    if command == "rollback":
        return _cmd_rollback(remaining, prog)
    print(
        f"{prog} migrate unknown command: {command}",
        file=sys.stderr,
    )
    return 2
