from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import IO, Any, Mapping

from keyrotator.auth.session import HumanSession, require_human_session
from keyrotator.errors import (
    AuditConfirmationRequiredError,
    KeyrotatorError,
)
from keyrotator.state.audit import (
    DEFAULT_RETENTION_DAYS,
    AuditService,
)
from keyrotator.state.migrate import default_database_path


def _emit_json(value: Any, *, stream: IO[str]) -> None:
    print(
        json.dumps(
            value,
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        ),
        file=stream,
    )


def _error_payload(error: Exception) -> dict[str, object]:
    if isinstance(error, KeyrotatorError):
        return error.as_dict()
    return {
        "ok": False,
        "error": "AUDIT_COMMAND_FAILED",
        "message": "the audit command failed",
    }


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", type=Path)
    parser.add_argument("--session-db", type=Path)
    parser.add_argument("--session-stdin", action="store_true")
    parser.add_argument("--json", action="store_true")


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} audit")
    subparsers = parser.add_subparsers(dest="audit_command", required=True)

    tail = subparsers.add_parser(
        "tail",
        help="show metadata-only audit events",
    )
    tail.add_argument("--limit", type=int, default=20)
    _add_common_options(tail)

    purge = subparsers.add_parser(
        "purge",
        help="delete audit events older than the protected retention window",
    )
    purge.add_argument(
        "--older-than-days",
        type=int,
        default=DEFAULT_RETENTION_DAYS,
    )
    purge.add_argument("--yes", action="store_true")
    _add_common_options(purge)
    return parser


def _database_path(value: Path | None) -> Path:
    return value.expanduser() if value is not None else default_database_path()


def _session_database_path(
    args: argparse.Namespace,
    *,
    database_path: Path,
) -> Path:
    value = getattr(args, "session_db", None)
    return value.expanduser() if value is not None else database_path


def _service(
    args: argparse.Namespace,
    *,
    service: AuditService | None,
) -> tuple[AuditService, Path]:
    database_path = _database_path(args.db)
    return (
        service or AuditService(database_path),
        _session_database_path(args, database_path=database_path),
    )


def _require_human(
    args: argparse.Namespace,
    *,
    session_database_path: Path,
    environ: Mapping[str, str] | None,
    stdin: IO[str],
) -> HumanSession:
    return require_human_session(
        database_path=session_database_path,
        environ=environ if environ is not None else os.environ,
        stdin=stdin,
        use_stdin=bool(args.session_stdin),
    )


def _tail_payload(
    service: AuditService,
    *,
    limit: int,
) -> dict[str, object]:
    events = service.tail(limit)
    return {
        "ok": True,
        "events": events,
        "count": len(events),
        "retention_days": service.retention_days,
    }


def run_audit_command(
    argv: list[str],
    *,
    prog: str,
    service: AuditService | None = None,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    parser = _build_parser(prog)
    args = parser.parse_args(argv)
    active_stdin = stdin or sys.stdin
    active_stdout = stdout or sys.stdout
    active_stderr = stderr or sys.stderr
    try:
        active_service, session_database_path = _service(
            args,
            service=service,
        )
        session = _require_human(
            args,
            session_database_path=session_database_path,
            environ=environ,
            stdin=active_stdin,
        )

        if args.audit_command == "tail":
            payload = _tail_payload(active_service, limit=args.limit)
            if args.json:
                _emit_json(payload, stream=active_stdout)
            else:
                for event in payload["events"]:
                    print(
                        f"{event['event_id']} {event['occurred_at']} "
                        f"{event['actor_type']}:{event['actor_id']} "
                        f"{event['action']} {event['result']}",
                        file=active_stdout,
                    )
            return 0

        if not args.yes:
            raise AuditConfirmationRequiredError(
                "audit purge requires --yes"
            )
        result = active_service.purge(
            older_than_days=args.older_than_days,
            actor_id=session.session_id,
        )
        payload = result.as_dict()
        if args.json:
            _emit_json(payload, stream=active_stdout)
        else:
            print(
                f"deleted_count={result.deleted_count} "
                f"older_than_days={result.older_than_days} "
                f"cutoff={result.cutoff}",
                file=active_stdout,
            )
        return 0
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        payload = _error_payload(error)
        if args.json:
            _emit_json(payload, stream=active_stdout)
        else:
            print(str(payload["message"]), file=active_stderr)
        return 1
