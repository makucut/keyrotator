from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from typing import IO, Any, Mapping

from keyrotator.access.authorizer import AuthorizationIdentity
from keyrotator.access.handoff import (
    HandoffService,
    parse_handoff_ttl,
    validate_handoff_code_output_fd,
    write_handoff_code_fd,
)
from keyrotator.errors import (
    HandoffCodeSinkRequiredError,
    KeyrotatorError,
)

from .authz import (
    add_access_options,
    authorize_command,
    request_fields,
)


def _emit_json(value: Any, *, stream: IO[str]) -> None:
    print(
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True),
        file=stream,
    )


def _error_payload(error: Exception) -> dict[str, object]:
    if isinstance(error, KeyrotatorError):
        return error.as_dict()
    return {
        "ok": False,
        "error": "ACCESS_COMMAND_FAILED",
        "message": "the access command failed",
    }


def _add_subcommand_access_options(
    parser: argparse.ArgumentParser,
) -> None:
    add_access_options(parser)


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} access")
    subparsers = parser.add_subparsers(dest="access_command", required=True)

    issue = subparsers.add_parser(
        "issue",
        help="issue one reusable handoff code for one concrete key",
    )
    issue.add_argument(
        "--key",
        required=True,
        help="canonical key name, key id, or metadata alias",
    )
    issue.add_argument(
        "--ttl",
        default="8h",
        help="code lifetime, for example 30m, 8h, or 60s",
    )
    issue.add_argument(
        "--code-fd",
        type=int,
        help="write the one-time code delivery to a dedicated FD",
    )
    _add_subcommand_access_options(issue)

    list_parser = subparsers.add_parser(
        "list",
        help="list handoff code metadata",
    )
    _add_subcommand_access_options(list_parser)

    inspect = subparsers.add_parser(
        "inspect",
        help="inspect one handoff code without revealing its value",
    )
    inspect.add_argument("code_id")
    _add_subcommand_access_options(inspect)

    revoke = subparsers.add_parser(
        "revoke",
        help="revoke one handoff code",
    )
    revoke.add_argument("code_id")
    _add_subcommand_access_options(revoke)
    return parser


def _delivery_metadata(fd: int) -> dict[str, object]:
    return {
        "channel": "secure-fd",
        "fd": fd,
        "code_included": False,
        "reusable_until_expiry": True,
    }


def _issue(
    args: argparse.Namespace,
    *,
    service: HandoffService,
    identity: AuthorizationIdentity,
    stdout: IO[str],
) -> int:
    if args.code_fd is None:
        raise HandoffCodeSinkRequiredError(
            "--code-fd is required to deliver a handoff code"
        )
    validate_handoff_code_output_fd(args.code_fd)
    ttl_seconds = parse_handoff_ttl(args.ttl)
    record = service.issue(
        identity,
        selector=args.key,
        ttl_seconds=ttl_seconds,
        code_sink=lambda code: write_handoff_code_fd(
            args.code_fd,
            code,
        ),
        request_fields=request_fields(args),
    )
    payload = {
        "ok": True,
        "handoff_code": record.metadata(now=service.now()),
        "code_delivery": _delivery_metadata(args.code_fd),
        "secret_values": "never_returned",
    }
    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        key = payload["handoff_code"]["bound_key"]
        print(
            f"{record.code_id} key={key['key_name']} "
            f"expires_at={record.expires_at}",
            file=stdout,
        )
        print(
            f"handoff code written to fd {args.code_fd}; "
            "deliver it through a secure local channel",
            file=stdout,
        )
    return 0


def _list(
    args: argparse.Namespace,
    *,
    service: HandoffService,
    identity: AuthorizationIdentity,
    stdout: IO[str],
) -> int:
    records = service.list_codes(identity)
    now = service.now()
    payload = {
        "ok": True,
        "handoff_codes": [
            record.metadata(now=now) for record in records
        ],
        "count": len(records),
        "secret_values": "never_returned",
        "code_values": "never_returned",
    }
    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        for record in records:
            key = record.metadata(now=now)["bound_key"]
            print(
                f"{record.code_id} "
                f"key={key.get('key_name', record.key_id)} "
                f"status={record.status_at(now)} "
                f"expires_at={record.expires_at} "
                f"last_used_at={record.last_used_at}",
                file=stdout,
            )
    return 0


def _inspect(
    args: argparse.Namespace,
    *,
    service: HandoffService,
    identity: AuthorizationIdentity,
    stdout: IO[str],
) -> int:
    record = service.inspect(identity, code_id=args.code_id)
    payload = {
        "ok": True,
        "handoff_code": record.metadata(now=service.now()),
        "secret_values": "never_returned",
        "code_values": "never_returned",
    }
    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        key = payload["handoff_code"]["bound_key"]
        print(
            f"{record.code_id} "
            f"key={key.get('key_name', record.key_id)} "
            f"status={record.status_at(service.now())} "
            f"expires_at={record.expires_at} "
            f"last_used_at={record.last_used_at}",
            file=stdout,
        )
    return 0


def _revoke(
    args: argparse.Namespace,
    *,
    service: HandoffService,
    identity: AuthorizationIdentity,
    stdout: IO[str],
) -> int:
    record = service.revoke(identity, code_id=args.code_id)
    payload = {
        "ok": True,
        "handoff_code": record.metadata(now=service.now()),
        "secret_values": "never_returned",
        "code_values": "never_returned",
    }
    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        print(
            f"{record.code_id} revoked_at={record.revoked_at}",
            file=stdout,
        )
    return 0


def run_access_command(
    argv: list[str],
    *,
    prog: str,
    service: HandoffService | None = None,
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
    action = f"access.handoff.{args.access_command}"
    identity: AuthorizationIdentity | None = None
    active_service = service
    try:
        identity, authorizer = authorize_command(
            args,
            environ=environ,
            stdin=active_stdin,
        )
        active_service = service or HandoffService(authorizer=authorizer)
        if args.access_command == "issue":
            return _issue(
                args,
                service=active_service,
                identity=identity,
                stdout=active_stdout,
            )
        if args.access_command == "list":
            return _list(
                args,
                service=active_service,
                identity=identity,
                stdout=active_stdout,
            )
        if args.access_command == "inspect":
            return _inspect(
                args,
                service=active_service,
                identity=identity,
                stdout=active_stdout,
            )
        return _revoke(
            args,
            service=active_service,
            identity=identity,
            stdout=active_stdout,
        )
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        if active_service is not None:
            try:
                active_service.record_failure(
                    action=action,
                    error=error,
                    identity=identity,
                )
            except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
                pass
        payload = _error_payload(error)
        if args.json:
            _emit_json(payload, stream=active_stdout)
        else:
            print(str(payload["message"]), file=active_stderr)
        return 1
