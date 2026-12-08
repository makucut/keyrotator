from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from typing import IO, Any, Mapping

from keyrotator.errors import KeyrotatorError

from .authz import add_access_options, authorize_command


def _emit_json(value: Any, *, stream: IO[str]) -> None:
    print(
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True),
        file=stream,
    )


def _build_parser(
    command: str,
    *,
    prog: str,
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} {command}")
    add_access_options(parser)
    if command == "which":
        parser.add_argument(
            "--key",
            required=True,
            help="canonical key name, key id, or metadata alias",
        )
    return parser


def _emit_inventory(
    payload: Mapping[str, Any],
    *,
    json_output: bool,
    stdout: IO[str],
) -> None:
    if json_output:
        _emit_json(payload, stream=stdout)
        return
    for key in payload["keys"]:
        print(
            f"{key['key_name']} key_id={key['key_id']} "
            f"provider={key['provider']} enabled={key['enabled']} "
            f"available={key['available']}",
            file=stdout,
        )


def _emit_which(
    payload: Mapping[str, Any],
    *,
    json_output: bool,
    stdout: IO[str],
) -> None:
    if json_output:
        _emit_json(payload, stream=stdout)
        return
    key = payload["key"]
    print(
        f"{key['key_name']} key_id={key['key_id']} "
        f"provider={key['provider']} available={key['available']}",
        file=stdout,
    )


def _error_payload(error: Exception) -> dict[str, object]:
    if isinstance(error, KeyrotatorError):
        return error.as_dict()
    return {
        "ok": False,
        "error": "ACCESS_COMMAND_FAILED",
        "message": "the access command failed",
    }


def run_keys_command(
    argv: list[str],
    *,
    command: str,
    prog: str,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    parser = _build_parser(command, prog=prog)
    args = parser.parse_args(argv)
    active_stdin = stdin or sys.stdin
    active_stdout = stdout or sys.stdout
    active_stderr = stderr or sys.stderr
    try:
        identity, authorizer = authorize_command(
            args,
            environ=environ,
            stdin=active_stdin,
        )
        if command == "inventory":
            payload = authorizer.inventory(identity)
            _emit_inventory(
                payload,
                json_output=args.json,
                stdout=active_stdout,
            )
        else:
            payload = authorizer.which(identity, selector=args.key)
            _emit_which(
                payload,
                json_output=args.json,
                stdout=active_stdout,
            )
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        payload = _error_payload(error)
        if args.json:
            _emit_json(payload, stream=active_stdout)
        else:
            print(str(payload["message"]), file=active_stderr)
        return 1
    return 0
