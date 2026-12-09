from __future__ import annotations

import argparse
import json
import sys
from typing import IO, Any

from keyrotator.errors import KeyrotatorError, ProfileUnsupportedError
from keyrotator.generic_profile import (
    CONTRACT_PROFILE,
    describe_profile,
    error_envelope,
    error_exit_code,
    success_envelope,
)


def _emit_json(value: Any, *, stream: IO[str]) -> None:
    print(
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True),
        file=stream,
    )


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} contract")
    subparsers = parser.add_subparsers(
        dest="contract_command",
        required=True,
    )
    describe = subparsers.add_parser(
        "describe",
        help="discover one additive contract profile",
    )
    describe.add_argument("--profile", required=True)
    describe.add_argument("--json", action="store_true")
    return parser


def _emit_error(
    error: Exception,
    *,
    json_output: bool,
    stdout: IO[str],
    stderr: IO[str],
) -> int:
    payload = error_envelope(error)
    if json_output:
        _emit_json(payload, stream=stdout)
    else:
        message = (
            error.message
            if isinstance(error, KeyrotatorError)
            else "the contract command failed"
        )
        print(message, file=stderr)
    return error_exit_code(error)


def run_contract_command(
    argv: list[str],
    *,
    prog: str,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    parser = _build_parser(prog)
    args = parser.parse_args(argv)
    active_stdout = stdout or sys.stdout
    active_stderr = stderr or sys.stderr
    try:
        if args.profile != CONTRACT_PROFILE:
            raise ProfileUnsupportedError(
                "the requested profile is unavailable"
            )
        payload = success_envelope(describe_profile())
        if args.json:
            _emit_json(payload, stream=active_stdout)
        else:
            data = payload["data"]
            identity = data["profile"]
            print(
                f"{identity['contract_profile']} "
                f"version={identity['contract_version']} "
                f"revision={identity['contract_revision']}",
                file=active_stdout,
            )
        return 0
    except (KeyrotatorError, OSError, ValueError) as error:
        return _emit_error(
            error,
            json_output=args.json,
            stdout=active_stdout,
            stderr=active_stderr,
        )
