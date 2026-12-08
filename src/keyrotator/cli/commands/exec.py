from __future__ import annotations

import argparse
import sqlite3
import subprocess
from typing import IO, Any, Mapping

from keyrotator.access.authorizer import Authorizer
from keyrotator.access.handoff import HandoffService
from keyrotator.access.secret_store import SecretRead
from keyrotator.access.streaming import CommandExecutor
from keyrotator.errors import KeyrotatorError

from .authz import authorize_command
from .consume import (
    active_streams,
    add_consumption_options,
    binary_output,
    build_authorizer,
    build_service,
    emit_error,
    read_handoff_code,
    reject_untrusted_request_fields,
)


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} exec")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--key",
        action="append",
        help="key selector; repeat to inject multiple authorized keys",
    )
    source.add_argument(
        "--code-stdin",
        action="store_true",
        help="read one single-key handoff code from stdin",
    )
    add_consumption_options(parser)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def run_exec_command(
    argv: list[str],
    *,
    prog: str,
    authorizer: Authorizer | None = None,
    handoff_service: HandoffService | None = None,
    secret_store: SecretRead | None = None,
    streaming_executor: CommandExecutor | None = None,
    environ: Mapping[str, str] | None = None,
    stdin: IO[str] | None = None,
    stdout: IO[Any] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    parser = _build_parser(prog)
    args = parser.parse_args(argv)
    active_stdin, active_stdout, active_stderr = active_streams(
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
    )
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("a child command is required")

    identity = None
    service = None
    stdin_mode = (
        subprocess.DEVNULL
        if (
            args.code_stdin
            or args.credential_stdin
            or args.session_stdin
        )
        else None
    )
    try:
        fields = reject_untrusted_request_fields(args)
        if args.code_stdin:
            active_authorizer = build_authorizer(
                args,
                supplied=authorizer,
            )
            service = build_service(
                authorizer=active_authorizer,
                handoff_service=handoff_service,
                secret_store=secret_store,
                streaming_executor=streaming_executor,
                environ=environ,
            )
            return service.exec_code(
                read_handoff_code(active_stdin),
                command=tuple(command),
                stdout=binary_output(active_stdout),
                stderr=binary_output(active_stderr),
                stdin=stdin_mode,
            )

        identity, active_authorizer = authorize_command(
            args,
            environ=environ,
            stdin=active_stdin,
            request=fields,
            authorizer=authorizer,
        )
        service = build_service(
            authorizer=active_authorizer,
            handoff_service=handoff_service,
            secret_store=secret_store,
            streaming_executor=streaming_executor,
            environ=environ,
        )
        return service.exec_direct(
            identity,
            selectors=tuple(args.key or ()),
            command=tuple(command),
            stdout=binary_output(active_stdout),
            stderr=binary_output(active_stderr),
            stdin=stdin_mode,
        )
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        emit_error(error, stderr=active_stderr)
        return 1
