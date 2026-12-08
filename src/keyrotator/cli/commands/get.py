from __future__ import annotations

import argparse
import sqlite3
import sys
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
    build_authorizer,
    build_service,
    emit_error,
    emit_non_tty_warning,
    is_tty,
    read_handoff_code,
    reject_untrusted_request_fields,
    write_bytes,
)


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} get")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--key",
        action="append",
        help="canonical key name, key id, or metadata alias",
    )
    source.add_argument(
        "--code-stdin",
        action="store_true",
        help="read one single-key handoff code from stdin",
    )
    add_consumption_options(parser)
    return parser


def run_get_command(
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
    if args.key is not None and len(args.key) != 1:
        parser.error("get accepts exactly one --key")
    if not args.code_stdin and not args.key:
        parser.error("get requires one --key")
    selector = args.key[0] if args.key else None

    identity = None
    service = None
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
            result = service.get_code(read_handoff_code(active_stdin))
        else:
            assert selector is not None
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
            result = service.get_direct(
                identity,
                selector=selector,
            )
        warning = not is_tty(active_stdout)
        if warning:
            emit_non_tty_warning(active_stderr)
        write_bytes(active_stdout, result.value.encode("utf-8"))
        return 0
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        emit_error(error, stderr=active_stderr)
        return 1
