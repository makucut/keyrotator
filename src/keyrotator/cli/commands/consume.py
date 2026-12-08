from __future__ import annotations

import argparse
import io
import json
import os
import sys
from pathlib import Path
from typing import IO, Any, BinaryIO, Mapping, cast

from keyrotator.access.authorizer import Authorizer
from keyrotator.access.executor import SecretAccessService
from keyrotator.access.handoff import HandoffService
from keyrotator.access.secret_store import SecretRead
from keyrotator.access.streaming import CommandExecutor
from keyrotator.auth.credentials import reject_scope_request_fields
from keyrotator.errors import (
    AccessCodeInputError,
    KeyrotatorError,
)

from .authz import request_fields


_SCOPE_OPTIONS = (
    "scope",
    "scopes",
    "scope_type",
    "scope_value",
    "allowed_actions",
)
MAX_CODE_INPUT_BYTES = 4096


class _TextToBinaryWriter:
    def __init__(self, stream: IO[str]) -> None:
        self.stream = stream

    def write(self, data: bytes) -> int:
        self.stream.write(data.decode("utf-8"))
        return len(data)

    def flush(self) -> None:
        self.stream.flush()


def add_consumption_options(
    parser: argparse.ArgumentParser,
) -> None:
    parser.add_argument("--db", type=Path)
    parser.add_argument("--session-db", type=Path)
    credential_input = parser.add_mutually_exclusive_group()
    credential_input.add_argument(
        "--credential-stdin",
        action="store_true",
        help="read the Agent credential from stdin",
    )
    credential_input.add_argument(
        "--credential-fd",
        type=int,
        help="read the Agent credential from a dedicated file descriptor",
    )
    credential_input.add_argument(
        "--session-stdin",
        action="store_true",
        help="read the human session token from stdin",
    )
    for option in _SCOPE_OPTIONS:
        parser.add_argument(
            f"--{option.replace('_', '-')}",
            dest=option,
            nargs="?",
            const="__provided__",
            help=argparse.SUPPRESS,
        )


def reject_untrusted_request_fields(
    args: argparse.Namespace,
) -> dict[str, Any]:
    fields = request_fields(args)
    reject_scope_request_fields(fields)
    return fields


def read_handoff_code(stdin: IO[str]) -> str:
    try:
        value = stdin.read(MAX_CODE_INPUT_BYTES + 1)
    except (OSError, ValueError):
        raise AccessCodeInputError(
            "the handoff code input is invalid"
        ) from None
    if len(value.encode("utf-8")) > MAX_CODE_INPUT_BYTES:
        raise AccessCodeInputError("the handoff code input is invalid")
    code = value.strip()
    if not code:
        raise AccessCodeInputError(
            "a handoff code is required on stdin"
        )
    return code


def binary_output(stream: IO[Any]) -> BinaryIO:
    buffer = getattr(stream, "buffer", None)
    if buffer is not None:
        return cast(BinaryIO, buffer)
    if isinstance(stream, io.TextIOBase):
        return cast(BinaryIO, _TextToBinaryWriter(stream))
    return cast(BinaryIO, stream)


def is_tty(stream: IO[Any]) -> bool:
    predicate = getattr(stream, "isatty", None)
    return bool(predicate()) if callable(predicate) else False


def write_bytes(stream: IO[Any], data: bytes) -> None:
    writer = binary_output(stream)
    writer.write(data)
    writer.flush()


def emit_error(error: Exception, *, stderr: IO[str]) -> None:
    payload = (
        error.as_dict()
        if isinstance(error, KeyrotatorError)
        else {
            "ok": False,
            "error": "ACCESS_COMMAND_FAILED",
            "message": "the access command failed",
        }
    )
    print(
        json.dumps(payload, ensure_ascii=False, sort_keys=True),
        file=stderr,
    )


def emit_non_tty_warning(stderr: IO[str]) -> None:
    payload = {
        "warning": "stdout_is_not_a_tty",
        "secret_channel": "stdout",
    }
    print(
        json.dumps(payload, ensure_ascii=False, sort_keys=True),
        file=stderr,
    )


def build_authorizer(
    args: argparse.Namespace,
    *,
    supplied: Authorizer | None,
) -> Authorizer:
    if supplied is not None:
        return supplied
    database_path = (
        args.db.expanduser() if args.db is not None else None
    )
    session_database_path = (
        args.session_db.expanduser()
        if args.session_db is not None
        else database_path
    )
    return Authorizer(
        database_path,
        session_database_path=session_database_path,
    )


def build_service(
    *,
    authorizer: Authorizer,
    handoff_service: HandoffService | None,
    secret_store: SecretRead | None,
    streaming_executor: CommandExecutor | None = None,
    environ: Mapping[str, str] | None = None,
) -> SecretAccessService:
    return SecretAccessService(
        authorizer=authorizer,
        handoff_service=handoff_service,
        secret_store=secret_store,
        streaming_executor=streaming_executor,
        base_environment=environ if environ is not None else os.environ,
    )


def active_streams(
    *,
    stdin: IO[str] | None,
    stdout: IO[Any] | None,
    stderr: IO[str] | None,
) -> tuple[IO[str], IO[Any], IO[str]]:
    return (
        stdin or sys.stdin,
        stdout or sys.stdout,
        stderr or sys.stderr,
    )
