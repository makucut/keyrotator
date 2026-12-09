from __future__ import annotations

import argparse
import json
import os
import sqlite3
import stat
import sys
from typing import IO, Any, Mapping

from keyrotator.access.authorizer import Authorizer
from keyrotator.errors import (
    IdempotencyInputInvalidError,
    KeyrotatorError,
    ProfileUnsupportedError,
)
from keyrotator.generic_profile import (
    CONTRACT_PROFILE,
    error_envelope,
    error_exit_code,
    success_envelope,
)
from keyrotator.rotation.service import RotationService
from keyrotator.state.migrate import default_database_path

from .authz import (
    add_access_options,
    authorize_command,
    request_fields,
)


MAX_IDEMPOTENCY_BYTES = 4096


def _emit_json(value: Any, *, stream: IO[str]) -> None:
    print(
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True),
        file=stream,
    )


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile", required=True)
    parser.add_argument(
        "--key",
        required=True,
        help="canonical key name, key id, or metadata alias",
    )
    parser.add_argument(
        "--backend",
        required=True,
        help="registered metadata-only backend reference",
    )
    add_access_options(parser)


def _add_idempotency_input(
    parser: argparse.ArgumentParser,
) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--idempotency-fd",
        type=int,
        help="read the correlation identifier from a dedicated FD",
    )
    group.add_argument(
        "--idempotency-stdin",
        action="store_true",
        help="read the correlation identifier from stdin",
    )


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} rotate")
    subparsers = parser.add_subparsers(
        dest="rotate_command",
        required=True,
    )
    plan = subparsers.add_parser(
        "plan",
        help="create a metadata-only rotation plan",
    )
    _add_common_options(plan)

    apply = subparsers.add_parser(
        "apply",
        help="apply one exact rotation plan",
    )
    _add_common_options(apply)
    apply.add_argument("--plan-digest", required=True)
    _add_idempotency_input(apply)
    return parser


def _read_idempotency_fd(fd: int) -> str:
    if fd < 3:
        raise IdempotencyInputInvalidError(
            "the idempotency file descriptor is invalid"
        )
    try:
        mode = os.fstat(fd).st_mode
        if stat.S_ISCHR(mode) and os.isatty(fd):
            raise IdempotencyInputInvalidError(
                "the idempotency file descriptor must not be a terminal"
            )
        data = os.read(fd, MAX_IDEMPOTENCY_BYTES + 1)
    except IdempotencyInputInvalidError:
        raise
    except OSError as error:
        raise IdempotencyInputInvalidError(
            "the idempotency file descriptor is not readable"
        ) from error
    if len(data) > MAX_IDEMPOTENCY_BYTES:
        raise IdempotencyInputInvalidError(
            "the idempotency input is invalid"
        )
    try:
        return data.decode("ascii").splitlines()[0].strip()
    except (UnicodeDecodeError, IndexError) as error:
        raise IdempotencyInputInvalidError(
            "the idempotency input is invalid"
        ) from error


def _read_idempotency(
    args: argparse.Namespace,
    *,
    stdin: IO[str],
) -> str:
    if args.idempotency_fd is not None:
        value = _read_idempotency_fd(args.idempotency_fd)
    else:
        value = stdin.read(MAX_IDEMPOTENCY_BYTES + 1).strip()
        if len(value.encode("utf-8")) > MAX_IDEMPOTENCY_BYTES:
            raise IdempotencyInputInvalidError(
                "the idempotency input is invalid"
            )
    if not value:
        raise IdempotencyInputInvalidError(
            "the idempotency input is required"
        )
    return value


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
            else "the rotation command failed"
        )
        print(message, file=stderr)
    return error_exit_code(error)


def _emit_text(data: Mapping[str, Any], *, stream: IO[str]) -> None:
    if "plan_digest" in data and "state" not in data:
        print(
            f"plan {data['plan_digest']} backend="
            f"{data['backend']['name']} mode={data['mode']} "
            f"expires_at={data['expires_at']}",
            file=stream,
        )
        return
    print(
        f"rotation {data['state']} key={data['key_id']} "
        f"checkpoint={data['checkpoint_id']}",
        file=stream,
    )


def run_rotation_command(
    argv: list[str],
    *,
    prog: str,
    service: RotationService | None = None,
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
    if (
        args.rotate_command == "apply"
        and (args.credential_stdin or args.session_stdin)
        and args.idempotency_stdin
    ):
        parser.error(
            "credential and idempotency inputs cannot share stdin"
        )

    try:
        if args.profile != CONTRACT_PROFILE:
            raise ProfileUnsupportedError(
                "the requested profile is unavailable"
            )
        idempotency_id = (
            _read_idempotency(args, stdin=active_stdin)
            if args.rotate_command == "apply"
            else None
        )
        if service is not None:
            active_service = service
        else:
            state_database = (
                args.db.expanduser()
                if args.db is not None
                else default_database_path()
            )
            session_database = (
                args.session_db.expanduser()
                if args.session_db is not None
                else state_database
            )
            active_service = RotationService(
                state_database,
                authorizer=Authorizer(
                    state_database,
                    session_database_path=session_database,
                ),
            )
        identity, _authorizer = authorize_command(
            args,
            environ=environ,
            stdin=active_stdin,
            request=request_fields(args),
            authorizer=active_service.authorizer,
        )
        if args.rotate_command == "plan":
            data = active_service.plan(
                identity,
                selector=args.key,
                backend_name=args.backend,
            )
        else:
            assert idempotency_id is not None
            data = active_service.apply(
                identity,
                selector=args.key,
                backend_name=args.backend,
                plan_digest=args.plan_digest,
                idempotency_id=idempotency_id,
            )
        payload = success_envelope(data)
        if args.json:
            _emit_json(payload, stream=active_stdout)
        else:
            _emit_text(data, stream=active_stdout)
        return 0
    except (
        KeyrotatorError,
        OSError,
        sqlite3.Error,
        ValueError,
    ) as error:
        return _emit_error(
            error,
            json_output=args.json,
            stdout=active_stdout,
            stderr=active_stderr,
        )
