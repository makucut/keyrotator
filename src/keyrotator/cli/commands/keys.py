from __future__ import annotations

import argparse
import getpass
import json
import sqlite3
import sys
from pathlib import Path
from typing import IO, Any, Callable, Mapping, Protocol

from keyrotator.errors import KeyrotatorError
from keyrotator.operator.service import (
    LocalOperatorService,
    OperatorInputInvalidError,
)

from .authz import add_access_options, authorize_command


MAX_KEY_INPUT_BYTES = 16_385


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


def _error_payload(
    error: Exception,
    *,
    fallback: str = "ACCESS_COMMAND_FAILED",
    fallback_message: str = "the access command failed",
) -> dict[str, object]:
    if isinstance(error, KeyrotatorError):
        return error.as_dict()
    return {
        "ok": False,
        "error": fallback,
        "message": fallback_message,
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


class KeyImportServiceProtocol(Protocol):
    def login(
        self,
        *,
        reason: str,
    ) -> tuple[str, dict[str, object]]:
        ...

    def logout(self, token: str | None) -> dict[str, object]:
        ...

    def add_key(
        self,
        token: str | None,
        *,
        key_name: object,
        provider_id: object,
        secret_value: object,
        env_var: object = None,
        due_in_days: object = 30,
        source: str = "operator-page",
    ) -> dict[str, object]:
        ...

    def delete_key(
        self,
        token: str | None,
        *,
        selector: object,
        confirm: object,
    ) -> dict[str, object]:
        ...


KeyImportServiceFactory = Callable[
    [Path | None, Path | None],
    KeyImportServiceProtocol,
]


class KeyImportArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        del message
        raise OperatorInputInvalidError(
            "invalid key import arguments"
        )


def _default_import_service_factory(
    database: Path | None,
    session_database: Path | None,
) -> KeyImportServiceProtocol:
    return LocalOperatorService(
        database.expanduser() if database is not None else None,
        session_database_path=(
            session_database.expanduser()
            if session_database is not None
            else None
        ),
    )


def _read_key_value(
    stdin: IO[str],
    *,
    stderr: IO[str],
) -> str:
    if bool(getattr(stdin, "isatty", lambda: False)()):
        try:
            value = getpass.getpass(
                "Key value (input hidden): ",
                stream=stderr,
            )
        except EOFError:
            raise OperatorInputInvalidError(
                "the key value is required"
            ) from None
    else:
        value = stdin.readline(MAX_KEY_INPUT_BYTES + 1)
    if len(value.encode("utf-8")) > MAX_KEY_INPUT_BYTES:
        raise OperatorInputInvalidError("the key value is too large")
    value = value.rstrip("\r\n")
    if not value:
        raise OperatorInputInvalidError("the key value is required")
    return value


def _build_import_parser(prog: str) -> argparse.ArgumentParser:
    parser = KeyImportArgumentParser(prog=f"{prog} keys")
    subparsers = parser.add_subparsers(dest="keys_command", required=True)
    import_parser = subparsers.add_parser(
        "import",
        help="import one key through protected stdin and local authentication",
    )
    import_parser.add_argument(
        "--provider",
        required=True,
        help="short lowercase Provider identifier",
    )
    import_parser.add_argument(
        "--name",
        required=True,
        help="canonical key name",
    )
    import_parser.add_argument(
        "--key-stdin",
        action="store_true",
        required=True,
        help="read the key value from protected stdin",
    )
    import_parser.add_argument(
        "--env-var",
        help="optional environment variable binding",
    )
    import_parser.add_argument(
        "--due-in-days",
        type=int,
        default=30,
        help="suggested rotation interval in days",
    )
    import_parser.add_argument("--db", type=Path)
    import_parser.add_argument("--session-db", type=Path)
    import_parser.add_argument("--json", action="store_true")
    delete_parser = subparsers.add_parser(
        "delete",
        help="delete one local key record and its Keychain versions",
    )
    delete_parser.add_argument(
        "--key",
        required=True,
        help="canonical key name, key id, or metadata alias",
    )
    delete_parser.add_argument(
        "--confirm-delete",
        action="store_true",
        help="confirm local deletion; Provider keys are not revoked",
    )
    delete_parser.add_argument("--db", type=Path)
    delete_parser.add_argument("--session-db", type=Path)
    delete_parser.add_argument("--json", action="store_true")
    return parser


def run_key_management_command(
    argv: list[str],
    *,
    prog: str,
    service_factory: KeyImportServiceFactory | None = None,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    parser = _build_import_parser(prog)
    active_stdin = stdin or sys.stdin
    active_stdout = stdout or sys.stdout
    active_stderr = stderr or sys.stderr
    try:
        args = parser.parse_args(argv)
    except OperatorInputInvalidError as error:
        payload = _error_payload(error)
        if "--json" in argv:
            _emit_json(payload, stream=active_stdout)
        else:
            print(str(payload["message"]), file=active_stderr)
        return 1
    factory = service_factory or _default_import_service_factory
    service: KeyImportServiceProtocol | None = None
    token: str | None = None
    result: dict[str, object] | None = None

    try:
        service = factory(args.db, args.session_db)
        if args.keys_command == "delete":
            token, _session = service.login(
                reason="Authenticate to delete one key from keyrotator"
            )
            result = service.delete_key(
                token,
                selector=args.key,
                confirm=args.confirm_delete,
            )
        else:
            token, _session = service.login(
                reason="Authenticate to import one key into keyrotator"
            )
            secret_value = _read_key_value(
                active_stdin,
                stderr=active_stderr,
            )
            result = service.add_key(
                token,
                key_name=args.name,
                provider_id=args.provider,
                secret_value=secret_value,
                env_var=args.env_var,
                due_in_days=args.due_in_days,
                source="cli-import",
            )
    except (
        KeyrotatorError,
        OSError,
        sqlite3.Error,
        RuntimeError,
        ValueError,
    ) as error:
        payload = _error_payload(
            error,
            fallback=(
                "KEY_COMMAND_FAILED"
                if args.keys_command == "delete"
                else "KEY_IMPORT_FAILED"
            ),
            fallback_message=(
                "the key deletion failed"
                if args.keys_command == "delete"
                else "the key import failed"
            ),
        )
        if args.json:
            _emit_json(payload, stream=active_stdout)
        else:
            print(str(payload["message"]), file=active_stderr)
        return 1
    finally:
        if service is not None and token is not None:
            try:
                service.logout(token)
            except (
                KeyrotatorError,
                OSError,
                sqlite3.Error,
                RuntimeError,
                ValueError,
            ):
                pass

    if result is None:
        raise RuntimeError("key import produced no result")
    if args.json:
        _emit_json(result, stream=active_stdout)
        return 0

    if args.keys_command == "delete":
        key = result["key"]
        if not isinstance(key, dict):
            raise RuntimeError("key deletion returned an invalid result")
        print(
            f"deleted {key['key_name']} key_id={key['key_id']} "
            f"provider={key['provider']}",
            file=active_stdout,
        )
        print("provider_side_effect=none", file=active_stdout)
        print("secret_values=never_returned", file=active_stdout)
        return 0

    key = result["key"]
    if not isinstance(key, dict):
        raise RuntimeError("key import returned an invalid result")
    print(
        f"imported {key['key_name']} key_id={key['key_id']} "
        f"provider={key['provider']}",
        file=active_stdout,
    )
    print(f"next_due={key['next_due']}", file=active_stdout)
    print("secret_values=never_returned", file=active_stdout)
    return 0
