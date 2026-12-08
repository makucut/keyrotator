from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import sys
from pathlib import Path
from typing import IO, Any

from keyrotator.auth.human import (
    HumanAuthUnsupportedError,
    HumanAuthenticator,
    MacLocalAuthenticationAuthenticator,
)
from keyrotator.auth.session import (
    DEFAULT_SESSION_TTL_SECONDS,
    HUMAN_SESSION_TOKEN_ENV,
    SessionManager,
    read_session_token,
)
from keyrotator.errors import KeyrotatorError
from keyrotator.state.migrate import default_database_path


def _emit_json(
    value: Any,
    *,
    stream: IO[str],
) -> None:
    print(
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True),
        file=stream,
    )


def _error_payload(error: Exception, *, fallback: str) -> dict[str, object]:
    if isinstance(error, KeyrotatorError):
        return error.as_dict()
    return {
        "ok": False,
        "error": fallback,
        "message": "the authentication command failed",
    }


def _database_path(value: Path | None) -> Path:
    return value.expanduser() if value else default_database_path()


def _token_storage() -> dict[str, str]:
    return {
        "environment_variable": HUMAN_SESSION_TOKEN_ENV,
        "stdin_flag": "--session-stdin",
        "instruction": (
            "Keep the session token in a protected environment variable or "
            "send it through stdin. Do not place it in argv, files that are "
            "committed or logged, prompts, or chat."
        ),
    }


def _emit_token(
    *,
    token: str,
    expires_at: str,
    ttl_seconds: int,
    json_output: bool,
    stdout: IO[str],
) -> None:
    if json_output:
        _emit_json(
            {
                "ok": True,
                "authenticated": True,
                "session_token": token,
                "expires_at": expires_at,
                "ttl_seconds": ttl_seconds,
                "token_storage": _token_storage(),
            },
            stream=stdout,
        )
        return
    print(f"session_token={token}", file=stdout)
    print(f"expires_at={expires_at}", file=stdout)
    print(
        f"store it in {HUMAN_SESSION_TOKEN_ENV} or pass --session-stdin; "
        "never place session tokens in argv, logs, prompts, or chat",
        file=stdout,
    )


def _record_login_failure(
    session_manager: SessionManager,
    reason_code: str,
) -> None:
    try:
        session_manager.record_login_failure(reason_code)
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
        pass


def _safe_authentication_reason(code: str) -> str:
    allowed = {
        "HUMAN_AUTH_BACKEND_UNAVAILABLE",
        "HUMAN_AUTH_CANCELLED",
        "HUMAN_AUTH_FAILED",
        "HUMAN_AUTH_TIMEOUT",
        "HUMAN_AUTH_UNAVAILABLE",
        "HUMAN_AUTH_UNSUPPORTED",
    }
    return code if code in allowed else "HUMAN_AUTH_FAILED"


def _login(
    args: argparse.Namespace,
    *,
    authenticator: HumanAuthenticator,
    session_manager: SessionManager,
    platform_name: str,
    stdout: IO[str],
    stderr: IO[str],
) -> int:
    if platform_name != "Darwin":
        _record_login_failure(
            session_manager,
            "HUMAN_AUTH_UNSUPPORTED",
        )
        error = HumanAuthUnsupportedError(
            "human authentication is supported only on macOS"
        )
        if args.json:
            _emit_json(error.as_dict(), stream=stdout)
        else:
            print(error.message, file=stderr)
        return 1

    ttl_seconds = args.ttl_minutes * 60
    try:
        authentication = authenticator.authenticate(
            "Authenticate to authorize keyrotator sensitive operations"
        )
    except HumanAuthUnsupportedError as error:
        _record_login_failure(session_manager, error.code)
        if args.json:
            _emit_json(error.as_dict(), stream=stdout)
        else:
            print(error.message, file=stderr)
        return 1
    except (OSError, RuntimeError) as error:
        _record_login_failure(session_manager, "HUMAN_AUTH_FAILED")
        payload = _error_payload(error, fallback="HUMAN_AUTH_FAILED")
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(str(payload["message"]), file=stderr)
        return 1

    if not authentication.authenticated:
        reason_code = _safe_authentication_reason(
            authentication.reason_code
        )
        _record_login_failure(session_manager, reason_code)
        payload = {
            "ok": False,
            "error": reason_code,
            "message": "local human authentication failed",
        }
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(payload["message"], file=stderr)
        return 1

    try:
        created = session_manager.create(ttl_seconds=ttl_seconds)
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        _record_login_failure(
            session_manager,
            "HUMAN_SESSION_CREATE_FAILED",
        )
        payload = _error_payload(error, fallback="HUMAN_SESSION_CREATE_FAILED")
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(str(payload["message"]), file=stderr)
        return 1

    _emit_token(
        token=created.token,
        expires_at=created.session.expires_at.isoformat(),
        ttl_seconds=ttl_seconds,
        json_output=args.json,
        stdout=stdout,
    )
    return 0


def _status(
    args: argparse.Namespace,
    *,
    session_manager: SessionManager,
    platform_name: str,
    stdin: IO[str],
    stdout: IO[str],
    stderr: IO[str],
) -> int:
    if platform_name != "Darwin":
        error = HumanAuthUnsupportedError(
            "human authentication is supported only on macOS"
        )
        if args.json:
            _emit_json(error.as_dict(), stream=stdout)
        else:
            print(error.message, file=stderr)
        return 1
    try:
        token = read_session_token(
            stdin=stdin,
            use_stdin=args.session_stdin,
        )
        session = session_manager.validate(token)
        payload = {
            "ok": True,
            "authenticated": True,
            **session.metadata(now=session_manager.now()),
            "token_storage": _token_storage(),
        }
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        payload = _error_payload(error, fallback="HUMAN_AUTH_STATUS_FAILED")
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(str(payload["message"]), file=stderr)
        return 1

    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        print("authenticated=true", file=stdout)
        print(f"session_id={payload['session_id']}", file=stdout)
        print(f"expires_at={payload['expires_at']}", file=stdout)
        print(
            f"remaining_seconds={payload['remaining_seconds']}",
            file=stdout,
        )
    return 0


def _logout(
    args: argparse.Namespace,
    *,
    session_manager: SessionManager,
    platform_name: str,
    stdin: IO[str],
    stdout: IO[str],
    stderr: IO[str],
) -> int:
    if platform_name != "Darwin":
        error = HumanAuthUnsupportedError(
            "human authentication is supported only on macOS"
        )
        if args.json:
            _emit_json(error.as_dict(), stream=stdout)
        else:
            print(error.message, file=stderr)
        return 1
    try:
        token = read_session_token(
            stdin=stdin,
            use_stdin=args.session_stdin,
        )
        session = session_manager.logout(token)
        payload = {
            "ok": True,
            "authenticated": False,
            "revoked": True,
            "session_id": session.session_id,
            "revoked_at": session_manager.now().isoformat(),
        }
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError) as error:
        payload = _error_payload(error, fallback="HUMAN_AUTH_LOGOUT_FAILED")
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(str(payload["message"]), file=stderr)
        return 1

    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        print(f"session_id={payload['session_id']} revoked", file=stdout)
    return 0


def _add_database_argument(
    parser: argparse.ArgumentParser,
) -> None:
    parser.add_argument(
        "--db",
        type=Path,
        help="human session state database",
    )


def _add_session_input_argument(
    parser: argparse.ArgumentParser,
) -> None:
    parser.add_argument(
        "--session-stdin",
        action="store_true",
        help="read the human session token from stdin",
    )


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} auth")
    subparsers = parser.add_subparsers(dest="auth_command", required=True)

    login = subparsers.add_parser("login")
    _add_database_argument(login)
    login.add_argument(
        "--ttl-minutes",
        type=int,
        default=DEFAULT_SESSION_TTL_SECONDS // 60,
    )
    login.add_argument("--json", action="store_true")

    status = subparsers.add_parser("status")
    _add_database_argument(status)
    _add_session_input_argument(status)
    status.add_argument("--json", action="store_true")

    logout = subparsers.add_parser("logout")
    _add_database_argument(logout)
    _add_session_input_argument(logout)
    logout.add_argument("--json", action="store_true")
    return parser


def run_auth_command(
    argv: list[str],
    *,
    prog: str,
    authenticator: HumanAuthenticator | None = None,
    session_manager: SessionManager | None = None,
    platform_name: str | None = None,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
) -> int:
    parser = _build_parser(prog)
    args = parser.parse_args(argv)
    if args.auth_command == "login" and args.ttl_minutes <= 0:
        parser.error("--ttl-minutes must be positive")
    active_stdin = stdin or sys.stdin
    active_stdout = stdout or sys.stdout
    active_stderr = stderr or sys.stderr
    active_platform = platform_name or platform.system()
    manager = session_manager or SessionManager(
        _database_path(getattr(args, "db", None))
    )

    if args.auth_command == "login":
        return _login(
            args,
            authenticator=authenticator
            or MacLocalAuthenticationAuthenticator(),
            session_manager=manager,
            platform_name=active_platform,
            stdout=active_stdout,
            stderr=active_stderr,
        )
    if args.auth_command == "status":
        return _status(
            args,
            session_manager=manager,
            platform_name=active_platform,
            stdin=active_stdin,
            stdout=active_stdout,
            stderr=active_stderr,
        )
    return _logout(
        args,
        session_manager=manager,
        platform_name=active_platform,
        stdin=active_stdin,
        stdout=active_stdout,
        stderr=active_stderr,
    )
