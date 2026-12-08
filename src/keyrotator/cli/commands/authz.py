from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import IO, Any, Mapping

from keyrotator.access.authorizer import (
    AuthorizationIdentity,
    Authorizer,
)
from keyrotator.auth.credentials import (
    AGENT_CREDENTIAL_ENV,
    read_agent_credential,
    reject_scope_request_fields,
)
from keyrotator.auth.session import (
    HUMAN_SESSION_TOKEN_ENV,
    read_session_token,
)
from keyrotator.errors import AuthorizationRequiredError


_SCOPE_OPTIONS = (
    "scope",
    "scopes",
    "scope_type",
    "scope_value",
    "allowed_actions",
)


def add_access_options(parser: argparse.ArgumentParser) -> None:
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
    parser.add_argument("--json", action="store_true")
    for option in _SCOPE_OPTIONS:
        parser.add_argument(
            f"--{option.replace('_', '-')}",
            dest=option,
            nargs="?",
            const="__provided__",
            help=argparse.SUPPRESS,
        )


def request_fields(args: argparse.Namespace) -> dict[str, Any]:
    fields = {
        option: getattr(args, option)
        for option in _SCOPE_OPTIONS
        if getattr(args, option, None) is not None
    }
    reject_scope_request_fields(fields)
    return fields


def authorize_command(
    args: argparse.Namespace,
    *,
    environ: Mapping[str, str] | None,
    stdin: IO[str],
    request: Mapping[str, Any] | None = None,
    authorizer: Authorizer | None = None,
) -> tuple[AuthorizationIdentity, Authorizer]:
    fields = request if request is not None else request_fields(args)
    reject_scope_request_fields(fields)
    values = environ if environ is not None else os.environ
    database_path = (
        args.db.expanduser() if args.db is not None else None
    )
    session_database_path = (
        args.session_db.expanduser()
        if args.session_db is not None
        else database_path
    )
    active_authorizer = authorizer or Authorizer(
        database_path,
        session_database_path=session_database_path,
    )

    if args.credential_fd is not None or args.credential_stdin:
        credential = read_agent_credential(
            stdin=stdin,
            use_stdin=args.credential_stdin,
            credential_fd=args.credential_fd,
            request_fields=fields,
        )
        return (
            active_authorizer.authenticate_agent(
                credential,
                request_fields=fields,
            ),
            active_authorizer,
        )

    if args.session_stdin:
        token = read_session_token(stdin=stdin, use_stdin=True)
        return (
            active_authorizer.authenticate_human(
                token,
                request_fields=fields,
            ),
            active_authorizer,
        )

    if values.get(AGENT_CREDENTIAL_ENV, "").strip():
        credential = read_agent_credential(
            environ=values,
            request_fields=fields,
        )
        return (
            active_authorizer.authenticate_agent(
                credential,
                request_fields=fields,
            ),
            active_authorizer,
        )

    if values.get(HUMAN_SESSION_TOKEN_ENV, "").strip():
        token = read_session_token(environ=values)
        return (
            active_authorizer.authenticate_human(
                token,
                request_fields=fields,
            ),
            active_authorizer,
        )

    raise AuthorizationRequiredError(
        "an Agent credential or human session is required"
    )
