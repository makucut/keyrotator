from __future__ import annotations

import argparse
from pathlib import Path

from keyrotator.operator.server import serve_operator
from keyrotator.operator.service import LocalOperatorService


DEFAULT_OPERATOR_PORT = 8766


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} operator")
    subparsers = parser.add_subparsers(
        dest="operator_command",
        required=True,
    )
    serve = subparsers.add_parser(
        "serve",
        help="start the loopback-only human operator page",
    )
    serve.add_argument(
        "--port",
        type=int,
        default=DEFAULT_OPERATOR_PORT,
        help="loopback port; use 0 to choose an available port",
    )
    serve.add_argument(
        "--open",
        action="store_true",
        dest="open_browser",
        help="open the local page in the default browser",
    )
    serve.add_argument(
        "--auto-rotate",
        action="store_true",
        help="enable due-Key rotation scans while the operator page is running",
    )
    serve.add_argument(
        "--auto-rotate-interval-seconds",
        type=int,
        default=300,
        help="seconds between automatic due-Key scans",
    )
    serve.add_argument(
        "--db",
        type=Path,
        help="key metadata database",
    )
    serve.add_argument(
        "--session-db",
        type=Path,
        help="human session database; defaults to --db",
    )
    serve.add_argument(
        "--ttl-minutes",
        type=int,
        default=15,
        help="local human session lifetime",
    )
    return parser


def run_operator_command(
    argv: list[str],
    *,
    prog: str,
    service: LocalOperatorService | None = None,
    open_browser: bool = False,
) -> int:
    parser = _build_parser(prog)
    args = parser.parse_args(argv)
    if args.port < 0 or args.port > 65_535:
        parser.error("--port must be between 0 and 65535")
    if args.ttl_minutes <= 0:
        parser.error("--ttl-minutes must be positive")
    if args.auto_rotate_interval_seconds < 60:
        parser.error("--auto-rotate-interval-seconds must be at least 60")

    active_service = service
    if active_service is None:
        database_path = (
            args.db.expanduser() if args.db is not None else None
        )
        session_database_path = (
            args.session_db.expanduser()
            if args.session_db is not None
            else database_path
        )
        active_service = LocalOperatorService(
            database_path,
            session_database_path=session_database_path,
            session_ttl_seconds=args.ttl_minutes * 60,
        )
    return serve_operator(
        service=active_service,
        port=args.port,
        open_browser=bool(args.open_browser or open_browser),
        auto_rotate=bool(args.auto_rotate),
        auto_rotate_interval_seconds=args.auto_rotate_interval_seconds,
    )
