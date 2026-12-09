from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import IO, Any, Mapping, Sequence

from keyrotator.auth.agents import AgentService
from keyrotator.auth.enrollments import (
    AgentEnrollmentCodeInvalidError,
    AgentEnrollmentService,
)
from keyrotator.auth.credentials import (
    CredentialSinkRequiredError,
    validate_credential_output_fd,
    write_agent_credential_fd,
)
from keyrotator.auth.policy import AgentPolicyError
from keyrotator.auth.session import (
    HumanSession,
    SessionManager,
    read_session_token,
)
from keyrotator.errors import KeyrotatorError
from keyrotator.state.agents import AgentRecord, PolicyRule
from keyrotator.state.migrate import default_database_path


def _emit_json(value: Any, *, stream: IO[str]) -> None:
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
        "message": "the agent command failed",
    }


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", type=Path)
    parser.add_argument("--session-db", type=Path)
    parser.add_argument("--session-stdin", action="store_true")
    parser.add_argument("--json", action="store_true")


def _add_credential_fd(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--credential-fd",
        type=int,
        help="write the new credential to this dedicated file descriptor",
    )


def _add_policy_options(
    parser: argparse.ArgumentParser,
    *,
    allow_clear: bool,
) -> None:
    parser.add_argument(
        "--scope-type",
        choices=("personal", "provider", "project", "all"),
    )
    parser.add_argument("--scope-value")
    parser.add_argument(
        "--allowed-actions",
        action="append",
        default=[],
        help=(
            "comma-separated actions: inventory,get,exec,handoff_issue,"
            "rotation_plan,rotation_apply"
        ),
    )
    if allow_clear:
        parser.add_argument(
            "--clear",
            action="store_true",
            help="replace all policy rules with the default-deny policy",
        )


def _build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} agents")
    subparsers = parser.add_subparsers(dest="agents_command", required=True)

    register = subparsers.add_parser(
        "register",
        help="register a fixed Agent credential",
    )
    register.add_argument("name")
    _add_credential_fd(register)
    _add_policy_options(register, allow_clear=False)
    _add_common_options(register)

    list_parser = subparsers.add_parser(
        "list",
        help="list Agent credential and policy metadata",
    )
    _add_common_options(list_parser)

    show = subparsers.add_parser(
        "show",
        help="show one Agent without its credential",
    )
    show.add_argument("agent")
    _add_common_options(show)

    rotate = subparsers.add_parser(
        "rotate",
        help="replace an Agent credential and preserve its policy",
    )
    rotate.add_argument("agent")
    _add_credential_fd(rotate)
    _add_common_options(rotate)

    revoke = subparsers.add_parser(
        "revoke",
        help="revoke an Agent credential",
    )
    revoke.add_argument("agent")
    _add_common_options(revoke)

    policy = subparsers.add_parser(
        "policy",
        help="inspect or replace an Agent policy",
    )
    policy_subparsers = policy.add_subparsers(
        dest="policy_command",
        required=True,
    )
    policy_show = policy_subparsers.add_parser(
        "show",
        help="show stored Agent policy rules",
    )
    policy_show.add_argument("agent")
    _add_common_options(policy_show)

    policy_set = policy_subparsers.add_parser(
        "set",
        help="replace stored Agent policy rules",
    )
    policy_set.add_argument("agent")
    _add_policy_options(policy_set, allow_clear=True)
    _add_common_options(policy_set)

    redeem = subparsers.add_parser(
        "redeem",
        help="redeem a receive code and receive one fixed credential",
    )
    redeem.add_argument(
        "--receive-code-stdin",
        action="store_true",
        required=True,
        help="read the receive code from stdin",
    )
    _add_credential_fd(redeem)
    _add_common_options(redeem)
    return parser


def _path(value: Path | None) -> Path:
    return value.expanduser() if value is not None else default_database_path()


def _session_database(
    args: argparse.Namespace,
    *,
    state_database: Path,
) -> Path:
    if getattr(args, "session_db", None) is not None:
        return args.session_db.expanduser()
    return state_database


def _actions(values: Sequence[str]) -> tuple[str, ...]:
    actions: list[str] = []
    for value in values:
        actions.extend(
            action.strip()
            for action in value.split(",")
            if action.strip()
        )
    return tuple(actions)


def _policy_rules(args: argparse.Namespace) -> tuple[PolicyRule, ...]:
    scope_type = getattr(args, "scope_type", None)
    scope_value = getattr(args, "scope_value", None)
    actions = _actions(getattr(args, "allowed_actions", []))
    if scope_type is None:
        if scope_value is not None or actions:
            raise AgentPolicyError(
                "--scope-type is required with policy scope or actions"
            )
        return ()
    return (
        PolicyRule(
            scope_type=scope_type,
            scope_value=scope_value or "",
            allowed_actions=actions,
        ),
    )


def _require_human(
    args: argparse.Namespace,
    *,
    session_database: Path,
    environ: Mapping[str, str] | None,
    stdin: IO[str],
) -> HumanSession:
    token = read_session_token(
        environ=environ,
        stdin=stdin,
        use_stdin=bool(getattr(args, "session_stdin", False)),
    )
    return SessionManager(session_database).validate(token)


def _agent_payload(
    agent: AgentRecord,
    rules: Sequence[PolicyRule],
) -> dict[str, object]:
    return {
        **agent.metadata(),
        "policy": [rule.metadata() for rule in rules],
    }


def _delivery_metadata(*, fd: int) -> dict[str, object]:
    return {
        "channel": "secure-fd",
        "fd": fd,
        "credential_included": False,
    }


def _emit_error(
    error: Exception,
    *,
    fallback: str,
    json_output: bool,
    stdout: IO[str],
    stderr: IO[str],
) -> None:
    payload = _error_payload(error, fallback=fallback)
    if json_output:
        _emit_json(payload, stream=stdout)
    else:
        print(str(payload["message"]), file=stderr)


def _best_effort_failure_audit(
    service: AgentService,
    *,
    action: str,
    error: Exception,
) -> None:
    reason = (
        error.code
        if isinstance(error, KeyrotatorError)
        else "AGENT_COMMAND_FAILED"
    )
    try:
        service.record_human_failure(
            action=action,
            reason_code=reason,
        )
    except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
        pass


def _emit_agent_list(
    agents: Sequence[tuple[AgentRecord, Sequence[PolicyRule]]],
    *,
    json_output: bool,
    stdout: IO[str],
) -> None:
    payload = {
        "ok": True,
        "agents": [
            _agent_payload(agent, rules)
            for agent, rules in agents
        ],
    }
    if json_output:
        _emit_json(payload, stream=stdout)
        return
    for agent, rules in agents:
        print(
            f"{agent.agent_id} name={agent.name} status={agent.status} "
            f"policy_rules={len(rules)}",
            file=stdout,
        )


def _dispatch(
    args: argparse.Namespace,
    *,
    service: AgentService,
    stdout: IO[str],
) -> int:
    if args.agents_command == "register":
        if args.credential_fd is None:
            raise CredentialSinkRequiredError(
                "--credential-fd is required to deliver a new credential"
            )
        validate_credential_output_fd(args.credential_fd)
        rules = _policy_rules(args)
        issued = service.register(
            args.name,
            policy_rules=rules,
            credential_sink=lambda credential: write_agent_credential_fd(
                args.credential_fd,
                credential,
            ),
        )
        payload = {
            "ok": True,
            "agent": _agent_payload(issued.agent, issued.rules),
            "credential_delivery": _delivery_metadata(
                fd=args.credential_fd
            ),
        }
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(
                f"registered {issued.agent.agent_id} "
                f"name={issued.agent.name}",
                file=stdout,
            )
            print(
                f"credential written to fd {args.credential_fd}",
                file=stdout,
            )
        return 0

    if args.agents_command == "list":
        agents = service.list_agents()
        values = [
            (
                agent,
                service.policy_repository.rules(agent.agent_id),
            )
            for agent in agents
        ]
        _emit_agent_list(
            values,
            json_output=args.json,
            stdout=stdout,
        )
        return 0

    if args.agents_command == "show":
        agent = service.show(args.agent)
        rules = service.policy_repository.rules(agent.agent_id)
        payload = {
            "ok": True,
            "agent": _agent_payload(agent, rules),
        }
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(
                f"{agent.agent_id} name={agent.name} status={agent.status}",
                file=stdout,
            )
            for rule in rules:
                print(
                    f"  {rule.scope_type}:{rule.scope_value} "
                    f"actions={','.join(rule.allowed_actions)}",
                    file=stdout,
                )
        return 0

    if args.agents_command == "rotate":
        if args.credential_fd is None:
            raise CredentialSinkRequiredError(
                "--credential-fd is required to deliver a new credential"
            )
        validate_credential_output_fd(args.credential_fd)
        issued = service.rotate(
            args.agent,
            credential_sink=lambda credential: write_agent_credential_fd(
                args.credential_fd,
                credential,
            ),
        )
        payload = {
            "ok": True,
            "agent": _agent_payload(issued.agent, issued.rules),
            "credential_delivery": _delivery_metadata(
                fd=args.credential_fd
            ),
        }
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(
                f"rotated {issued.agent.agent_id} "
                f"name={issued.agent.name}",
                file=stdout,
            )
            print(
                f"credential written to fd {args.credential_fd}",
                file=stdout,
            )
        return 0

    if args.agents_command == "revoke":
        agent = service.revoke(args.agent)
        payload = {
            "ok": True,
            "agent": agent.metadata(),
        }
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(
                f"revoked {agent.agent_id} name={agent.name}",
                file=stdout,
            )
        return 0

    if args.policy_command == "show":
        agent, rules = service.show_policy(args.agent)
        payload = {
            "ok": True,
            "agent": agent.metadata(),
            "rules": [rule.metadata() for rule in rules],
        }
        if args.json:
            _emit_json(payload, stream=stdout)
        else:
            print(
                f"{agent.agent_id} name={agent.name} "
                f"policy_rules={len(rules)}",
                file=stdout,
            )
            for rule in rules:
                print(
                    f"  {rule.scope_type}:{rule.scope_value} "
                    f"actions={','.join(rule.allowed_actions)}",
                    file=stdout,
                )
        return 0

    if args.clear:
        if (
            args.scope_type is not None
            or args.scope_value is not None
            or _actions(args.allowed_actions)
        ):
            raise AgentPolicyError(
                "--clear cannot be combined with policy scope options"
            )
        rules = ()
    else:
        rules = _policy_rules(args)
        if not rules:
            raise AgentPolicyError(
                "--scope-type is required unless --clear is used"
            )
    agent, stored = service.set_policy(args.agent, rules)
    payload = {
        "ok": True,
        "agent": agent.metadata(),
        "rules": [rule.metadata() for rule in stored],
    }
    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        print(
            f"updated policy for {agent.agent_id} "
            f"name={agent.name} rules={len(stored)}",
            file=stdout,
        )
    return 0


def _action_name(args: argparse.Namespace) -> str:
    if args.agents_command == "policy":
        return f"agents.policy.{args.policy_command}"
    return f"agents.{args.agents_command}"


def _redeem(
    args: argparse.Namespace,
    *,
    state_database: Path,
    stdin: IO[str],
    stdout: IO[str],
    stderr: IO[str],
) -> int:
    if args.credential_fd is None:
        raise CredentialSinkRequiredError(
            "--credential-fd is required to receive the fixed credential"
        )
    validate_credential_output_fd(args.credential_fd)
    code = stdin.read(4097)
    if len(code.encode("utf-8")) > 4096:
        raise AgentEnrollmentCodeInvalidError(
            "the agent receive code input is invalid"
        )
    enrollment_service = AgentEnrollmentService(state_database)
    issued = enrollment_service.redeem(
        code.strip(),
        credential_sink=lambda credential: write_agent_credential_fd(
            args.credential_fd,
            credential,
        ),
    )
    payload = {
        "ok": True,
        "agent": issued.agent.metadata(),
        "rules": [rule.metadata() for rule in issued.rules],
        "credential_delivery": {
            "channel": f"fd:{args.credential_fd}",
            "plaintext_in_output": False,
            "receive_code_state": "redeemed",
        },
    }
    if args.json:
        _emit_json(payload, stream=stdout)
    else:
        print(
            f"redeemed {issued.agent.agent_id} "
            f"name={issued.agent.name}",
            file=stdout,
        )
        print(
            f"credential written to fd {args.credential_fd}",
            file=stdout,
        )
    return 0


def run_agents_command(
    argv: list[str],
    *,
    prog: str,
    service: AgentService | None = None,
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
    state_database = _path(args.db)
    session_database = _session_database(
        args,
        state_database=state_database,
    )
    if args.agents_command == "redeem":
        try:
            return _redeem(
                args,
                state_database=state_database,
                stdin=active_stdin,
                stdout=active_stdout,
                stderr=active_stderr,
            )
        except (
            KeyrotatorError,
            OSError,
            sqlite3.Error,
            ValueError,
        ) as error:
            _emit_error(
                error,
                fallback="AGENT_RECEIVE_FAILED",
                json_output=args.json,
                stdout=active_stdout,
                stderr=active_stderr,
            )
            return 1
    active_service = service or AgentService(state_database)
    action = _action_name(args)
    try:
        _require_human(
            args,
            session_database=session_database,
            environ=environ,
            stdin=active_stdin,
        )
    except (
        KeyrotatorError,
        OSError,
        sqlite3.Error,
        ValueError,
    ) as error:
        _best_effort_failure_audit(
            active_service,
            action=action,
            error=error,
        )
        _emit_error(
            error,
            fallback="HUMAN_AUTH_FAILED",
            json_output=args.json,
            stdout=active_stdout,
            stderr=active_stderr,
        )
        return 1

    try:
        return _dispatch(
            args,
            service=active_service,
            stdout=active_stdout,
        )
    except (
        KeyrotatorError,
        OSError,
        sqlite3.Error,
        ValueError,
    ) as error:
        _best_effort_failure_audit(
            active_service,
            action=action,
            error=error,
        )
        _emit_error(
            error,
            fallback="AGENT_COMMAND_FAILED",
            json_output=args.json,
            stdout=active_stdout,
            stderr=active_stderr,
        )
        return 1
