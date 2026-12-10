"""Generic keyrotator command-line routing."""

from __future__ import annotations

import json
import sys

from keyrotator import __version__


MINIMUM_PYTHON = (3, 11)
LEGACY_EXEC_VALUE_OPTIONS = (
    "--grant-id",
    "--profile",
    "--provider",
)
LEGACY_EXEC_FLAG_OPTIONS = ("--force-grant",)
NEW_EXEC_VALUE_OPTIONS = (
    "--db",
    "--session-db",
    "--credential-fd",
    "--key",
)
NEW_EXEC_FLAG_OPTIONS = (
    "--code-stdin",
    "--credential-stdin",
    "--session-stdin",
    "--help",
    "-h",
)
NEW_EXEC_OPTIONAL_VALUE_OPTIONS = (
    "--scope",
    "--scopes",
    "--scope-type",
    "--scope-value",
    "--allowed-actions",
)
ROUTED_COMMANDS = {
    "access": ("keyrotator.cli.commands.access", "run_access_command"),
    "agents": ("keyrotator.cli.commands.agents", "run_agents_command"),
    "audit": ("keyrotator.cli.commands.audit", "run_audit_command"),
    "auth": ("keyrotator.cli.commands.auth", "run_auth_command"),
    "contract": ("keyrotator.cli.commands.contract", "run_contract_command"),
    "get": ("keyrotator.cli.commands.get", "run_get_command"),
    "keys": (
        "keyrotator.cli.commands.keys",
        "run_key_management_command",
    ),
    "migrate": ("keyrotator.cli.commands.migrate", "run_migrate_command"),
    "operator": (
        "keyrotator.cli.commands.operator",
        "run_operator_command",
    ),
    "rotate": ("keyrotator.cli.commands.rotate", "run_rotation_command"),
}
KEY_COMMANDS = {"inventory", "which"}
HELP_TEXT = """usage: keyrotator [--version] COMMAND ...

Generic local key access and audit commands:
  access      issue, list, inspect, and revoke single-key handoff codes
  agents      register and manage fixed agent credentials and scopes
  audit       inspect metadata-only access events
  auth        create and verify local human sessions
  contract    discover additive contract profiles
  get         return one authorized key value to an approved consumer
  inventory   list keys authorized for the caller
  keys        import one key through protected stdin
  migrate     inspect and initialize the keyrotator database
  operator    open the loopback-only human key management page
  rotate      create and apply provider-agnostic rotation plans
  which       resolve one authorized key selector
  exec        inject one authorized key into a child command
"""


def _check_python() -> bool:
    if sys.version_info >= MINIMUM_PYTHON:
        return True
    required = ".".join(str(part) for part in MINIMUM_PYTHON)
    print(
        f"keyrotator requires Python {required} or newer",
        file=sys.stderr,
    )
    return False


def _option_matches(argument: str, names: tuple[str, ...]) -> bool:
    option = argument.split("=", 1)[0]
    return any(name.startswith(option) for name in names)


def _contains_legacy_exec_option(arguments: list[str]) -> bool:
    return any(
        _option_matches(
            argument,
            LEGACY_EXEC_VALUE_OPTIONS + LEGACY_EXEC_FLAG_OPTIONS,
        )
        for argument in arguments
        if argument.startswith("--")
    )


def _requests_legacy_exec(arguments: list[str]) -> bool:
    if "--" in arguments:
        return _contains_legacy_exec_option(
            arguments[: arguments.index("--")]
        )

    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if not argument.startswith("-"):
            return False
        if _option_matches(
            argument,
            LEGACY_EXEC_VALUE_OPTIONS + LEGACY_EXEC_FLAG_OPTIONS,
        ):
            return True
        has_inline_value = "=" in argument
        if _option_matches(argument, NEW_EXEC_VALUE_OPTIONS):
            index += 1 if has_inline_value else 2
            continue
        if _option_matches(argument, NEW_EXEC_FLAG_OPTIONS):
            index += 1
            continue
        if _option_matches(argument, NEW_EXEC_OPTIONAL_VALUE_OPTIONS):
            has_separate_value = (
                not has_inline_value
                and index + 1 < len(arguments)
                and not arguments[index + 1].startswith("-")
            )
            index += 2 if has_separate_value else 1
            continue
        return False
    return False


def _removed_surface(argv: list[str], *, prog: str) -> int:
    command = next((item for item in argv if not item.startswith("-")), None)
    payload = {
        "ok": False,
        "error": "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED",
        "legacy_command": command,
        "message": (
            "keyrotator no longer contains Makucut deployment logic; use the "
            "independent makucut-keys package"
        ),
        "replacement": "uvx --from /path/to/makucut-keys makucut-keys",
        "docs": "makucut-keys/docs/migration.md",
        "secret_values": "never_returned",
    }
    if "--json" in argv:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(payload["message"], file=sys.stderr)
    del prog
    return 69


def _run(prog: str, argv: list[str] | None) -> int:
    if not _check_python():
        return 1
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "--version":
        print(f"{prog} {__version__}")
        return 0
    if arguments and arguments[0] in {"-h", "--help"}:
        print(HELP_TEXT, end="")
        return 0
    command = arguments[0] if arguments else None
    if command in KEY_COMMANDS:
        from keyrotator.cli.commands.keys import run_keys_command

        return run_keys_command(
            arguments[1:],
            command=command,
            prog=prog,
        )
    if command == "exec" and not _requests_legacy_exec(arguments[1:]):
        from keyrotator.cli.commands.exec import run_exec_command

        return run_exec_command(arguments[1:], prog=prog)
    if command in ROUTED_COMMANDS:
        module_name, function_name = ROUTED_COMMANDS[command]
        module = __import__(module_name, fromlist=[function_name])
        return getattr(module, function_name)(arguments[1:], prog=prog)
    return _removed_surface(arguments, prog=prog)


def main(
    argv: list[str] | None = None,
    *,
    prog: str = "keyrotator",
) -> int:
    return _run(prog, argv)


def legacy_main(argv: list[str] | None = None) -> int:
    return _removed_surface(
        list(sys.argv[1:] if argv is None else argv),
        prog="makucut-keys",
    )
