from __future__ import annotations

import sys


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
        if _option_matches(
            argument,
            NEW_EXEC_OPTIONAL_VALUE_OPTIONS,
        ):
            has_separate_value = (
                not has_inline_value
                and index + 1 < len(arguments)
                and not arguments[index + 1].startswith("-")
            )
            index += 2 if has_separate_value else 1
            continue
        return False
    return False


def _run(prog: str, argv: list[str] | None) -> int:
    if not _check_python():
        return 1
    arguments = list(sys.argv[1:] if argv is None else argv)
    if (
        prog == "keyrotator"
        and arguments
        and arguments[0] in {"inventory", "which"}
    ):
        from keyrotator.cli.commands.keys import run_keys_command

        return run_keys_command(
            arguments[1:],
            command=arguments[0],
            prog=prog,
        )
    if (
        prog == "keyrotator"
        and arguments
        and arguments[0] == "get"
    ):
        from keyrotator.cli.commands.get import run_get_command

        return run_get_command(arguments[1:], prog=prog)
    if (
        prog == "keyrotator"
        and arguments
        and arguments[0] == "audit"
    ):
        from keyrotator.cli.commands.audit import run_audit_command

        return run_audit_command(arguments[1:], prog=prog)
    if (
        prog == "keyrotator"
        and arguments
        and arguments[0] == "exec"
        and not _requests_legacy_exec(arguments[1:])
    ):
        from keyrotator.cli.commands.exec import run_exec_command

        return run_exec_command(arguments[1:], prog=prog)
    from makucut_keys.cli import main as cli_main

    return cli_main(arguments, prog=prog)


def main(argv: list[str] | None = None) -> int:
    return _run("keyrotator", argv)


def legacy_main(argv: list[str] | None = None) -> int:
    return _run("makucut-keys", argv)
