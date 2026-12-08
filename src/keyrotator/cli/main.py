from __future__ import annotations

import sys


MINIMUM_PYTHON = (3, 11)
LEGACY_EXEC_OPTIONS = (
    "--grant-id",
    "--force-grant",
    "--profile",
    "--provider",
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


def _requests_legacy_exec(arguments: list[str]) -> bool:
    option_arguments = (
        arguments[: arguments.index("--")]
        if "--" in arguments
        else arguments
    )
    return any(
        argument == option or argument.startswith(f"{option}=")
        for argument in option_arguments
        for option in LEGACY_EXEC_OPTIONS
    )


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
        and arguments[0] == "exec"
        and not _requests_legacy_exec(arguments)
    ):
        from keyrotator.cli.commands.exec import run_exec_command

        return run_exec_command(arguments[1:], prog=prog)
    from makucut_keys.cli import main as cli_main

    return cli_main(arguments, prog=prog)


def main(argv: list[str] | None = None) -> int:
    return _run("keyrotator", argv)


def legacy_main(argv: list[str] | None = None) -> int:
    return _run("makucut-keys", argv)
