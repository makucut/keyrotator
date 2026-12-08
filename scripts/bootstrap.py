#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config" / "bootstrap.json"
if not CONFIG_PATH.exists():
    CONFIG_PATH = PROJECT_ROOT / "config" / "bootstrap.example.json"

COMMANDS = ("keyrotator", "makucut-keys")


def _run(command: list[str], *, dry_run: bool) -> None:
    print("+ " + " ".join(command))
    if not dry_run:
        subprocess.run(command, check=True)


def _brew_prefix() -> Path:
    brew = shutil.which("brew")
    if not brew:
        raise SystemExit("Homebrew is required; run scripts/bootstrap.sh without --skip-install")
    result = subprocess.run([brew, "--prefix"], check=True, text=True, capture_output=True)
    return Path(result.stdout.strip())


def _project_python(config: dict[str, Any]) -> str:
    minimum = tuple(int(part) for part in str(config["min_python"]).split("."))
    candidates = [
        os.environ.get("MAKUCUT_PYTHON", ""),
        "/opt/homebrew/bin/python3.13",
        "/opt/homebrew/bin/python3.12",
        "/opt/homebrew/bin/python3.11",
        shutil.which("python3.15") or "",
        shutil.which("python3.14") or "",
        shutil.which("python3.13") or "",
        shutil.which("python3.12") or "",
        shutil.which("python3.11") or "",
        shutil.which("python3") or "",
    ]
    for candidate in candidates:
        if not candidate:
            continue
        probe = subprocess.run(
            [candidate, "-c", "import sys; print(sys.version_info[:2])"],
            check=False,
            text=True,
            capture_output=True,
        )
        if probe.returncode:
            continue
        try:
            major, minor = ast.literal_eval(probe.stdout.strip())
        except (SyntaxError, ValueError):
            continue
        if (major, minor) >= minimum:
            return candidate
    raise SystemExit(f"Python {config['min_python']} or newer is required")


def _install_homebrew(dry_run: bool) -> None:
    if shutil.which("brew"):
        return
    if dry_run:
        print("+ /bin/bash -c <Homebrew installer>")
        return
    installer = (
        '/bin/bash -c "$(curl -fsSL '
        'https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
    )
    subprocess.run(["/bin/bash", "-c", installer], check=True)


def _install_packages(config: dict[str, Any], *, with_1password: bool, dry_run: bool) -> None:
    _install_homebrew(dry_run)
    formulae = list(config["homebrew_formulae"])
    if with_1password:
        formulae.extend(config["optional_homebrew_formulae"])
    if formulae:
        _run(["brew", "install", *formulae], dry_run=dry_run)
    casks = list(config["homebrew_casks"])
    if casks:
        _run(["brew", "install", "--cask", *casks], dry_run=dry_run)

    npm = _brew_prefix() / "bin" / "npm"
    for package in config["npm_packages"]:
        specified = f"{package['name']}@{package['version']}"
        _run([str(npm), "install", "--global", specified], dry_run=dry_run)

    pipx = shutil.which("pipx") or str(_brew_prefix() / "bin" / "pipx")
    for package in config["pipx_packages"]:
        probe = subprocess.run([pipx, "list", "--short"], check=False, text=True, capture_output=True)
        names = {line.split()[0] for line in probe.stdout.splitlines() if line.split()}
        if package not in names:
            _run([pipx, "install", package], dry_run=dry_run)


def _link_command(command: str, dry_run: bool) -> None:
    target = PROJECT_ROOT / "bin" / command
    link = Path.home() / ".local" / "bin" / command
    print(f"+ link {link} -> {target}")
    if dry_run:
        return
    if not target.is_file():
        raise SystemExit(f"command target is missing: {target}")
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.is_symlink():
        if link.exists() and link.resolve() == target.resolve():
            return
        link.unlink(missing_ok=True)
        link.symlink_to(target)
        return
    if link.exists():
        raise SystemExit(f"refusing to replace existing command: {link}")
    link.symlink_to(target)


def _link_commands(dry_run: bool) -> None:
    for command in COMMANDS:
        _link_command(command, dry_run)


def _verify(config: dict[str, Any], *, skip_tests: bool, dry_run: bool) -> int:
    python = _project_python(config)
    if not skip_tests:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(PROJECT_ROOT / "src")
        print("+ project unittest")
        if not dry_run:
            result = subprocess.run(
                [python, "-m", "unittest", "discover", "-s", "tests", "-v"],
                cwd=PROJECT_ROOT,
                env=environment,
                check=False,
            )
            if result.returncode:
                return result.returncode

    print("+ project doctor")
    if dry_run:
        return 0
    doctor = subprocess.run(
        [python, "-m", "keyrotator", "doctor"],
        cwd=PROJECT_ROOT,
        env={**os.environ, "PYTHONPATH": str(PROJECT_ROOT / "src")},
        check=False,
    )
    if doctor.returncode:
        print("doctor reported failed checks; run keyrotator doctor --json for details")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install Makucut key rotator prerequisites on a new macOS machine",
    )
    parser.add_argument("--dry-run", action="store_true", help="print commands without changing the machine")
    parser.add_argument("--check-only", action="store_true", help="show the resolved plan without installing")
    parser.add_argument("--skip-install", action="store_true")
    parser.add_argument("--skip-tests", action="store_true")
    parser.add_argument(
        "--link-only",
        action="store_true",
        help="create or repair only the local command symlinks",
    )
    parser.add_argument("--with-1password", action="store_true", help="also install the 1Password CLI")
    args = parser.parse_args(argv)

    if args.check_only:
        args.dry_run = True
        args.skip_install = True
    if sys.platform != "darwin":
        raise SystemExit("this bootstrap targets macOS; Linux needs a separate runtime design")

    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    if args.link_only:
        _link_commands(args.dry_run)
        return 0
    if not args.skip_install:
        _install_packages(config, with_1password=args.with_1password, dry_run=args.dry_run)
        _link_commands(args.dry_run)

    result = _verify(config, skip_tests=args.skip_tests, dry_run=args.dry_run)
    print("\nNext: complete cloud CLI logins listed in config/bootstrap(.example).json")
    print("Then restore API keys with scripts/onepassword-import.sh --apply")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
