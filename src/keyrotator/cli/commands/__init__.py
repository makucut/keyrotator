"""Command implementations shared by the keyrotator entry points."""

from .migrate import run_migrate_command

__all__ = ["run_migrate_command"]
