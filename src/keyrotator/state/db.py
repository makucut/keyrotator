from __future__ import annotations

import os
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterator
from urllib.parse import quote

from keyrotator.paths import ensure_private_directory, ensure_private_file


def open_database(
    path: Path,
    *,
    read_only: bool = False,
) -> sqlite3.Connection:
    if read_only:
        uri = f"file:{quote(str(path.resolve()))}?mode=ro"
        connection = sqlite3.connect(uri, uri=True)
    else:
        ensure_private_directory(path.parent)
        if not path.exists():
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            os.close(descriptor)
        path.chmod(0o600)
        connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    if not read_only:
        path.chmod(0o600)
    return connection


@contextmanager
def database_connection(
    path: Path,
    *,
    read_only: bool = False,
) -> Iterator[sqlite3.Connection]:
    connection = open_database(path, read_only=read_only)
    try:
        yield connection
    finally:
        connection.close()
        if not read_only and path.exists():
            ensure_private_file(path)


def table_names(path: Path) -> tuple[str, ...]:
    with database_connection(path, read_only=True) as connection:
        rows = connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name
            """
        ).fetchall()
    return tuple(str(row["name"]) for row in rows)


def create_database_backup(
    source: Path,
    backup_dir: Path,
) -> Path:
    ensure_private_directory(backup_dir)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    destination = backup_dir / f"pre-migration-{stamp}.db"
    counter = 1
    while destination.exists():
        destination = backup_dir / f"pre-migration-{stamp}-{counter}.db"
        counter += 1
    temporary = destination.with_name(f".{destination.name}.tmp")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    os.close(descriptor)
    try:
        with closing(open_database(source, read_only=True)) as source_connection:
            with closing(sqlite3.connect(temporary)) as destination_connection:
                source_connection.backup(destination_connection)
                destination_connection.commit()
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    temporary.chmod(0o600)
    os.replace(temporary, destination)
    destination.chmod(0o600)
    return destination


def validate_database(path: Path) -> None:
    with database_connection(path, read_only=True) as connection:
        result = connection.execute("PRAGMA integrity_check").fetchone()
    if result is None or result[0] != "ok":
        raise sqlite3.DatabaseError(f"database integrity check failed: {path}")


def restore_database_backup(source: Path, destination: Path) -> Path:
    validate_database(source)
    ensure_private_directory(destination.parent)
    temporary = destination.with_name(f".{destination.name}.restore.tmp")
    temporary.unlink(missing_ok=True)
    data = source.read_bytes()
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, destination)
        destination.chmod(0o600)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return destination
