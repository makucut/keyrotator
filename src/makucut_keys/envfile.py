from __future__ import annotations

import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


def _strip_value(raw: str) -> str:
    value = raw.strip()
    if value.startswith("#"):
        return ""
    if value.startswith('"'):
        end = value.find('"', 1)
        return value[1:end] if end > 1 else ""
    if value.startswith("'"):
        end = value.find("'", 1)
        return value[1:end] if end > 1 else ""
    return value.split(" #", 1)[0].rstrip()


def read_key_status(
    path: Path,
    keys: Iterable[str],
) -> dict[str, bool]:
    wanted = set(keys)
    status = {key: False for key in wanted}
    if not path.is_file():
        return status

    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, raw_value = stripped.split("=", 1)
        key = key.strip()
        if key not in wanted:
            continue
        status[key] = bool(_strip_value(raw_value))
    return status


def read_value(path: Path, key: str) -> str:
    if not path.is_file():
        raise FileNotFoundError(path)
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        candidate, raw_value = stripped.split("=", 1)
        if candidate.strip() == key:
            return _strip_value(raw_value)
    raise KeyError(key)


def replace_value(path: Path, key: str, value: str) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = path.with_name(f"{path.name}.pre-{timestamp}")
    shutil.copy2(path, backup)
    os.chmod(backup, 0o600)

    newline = "" if value.endswith("\n") else "\n"
    rendered = f"{key}={value.rstrip(chr(10))}{newline}"
    found = False
    lines: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
        candidate = line.split("=", 1)[0].strip()
        if candidate == key:
            lines.append(rendered)
            found = True
        else:
            lines.append(line)
    if not found:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(rendered)

    fd, temp_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        text=True,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.writelines(lines)
        os.chmod(temp_name, 0o600)
        Path(temp_name).replace(path)
    except Exception:
        Path(temp_name).unlink(missing_ok=True)
        raise
    return backup

