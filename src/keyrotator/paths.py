from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


CONFIG_DIR_ENV = "KEYROTATOR_CONFIG_DIR"
STATE_DIR_ENV = "KEYROTATOR_STATE_DIR"
CACHE_DIR_ENV = "KEYROTATOR_CACHE_DIR"
LOG_DIR_ENV = "KEYROTATOR_LOG_DIR"
LOCK_DIR_ENV = "KEYROTATOR_LOCK_DIR"
REGISTRY_ENV = "KEYROTATOR_REGISTRY"

LEGACY_STATE_DIR_ENV = "MAKUCUT_KEYROTATOR_STATE_DIR"
LEGACY_GRANTS_FILE_ENV = "MAKUCUT_KEYROTATOR_GRANTS_FILE"

DEFAULT_CONFIG_DIR = "~/.config/keyrotator"
DEFAULT_STATE_DIR = "~/.local/state/keyrotator"
DEFAULT_CACHE_DIR = "~/Library/Caches/keyrotator"
DEFAULT_LOG_DIR = "~/Library/Logs/keyrotator"
DEFAULT_LOCK_DIR = "~/.local/state/keyrotator/lock"


@dataclass(frozen=True)
class RuntimePaths:
    config: Path
    state: Path
    cache: Path
    log: Path
    lock: Path
    registry: Path


def _environment_path(name: str, default: str) -> Path:
    value = os.environ.get(name)
    if value is not None:
        if not value.strip():
            raise ValueError(f"{name} must not be blank")
        return Path(value).expanduser()
    return Path(default).expanduser()


def config_dir() -> Path:
    return _environment_path(CONFIG_DIR_ENV, DEFAULT_CONFIG_DIR)


def state_dir() -> Path:
    value = os.environ.get(STATE_DIR_ENV)
    if value is None and os.environ.get(LEGACY_STATE_DIR_ENV) is not None:
        return _environment_path(
            LEGACY_STATE_DIR_ENV,
            DEFAULT_STATE_DIR,
        )
    return _environment_path(STATE_DIR_ENV, DEFAULT_STATE_DIR)


def cache_dir() -> Path:
    return _environment_path(CACHE_DIR_ENV, DEFAULT_CACHE_DIR)


def log_dir() -> Path:
    return _environment_path(LOG_DIR_ENV, DEFAULT_LOG_DIR)


def lock_dir() -> Path:
    return _environment_path(LOCK_DIR_ENV, DEFAULT_LOCK_DIR)


def registry_path() -> Path:
    legacy_override = os.environ.get(REGISTRY_ENV)
    if legacy_override is not None:
        if not legacy_override.strip():
            raise ValueError(f"{REGISTRY_ENV} must not be blank")
        return Path(legacy_override).expanduser()
    return config_dir() / "rotation-registry.json"


def runtime_paths() -> RuntimePaths:
    return RuntimePaths(
        config=config_dir(),
        state=state_dir(),
        cache=cache_dir(),
        log=log_dir(),
        lock=lock_dir(),
        registry=registry_path(),
    )


def ensure_private_directory(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not path.is_dir():
        raise NotADirectoryError(path)
    path.chmod(0o700)
    return path


def ensure_runtime_directories() -> RuntimePaths:
    paths = runtime_paths()
    for directory in {
        paths.config,
        paths.state,
        paths.cache,
        paths.log,
        paths.lock,
    }:
        ensure_private_directory(directory)
    return paths


def ensure_private_file(path: Path) -> Path:
    path.chmod(0o600)
    return path


def is_private_mode(path: Path) -> bool:
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return False
    return mode & 0o077 == 0


def write_private_file_exclusive(path: Path, content: bytes) -> Path:
    ensure_private_directory(path.parent)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    path.chmod(0o600)
    return path
