from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    forward_sql: str
    rollback_sql: str

    @property
    def checksum(self) -> str:
        return hashlib.sha256(self.forward_sql.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DatabaseInspection:
    exists: bool
    user_version: int
    applied_versions: tuple[int, ...]
    pending_versions: tuple[int, ...]
    tables: tuple[str, ...]
    operation_count: int
    audit_event_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "exists": self.exists,
            "user_version": self.user_version,
            "applied_versions": list(self.applied_versions),
            "pending_versions": list(self.pending_versions),
            "tables": list(self.tables),
            "operation_count": self.operation_count,
            "audit_event_count": self.audit_event_count,
        }


@dataclass(frozen=True)
class MigrationInspection:
    database: DatabaseInspection
    database_path: Path
    backup_dir: Path
    registry_path: Path
    registry_exists: bool
    registry_keys: int
    registry_extra_keys: int
    grants_path: Path
    grants_exists: bool
    legacy_grants: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "dry_run": True,
            "changed": False,
            "database": {
                "path": str(self.database_path),
                **self.database.as_dict(),
            },
            "backup_dir": str(self.backup_dir),
            "inputs": {
                "registry": {
                    "path": str(self.registry_path),
                    "exists": self.registry_exists,
                    "keys": self.registry_keys,
                    "extra_keys": self.registry_extra_keys,
                },
                "grants": {
                    "path": str(self.grants_path),
                    "exists": self.grants_exists,
                    "legacy_grants": self.legacy_grants,
                },
            },
            "secret_sources_accessed": [],
        }


@dataclass(frozen=True)
class MigrationResult:
    changed: bool
    dry_run: bool
    database_path: Path
    backup_path: Path | None = None
    applied_versions: tuple[int, ...] = ()
    imported: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "dry_run": self.dry_run,
            "changed": self.changed,
            "database": str(self.database_path),
            "backup": str(self.backup_path) if self.backup_path else None,
            "applied_versions": list(self.applied_versions),
            "imported": self.imported,
        }
