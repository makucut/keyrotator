from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from keyrotator.state.db import database_connection
from keyrotator.state.schema import metadata_json


@dataclass(frozen=True)
class RotationAdapterRecord:
    adapter_id: str
    adapter_name: str
    provider_preset: str
    status: str
    credential_service: str
    metadata: Mapping[str, object]
    created_at: str
    updated_at: str
    last_verified_at: str | None
    last_error_code: str | None

    def as_dict(self) -> dict[str, object]:
        return {
            "adapter_id": self.adapter_id,
            "adapter_name": self.adapter_name,
            "provider_preset": self.provider_preset,
            "status": self.status,
            "metadata": dict(self.metadata),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "last_verified_at": self.last_verified_at,
            "last_error_code": self.last_error_code,
        }


@dataclass(frozen=True)
class KeyRotationBinding:
    key_id: str
    adapter_id: str
    mode: str
    enabled: bool
    verified_at: str
    last_error_code: str | None
    created_at: str
    updated_at: str

    def as_dict(self) -> dict[str, object]:
        return {
            "key_id": self.key_id,
            "adapter_id": self.adapter_id,
            "mode": self.mode,
            "enabled": self.enabled,
            "verified_at": self.verified_at,
            "last_error_code": self.last_error_code,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _adapter_from_row(row: sqlite3.Row) -> RotationAdapterRecord:
    metadata = row["metadata_json"]
    decoded = json.loads(str(metadata)) if metadata else {}
    return RotationAdapterRecord(
        adapter_id=str(row["adapter_id"]),
        adapter_name=str(row["adapter_name"]),
        provider_preset=str(row["provider_preset"]),
        status=str(row["status"]),
        credential_service=str(row["credential_service"]),
        metadata=decoded if isinstance(decoded, dict) else {},
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        last_verified_at=(
            str(row["last_verified_at"])
            if row["last_verified_at"] is not None
            else None
        ),
        last_error_code=(
            str(row["last_error_code"])
            if row["last_error_code"] is not None
            else None
        ),
    )


def _binding_from_row(row: sqlite3.Row) -> KeyRotationBinding:
    return KeyRotationBinding(
        key_id=str(row["key_id"]),
        adapter_id=str(row["adapter_id"]),
        mode=str(row["mode"]),
        enabled=bool(row["enabled"]),
        verified_at=str(row["verified_at"]),
        last_error_code=(
            str(row["last_error_code"])
            if row["last_error_code"] is not None
            else None
        ),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


class RotationAdapterRepository:
    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path

    def create(
        self,
        *,
        adapter_id: str,
        adapter_name: str,
        provider_preset: str,
        credential_service: str,
        metadata: Mapping[str, object],
        created_at: str,
        last_verified_at: str,
    ) -> RotationAdapterRecord:
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO rotation_adapters (
                        adapter_id, adapter_name, provider_preset, status,
                        credential_service, metadata_json, created_at,
                        updated_at, last_verified_at, last_error_code
                    )
                    VALUES (?, ?, ?, 'ready', ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        adapter_id,
                        adapter_name,
                        provider_preset,
                        credential_service,
                        metadata_json(dict(metadata)),
                        created_at,
                        created_at,
                        last_verified_at,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        record = self.get(adapter_id)
        if record is None:
            raise sqlite3.IntegrityError("rotation adapter was not stored")
        return record

    def get(self, adapter_id: str) -> RotationAdapterRecord | None:
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT adapter_id, adapter_name, provider_preset, status,
                       credential_service, metadata_json, created_at,
                       updated_at, last_verified_at, last_error_code
                FROM rotation_adapters
                WHERE adapter_id = ?
                """,
                (adapter_id,),
            ).fetchone()
        return _adapter_from_row(row) if row is not None else None

    def list(self) -> tuple[RotationAdapterRecord, ...]:
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT adapter_id, adapter_name, provider_preset, status,
                       credential_service, metadata_json, created_at,
                       updated_at, last_verified_at, last_error_code
                FROM rotation_adapters
                ORDER BY adapter_name, adapter_id
                """
            ).fetchall()
        return tuple(_adapter_from_row(row) for row in rows)

    def remove(self, adapter_id: str) -> bool:
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    "DELETE FROM rotation_adapters WHERE adapter_id = ?",
                    (adapter_id,),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return cursor.rowcount == 1

    def binding_for_key(
        self,
        key_id: str,
    ) -> KeyRotationBinding | None:
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT key_id, adapter_id, mode, enabled, verified_at,
                       last_error_code, created_at, updated_at
                FROM key_rotation_bindings
                WHERE key_id = ?
                """,
                (key_id,),
            ).fetchone()
        return _binding_from_row(row) if row is not None else None

    def upsert_binding(
        self,
        *,
        key_id: str,
        adapter_id: str,
        mode: str,
        verified_at: str,
        updated_at: str,
    ) -> KeyRotationBinding:
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO key_rotation_bindings (
                        key_id, adapter_id, mode, enabled, verified_at,
                        last_error_code, created_at, updated_at
                    )
                    VALUES (?, ?, ?, 1, ?, NULL, ?, ?)
                    ON CONFLICT(key_id) DO UPDATE SET
                        adapter_id = excluded.adapter_id,
                        mode = excluded.mode,
                        enabled = 1,
                        verified_at = excluded.verified_at,
                        last_error_code = NULL,
                        updated_at = excluded.updated_at
                    """,
                    (
                        key_id,
                        adapter_id,
                        mode,
                        verified_at,
                        updated_at,
                        updated_at,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        binding = self.binding_for_key(key_id)
        if binding is None:
            raise sqlite3.IntegrityError(
                "key rotation binding was not stored"
            )
        return binding

    def delete_binding(self, key_id: str) -> bool:
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    "DELETE FROM key_rotation_bindings WHERE key_id = ?",
                    (key_id,),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return cursor.rowcount == 1

    def bound_key_count(self, adapter_id: str) -> int:
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS count
                FROM key_rotation_bindings
                WHERE adapter_id = ?
                """,
                (adapter_id,),
            ).fetchone()
        return int(row["count"]) if row is not None else 0

    def mark_manual(
        self,
        *,
        key_id: str,
        reason_code: str,
        updated_at: str,
    ) -> bool:
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    """
                    UPDATE key_rotation_bindings
                    SET mode = 'manual',
                        last_error_code = ?,
                        updated_at = ?
                    WHERE key_id = ?
                    """,
                    (reason_code, updated_at, key_id),
                )
                connection.execute(
                    """
                    UPDATE keys
                    SET rotation_capability = 'manual'
                    WHERE key_id = ?
                    """,
                    (key_id,),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return cursor.rowcount == 1

    def mark_success(
        self,
        *,
        key_id: str,
        updated_at: str,
    ) -> None:
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE key_rotation_bindings
                    SET last_error_code = NULL,
                        updated_at = ?
                    WHERE key_id = ?
                    """,
                    (updated_at, key_id),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
