from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from keyrotator.errors import (
    MigrationChecksumError,
    MigrationError,
    MigrationInputError,
    RollbackBlockedError,
    UnsupportedSchemaError,
)
from keyrotator.models import DatabaseInspection, MigrationInspection, MigrationResult
from keyrotator.paths import (
    LEGACY_GRANTS_FILE_ENV,
    ensure_private_directory,
    registry_path,
    state_dir,
)

from .audit import (
    MIGRATION_ACTOR_ID,
    MIGRATION_ACTOR_TYPE,
    append_event,
    has_business_events,
)
from .db import (
    create_database_backup,
    database_connection,
    restore_database_backup,
)
from .schema import (
    CURRENT_SCHEMA_VERSION,
    MIGRATIONS,
    REQUIRED_TABLES,
    metadata_json,
    migration_by_version,
    normalize_utc_timestamp,
    utc_now,
    validate_metadata,
)


def default_database_path() -> Path:
    return state_dir() / "state.db"


def default_backup_dir(database_path: Path | None = None) -> Path:
    return (database_path or default_database_path()).parent / "backups"


def default_legacy_state_dir() -> Path:
    return Path("~/.local/state/makucut-key-rotator").expanduser()


def default_grants_path(legacy_state: Path | None = None) -> Path:
    override = os_environment_path(LEGACY_GRANTS_FILE_ENV)
    if override is not None:
        return override
    legacy_path = (legacy_state or default_legacy_state_dir()) / "grants.json"
    current_path = state_dir() / "grants.json"
    if legacy_path.is_file():
        return legacy_path
    if current_path.is_file():
        return current_path
    return legacy_path


def os_environment_path(name: str) -> Path | None:
    import os

    value = os.environ.get(name)
    if value is None:
        return None
    if not value.strip():
        raise MigrationInputError(f"{name} must not be blank")
    return Path(value).expanduser()


def _execute_sql_script(
    connection: sqlite3.Connection,
    script: str,
) -> None:
    buffer: list[str] = []
    for line in script.splitlines(keepends=True):
        buffer.append(line)
        statement = "".join(buffer)
        if sqlite3.complete_statement(statement):
            if statement.strip():
                connection.execute(statement)
            buffer.clear()
    remainder = "".join(buffer).strip()
    if remainder:
        connection.execute(remainder)


def _inspect_database(path: Path) -> DatabaseInspection:
    if path.exists() and not path.is_file():
        raise MigrationInputError(f"database path is not a file: {path}")
    if not path.is_file():
        return DatabaseInspection(
            exists=False,
            user_version=0,
            applied_versions=(),
            pending_versions=tuple(m.version for m in MIGRATIONS),
            tables=(),
            operation_count=0,
            audit_event_count=0,
        )
    with database_connection(path, read_only=True) as connection:
        tables = tuple(
            str(row["name"])
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                ORDER BY name
                """
            )
        )
        user_version = int(
            connection.execute("PRAGMA user_version").fetchone()[0]
        )
        if user_version > CURRENT_SCHEMA_VERSION:
            raise UnsupportedSchemaError(
                f"database schema version {user_version} is newer than "
                f"supported version {CURRENT_SCHEMA_VERSION}"
            )

        applied: list[int] = []
        if "schema_migrations" in tables:
            rows = connection.execute(
                "SELECT version, checksum FROM schema_migrations ORDER BY version"
            ).fetchall()
            known = migration_by_version()
            for row in rows:
                version = int(row["version"])
                migration = known.get(version)
                if migration is None:
                    raise UnsupportedSchemaError(
                        f"database contains unsupported migration version {version}"
                    )
                if row["checksum"] != migration.checksum:
                    raise MigrationChecksumError(
                        f"checksum mismatch for migration {version}"
                    )
                applied.append(version)

        operation_count = 0
        if "operations" in tables:
            operation_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM operations"
                ).fetchone()[0]
            )
        audit_event_count = 0
        if "audit_events" in tables:
            audit_event_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM audit_events"
                ).fetchone()[0]
            )

    applied_set = set(applied)
    pending = tuple(
        migration.version
        for migration in MIGRATIONS
        if migration.version not in applied_set
    )
    return DatabaseInspection(
        exists=True,
        user_version=user_version,
        applied_versions=tuple(applied),
        pending_versions=pending,
        tables=tables,
        operation_count=operation_count,
        audit_event_count=audit_event_count,
    )


def _read_json(path: Path, kind: str) -> Any | None:
    if path.exists() and not path.is_file():
        raise MigrationInputError(f"{kind} path is not a file: {path}")
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise MigrationInputError(
            f"invalid {kind} JSON input at {path}"
        ) from error


def _validate_string_list(value: Any, *, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        raise MigrationInputError(f"{field} must be a JSON array of strings")
    return [item for item in value if item]


def _timestamp(value: Any, *, field: str) -> str | None:
    if value in (None, ""):
        return None
    try:
        return normalize_utc_timestamp(str(value))
    except (TypeError, ValueError) as error:
        raise MigrationInputError(
            f"{field} must be an ISO 8601 timestamp"
        ) from error


def _load_registry(
    path: Path,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]]]:
    payload = _read_json(path, "registry")
    if payload is None:
        return None, [], []
    if not isinstance(payload, dict):
        raise MigrationInputError("registry must be a JSON object")
    raw_keys = payload.get("keys", [])
    raw_extra_keys = payload.get("extra_keys", [])
    if not isinstance(raw_keys, list) or not isinstance(raw_extra_keys, list):
        raise MigrationInputError(
            "registry keys and extra_keys must be JSON arrays"
        )

    keys: list[dict[str, Any]] = []
    extras: list[dict[str, Any]] = []
    seen: set[str] = set()
    for origin, records, destination in (
        ("keys", raw_keys, keys),
        ("extra_keys", raw_extra_keys, extras),
    ):
        for index, item in enumerate(records):
            if not isinstance(item, dict):
                raise MigrationInputError(
                    f"registry {origin}[{index}] must be an object"
                )
            key_id = item.get("id")
            provider = item.get("provider")
            if not isinstance(key_id, str) or not key_id.strip():
                raise MigrationInputError(
                    f"registry {origin}[{index}].id is required"
                )
            if key_id in seen:
                raise MigrationInputError(
                    f"duplicate registry key id: {key_id}"
                )
            if not isinstance(provider, str) or not provider.strip():
                raise MigrationInputError(
                    f"registry {origin}[{index}].provider is required"
                )
            profiles = item.get("profiles", [])
            if profiles and (
                not isinstance(profiles, list)
                or not all(isinstance(profile, str) for profile in profiles)
            ):
                raise MigrationInputError(
                    f"registry {origin}[{index}].profiles must be an array"
                )
            env_var = item.get("env_var", "")
            if env_var and not isinstance(env_var, str):
                raise MigrationInputError(
                    f"registry {origin}[{index}].env_var must be a string"
                )
            validate_metadata(item, path=f"registry.{origin}[{index}]")
            seen.add(key_id)
            destination.append(item)
    return payload, keys, extras


def _load_grants(path: Path) -> list[dict[str, Any]]:
    payload = _read_json(path, "grants")
    if payload is None:
        return []
    if not isinstance(payload, list):
        raise MigrationInputError("grants must be a JSON array")
    grants: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise MigrationInputError(f"grants[{index}] must be an object")
        grant_id = item.get("grant_id")
        if not isinstance(grant_id, str) or not grant_id.strip():
            raise MigrationInputError(f"grants[{index}].grant_id is required")
        if grant_id in seen:
            raise MigrationInputError(f"duplicate legacy grant id: {grant_id}")
        validate_metadata(item, path=f"grants[{index}]")
        seen.add(grant_id)
        grants.append(item)
    return grants


def _binding_id(key_id: str, profile: str, env_var: str) -> str:
    digest = hashlib.sha256(
        f"{key_id}\0{profile}\0{env_var}".encode("utf-8")
    ).hexdigest()
    return f"binding-{digest[:24]}"


def _scope_value(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", value.strip().lower()).strip("-")


def _insert_registry(
    connection: sqlite3.Connection,
    keys: list[dict[str, Any]],
    extras: list[dict[str, Any]],
) -> dict[str, int]:
    counts = {
        "keys": 0,
        "extra_keys": 0,
        "key_bindings": 0,
        "key_scope_memberships": 0,
    }
    for origin, records, default_enabled in (
        ("keys", keys, True),
        ("extra_keys", extras, False),
    ):
        for item in records:
            key_id = str(item["id"])
            enabled = bool(item.get("enabled", default_enabled))
            lifecycle = str(
                item.get(
                    "lifecycle",
                    "active" if enabled else "disabled",
                )
            )
            automation = str(item.get("automation", "manual"))
            rotation_capability = (
                "automatic"
                if automation and automation != "manual"
                else "manual"
            )
            created_at = (
                _timestamp(item["created_at"], field=f"{origin}.created_at")
                if item.get("created_at")
                else utc_now()
            )
            rotated_at = _timestamp(
                item.get("last_rotated"),
                field=f"{origin}.last_rotated",
            )
            next_due = _timestamp(
                item.get("next_due"),
                field=f"{origin}.next_due",
            )
            metadata = {
                **item,
                "aliases": [key_id],
                "migration_source": origin,
                "label": str(item.get("label", key_id)),
            }
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key_id,
                    key_id,
                    str(item["provider"]),
                    1 if enabled else 0,
                    lifecycle,
                    item.get("storage_service"),
                    created_at,
                    rotated_at,
                    next_due,
                    rotation_capability,
                    metadata_json(metadata),
                ),
            )
            counts["keys" if origin == "keys" else "extra_keys"] += (
                cursor.rowcount
            )

            env_var = str(item.get("env_var", ""))
            profiles = _validate_string_list(
                item.get("profiles", []),
                field=f"registry.{origin}.profiles",
            )
            if env_var and profiles:
                for profile in profiles:
                    cursor = connection.execute(
                        """
                        INSERT OR IGNORE INTO key_bindings (
                            binding_id, key_id, binding_type, target_name,
                            env_var, enabled
                        )
                        VALUES (?, ?, 'legacy-env-profile', ?, ?, ?)
                        """,
                        (
                            _binding_id(key_id, profile, env_var),
                            key_id,
                            profile,
                            env_var,
                            1 if enabled else 0,
                        ),
                    )
                    counts["key_bindings"] += cursor.rowcount

            provider_scope = _scope_value(str(item["provider"]))
            if provider_scope:
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO key_scope_memberships (
                        key_id, scope_type, scope_value
                    )
                    VALUES (?, 'provider', ?)
                    """,
                    (key_id, provider_scope),
                )
                counts["key_scope_memberships"] += cursor.rowcount
            if lifecycle == "personal":
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO key_scope_memberships (
                        key_id, scope_type, scope_value
                    )
                    VALUES (?, 'personal', ?)
                    """,
                    (key_id, key_id),
                )
                counts["key_scope_memberships"] += cursor.rowcount
    return counts


def _insert_legacy_grants(
    connection: sqlite3.Connection,
    grants: list[dict[str, Any]],
) -> int:
    inserted = 0
    for grant in grants:
        providers = _validate_string_list(
            grant.get("providers", []),
            field=f"grants.{grant['grant_id']}.providers",
        )
        commands = _validate_string_list(
            grant.get("allowed_commands", []),
            field=f"grants.{grant['grant_id']}.allowed_commands",
        )
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO legacy_grants (
                grant_id, agent_name, profile, providers_json,
                allowed_commands_json, created_at, expires_at, revoked_at,
                metadata_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(grant["grant_id"]),
                str(grant.get("agent") or "") or None,
                str(grant.get("profile") or "") or None,
                json.dumps(providers, ensure_ascii=True),
                json.dumps(commands, ensure_ascii=True),
                _timestamp(
                    grant.get("created_at"),
                    field=f"grants.{grant['grant_id']}.created_at",
                ),
                _timestamp(
                    grant.get("expires_at"),
                    field=f"grants.{grant['grant_id']}.expires_at",
                ),
                _timestamp(
                    grant.get("revoked_at"),
                    field=f"grants.{grant['grant_id']}.revoked_at",
                ),
                metadata_json(grant),
            ),
        )
        inserted += cursor.rowcount
    return inserted


def _insert_operations_as_audit(
    connection: sqlite3.Connection,
) -> int:
    columns = {
        str(row["name"])
        for row in connection.execute("PRAGMA table_info(operations)")
    }
    required = {
        "id",
        "action",
        "status",
        "started_at",
        "finished_at",
        "metadata_json",
    }
    if not required.issubset(columns):
        missing = ", ".join(sorted(required - columns))
        raise MigrationInputError(
            f"legacy operations table is missing columns: {missing}"
        )
    inserted = 0
    rows = connection.execute(
        """
        SELECT id, action, status, started_at, finished_at, metadata_json
        FROM operations
        ORDER BY id
        """
    ).fetchall()
    for row in rows:
        event_id = f"legacy-operation-{int(row['id'])}"
        exists = connection.execute(
            """
            SELECT 1
            FROM audit_events
            WHERE event_id IN (?, ?)
            """,
            (
                event_id,
                f"operation-{int(row['id'])}-{row['action']}",
            ),
        ).fetchone()
        if exists:
            continue
        try:
            operation_metadata = json.loads(row["metadata_json"])
        except json.JSONDecodeError as error:
            raise MigrationInputError(
                f"invalid JSON metadata in legacy operation {row['id']}"
            ) from error
        if not isinstance(operation_metadata, dict):
            raise MigrationInputError(
                f"legacy operation {row['id']} metadata must be an object"
            )
        metadata = {
            **operation_metadata,
            "migration_source": "operations",
            "operation_id": int(row["id"]),
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
        }
        append_event(
            connection,
            event_id=event_id,
            occurred_at=_timestamp(
                row["started_at"],
                field=f"operations.{row['id']}.started_at",
            ) or utc_now(),
            actor_type=MIGRATION_ACTOR_TYPE,
            actor_id=MIGRATION_ACTOR_ID,
            action=str(row["action"]),
            result=str(row["status"]),
            metadata=metadata,
        )
        inserted += 1
    return inserted


def _apply_schema_and_data(
    connection: sqlite3.Connection,
    keys: list[dict[str, Any]],
    extras: list[dict[str, Any]],
    grants: list[dict[str, Any]],
) -> tuple[tuple[int, ...], dict[str, int]]:
    for migration in MIGRATIONS:
        _execute_sql_script(connection, migration.forward_sql)

    existing_rows = {
        int(row["version"]): str(row["checksum"])
        for row in connection.execute(
            "SELECT version, checksum FROM schema_migrations"
        )
    }
    applied_now: list[int] = []
    applied_at = utc_now()
    for migration in MIGRATIONS:
        stored_checksum = existing_rows.get(migration.version)
        if stored_checksum is not None:
            if stored_checksum != migration.checksum:
                raise MigrationChecksumError(
                    f"checksum mismatch for migration {migration.version}"
                )
            continue
        connection.execute(
            """
            INSERT INTO schema_migrations (version, applied_at, checksum)
            VALUES (?, ?, ?)
            """,
            (migration.version, applied_at, migration.checksum),
        )
        applied_now.append(migration.version)
    connection.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION}")

    imported = _insert_registry(connection, keys, extras)
    imported["legacy_grants"] = _insert_legacy_grants(connection, grants)
    imported["audit_events"] = _insert_operations_as_audit(connection)
    return tuple(applied_now), imported


def initialize_database(path: Path) -> None:
    inspection = _inspect_database(path)
    if inspection.user_version > CURRENT_SCHEMA_VERSION:
        raise UnsupportedSchemaError(
            f"database schema version {inspection.user_version} is unsupported"
        )
    needs_migration = bool(
        inspection.pending_versions
        or set(REQUIRED_TABLES) - set(inspection.tables)
        or inspection.user_version != CURRENT_SCHEMA_VERSION
    )
    if path.is_file() and needs_migration:
        create_database_backup(path, path.parent / "backups")
    with database_connection(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            for migration in MIGRATIONS:
                _execute_sql_script(connection, migration.forward_sql)
            stored = {
                int(row["version"]): str(row["checksum"])
                for row in connection.execute(
                    "SELECT version, checksum FROM schema_migrations"
                )
            }
            for migration in MIGRATIONS:
                checksum = stored.get(migration.version)
                if checksum is None:
                    connection.execute(
                        """
                        INSERT INTO schema_migrations
                            (version, applied_at, checksum)
                        VALUES (?, ?, ?)
                        """,
                        (migration.version, utc_now(), migration.checksum),
                    )
                elif checksum != migration.checksum:
                    raise MigrationChecksumError(
                        f"checksum mismatch for migration {migration.version}"
                    )
            connection.execute(
                f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION}"
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise


class MigrationService:
    def __init__(
        self,
        *,
        database_path: Path | None = None,
        backup_dir: Path | None = None,
        registry_path_value: Path | None = None,
        grants_path_value: Path | None = None,
        legacy_state_dir: Path | None = None,
    ) -> None:
        self.database_path = database_path or default_database_path()
        self.backup_dir = backup_dir or default_backup_dir(self.database_path)
        self.registry_path = registry_path_value or registry_path()
        legacy_state = legacy_state_dir or default_legacy_state_dir()
        self.grants_path = grants_path_value or default_grants_path(legacy_state)

    def inspect(self) -> MigrationInspection:
        registry_payload, keys, extras = _load_registry(self.registry_path)
        grants = _load_grants(self.grants_path)
        database = _inspect_database(self.database_path)
        return MigrationInspection(
            database=database,
            database_path=self.database_path,
            backup_dir=self.backup_dir,
            registry_path=self.registry_path,
            registry_exists=registry_payload is not None,
            registry_keys=len(keys),
            registry_extra_keys=len(extras),
            grants_path=self.grants_path,
            grants_exists=grants is not None and self.grants_path.is_file(),
            legacy_grants=len(grants),
        )

    def apply(self, *, dry_run: bool = False) -> MigrationResult:
        _, keys, extras = _load_registry(self.registry_path)
        grants = _load_grants(self.grants_path)
        before = _inspect_database(self.database_path)
        missing_tables = bool(set(REQUIRED_TABLES) - set(before.tables))
        if dry_run:
            return MigrationResult(
                changed=False,
                dry_run=True,
                database_path=self.database_path,
                applied_versions=before.pending_versions,
                imported={
                    "keys": len(keys),
                    "extra_keys": len(extras),
                    "legacy_grants": len(grants),
                    "audit_events": before.operation_count,
                },
            )

        backup_path: Path | None = None
        if not self.database_path.is_file():
            ensure_private_directory(self.database_path.parent)
            ensure_private_directory(self.backup_dir)
            with database_connection(self.database_path):
                pass
        backup_path = create_database_backup(
            self.database_path,
            self.backup_dir,
        )

        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                applied_versions, imported = _apply_schema_and_data(
                    connection,
                    keys,
                    extras,
                    grants,
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

        after = _inspect_database(self.database_path)
        changed = bool(
            applied_versions
            or missing_tables
            or sum(imported.values())
            or before.user_version != after.user_version
        )
        if not changed and backup_path is not None:
            backup_path.unlink(missing_ok=True)
            backup_path = None
        return MigrationResult(
            changed=changed,
            dry_run=False,
            database_path=self.database_path,
            backup_path=backup_path,
            applied_versions=applied_versions,
            imported=imported,
        )

    def rollback(self, backup_path: Path) -> Path:
        if not backup_path.is_file():
            raise MigrationInputError(f"backup not found: {backup_path}")
        if self.database_path.is_file():
            inspection = _inspect_database(self.database_path)
            if "audit_events" in inspection.tables:
                with database_connection(
                    self.database_path,
                    read_only=True,
                ) as connection:
                    if has_business_events(connection):
                        raise RollbackBlockedError(
                            "rollback is blocked after new business events"
                        )
        return restore_database_backup(
            backup_path,
            self.database_path,
        )
