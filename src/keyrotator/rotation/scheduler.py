from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Callable

from keyrotator.access.authorizer import AuthorizationIdentity
from keyrotator.errors import KeyrotatorError
from keyrotator.rotation.adapters import (
    AdapterCredentialStore,
    AdapterStoreFactory,
    provider_preset,
)
from keyrotator.rotation.service import RotationService
from keyrotator.state.audit import append_event
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database
from keyrotator.state.rotation_adapters import RotationAdapterRepository


SCHEDULER_SCHEMA_VERSION = "keyrotator.rotation-scheduler.v1"
DEFAULT_INTERVAL_DAYS = 30


@dataclass(frozen=True)
class DueRotationCandidate:
    key_id: str
    key_name: str
    provider_id: str
    active_version: int
    next_due: str
    adapter_id: str | None
    adapter_name: str | None
    provider_preset: str | None
    binding_mode: str | None
    binding_enabled: bool
    adapter_status: str | None
    credential_service: str | None
    metadata: dict[str, object]

    def public_metadata(self) -> dict[str, object]:
        return {
            "key_id": self.key_id,
            "key_name": self.key_name,
            "provider": self.provider_id,
            "active_version": self.active_version,
            "next_due": self.next_due,
            "adapter_id": self.adapter_id,
            "adapter_name": self.adapter_name,
            "provider_preset": self.provider_preset,
            "binding_mode": self.binding_mode,
        }


def _utc(value: datetime) -> datetime:
    return (
        value.replace(tzinfo=UTC)
        if value.tzinfo is None
        else value.astimezone(UTC)
    )


def _timestamp(value: datetime) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


def _metadata(value: str) -> dict[str, object]:
    try:
        decoded = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return {}
    return decoded if isinstance(decoded, dict) else {}


class RotationScheduler:
    """Scan due Keys and rotate only explicit automatic bindings."""

    def __init__(
        self,
        database_path: Path,
        *,
        rotation_service: RotationService,
        store_factory: AdapterStoreFactory,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.database_path = database_path
        self.rotation_service = rotation_service
        self.store_factory = store_factory
        self.adapters = RotationAdapterRepository(database_path)
        self._clock = clock or (lambda: datetime.now(UTC))

    def now(self) -> datetime:
        return _utc(self._clock())

    def _due_candidates(self) -> tuple[DueRotationCandidate, ...]:
        now = _timestamp(self.now())
        initialize_database(self.database_path)
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT k.key_id, k.key_name, k.provider_id,
                       k.active_version, k.next_due, k.metadata_json,
                       b.adapter_id, b.mode AS binding_mode,
                       b.enabled AS binding_enabled,
                       a.adapter_name, a.provider_preset,
                       a.status AS adapter_status,
                       a.credential_service
                FROM keys AS k
                LEFT JOIN key_rotation_bindings AS b
                    ON b.key_id = k.key_id
                LEFT JOIN rotation_adapters AS a
                    ON a.adapter_id = b.adapter_id
                WHERE k.enabled = 1
                  AND k.next_due IS NOT NULL
                  AND k.next_due <= ?
                ORDER BY k.next_due, k.key_name, k.key_id
                """,
                (now,),
            ).fetchall()
        return tuple(
            DueRotationCandidate(
                key_id=str(row["key_id"]),
                key_name=str(row["key_name"]),
                provider_id=str(row["provider_id"]),
                active_version=int(row["active_version"] or 0),
                next_due=str(row["next_due"]),
                adapter_id=(
                    str(row["adapter_id"])
                    if row["adapter_id"] is not None
                    else None
                ),
                adapter_name=(
                    str(row["adapter_name"])
                    if row["adapter_name"] is not None
                    else None
                ),
                provider_preset=(
                    str(row["provider_preset"])
                    if row["provider_preset"] is not None
                    else None
                ),
                binding_mode=(
                    str(row["binding_mode"])
                    if row["binding_mode"] is not None
                    else None
                ),
                binding_enabled=bool(row["binding_enabled"]),
                adapter_status=(
                    str(row["adapter_status"])
                    if row["adapter_status"] is not None
                    else None
                ),
                credential_service=(
                    str(row["credential_service"])
                    if row["credential_service"] is not None
                    else None
                ),
                metadata=_metadata(str(row["metadata_json"])),
            )
            for row in rows
        )

    @staticmethod
    def _interval_days(metadata: dict[str, object]) -> int:
        operator = metadata.get("operator")
        if not isinstance(operator, dict):
            return DEFAULT_INTERVAL_DAYS
        value = operator.get("rotation_interval_days")
        if not isinstance(value, int) or not 1 <= value <= 3650:
            return DEFAULT_INTERVAL_DAYS
        return value

    def _automatic_backend(
        self,
        candidate: DueRotationCandidate,
    ) -> tuple[str, str | None]:
        if candidate.binding_mode != "automatic":
            return "manual-mode", None
        if not candidate.binding_enabled:
            return "binding-disabled", None
        if candidate.adapter_id is None or candidate.credential_service is None:
            return "adapter-unavailable", None
        if candidate.adapter_status != "ready":
            return "adapter-unavailable", None
        preset = (
            provider_preset(candidate.provider_preset)
            if candidate.provider_preset is not None
            else None
        )
        if preset is None or preset.provider_id != candidate.provider_id.casefold():
            return "adapter-provider-mismatch", None
        store = self.store_factory(candidate.credential_service)
        if store.source() is None:
            return "adapter-credential-missing", None
        return "ready", preset.backend_name

    def _audit(
        self,
        *,
        action: str,
        result: str,
        key_id: str,
        occurred_at: str,
        metadata: dict[str, object],
        reason_code: str | None = None,
    ) -> None:
        try:
            with database_connection(self.database_path) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    append_event(
                        connection,
                        occurred_at=occurred_at,
                        actor_type="human",
                        actor_id="local-scheduler",
                        action=action,
                        result=result,
                        reason_code=reason_code,
                        key_id=key_id,
                        metadata=metadata,
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        except (KeyrotatorError, OSError, sqlite3.Error, ValueError):
            return

    def _fallback_reason(self, error: Exception) -> str:
        if isinstance(error, KeyrotatorError):
            return error.code
        return "ROTATION_FAILED"

    def _fallback_to_manual(
        self,
        candidate: DueRotationCandidate,
        *,
        reason_code: str,
        occurred_at: str,
    ) -> dict[str, object]:
        self.adapters.mark_manual(
            key_id=candidate.key_id,
            reason_code=reason_code,
            updated_at=occurred_at,
        )
        item = {
            **candidate.public_metadata(),
            "reason_code": reason_code,
            "mode": "manual",
        }
        self._audit(
            action="rotation.schedule.fallback",
            result="failure",
            key_id=candidate.key_id,
            occurred_at=occurred_at,
            reason_code=reason_code,
            metadata={
                "adapter_id": candidate.adapter_id,
                "mode": "manual",
            },
        )
        return item

    def run_due(
        self,
        identity: AuthorizationIdentity,
        *,
        limit: int = 10,
        dry_run: bool = False,
    ) -> dict[str, object]:
        if not 1 <= limit <= 100:
            raise ValueError("rotation scheduler limit is invalid")
        candidates = self._due_candidates()
        attempted = 0
        rotated: list[dict[str, object]] = []
        manual_reminders: list[dict[str, object]] = []
        fallbacks: list[dict[str, object]] = []
        would_rotate: list[dict[str, object]] = []
        skipped: list[dict[str, object]] = []
        for candidate in candidates:
            status, backend_name = self._automatic_backend(candidate)
            if status != "ready":
                if status == "manual-mode":
                    manual_reminders.append(
                        {
                            **candidate.public_metadata(),
                            "reason_code": "manual-due",
                        }
                    )
                elif status == "binding-disabled":
                    manual_reminders.append(
                        {
                            **candidate.public_metadata(),
                            "reason_code": "binding-disabled",
                        }
                    )
                elif dry_run:
                    would_rotate.append(
                        {
                            **candidate.public_metadata(),
                            "action": "fallback-to-manual",
                            "reason_code": status,
                        }
                    )
                else:
                    fallbacks.append(
                        self._fallback_to_manual(
                            candidate,
                            reason_code=status,
                            occurred_at=_timestamp(self.now()),
                        )
                    )
                continue
            if attempted >= limit:
                skipped.append(candidate.public_metadata())
                continue
            if dry_run:
                would_rotate.append(
                    {
                        **candidate.public_metadata(),
                        "action": "rotate",
                        "backend": backend_name,
                    }
                )
                attempted += 1
                continue
            assert backend_name is not None
            attempted += 1
            occurred_at = _timestamp(self.now())
            idempotency_seed = (
                f"{candidate.key_id}\0{candidate.active_version}\0"
                f"{candidate.next_due}"
            ).encode("utf-8")
            idempotency_id = (
                "due-"
                + hashlib.sha256(idempotency_seed).hexdigest()[:40]
            )
            try:
                plan = self.rotation_service.plan(
                    identity,
                    selector=candidate.key_id,
                    backend_name=backend_name,
                )
                digest = str(plan["plan_digest"])
                result = self.rotation_service.apply(
                    identity,
                    selector=candidate.key_id,
                    backend_name=backend_name,
                    plan_digest=digest,
                    idempotency_id=idempotency_id,
                )
                interval_days = self._interval_days(candidate.metadata)
                next_due = _timestamp(
                    self.now() + timedelta(days=interval_days)
                )
                with database_connection(self.database_path) as connection:
                    connection.execute("BEGIN IMMEDIATE")
                    try:
                        connection.execute(
                            """
                            UPDATE keys
                            SET next_due = ?
                            WHERE key_id = ?
                            """,
                            (next_due, candidate.key_id),
                        )
                        connection.commit()
                    except Exception:
                        connection.rollback()
                        raise
                self.adapters.mark_success(
                    key_id=candidate.key_id,
                    updated_at=occurred_at,
                )
                self._audit(
                    action="rotation.schedule.success",
                    result="success",
                    key_id=candidate.key_id,
                    occurred_at=occurred_at,
                    metadata={
                        "adapter_id": candidate.adapter_id,
                        "backend_name": backend_name,
                        "idempotency_id": idempotency_id,
                        "next_due": next_due,
                        "cleanup_state": str(
                            result.get("cleanup_state", "pending")
                        ),
                    },
                )
                rotated.append(
                    {
                        **candidate.public_metadata(),
                        "state": result.get("state"),
                        "cleanup_state": result.get("cleanup_state"),
                        "next_due": next_due,
                    }
                )
            except (
                KeyrotatorError,
                OSError,
                sqlite3.Error,
                RuntimeError,
                ValueError,
            ) as error:
                fallbacks.append(
                    self._fallback_to_manual(
                        candidate,
                        reason_code=self._fallback_reason(error),
                        occurred_at=occurred_at,
                    )
                )
        return {
            "schema_version": SCHEDULER_SCHEMA_VERSION,
            "checked_at": _timestamp(self.now()),
            "dry_run": dry_run,
            "due_count": len(candidates),
            "attempted": attempted,
            "rotated": rotated,
            "would_rotate": would_rotate,
            "manual_reminders": manual_reminders,
            "fallbacks": fallbacks,
            "skipped": skipped,
            "secret_values": "never_returned",
        }
