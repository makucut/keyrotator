from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from keyrotator.access.authorizer import Authorizer
from keyrotator.access.handoff import HandoffService
from keyrotator.auth.agents import AgentService
from keyrotator.auth.session import SessionManager
from keyrotator.state.agents import PolicyRule
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database


class InMemorySecretStore:
    def __init__(
        self,
        values: dict[str, str],
        *,
        error: Exception | None = None,
    ) -> None:
        self.values = values
        self.error = error
        self.reads: list[tuple[str, int]] = []

    def read(
        self,
        *,
        storage_service: str,
        active_version: int,
    ) -> str:
        self.reads.append((storage_service, active_version))
        if self.error is not None:
            raise self.error
        return self.values[storage_service]


class AccessTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.agent_service = AgentService(
            self.database,
            agent_id_factory=lambda: "agent-access000000000000001",
        )
        self.issued = self.agent_service.register("access-agent")
        self.authorizer = Authorizer(
            self.database,
            session_database_path=self.database,
        )
        self.agent_identity = self.authorizer.authenticate_agent(
            self.issued.credential
        )
        self.human_token = "access-human-" + ("h" * 40)
        self.human_session = SessionManager(
            self.database,
            token_factory=lambda: self.human_token,
        ).create()
        self.human_identity = self.authorizer.authenticate_human(
            self.human_token
        )
        self.set_policy(("get", "exec"))

    def set_policy(self, actions: tuple[str, ...]) -> None:
        self.agent_service.set_policy(
            self.issued.agent.agent_id,
            (
                PolicyRule(
                    scope_type="all",
                    scope_value="*",
                    allowed_actions=actions,
                ),
            ),
        )

    def insert_key(
        self,
        *,
        key_id: str,
        key_name: str,
        env_var: str,
        storage_service: str,
        active_version: int = 1,
    ) -> None:
        timestamp = "2026-12-08T00:00:00+00:00"
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, 'Example', 1, 'active', ?, ?, ?, NULL, NULL,
                        'manual', ?)
                """,
                (
                    key_id,
                    key_name,
                    active_version,
                    storage_service,
                    timestamp,
                    json.dumps({"label": key_name, "aliases": []}),
                ),
            )
            connection.execute(
                """
                INSERT INTO key_bindings (
                    binding_id, key_id, binding_type, target_name,
                    env_var, enabled
                )
                VALUES (?, ?, 'environment', 'default', ?, 1)
                """,
                (f"binding-{key_id}", key_id, env_var),
            )
            connection.execute(
                """
                INSERT INTO rotation_versions (
                    key_id, version, provider_resource_id, state,
                    created_at, verified_at, activated_at, retired_at,
                    rollback_until
                )
                VALUES (?, ?, NULL, 'active', ?, ?, ?, NULL, NULL)
                """,
                (key_id, active_version, timestamp, timestamp, timestamp),
            )
            connection.execute(
                """
                INSERT INTO key_scope_memberships (
                    key_id, scope_type, scope_value
                )
                VALUES (?, 'provider', 'example')
                """,
                (key_id,),
            )
            connection.commit()

    def set_active_version(self, key_id: str, version: int) -> None:
        timestamp = "2026-12-08T00:10:00+00:00"
        with database_connection(self.database) as connection:
            connection.execute(
                """
                UPDATE rotation_versions
                SET state = 'retired', retired_at = ?
                WHERE key_id = ? AND state = 'active'
                """,
                (timestamp, key_id),
            )
            connection.execute(
                """
                INSERT INTO rotation_versions (
                    key_id, version, provider_resource_id, state,
                    created_at, verified_at, activated_at, retired_at,
                    rollback_until
                )
                VALUES (?, ?, NULL, 'active', ?, ?, ?, NULL, NULL)
                """,
                (key_id, version, timestamp, timestamp, timestamp),
            )
            connection.execute(
                "UPDATE keys SET active_version = ? WHERE key_id = ?",
                (version, key_id),
            )
            connection.commit()

    def issue_code(
        self,
        *,
        selector: str,
        identity: Any | None = None,
    ) -> tuple[str, str, HandoffService]:
        service = HandoffService(
            self.database,
            authorizer=self.authorizer,
        )
        delivered: list[str] = []
        record = service.issue(
            identity or self.human_identity,
            selector=selector,
            code_sink=delivered.append,
        )
        return record.code_id, delivered[0], service

    def audit_rows(self) -> list[dict[str, Any]]:
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT actor_type, actor_id, action, key_id, code_id, result,
                       reason_code, metadata_json
                FROM audit_events
                ORDER BY occurred_at, rowid
                """
            ).fetchall()
        return [
            {
                **dict(row),
                "metadata": json.loads(str(row["metadata_json"])),
            }
            for row in rows
        ]

    def audit_text(self) -> str:
        return json.dumps(self.audit_rows(), sort_keys=True)
