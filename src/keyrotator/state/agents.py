from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from keyrotator.errors import KeyrotatorError
from keyrotator.state.audit import AUTH_ACTOR_ID, AUTH_ACTOR_TYPE, append_event
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import default_database_path, initialize_database


class AgentRepositoryError(KeyrotatorError):
    code = "AGENT_REPOSITORY_ERROR"


class AgentNotFoundError(AgentRepositoryError):
    code = "AGENT_NOT_FOUND"


class AgentNameConflictError(AgentRepositoryError):
    code = "AGENT_NAME_CONFLICT"


class AgentUnavailableError(AgentRepositoryError):
    code = "AGENT_UNAVAILABLE"


@dataclass(frozen=True)
class AgentRecord:
    agent_id: str
    name: str
    status: str
    created_at: str
    rotated_at: str | None
    revoked_at: str | None
    credential_salt: str
    credential_hash: str

    def metadata(self) -> dict[str, object]:
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "status": self.status,
            "created_at": self.created_at,
            "rotated_at": self.rotated_at,
            "revoked_at": self.revoked_at,
        }


@dataclass(frozen=True)
class PolicyRule:
    scope_type: str
    scope_value: str
    allowed_actions: tuple[str, ...]
    policy_id: str | None = None
    agent_id: str | None = None
    created_at: str | None = None
    created_by: str | None = None

    def metadata(self) -> dict[str, object]:
        return {
            "policy_id": self.policy_id,
            "agent_id": self.agent_id,
            "scope_type": self.scope_type,
            "scope_value": self.scope_value,
            "allowed_actions": list(self.allowed_actions),
            "created_at": self.created_at,
            "created_by": self.created_by,
        }


@dataclass(frozen=True)
class KeyAuthorizationContext:
    key_id: str
    key_name: str
    provider_id: str
    lifecycle_state: str
    memberships: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class AuthorizationContext:
    agent_status: str | None
    rules: tuple[PolicyRule, ...]
    key: KeyAuthorizationContext | None


def _agent_from_row(row: sqlite3.Row) -> AgentRecord:
    return AgentRecord(
        agent_id=str(row["agent_id"]),
        name=str(row["name"]),
        status=str(row["status"]),
        created_at=str(row["created_at"]),
        rotated_at=(
            str(row["rotated_at"])
            if row["rotated_at"] is not None
            else None
        ),
        revoked_at=(
            str(row["revoked_at"])
            if row["revoked_at"] is not None
            else None
        ),
        credential_salt=str(row["credential_salt"]),
        credential_hash=str(row["credential_hash"]),
    )


def _rule_from_row(row: sqlite3.Row) -> PolicyRule:
    try:
        actions = json.loads(str(row["allowed_actions"]))
    except json.JSONDecodeError as error:
        raise AgentRepositoryError(
            "stored agent policy actions are invalid"
        ) from error
    if not isinstance(actions, list) or not all(
        isinstance(action, str) for action in actions
    ):
        raise AgentRepositoryError("stored agent policy actions are invalid")
    return PolicyRule(
        policy_id=str(row["policy_id"]),
        agent_id=str(row["agent_id"]),
        scope_type=str(row["scope_type"]),
        scope_value=str(row["scope_value"]),
        allowed_actions=tuple(actions),
        created_at=str(row["created_at"]),
        created_by=str(row["created_by"]),
    )


def _insert_policy_rule(
    connection: sqlite3.Connection,
    *,
    agent_id: str,
    rule: PolicyRule,
    created_at: str,
    created_by: str,
) -> PolicyRule:
    policy_id = rule.policy_id or f"policy-{uuid.uuid4().hex}"
    actions_json = json.dumps(
        list(rule.allowed_actions),
        ensure_ascii=True,
        sort_keys=True,
    )
    connection.execute(
        """
        INSERT INTO agent_policy_rules (
            policy_id, agent_id, scope_type, scope_value,
            allowed_actions, created_at, created_by
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            policy_id,
            agent_id,
            rule.scope_type,
            rule.scope_value,
            actions_json,
            created_at,
            created_by,
        ),
    )
    return PolicyRule(
        policy_id=policy_id,
        agent_id=agent_id,
        scope_type=rule.scope_type,
        scope_value=rule.scope_value,
        allowed_actions=rule.allowed_actions,
        created_at=created_at,
        created_by=created_by,
    )


def _audit(
    connection: sqlite3.Connection,
    *,
    occurred_at: str,
    actor_type: str,
    actor_id: str,
    action: str,
    result: str,
    reason_code: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    append_event(
        connection,
        occurred_at=occurred_at,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        result=result,
        reason_code=reason_code,
        metadata=metadata,
    )


class AgentRepository:
    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or default_database_path()

    def initialize(self) -> None:
        initialize_database(self.database_path)

    def get(self, identifier: str) -> AgentRecord:
        self.initialize()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT agent_id, name, status, created_at, rotated_at,
                       revoked_at, credential_salt, credential_hash
                FROM agents
                WHERE agent_id = ? OR name = ?
                """,
                (identifier, identifier),
            ).fetchone()
        if row is None:
            raise AgentNotFoundError("the agent does not exist")
        return _agent_from_row(row)

    def list(self) -> tuple[AgentRecord, ...]:
        self.initialize()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT agent_id, name, status, created_at, rotated_at,
                       revoked_at, credential_salt, credential_hash
                FROM agents
                ORDER BY name, agent_id
                """
            ).fetchall()
        return tuple(_agent_from_row(row) for row in rows)

    def create(
        self,
        *,
        agent_id: str,
        name: str,
        credential_salt: str,
        credential_hash: str,
        created_at: str,
        policy_rules: Iterable[PolicyRule] = (),
        created_by: str = AUTH_ACTOR_ID,
        before_commit: Callable[[], None] | None = None,
    ) -> tuple[AgentRecord, tuple[PolicyRule, ...]]:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO agents (
                        agent_id, name, credential_salt, credential_hash,
                        status, created_at, rotated_at, revoked_at
                    )
                    VALUES (?, ?, ?, ?, 'active', ?, NULL, NULL)
                    """,
                    (
                        agent_id,
                        name,
                        credential_salt,
                        credential_hash,
                        created_at,
                    ),
                )
                stored_rules = tuple(
                    _insert_policy_rule(
                        connection,
                        agent_id=agent_id,
                        rule=rule,
                        created_at=created_at,
                        created_by=created_by,
                    )
                    for rule in policy_rules
                )
                _audit(
                    connection,
                    occurred_at=created_at,
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=created_by,
                    action="agents.register",
                    result="success",
                    metadata={
                        "agent_id": agent_id,
                        "name": name,
                        "policy_rules": len(stored_rules),
                    },
                )
                if before_commit is not None:
                    before_commit()
                connection.commit()
            except sqlite3.IntegrityError as error:
                connection.rollback()
                if "agents.name" in str(error):
                    raise AgentNameConflictError(
                        "an agent with that name already exists"
                    ) from error
                raise
            except Exception:
                connection.rollback()
                raise
        return self.get(agent_id), stored_rules

    def replace_credential(
        self,
        *,
        agent_id: str,
        credential_salt: str,
        credential_hash: str,
        rotated_at: str,
        before_commit: Callable[[], None] | None = None,
    ) -> AgentRecord:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT name, status FROM agents WHERE agent_id = ?",
                    (agent_id,),
                ).fetchone()
                if row is None:
                    raise AgentNotFoundError("the agent does not exist")
                if row["status"] != "active":
                    raise AgentUnavailableError(
                        "the agent credential is not active"
                    )
                connection.execute(
                    """
                    UPDATE agents
                    SET credential_salt = ?, credential_hash = ?,
                        rotated_at = ?, revoked_at = NULL, status = 'active'
                    WHERE agent_id = ?
                    """,
                    (
                        credential_salt,
                        credential_hash,
                        rotated_at,
                        agent_id,
                    ),
                )
                _audit(
                    connection,
                    occurred_at=rotated_at,
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=AUTH_ACTOR_ID,
                    action="agents.rotate",
                    result="success",
                    metadata={
                        "agent_id": agent_id,
                        "name": str(row["name"]),
                    },
                )
                if before_commit is not None:
                    before_commit()
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return self.get(agent_id)

    def revoke(self, *, agent_id: str, revoked_at: str) -> AgentRecord:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT name, status FROM agents WHERE agent_id = ?",
                    (agent_id,),
                ).fetchone()
                if row is None:
                    raise AgentNotFoundError("the agent does not exist")
                if row["status"] == "revoked":
                    raise AgentUnavailableError(
                        "the agent is already revoked"
                    )
                connection.execute(
                    """
                    UPDATE agents
                    SET status = 'revoked', revoked_at = ?
                    WHERE agent_id = ?
                    """,
                    (revoked_at, agent_id),
                )
                _audit(
                    connection,
                    occurred_at=revoked_at,
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=AUTH_ACTOR_ID,
                    action="agents.revoke",
                    result="success",
                    metadata={
                        "agent_id": agent_id,
                        "name": str(row["name"]),
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return self.get(agent_id)

    def record_event(
        self,
        *,
        occurred_at: str,
        actor_type: str,
        actor_id: str,
        action: str,
        result: str,
        reason_code: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                _audit(
                    connection,
                    occurred_at=occurred_at,
                    actor_type=actor_type,
                    actor_id=actor_id,
                    action=action,
                    result=result,
                    reason_code=reason_code,
                    metadata=metadata,
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise


class PolicyRepository:
    def __init__(self, database_path: Path | None = None) -> None:
        self.database_path = database_path or default_database_path()

    def initialize(self) -> None:
        initialize_database(self.database_path)

    def rules(self, agent_id: str) -> tuple[PolicyRule, ...]:
        self.initialize()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT policy_id, agent_id, scope_type, scope_value,
                       allowed_actions, created_at, created_by
                FROM agent_policy_rules
                WHERE agent_id = ?
                ORDER BY created_at, policy_id
                """,
                (agent_id,),
            ).fetchall()
        return tuple(_rule_from_row(row) for row in rows)

    def replace(
        self,
        *,
        agent_id: str,
        rules: Iterable[PolicyRule],
        created_at: str,
        created_by: str = AUTH_ACTOR_ID,
    ) -> tuple[PolicyRule, ...]:
        self.initialize()
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                agent = connection.execute(
                    "SELECT name, status FROM agents WHERE agent_id = ?",
                    (agent_id,),
                ).fetchone()
                if agent is None:
                    raise AgentNotFoundError("the agent does not exist")
                if agent["status"] != "active":
                    raise AgentUnavailableError(
                        "the agent credential is not active"
                    )
                connection.execute(
                    "DELETE FROM agent_policy_rules WHERE agent_id = ?",
                    (agent_id,),
                )
                stored = tuple(
                    _insert_policy_rule(
                        connection,
                        agent_id=agent_id,
                        rule=rule,
                        created_at=created_at,
                        created_by=created_by,
                    )
                    for rule in rules
                )
                _audit(
                    connection,
                    occurred_at=created_at,
                    actor_type=AUTH_ACTOR_TYPE,
                    actor_id=created_by,
                    action="agents.policy.set",
                    result="success",
                    metadata={
                        "agent_id": agent_id,
                        "name": str(agent["name"]),
                        "policy_rules": len(stored),
                        "rules": [
                            {
                                "scope_type": rule.scope_type,
                                "scope_value": rule.scope_value,
                                "allowed_actions": list(
                                    rule.allowed_actions
                                ),
                            }
                            for rule in stored
                        ],
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return stored

    def authorization_context(
        self,
        *,
        agent_id: str,
        key_id: str,
    ) -> AuthorizationContext:
        self.initialize()
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            agent = connection.execute(
                "SELECT status FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            rows = connection.execute(
                """
                SELECT policy_id, agent_id, scope_type, scope_value,
                       allowed_actions, created_at, created_by
                FROM agent_policy_rules
                WHERE agent_id = ?
                ORDER BY created_at, policy_id
                """,
                (agent_id,),
            ).fetchall()
            key = connection.execute(
                """
                SELECT key_id, key_name, provider_id, lifecycle_state
                FROM keys
                WHERE key_id = ?
                """,
                (key_id,),
            ).fetchone()
            memberships = (
                connection.execute(
                    """
                    SELECT scope_type, scope_value
                    FROM key_scope_memberships
                    WHERE key_id = ?
                    ORDER BY scope_type, scope_value
                    """,
                    (key_id,),
                ).fetchall()
                if key is not None
                else ()
            )
        key_context = (
            KeyAuthorizationContext(
                key_id=str(key["key_id"]),
                key_name=str(key["key_name"]),
                provider_id=str(key["provider_id"]),
                lifecycle_state=str(key["lifecycle_state"]),
                memberships=tuple(
                    (
                        str(membership["scope_type"]),
                        str(membership["scope_value"]),
                    )
                    for membership in memberships
                ),
            )
            if key is not None
            else None
        )
        return AuthorizationContext(
            agent_status=(
                str(agent["status"]) if agent is not None else None
            ),
            rules=tuple(_rule_from_row(row) for row in rows),
            key=key_context,
        )
