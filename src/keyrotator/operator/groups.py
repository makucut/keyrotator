from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Iterable

from keyrotator.access.resolver import KeyResolver
from keyrotator.auth.agents import AgentService
from keyrotator.errors import KeyrotatorError
from keyrotator.state.agents import (
    AgentNameConflictError,
    AgentNotFoundError,
    AgentRepository,
    PolicyRepository,
    PolicyRule,
)
from keyrotator.state.audit import append_event
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import default_database_path, initialize_database


GROUP_SCOPE_TYPE = "project"
GROUP_SCOPE_PREFIX = "operator-group:"
GROUP_ACTIONS = (
    "inventory",
    "get",
    "exec",
    "handoff_issue",
    "rotation_plan",
    "rotation_apply",
)


class KeyGroupInvalidError(KeyrotatorError):
    code = "KEY_GROUP_INVALID"


class KeyGroupNotFoundError(KeyrotatorError):
    code = "KEY_GROUP_NOT_FOUND"


def _timestamp(value: datetime) -> str:
    current = value
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    else:
        current = current.astimezone(UTC)
    return current.isoformat().replace("+00:00", "Z")


def _group_name(value: str) -> str:
    name = value.strip()
    if (
        not name
        or len(name) > 64
        or any(ord(character) < 32 for character in name)
    ):
        raise KeyGroupInvalidError("group name is invalid")
    return name


def _scope_value(name: str) -> str:
    return f"{GROUP_SCOPE_PREFIX}{name}"


def _public_group_name(scope_value: str) -> str | None:
    if not scope_value.startswith(GROUP_SCOPE_PREFIX):
        return None
    name = scope_value[len(GROUP_SCOPE_PREFIX) :]
    return name or None


def _public_rule_metadata(rule: PolicyRule) -> dict[str, object]:
    scope_type = rule.scope_type
    scope_value = rule.scope_value
    if scope_type == GROUP_SCOPE_TYPE:
        public_name = _public_group_name(scope_value)
        if public_name is not None:
            scope_type = "group"
            scope_value = public_name
    return {
        "scope_type": scope_type,
        "scope_value": scope_value,
        "allowed_actions": list(rule.allowed_actions),
    }


class KeyGroupService:
    """Named, cross-Provider key groups backed by existing scope metadata."""

    def __init__(
        self,
        database_path: Path | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
        agent_service: AgentService | None = None,
    ) -> None:
        self.database_path = database_path or default_database_path()
        self._clock = clock or (lambda: datetime.now(UTC))
        self.agent_service = agent_service or AgentService(
            self.database_path,
            clock=clock,
        )

    def now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def _group_rows(self) -> list[sqlite3.Row]:
        initialize_database(self.database_path)
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            return connection.execute(
                """
                SELECT scope_value, key_id
                FROM key_scope_memberships
                WHERE scope_type = ? AND scope_value LIKE ?
                ORDER BY scope_value, key_id
                """,
                (GROUP_SCOPE_TYPE, f"{GROUP_SCOPE_PREFIX}%"),
            ).fetchall()

    def list_groups(self) -> list[dict[str, object]]:
        rows = self._group_rows()
        keys = {
            key.key_id: key
            for key in KeyResolver(self.database_path).list_keys()
        }
        grouped: dict[str, list[dict[str, object]]] = {}
        for row in rows:
            name = _public_group_name(str(row["scope_value"]))
            if name is None:
                continue
            key = keys.get(str(row["key_id"]))
            if key is None:
                continue
            grouped.setdefault(name, []).append(
                {
                    "key_id": key.key_id,
                    "key_name": key.key_name,
                    "provider": key.provider_id,
                    "available": key.available,
                    "env_vars": [
                        binding.env_var for binding in key.bindings
                    ],
                }
            )
        return [
            {
                "name": name,
                "key_count": len(members),
                "keys": members,
            }
            for name, members in sorted(grouped.items())
        ]

    def replace_group(
        self,
        *,
        name: str,
        key_ids: Iterable[object],
    ) -> dict[str, object]:
        clean_name = _group_name(name)
        candidates: list[str] = []
        for value in key_ids:
            if not isinstance(value, str) or not value.strip():
                raise KeyGroupInvalidError(
                    "group membership contains an invalid key"
                )
            candidates.append(value.strip())
        if not candidates:
            raise KeyGroupInvalidError(
                "select at least one key for the group"
            )

        resolver = KeyResolver(self.database_path)
        resolved = []
        for selector in candidates:
            try:
                key = resolver.resolve(selector)
            except KeyrotatorError:
                raise KeyGroupInvalidError(
                    "group membership contains an unavailable key"
                ) from None
            resolved.append(key)
        resolved_by_id = {key.key_id: key for key in resolved}
        if len(resolved_by_id) != len(candidates):
            raise KeyGroupInvalidError(
                "group membership contains duplicate keys"
            )

        occurred_at = _timestamp(self.now())
        scope_value = _scope_value(clean_name)
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    DELETE FROM key_scope_memberships
                    WHERE scope_type = ? AND scope_value = ?
                    """,
                    (GROUP_SCOPE_TYPE, scope_value),
                )
                for key_id in sorted(resolved_by_id):
                    connection.execute(
                        """
                        INSERT INTO key_scope_memberships (
                            key_id, scope_type, scope_value
                        )
                        VALUES (?, ?, ?)
                        """,
                        (key_id, GROUP_SCOPE_TYPE, scope_value),
                    )
                append_event(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="key-group.set",
                    result="success",
                    metadata={
                        "group_name": clean_name,
                        "key_count": len(resolved_by_id),
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return next(
            group
            for group in self.list_groups()
            if group["name"] == clean_name
        )

    def delete_group(self, *, name: str) -> dict[str, object]:
        clean_name = _group_name(name)
        scope_value = _scope_value(clean_name)
        occurred_at = _timestamp(self.now())
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                key_count = connection.execute(
                    """
                    DELETE FROM key_scope_memberships
                    WHERE scope_type = ? AND scope_value = ?
                    """,
                    (GROUP_SCOPE_TYPE, scope_value),
                ).rowcount
                agent_ids = [
                    str(row["agent_id"])
                    for row in connection.execute(
                        """
                        SELECT DISTINCT agent_id
                        FROM agent_policy_rules
                        WHERE scope_type = ? AND scope_value = ?
                        """,
                        (GROUP_SCOPE_TYPE, scope_value),
                    ).fetchall()
                ]
                connection.execute(
                    """
                    DELETE FROM agent_policy_rules
                    WHERE scope_type = ? AND scope_value = ?
                    """,
                    (GROUP_SCOPE_TYPE, scope_value),
                )
                append_event(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="key-group.delete",
                    result="success",
                    metadata={
                        "group_name": clean_name,
                        "key_count": key_count,
                        "agent_count_revoked": len(agent_ids),
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return {
            "name": clean_name,
            "removed": True,
            "key_count": key_count,
            "agent_count_revoked": len(agent_ids),
        }

    def list_agents(self) -> list[dict[str, object]]:
        initialize_database(self.database_path)
        repository = AgentRepository(self.database_path)
        policy_repository = PolicyRepository(self.database_path)
        agents = []
        for agent in repository.list():
            rules = policy_repository.rules(agent.agent_id)
            agents.append(
                {
                    "agent_id": agent.agent_id,
                    "name": agent.name,
                    "status": agent.status,
                    "created_at": agent.created_at,
                    "rotated_at": agent.rotated_at,
                    "rules": [
                        _public_rule_metadata(rule)
                        for rule in rules
                    ],
                }
            )
        return agents

    def register_agent(self, *, name: str) -> dict[str, object]:
        captured: list[str] = []
        try:
            issued = self.agent_service.register(
                name,
                credential_sink=captured.append,
            )
        except AgentNameConflictError:
            raise
        if not captured:
            raise KeyGroupInvalidError(
                "the agent credential could not be created"
            )
        credential = captured[0]
        captured.clear()
        return {
            "agent": issued.agent.metadata(),
            "credential": credential,
            "credential_delivery": {
                "state": "shown-once",
                "included_in_history": False,
            },
            "credential_values": "show-once",
        }

    def set_group_authorization(
        self,
        *,
        agent_name: str,
        group_name: str,
        allowed_actions: Iterable[object],
    ) -> dict[str, object]:
        clean_group = _group_name(group_name)
        scoped_group = _scope_value(clean_group)
        if clean_group not in {
            group["name"] for group in self.list_groups()
        }:
            raise KeyGroupNotFoundError(
                "the selected key group does not exist"
            )
        actions = []
        for value in allowed_actions:
            if not isinstance(value, str):
                raise KeyGroupInvalidError(
                    "group authorization contains an invalid action"
                )
            actions.append(value.strip().lower())
        if not actions or any(action not in GROUP_ACTIONS for action in actions):
            raise KeyGroupInvalidError(
                "group authorization requires valid actions"
            )
        try:
            agent, rules = self.agent_service.set_policy(
                agent_name,
                (
                    PolicyRule(
                        policy_id="",
                        agent_id="",
                        scope_type=GROUP_SCOPE_TYPE,
                        scope_value=scoped_group,
                        allowed_actions=tuple(actions),
                        created_at=None,
                        created_by=None,
                    ),
                ),
            )
        except AgentNotFoundError:
            raise
        return {
            "agent": agent.metadata(),
            "group_name": clean_group,
            "rules": [_public_rule_metadata(rule) for rule in rules],
        }

    def clear_agent_policy(self, *, agent_name: str) -> dict[str, object]:
        agent, rules = self.agent_service.set_policy(agent_name, ())
        return {
            "agent": agent.metadata(),
            "rules": [rule.metadata() for rule in rules],
        }
