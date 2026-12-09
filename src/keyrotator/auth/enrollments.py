from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Callable, Iterable

from keyrotator.auth.agents import (
    AgentNameInvalidError,
    IssuedAgentCredential,
)
from keyrotator.auth.credentials import GeneratedAgentCredential
from keyrotator.auth.policy import normalize_policy_rules
from keyrotator.errors import KeyrotatorError
from keyrotator.state.agents import (
    AgentNameConflictError,
    AgentRecord,
    PolicyRule,
    _agent_from_row,
    _audit,
    _insert_policy_rule,
    _rule_from_row,
)
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import default_database_path, initialize_database


RECEIVE_CODE_PREFIX = "kre1."
DEFAULT_ENROLLMENT_TTL_SECONDS = 10 * 60
MIN_ENROLLMENT_TTL_SECONDS = 60
MAX_ENROLLMENT_TTL_SECONDS = 24 * 60 * 60
_AGENT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


class AgentEnrollmentInvalidError(KeyrotatorError):
    code = "AGENT_ENROLLMENT_INVALID"


class AgentEnrollmentUsedError(KeyrotatorError):
    code = "AGENT_RECEIVE_CODE_USED"


class AgentEnrollmentExpiredError(KeyrotatorError):
    code = "AGENT_RECEIVE_CODE_EXPIRED"


class AgentEnrollmentCodeInvalidError(KeyrotatorError):
    code = "AGENT_RECEIVE_CODE_INVALID"


@dataclass(frozen=True)
class AgentEnrollmentRecord:
    enrollment_id: str
    agent_name: str
    scope_type: str
    scope_value: str
    allowed_actions: tuple[str, ...]
    created_at: str
    expires_at: str
    redeemed_at: str | None
    revoked_at: str | None
    redeemed_agent_id: str | None

    def status(self, *, now: datetime) -> str:
        if self.revoked_at is not None:
            return "revoked"
        if self.redeemed_at is not None:
            return "redeemed"
        current = now if now.tzinfo is not None else now.replace(tzinfo=UTC)
        expires_at = datetime.fromisoformat(
            self.expires_at.replace("Z", "+00:00")
        )
        if current.astimezone(UTC) >= expires_at:
            return "expired"
        return "pending"

    def metadata(self, *, now: datetime) -> dict[str, object]:
        return {
            "enrollment_id": self.enrollment_id,
            "agent_name": self.agent_name,
            "scope_type": self.scope_type,
            "scope_value": self.scope_value,
            "allowed_actions": list(self.allowed_actions),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "status": self.status(now=now),
        }


@dataclass(frozen=True)
class IssuedAgentEnrollment:
    enrollment: AgentEnrollmentRecord
    receive_code: str | None = None

    def __repr__(self) -> str:
        return (
            "IssuedAgentEnrollment("
            f"enrollment_id={self.enrollment.enrollment_id!r}, "
            "receive_code=<redacted>)"
        )


def _timestamp(value: datetime) -> str:
    current = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return current.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.encode("ascii")).hexdigest()


def _record_from_row(row: sqlite3.Row) -> AgentEnrollmentRecord:
    try:
        actions = json.loads(str(row["allowed_actions_json"]))
    except (TypeError, json.JSONDecodeError) as error:
        raise AgentEnrollmentInvalidError(
            "stored agent enrollment actions are invalid"
        ) from error
    if not isinstance(actions, list) or not all(
        isinstance(action, str) and action for action in actions
    ):
        raise AgentEnrollmentInvalidError(
            "stored agent enrollment actions are invalid"
        )
    return AgentEnrollmentRecord(
        enrollment_id=str(row["enrollment_id"]),
        agent_name=str(row["agent_name"]),
        scope_type=str(row["scope_type"]),
        scope_value=str(row["scope_value"]),
        allowed_actions=tuple(actions),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        redeemed_at=(
            str(row["redeemed_at"])
            if row["redeemed_at"] is not None
            else None
        ),
        revoked_at=(
            str(row["revoked_at"]) if row["revoked_at"] is not None else None
        ),
        redeemed_agent_id=(
            str(row["redeemed_agent_id"])
            if row["redeemed_agent_id"] is not None
            else None
        ),
    )


class AgentEnrollmentService:
    """Create and redeem short-lived registrations for fixed Agents."""

    def __init__(
        self,
        database_path: Path | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
        credential_factory: Callable[
            [str], GeneratedAgentCredential
        ] | None = None,
    ) -> None:
        self.database_path = database_path or default_database_path()
        self._clock = clock or (lambda: datetime.now(UTC))
        self._credential_factory = credential_factory

    def now(self) -> datetime:
        value = self._clock()
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)

    def create(
        self,
        *,
        agent_name: str,
        scope_type: str,
        scope_value: str,
        allowed_actions: Iterable[str],
        ttl_seconds: int = DEFAULT_ENROLLMENT_TTL_SECONDS,
        issue_receive_code: bool = False,
    ) -> IssuedAgentEnrollment:
        name = agent_name.strip()
        if _AGENT_NAME_PATTERN.fullmatch(name) is None:
            raise AgentNameInvalidError(
                "agent name must be 1-100 letters, digits, '.', '_' or '-'"
            )
        if ttl_seconds < MIN_ENROLLMENT_TTL_SECONDS or ttl_seconds > MAX_ENROLLMENT_TTL_SECONDS:
            raise AgentEnrollmentInvalidError(
                "receive-code lifetime must be 1 minute to 24 hours"
            )
        rules = normalize_policy_rules(
            (
                PolicyRule(
                    scope_type=scope_type,
                    scope_value=scope_value,
                    allowed_actions=tuple(allowed_actions),
                ),
            ),
        )
        if len(rules) != 1:
            raise AgentEnrollmentInvalidError(
                "an enrollment is bound to exactly one policy rule"
            )
        rule = rules[0]
        occurred_at = self.now()
        enrollment_id = f"enroll-{secrets.token_hex(8)}"
        receive_code = (
            RECEIVE_CODE_PREFIX + secrets.token_urlsafe(32)
            if issue_receive_code
            else None
        )
        receive_code_hash = (
            _code_hash(receive_code)
            if receive_code is not None
            else _code_hash(secrets.token_urlsafe(32))
        )
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                conflict = connection.execute(
                    """
                    SELECT 1 FROM agents WHERE name = ?
                    UNION ALL
                    SELECT 1 FROM agent_enrollments
                    WHERE agent_name = ?
                      AND revoked_at IS NULL
                      AND redeemed_at IS NULL
                      AND expires_at > ?
                    """,
                    (name, name, _timestamp(occurred_at)),
                ).fetchone()
                if conflict is not None:
                    raise AgentNameConflictError(
                        "an agent with that name already exists"
                    )
                connection.execute(
                    """
                    INSERT INTO agent_enrollments (
                        enrollment_id, receive_code_hash, agent_name,
                        scope_type, scope_value, allowed_actions_json,
                        created_at, expires_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        enrollment_id,
                        receive_code_hash,
                        name,
                        rule.scope_type,
                        rule.scope_value,
                        json.dumps(list(rule.allowed_actions), sort_keys=True),
                        _timestamp(occurred_at),
                        _timestamp(
                            occurred_at + timedelta(seconds=ttl_seconds)
                        ),
                    ),
                )
                _audit(
                    connection,
                    occurred_at=_timestamp(occurred_at),
                    actor_type="human",
                    actor_id="local-user",
                    action="agents.enrollment.create",
                    result="success",
                    metadata={
                        "enrollment_id": enrollment_id,
                        "agent_name": name,
                        "policy_rule": len(rules),
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        row = self._row(enrollment_id)
        return IssuedAgentEnrollment(
            enrollment=_record_from_row(row),
            receive_code=receive_code,
        )

    def _validate_ttl(self, ttl_seconds: int) -> None:
        if ttl_seconds < MIN_ENROLLMENT_TTL_SECONDS or ttl_seconds > MAX_ENROLLMENT_TTL_SECONDS:
            raise AgentEnrollmentInvalidError(
                "authorization handoff code lifetime must be 1 minute to 24 hours"
            )

    def _material(self, agent_id: str) -> GeneratedAgentCredential:
        if self._credential_factory is not None:
            return self._credential_factory(agent_id)
        from keyrotator.auth.credentials import generate_agent_credential

        return generate_agent_credential(agent_id)

    def issue_receive_code(
        self,
        *,
        enrollment_id: str,
        ttl_seconds: int = DEFAULT_ENROLLMENT_TTL_SECONDS,
    ) -> IssuedAgentEnrollment:
        self._validate_ttl(ttl_seconds)
        current = self.now()
        occurred_at = _timestamp(current)
        expires_at = _timestamp(current + timedelta(seconds=ttl_seconds))
        receive_code = RECEIVE_CODE_PREFIX + secrets.token_urlsafe(32)
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT redeemed_at, revoked_at
                    FROM agent_enrollments
                    WHERE enrollment_id = ?
                    """,
                    (enrollment_id,),
                ).fetchone()
                if row is None:
                    raise AgentEnrollmentInvalidError(
                        "the agent enrollment does not exist"
                    )
                if row["redeemed_at"] is not None:
                    raise AgentEnrollmentUsedError(
                        "a redeemed enrollment cannot issue another code"
                    )
                if row["revoked_at"] is not None:
                    raise AgentEnrollmentInvalidError(
                        "a revoked enrollment cannot issue a code"
                    )
                connection.execute(
                    """
                    UPDATE agent_enrollments
                    SET receive_code_hash = ?, expires_at = ?
                    WHERE enrollment_id = ?
                      AND redeemed_at IS NULL
                      AND revoked_at IS NULL
                    """,
                    (_code_hash(receive_code), expires_at, enrollment_id),
                )
                _audit(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="agents.enrollment.receive_code.issue",
                    result="success",
                    metadata={"enrollment_id": enrollment_id},
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return IssuedAgentEnrollment(
            enrollment=self._row_record(enrollment_id),
            receive_code=receive_code,
        )

    def issue_agent_credential_handoff(
        self,
        *,
        agent_name: str,
        ttl_seconds: int = DEFAULT_ENROLLMENT_TTL_SECONDS,
    ) -> IssuedAgentEnrollment:
        self._validate_ttl(ttl_seconds)
        name = agent_name.strip()
        current = self.now()
        occurred_at = _timestamp(current)
        expires_at = _timestamp(current + timedelta(seconds=ttl_seconds))
        receive_code = RECEIVE_CODE_PREFIX + secrets.token_urlsafe(32)
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                agent = connection.execute(
                    """
                    SELECT agent_id, name, status
                    FROM agents
                    WHERE name = ?
                    """,
                    (name,),
                ).fetchone()
                if agent is None:
                    raise AgentEnrollmentInvalidError(
                        "the selected agent does not exist"
                    )
                if str(agent["status"]) != "active":
                    raise AgentEnrollmentInvalidError(
                        "the selected agent is not active"
                    )
                agent_id = str(agent["agent_id"])
                rule_row = connection.execute(
                    """
                    SELECT policy_id, agent_id, scope_type, scope_value,
                           allowed_actions, created_at, created_by
                    FROM agent_policy_rules
                    WHERE agent_id = ?
                    ORDER BY created_at, policy_id
                    LIMIT 1
                    """,
                    (agent_id,),
                ).fetchone()
                if rule_row is None:
                    raise AgentEnrollmentInvalidError(
                        "the selected agent has no authorization policy"
                    )
                rule = _rule_from_row(rule_row)
                connection.execute(
                    """
                    UPDATE agent_authorization_codes
                    SET revoked_at = ?
                    WHERE agent_id = ?
                      AND redeemed_at IS NULL
                      AND revoked_at IS NULL
                    """,
                    (occurred_at, agent_id),
                )
                code_id = f"authcode-{secrets.token_hex(8)}"
                connection.execute(
                    """
                    INSERT INTO agent_authorization_codes (
                        code_id, receive_code_hash, agent_id,
                        created_at, expires_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        code_id,
                        _code_hash(receive_code),
                        agent_id,
                        occurred_at,
                        expires_at,
                    ),
                )
                _audit(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="agents.authorization_handoff.issue",
                    result="success",
                    metadata={
                        "code_id": code_id,
                        "agent_id": agent_id,
                    },
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            record = AgentEnrollmentRecord(
                enrollment_id=code_id,
                agent_name=str(agent["name"]),
                scope_type=rule.scope_type,
                scope_value=rule.scope_value,
                allowed_actions=rule.allowed_actions,
                created_at=occurred_at,
                expires_at=expires_at,
                redeemed_at=None,
                revoked_at=None,
                redeemed_agent_id=None,
            )
        return IssuedAgentEnrollment(
            enrollment=record,
            receive_code=receive_code,
        )

    def list(self) -> tuple[AgentEnrollmentRecord, ...]:
        initialize_database(self.database_path)
        current = _timestamp(self.now())
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            rows = connection.execute(
                """
                SELECT enrollment_id, receive_code_hash, agent_name,
                       scope_type, scope_value, allowed_actions_json,
                       created_at, expires_at, redeemed_at, revoked_at,
                       redeemed_agent_id
                FROM agent_enrollments
                ORDER BY created_at DESC, enrollment_id
                LIMIT 50
                """
            ).fetchall()
        return tuple(_record_from_row(row) for row in rows)

    def revoke(self, *, enrollment_id: str) -> AgentEnrollmentRecord:
        occurred_at = _timestamp(self.now())
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT enrollment_id, receive_code_hash, agent_name,
                           scope_type, scope_value, allowed_actions_json,
                           created_at, expires_at, redeemed_at, revoked_at,
                           redeemed_agent_id
                    FROM agent_enrollments
                    WHERE enrollment_id = ?
                    """,
                    (enrollment_id,),
                ).fetchone()
                if row is None:
                    raise AgentEnrollmentInvalidError(
                        "the agent enrollment does not exist"
                    )
                record = _record_from_row(row)
                if record.redeemed_at is not None:
                    raise AgentEnrollmentUsedError(
                        "a redeemed receive code cannot be revoked"
                    )
                if record.revoked_at is not None:
                    connection.commit()
                    return record
                connection.execute(
                    """
                    UPDATE agent_enrollments
                    SET revoked_at = ?
                    WHERE enrollment_id = ? AND revoked_at IS NULL
                    """,
                    (occurred_at, enrollment_id),
                )
                _audit(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="human",
                    actor_id="local-user",
                    action="agents.enrollment.revoke",
                    result="success",
                    metadata={"enrollment_id": enrollment_id},
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return self._row_record(enrollment_id)

    def redeem(
        self,
        receive_code: str,
        *,
        credential_sink: Callable[[str], None] | None = None,
    ) -> IssuedAgentCredential:
        if not isinstance(receive_code, str) or not receive_code.strip():
            raise AgentEnrollmentCodeInvalidError(
                "the agent receive code is invalid"
            )
        code = receive_code.strip()
        if not code.startswith(RECEIVE_CODE_PREFIX):
            raise AgentEnrollmentCodeInvalidError(
                "the agent receive code is invalid"
            )
        current = self.now()
        occurred_at = _timestamp(current)
        initialize_database(self.database_path)
        with database_connection(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                handoff_row = connection.execute(
                    """
                    SELECT code_id, agent_id, expires_at, redeemed_at,
                           revoked_at
                    FROM agent_authorization_codes
                    WHERE receive_code_hash = ?
                    """,
                    (_code_hash(code),),
                ).fetchone()
                if handoff_row is not None:
                    if handoff_row["redeemed_at"] is not None:
                        raise AgentEnrollmentUsedError(
                            "the agent receive code has already been used"
                        )
                    if handoff_row["revoked_at"] is not None:
                        raise AgentEnrollmentUsedError(
                            "the agent receive code has been revoked"
                        )
                    if current >= _parse_timestamp(
                        str(handoff_row["expires_at"])
                    ):
                        raise AgentEnrollmentExpiredError(
                            "the agent receive code has expired"
                        )
                    agent_id = str(handoff_row["agent_id"])
                    agent_row = connection.execute(
                        """
                        SELECT status FROM agents
                        WHERE agent_id = ?
                        """,
                        (agent_id,),
                    ).fetchone()
                    if agent_row is None or str(agent_row["status"]) != "active":
                        raise AgentEnrollmentInvalidError(
                            "the target agent is not active"
                        )
                    material = self._material(agent_id)
                    policy_rows = connection.execute(
                        """
                        SELECT policy_id, agent_id, scope_type, scope_value,
                               allowed_actions, created_at, created_by
                        FROM agent_policy_rules
                        WHERE agent_id = ?
                        ORDER BY created_at, policy_id
                        """,
                        (agent_id,),
                    ).fetchall()
                    stored_rules = tuple(
                        _rule_from_row(policy_row)
                        for policy_row in policy_rows
                    )
                    connection.execute(
                        """
                        UPDATE agents
                        SET credential_salt = ?, credential_hash = ?,
                            rotated_at = ?
                        WHERE agent_id = ?
                        """,
                        (
                            material.salt,
                            material.credential_hash,
                            occurred_at,
                            agent_id,
                        ),
                    )
                    connection.execute(
                        """
                        UPDATE agent_authorization_codes
                        SET redeemed_at = ?
                        WHERE code_id = ?
                          AND redeemed_at IS NULL
                          AND revoked_at IS NULL
                        """,
                        (occurred_at, str(handoff_row["code_id"])),
                    )
                    _audit(
                        connection,
                        occurred_at=occurred_at,
                        actor_type="agent",
                        actor_id=agent_id,
                        action="agents.authorization_handoff.redeem",
                        result="success",
                        metadata={
                            "code_id": str(handoff_row["code_id"]),
                            "agent_id": agent_id,
                        },
                    )
                    if credential_sink is not None:
                        credential_sink(material.credential)
                    connection.commit()
                    agent = self._agent(agent_id)
                    return IssuedAgentCredential(
                        credential=material.credential,
                        agent=agent,
                        rules=stored_rules,
                    )
                row = connection.execute(
                    """
                    SELECT enrollment_id, receive_code_hash, agent_name,
                           scope_type, scope_value, allowed_actions_json,
                           created_at, expires_at, redeemed_at, revoked_at,
                           redeemed_agent_id
                    FROM agent_enrollments
                    WHERE receive_code_hash = ?
                    """,
                    (_code_hash(code),),
                ).fetchone()
                if row is None:
                    raise AgentEnrollmentCodeInvalidError(
                        "the agent receive code is invalid"
                    )
                record = _record_from_row(row)
                if record.revoked_at is not None or record.redeemed_at is not None:
                    raise AgentEnrollmentUsedError(
                        "the agent receive code has already been used"
                    )
                if current >= _parse_timestamp(record.expires_at):
                    raise AgentEnrollmentExpiredError(
                        "the agent receive code has expired"
                    )
                agent_conflict = connection.execute(
                    "SELECT 1 FROM agents WHERE name = ?",
                    (record.agent_name,),
                ).fetchone()
                if agent_conflict is not None:
                    raise AgentNameConflictError(
                        "an agent with that name already exists"
                    )
                agent_id = f"agent-{secrets.token_hex(12)}"
                material = (
                    self._credential_factory(agent_id)
                    if self._credential_factory is not None
                    else _generate_credential(agent_id)
                )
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
                        record.agent_name,
                        material.salt,
                        material.credential_hash,
                        occurred_at,
                    ),
                )
                stored_rule = _insert_policy_rule(
                    connection,
                    agent_id=agent_id,
                    rule=PolicyRule(
                        scope_type=record.scope_type,
                        scope_value=record.scope_value,
                        allowed_actions=record.allowed_actions,
                    ),
                    created_at=occurred_at,
                    created_by="receive-code",
                )
                stored_rules = (stored_rule,)
                connection.execute(
                    """
                    UPDATE agent_enrollments
                    SET redeemed_at = ?, redeemed_agent_id = ?
                    WHERE enrollment_id = ?
                      AND redeemed_at IS NULL
                      AND revoked_at IS NULL
                    """,
                    (occurred_at, agent_id, record.enrollment_id),
                )
                _audit(
                    connection,
                    occurred_at=occurred_at,
                    actor_type="agent",
                    actor_id=agent_id,
                    action="agents.enrollment.redeem",
                    result="success",
                    metadata={
                        "enrollment_id": record.enrollment_id,
                        "agent_id": agent_id,
                        "policy_rules": len(stored_rules),
                    },
                )
                if credential_sink is not None:
                    credential_sink(material.credential)
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        agent = self._agent(agent_id)
        return IssuedAgentCredential(
            credential=material.credential,
            agent=agent,
            rules=stored_rules,
        )

    def _row(self, enrollment_id: str) -> sqlite3.Row:
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT enrollment_id, receive_code_hash, agent_name,
                       scope_type, scope_value, allowed_actions_json,
                       created_at, expires_at, redeemed_at, revoked_at,
                       redeemed_agent_id
                FROM agent_enrollments
                WHERE enrollment_id = ?
                """,
                (enrollment_id,),
            ).fetchone()
        if row is None:
            raise AgentEnrollmentInvalidError(
                "the agent enrollment does not exist"
            )
        return row

    def _row_record(self, enrollment_id: str) -> AgentEnrollmentRecord:
        return _record_from_row(self._row(enrollment_id))

    def _agent(self, agent_id: str) -> AgentRecord:
        with database_connection(
            self.database_path,
            read_only=True,
        ) as connection:
            row = connection.execute(
                """
                SELECT agent_id, name, status, created_at, rotated_at,
                       revoked_at, credential_salt, credential_hash
                FROM agents
                WHERE agent_id = ?
                """,
                (agent_id,),
            ).fetchone()
        if row is None:
            raise AgentEnrollmentInvalidError(
                "the redeemed agent could not be read"
            )
        return _agent_from_row(row)


def _generate_credential(
    agent_id: str,
) -> GeneratedAgentCredential:
    from keyrotator.auth.credentials import generate_agent_credential

    return generate_agent_credential(agent_id)
