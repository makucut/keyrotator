from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Iterable

from keyrotator.auth.credentials import (
    AgentCredentialInvalidError,
    AgentCredentialRevokedError,
    GeneratedAgentCredential,
    generate_agent_credential,
    parse_agent_credential,
    verify_agent_credential,
)
from keyrotator.auth.policy import normalize_policy_rules
from keyrotator.errors import KeyrotatorError
from keyrotator.state.agents import (
    AgentNameConflictError,
    AgentNotFoundError,
    AgentRecord,
    AgentRepository,
    AgentRepositoryError,
    AgentUnavailableError,
    PolicyRepository,
    PolicyRule,
)


_AGENT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_AGENT_AUDIT_ACTOR_TYPE = "agent"
_UNKNOWN_AGENT_ID = "unknown"


class AgentError(KeyrotatorError):
    code = "AGENT_ERROR"


class AgentNameInvalidError(AgentError):
    code = "AGENT_NAME_INVALID"


@dataclass(frozen=True)
class IssuedAgentCredential:
    credential: str
    agent: AgentRecord
    rules: tuple[PolicyRule, ...]

    def __repr__(self) -> str:
        return (
            "IssuedAgentCredential("
            f"agent_id={self.agent.agent_id!r}, credential=<redacted>)"
        )


@dataclass(frozen=True)
class AuthenticatedAgent:
    agent_id: str
    name: str

    def metadata(self) -> dict[str, str]:
        return {
            "agent_id": self.agent_id,
            "name": self.name,
        }


class AgentService:
    def __init__(
        self,
        database_path: Path | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
        agent_id_factory: Callable[[], str] | None = None,
        credential_factory: Callable[
            [str], GeneratedAgentCredential
        ] = generate_agent_credential,
        agent_repository: AgentRepository | None = None,
        policy_repository: PolicyRepository | None = None,
    ) -> None:
        self.agent_repository = agent_repository or AgentRepository(
            database_path
        )
        active_path = self.agent_repository.database_path
        self.policy_repository = policy_repository or PolicyRepository(active_path)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._agent_id_factory = agent_id_factory or (
            lambda: f"agent-{secrets.token_hex(12)}"
        )
        self._credential_factory = credential_factory

    def now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def _record_failure(
        self,
        *,
        action: str,
        error: Exception,
        agent_id: str | None = None,
        actor_type: str = "human",
        actor_id: str = "local-user",
    ) -> None:
        reason_code = (
            error.code
            if isinstance(error, KeyrotatorError)
            else "AGENT_OPERATION_FAILED"
        )
        metadata = {"operation": action}
        if agent_id is not None:
            metadata["agent_id"] = agent_id
        self.agent_repository.record_event(
            occurred_at=self.now().isoformat(),
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            result="failure",
            reason_code=reason_code,
            metadata=metadata,
        )

    def _validate_name(self, name: str) -> str:
        value = name.strip()
        if _AGENT_NAME_PATTERN.fullmatch(value) is None:
            raise AgentNameInvalidError(
                "agent name must be 1-100 letters, digits, '.', '_' or '-'"
            )
        return value

    def register(
        self,
        name: str,
        *,
        policy_rules: Iterable[PolicyRule] = (),
        credential_sink: Callable[[str], None] | None = None,
    ) -> IssuedAgentCredential:
        try:
            agent_name = self._validate_name(name)
            normalized_rules = normalize_policy_rules(policy_rules)
            agent_id = self._agent_id_factory()
            material = self._credential_factory(agent_id)
            created_at = self.now().isoformat()
            deliver_credential = (
                (lambda: credential_sink(material.credential))
                if credential_sink is not None
                else None
            )
            agent, stored_rules = self.agent_repository.create(
                agent_id=agent_id,
                name=agent_name,
                credential_salt=material.salt,
                credential_hash=material.credential_hash,
                created_at=created_at,
                policy_rules=normalized_rules,
                before_commit=deliver_credential,
            )
        except Exception as error:
            self._record_failure(
                action="agents.register",
                error=error,
            )
            raise
        return IssuedAgentCredential(
            credential=material.credential,
            agent=agent,
            rules=stored_rules,
        )

    def authenticate(self, credential: str) -> AuthenticatedAgent:
        agent_id: str | None = None
        try:
            parsed = parse_agent_credential(credential)
            agent_id = parsed.agent_id
            record = self.agent_repository.get(parsed.agent_id)
            if record.status == "revoked":
                raise AgentCredentialRevokedError(
                    "the agent credential was revoked"
                )
            if record.status != "active" or not verify_agent_credential(
                credential,
                salt=record.credential_salt,
                credential_hash=record.credential_hash,
            ):
                raise AgentCredentialInvalidError(
                    "the agent credential is invalid"
                )
        except AgentNotFoundError as error:
            failure = AgentCredentialInvalidError(
                "the agent credential is invalid"
            )
            self._record_failure(
                action="agents.credential.verify",
                error=failure,
                agent_id=agent_id,
                actor_type=_AGENT_AUDIT_ACTOR_TYPE,
                actor_id=agent_id or _UNKNOWN_AGENT_ID,
            )
            raise failure from error
        except Exception as error:
            self._record_failure(
                action="agents.credential.verify",
                error=error,
                agent_id=agent_id,
                actor_type=_AGENT_AUDIT_ACTOR_TYPE,
                actor_id=agent_id or _UNKNOWN_AGENT_ID,
            )
            raise

        authenticated = AuthenticatedAgent(
            agent_id=record.agent_id,
            name=record.name,
        )
        self.agent_repository.record_event(
            occurred_at=self.now().isoformat(),
            actor_type=_AGENT_AUDIT_ACTOR_TYPE,
            actor_id=record.agent_id,
            action="agents.credential.verify",
            result="success",
            metadata={"agent_id": record.agent_id, "name": record.name},
        )
        return authenticated

    def rotate(
        self,
        identifier: str,
        *,
        credential_sink: Callable[[str], None] | None = None,
    ) -> IssuedAgentCredential:
        agent_id: str | None = None
        try:
            current = self.agent_repository.get(identifier)
            agent_id = current.agent_id
            if current.status != "active":
                raise AgentUnavailableError(
                    "the agent credential is not active"
                )
            material = self._credential_factory(current.agent_id)
            deliver_credential = (
                (lambda: credential_sink(material.credential))
                if credential_sink is not None
                else None
            )
            agent = self.agent_repository.replace_credential(
                agent_id=current.agent_id,
                credential_salt=material.salt,
                credential_hash=material.credential_hash,
                rotated_at=self.now().isoformat(),
                before_commit=deliver_credential,
            )
            rules = self.policy_repository.rules(agent.agent_id)
        except Exception as error:
            self._record_failure(
                action="agents.rotate",
                error=error,
                agent_id=agent_id,
            )
            raise
        return IssuedAgentCredential(
            credential=material.credential,
            agent=agent,
            rules=rules,
        )

    def revoke(self, identifier: str) -> AgentRecord:
        agent_id: str | None = None
        try:
            current = self.agent_repository.get(identifier)
            agent_id = current.agent_id
            return self.agent_repository.revoke(
                agent_id=current.agent_id,
                revoked_at=self.now().isoformat(),
            )
        except Exception as error:
            self._record_failure(
                action="agents.revoke",
                error=error,
                agent_id=agent_id,
            )
            raise

    def list_agents(self) -> tuple[AgentRecord, ...]:
        try:
            agents = self.agent_repository.list()
            self.agent_repository.record_event(
                occurred_at=self.now().isoformat(),
                actor_type="human",
                actor_id="local-user",
                action="agents.list",
                result="success",
                metadata={"agents": len(agents)},
            )
            return agents
        except Exception as error:
            self._record_failure(action="agents.list", error=error)
            raise

    def show(self, identifier: str) -> AgentRecord:
        try:
            agent = self.agent_repository.get(identifier)
            self.agent_repository.record_event(
                occurred_at=self.now().isoformat(),
                actor_type="human",
                actor_id="local-user",
                action="agents.show",
                result="success",
                metadata={"agent_id": agent.agent_id, "name": agent.name},
            )
            return agent
        except Exception as error:
            self._record_failure(action="agents.show", error=error)
            raise

    def show_policy(
        self,
        identifier: str,
    ) -> tuple[AgentRecord, tuple[PolicyRule, ...]]:
        try:
            agent = self.agent_repository.get(identifier)
            rules = self.policy_repository.rules(agent.agent_id)
            self.agent_repository.record_event(
                occurred_at=self.now().isoformat(),
                actor_type="human",
                actor_id="local-user",
                action="agents.policy.show",
                result="success",
                metadata={
                    "agent_id": agent.agent_id,
                    "name": agent.name,
                    "policy_rules": len(rules),
                },
            )
            return agent, rules
        except Exception as error:
            self._record_failure(action="agents.policy.show", error=error)
            raise

    def set_policy(
        self,
        identifier: str,
        rules: Iterable[PolicyRule],
    ) -> tuple[AgentRecord, tuple[PolicyRule, ...]]:
        agent_id: str | None = None
        try:
            agent = self.agent_repository.get(identifier)
            agent_id = agent.agent_id
            normalized = normalize_policy_rules(rules)
            stored = self.policy_repository.replace(
                agent_id=agent.agent_id,
                rules=normalized,
                created_at=self.now().isoformat(),
            )
            return agent, stored
        except Exception as error:
            self._record_failure(
                action="agents.policy.set",
                error=error,
                agent_id=agent_id,
            )
            raise

    def record_human_failure(
        self,
        *,
        action: str,
        reason_code: str,
        agent_id: str | None = None,
    ) -> None:
        metadata: dict[str, object] = {"operation": action}
        if agent_id is not None:
            metadata["agent_id"] = agent_id
        self.agent_repository.record_event(
            occurred_at=self.now().isoformat(),
            actor_type="human",
            actor_id="local-user",
            action=action,
            result="failure",
            reason_code=reason_code,
            metadata=metadata,
        )
