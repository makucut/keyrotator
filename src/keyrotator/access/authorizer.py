from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from keyrotator.auth.agents import AgentService
from keyrotator.auth.credentials import reject_scope_request_fields
from keyrotator.auth.policy import PolicyEvaluator
from keyrotator.auth.session import SessionManager
from keyrotator.errors import KeyNotAvailableError, KeyUnavailableError

from .resolver import KeyResolver, ManagedKey


@dataclass(frozen=True)
class AuthorizationIdentity:
    principal_type: str
    agent_id: str | None = None


class Authorizer:
    def __init__(
        self,
        database_path: Path | None = None,
        *,
        session_database_path: Path | None = None,
        agent_service: AgentService | None = None,
        session_manager: SessionManager | None = None,
        policy_evaluator: PolicyEvaluator | None = None,
        resolver: KeyResolver | None = None,
    ) -> None:
        active_database = database_path
        self.agent_service = agent_service or AgentService(active_database)
        self.session_manager = session_manager or SessionManager(
            session_database_path or active_database
        )
        self.policy_evaluator = policy_evaluator or PolicyEvaluator(
            database_path=self.agent_service.agent_repository.database_path
        )
        self.resolver = resolver or KeyResolver(
            self.agent_service.agent_repository.database_path
        )

    def authenticate_agent(
        self,
        credential: str,
        *,
        request_fields: Mapping[str, Any] | None = None,
    ) -> AuthorizationIdentity:
        reject_scope_request_fields(request_fields)
        authenticated = self.agent_service.authenticate(credential)
        return AuthorizationIdentity(
            principal_type="agent",
            agent_id=authenticated.agent_id,
        )

    def authenticate_human(
        self,
        session_token: str,
        *,
        request_fields: Mapping[str, Any] | None = None,
    ) -> AuthorizationIdentity:
        reject_scope_request_fields(request_fields)
        self.session_manager.validate(session_token)
        return AuthorizationIdentity(principal_type="human")

    def allowed_actions(
        self,
        identity: AuthorizationIdentity,
        *,
        key_id: str,
    ) -> tuple[str, ...]:
        if identity.principal_type == "human":
            return (
                "inventory",
                "get",
                "exec",
                "handoff_issue",
                "rotation_plan",
                "rotation_apply",
            )
        if identity.principal_type != "agent" or identity.agent_id is None:
            return ()
        return self.policy_evaluator.allowed_actions(
            agent_id=identity.agent_id,
            key_id=key_id,
        )

    def authorize_key(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        action: str,
        request_fields: Mapping[str, Any] | None = None,
    ) -> ManagedKey:
        reject_scope_request_fields(request_fields)
        key = self.resolver.resolve(selector)
        normalized_action = action.strip().lower()
        if (
            identity.principal_type == "agent"
            and normalized_action
            not in self.allowed_actions(identity, key_id=key.key_id)
        ):
            raise KeyNotAvailableError(
                "the selected key is not available"
            )
        if identity.principal_type not in {"agent", "human"}:
            raise KeyNotAvailableError(
                "the selected key is not available"
            )
        if not key.available:
            raise KeyUnavailableError("the selected key is unavailable")
        return key

    def inventory(
        self,
        identity: AuthorizationIdentity,
        *,
        request_fields: Mapping[str, Any] | None = None,
    ) -> dict[str, object]:
        reject_scope_request_fields(request_fields)
        visible: list[ManagedKey] = []
        for key in self.resolver.list_keys():
            if identity.principal_type == "human":
                visible.append(key)
                continue
            if (
                identity.principal_type == "agent"
                and "inventory"
                in self.allowed_actions(identity, key_id=key.key_id)
            ):
                visible.append(key)
        return {
            "ok": True,
            "keys": [key.as_dict() for key in visible],
            "count": len(visible),
            "secret_values": "never_returned",
        }

    def which(
        self,
        identity: AuthorizationIdentity,
        *,
        selector: str,
        request_fields: Mapping[str, Any] | None = None,
    ) -> dict[str, object]:
        key = self.authorize_key(
            identity,
            selector=selector,
            action="inventory",
            request_fields=request_fields,
        )
        metadata = key.as_dict()
        return {
            "ok": True,
            "key": metadata,
            "secret_values": "never_returned",
        }
