from __future__ import annotations

from pathlib import Path
from typing import Iterable

from keyrotator.errors import KeyrotatorError
from keyrotator.state.agents import (
    KeyAuthorizationContext,
    PolicyRepository,
    PolicyRule,
)


SCOPE_TYPES = ("personal", "provider", "project", "all")
ALLOWED_ACTIONS = (
    "inventory",
    "get",
    "exec",
    "handoff_issue",
    "rotation_plan",
    "rotation_apply",
)
DEFAULT_DENY = True


class AgentPolicyError(KeyrotatorError):
    code = "AGENT_POLICY_INVALID"


def _canonical_scope_value(
    scope_type: str,
    scope_value: str,
) -> str:
    value = scope_value.strip()
    if scope_type == "all":
        if value.lower() not in {"", "*", "all"}:
            raise AgentPolicyError(
                "an all-key policy must use '*' as its scope value"
            )
        return "*"
    if not value:
        raise AgentPolicyError("a policy scope value is required")
    if len(value) > 200:
        raise AgentPolicyError("the policy scope value is too long")
    return value


def normalize_policy_rule(rule: PolicyRule) -> PolicyRule:
    scope_type = rule.scope_type.strip().lower()
    if scope_type not in SCOPE_TYPES:
        raise AgentPolicyError(
            "scope type must be personal, provider, project, or all"
        )
    scope_value = _canonical_scope_value(
        scope_type,
        rule.scope_value,
    )
    requested_actions = {
        action.strip().lower()
        for action in rule.allowed_actions
        if isinstance(action, str) and action.strip()
    }
    invalid_actions = requested_actions - set(ALLOWED_ACTIONS)
    if invalid_actions:
        raise AgentPolicyError(
            "agent policy contains unsupported actions",
            details={"allowed_actions": list(ALLOWED_ACTIONS)},
        )
    if not requested_actions:
        raise AgentPolicyError("at least one allowed action is required")
    actions = tuple(
        action for action in ALLOWED_ACTIONS if action in requested_actions
    )
    return PolicyRule(
        policy_id=rule.policy_id,
        agent_id=rule.agent_id,
        scope_type=scope_type,
        scope_value=scope_value,
        allowed_actions=actions,
        created_at=rule.created_at,
        created_by=rule.created_by,
    )


def normalize_policy_rules(
    rules: Iterable[PolicyRule],
) -> tuple[PolicyRule, ...]:
    normalized: list[PolicyRule] = []
    seen: set[tuple[str, str]] = set()
    for rule in rules:
        candidate = normalize_policy_rule(rule)
        identity = (candidate.scope_type, candidate.scope_value)
        if identity in seen:
            raise AgentPolicyError("duplicate policy scope")
        seen.add(identity)
        normalized.append(candidate)
    return tuple(normalized)


def _scope_matches(
    rule: PolicyRule,
    key: KeyAuthorizationContext,
) -> bool:
    if rule.scope_type == "all":
        return True

    rule_value = rule.scope_value.casefold()
    if rule.scope_type == "provider":
        if rule_value == "*":
            return True
        if key.provider_id.casefold() == rule_value:
            return True
    elif rule.scope_type == "personal":
        if (
            key.lifecycle_state == "personal"
            and rule_value in {"personal", "*"}
        ):
            return True
        if rule_value == "*" and any(
            scope_type == "personal"
            for scope_type, _scope_value in key.memberships
        ):
            return True
        if (
            key.lifecycle_state == "personal"
            and rule_value in {
                key.key_id.casefold(),
                key.key_name.casefold(),
            }
        ):
            return True
    elif rule.scope_type == "project":
        if rule_value == "*" and any(
            scope_type == "project"
            for scope_type, _scope_value in key.memberships
        ):
            return True

    for scope_type, scope_value in key.memberships:
        if (
            scope_type.casefold() == rule.scope_type
            and scope_value.casefold() == rule_value
        ):
            return True
    return False


class PolicyEvaluator:
    def __init__(
        self,
        *,
        database_path: Path | None = None,
        repository: PolicyRepository | None = None,
    ) -> None:
        self.repository = repository or PolicyRepository(database_path)

    def allowed_actions(self, *, agent_id: str, key_id: str) -> tuple[str, ...]:
        context = self.repository.authorization_context(
            agent_id=agent_id,
            key_id=key_id,
        )
        if context.agent_status != "active" or context.key is None:
            return ()
        actions: set[str] = set()
        for rule in context.rules:
            if _scope_matches(rule, context.key):
                actions.update(rule.allowed_actions)
        return tuple(
            action for action in ALLOWED_ACTIONS if action in actions
        )

    def allows(self, *, agent_id: str, key_id: str, action: str) -> bool:
        normalized_action = action.strip().lower()
        if normalized_action not in ALLOWED_ACTIONS:
            return False
        return normalized_action in self.allowed_actions(
            agent_id=agent_id,
            key_id=key_id,
        )
