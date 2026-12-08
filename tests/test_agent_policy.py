from __future__ import annotations

import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from keyrotator.auth.agents import AgentService
from keyrotator.auth.credentials import (
    AGENT_CREDENTIAL_ENV,
    ScopeFieldForbiddenError,
    read_agent_credential,
    reject_scope_request_fields,
)
from keyrotator.auth.policy import AgentPolicyError, PolicyEvaluator
from keyrotator.state.agents import PolicyRule
from keyrotator.state.db import database_connection


class AgentPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        self.service = AgentService(
            self.database,
            clock=lambda: datetime(2026, 12, 8, 10, 0, tzinfo=UTC),
            agent_id_factory=lambda: "agent-policy00000000000000001",
        )
        self.issued = self.service.register("policy-test")
        self.evaluator = PolicyEvaluator(database_path=self.database)
        self._insert_keys()

    def _insert_keys(self) -> None:
        timestamp = "2026-12-08T10:00:00+00:00"
        keys = (
            ("key-personal", "personal", "personal-provider", "personal"),
            ("key-provider", "provider", "DashScope", "active"),
            ("key-project", "project", "OpenRouter", "active"),
            ("key-other", "other", "OtherProvider", "active"),
        )
        with database_connection(self.database) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                for key_id, key_name, provider, lifecycle in keys:
                    connection.execute(
                        """
                        INSERT INTO keys (
                            key_id, key_name, provider_id, enabled,
                            lifecycle_state, active_version, storage_service,
                            created_at, rotated_at, next_due,
                            rotation_capability, metadata_json
                        )
                        VALUES (?, ?, ?, 1, ?, NULL, NULL, ?, NULL, NULL,
                                'manual', '{}')
                        """,
                        (
                            key_id,
                            key_name,
                            provider,
                            lifecycle,
                            timestamp,
                        ),
                    )
                memberships = (
                    ("key-personal", "personal", "personal"),
                    ("key-provider", "provider", "dashscope"),
                    ("key-project", "project", "project-alpha"),
                    ("key-other", "provider", "otherprovider"),
                )
                connection.executemany(
                    """
                    INSERT INTO key_scope_memberships (
                        key_id, scope_type, scope_value
                    )
                    VALUES (?, ?, ?)
                    """,
                    memberships,
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def _set_rule(
        self,
        scope_type: str,
        scope_value: str,
        actions: tuple[str, ...],
    ) -> None:
        self.service.set_policy(
            self.issued.agent.agent_id,
            (
                PolicyRule(
                    scope_type=scope_type,
                    scope_value=scope_value,
                    allowed_actions=actions,
                ),
            ),
        )

    def test_default_deny_without_explicit_policy_rule(self) -> None:
        self.assertEqual(
            self.evaluator.allowed_actions(
                agent_id=self.issued.agent.agent_id,
                key_id="key-provider",
            ),
            (),
        )
        self.assertFalse(
            self.evaluator.allows(
                agent_id=self.issued.agent.agent_id,
                key_id="key-provider",
                action="get",
            )
        )

    def test_personal_provider_project_and_all_scopes_match(self) -> None:
        cases = (
            ("personal", "personal", "key-personal", "key-provider"),
            ("provider", "dashscope", "key-provider", "key-other"),
            ("project", "project-alpha", "key-project", "key-provider"),
            ("all", "*", "key-other", "missing-key"),
        )
        for scope_type, scope_value, allowed_key, denied_key in cases:
            with self.subTest(scope_type=scope_type):
                self._set_rule(scope_type, scope_value, ("inventory",))
                self.assertTrue(
                    self.evaluator.allows(
                        agent_id=self.issued.agent.agent_id,
                        key_id=allowed_key,
                        action="inventory",
                    )
                )
                self.assertFalse(
                    self.evaluator.allows(
                        agent_id=self.issued.agent.agent_id,
                        key_id=denied_key,
                        action="inventory",
                    )
                )

    def test_disallowed_action_and_unknown_action_are_denied(self) -> None:
        self._set_rule("all", "*", ("get",))

        self.assertTrue(
            self.evaluator.allows(
                agent_id=self.issued.agent.agent_id,
                key_id="key-project",
                action="get",
            )
        )
        self.assertFalse(
            self.evaluator.allows(
                agent_id=self.issued.agent.agent_id,
                key_id="key-project",
                action="exec",
            )
        )
        self.assertFalse(
            self.evaluator.allows(
                agent_id=self.issued.agent.agent_id,
                key_id="key-project",
                action="admin",
            )
        )

    def test_invalid_and_empty_policy_actions_are_rejected(self) -> None:
        before = self.service.policy_repository.rules(
            self.issued.agent.agent_id
        )
        with self.assertRaises(AgentPolicyError):
            self.service.set_policy(
                self.issued.agent.agent_id,
                (
                    PolicyRule(
                        scope_type="all",
                        scope_value="*",
                        allowed_actions=("delete",),
                    ),
                ),
            )
        after = self.service.policy_repository.rules(
            self.issued.agent.agent_id
        )
        self.assertEqual(after, before)
        with database_connection(self.database, read_only=True) as connection:
            failure = connection.execute(
                """
                SELECT action, result, reason_code
                FROM audit_events
                WHERE action = 'agents.policy.set'
                ORDER BY rowid DESC
                LIMIT 1
                """
            ).fetchone()
        self.assertEqual(
            (failure["result"], failure["reason_code"]),
            ("failure", "AGENT_POLICY_INVALID"),
        )

    def test_scope_request_fields_are_rejected_and_never_used(self) -> None:
        with self.assertRaises(ScopeFieldForbiddenError) as caught:
            reject_scope_request_fields(
                {
                    "credential": "not-used",
                    "scope": "all",
                    "scope_type": "provider",
                }
            )
        self.assertEqual(caught.exception.code, "SCOPE_FIELD_FORBIDDEN")

        with self.assertRaises(ScopeFieldForbiddenError):
            read_agent_credential(
                environ={AGENT_CREDENTIAL_ENV: self.issued.credential},
                request_fields={"scope": "all"},
            )
        self.assertEqual(
            caught.exception.details["fields"],
            ["scope", "scope_type"],
        )

    def test_revoked_agent_policy_fails_closed(self) -> None:
        self._set_rule("all", "*", ("get",))
        self.service.revoke(self.issued.agent.agent_id)

        self.assertFalse(
            self.evaluator.allows(
                agent_id=self.issued.agent.agent_id,
                key_id="key-provider",
                action="get",
            )
        )


if __name__ == "__main__":
    unittest.main()
