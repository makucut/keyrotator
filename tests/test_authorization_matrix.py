from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from keyrotator.access.authorizer import Authorizer
from keyrotator.auth.agents import AgentService
from keyrotator.auth.credentials import (
    AGENT_CREDENTIAL_ENV,
    ScopeFieldForbiddenError,
)
from keyrotator.auth.session import HUMAN_SESSION_TOKEN_ENV, SessionManager
from keyrotator.cli.commands.keys import run_keys_command
from keyrotator.cli.main import main as target_main
from keyrotator.errors import (
    KeyNotAvailableError,
    KeyUnavailableError,
)
from keyrotator.state.agents import PolicyRule
from keyrotator.state.db import database_connection
from keyrotator.state.migrate import initialize_database
from makucut_keys.cli import main as legacy_main


class AuthorizationMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        initialize_database(self.database)
        self.service = AgentService(
            self.database,
            agent_id_factory=lambda: "agent-matrix0000000000000001",
        )
        self.issued = self.service.register("matrix-agent")
        self.authorizer = Authorizer(
            self.database,
            session_database_path=self.database,
        )
        self.human_token = "human-matrix-token-" + ("h" * 40)
        self.human_session = SessionManager(
            self.database,
            token_factory=lambda: self.human_token,
        ).create()
        self._insert_keys()

    def _insert_keys(self) -> None:
        timestamp = "2026-12-08T00:00:00+00:00"
        keys = (
            (
                "personal-id",
                "personal-key",
                "PersonalProvider",
                "personal",
                True,
                1,
                [("personal", "personal")],
            ),
            (
                "provider-id",
                "provider-key",
                "DashScope",
                "active",
                True,
                1,
                [("provider", "dashscope")],
            ),
            (
                "project-id",
                "project-key",
                "OpenRouter",
                "active",
                True,
                1,
                [("project", "alpha")],
            ),
            (
                "other-id",
                "other-key",
                "OtherProvider",
                "active",
                True,
                1,
                [("provider", "otherprovider")],
            ),
            (
                "disabled-id",
                "disabled-key",
                "DashScope",
                "active",
                False,
                1,
                [("provider", "dashscope")],
            ),
        )
        with database_connection(self.database) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                for (
                    key_id,
                    key_name,
                    provider,
                    lifecycle,
                    enabled,
                    active_version,
                    memberships,
                ) in keys:
                    connection.execute(
                        """
                        INSERT INTO keys (
                            key_id, key_name, provider_id, enabled,
                            lifecycle_state, active_version, storage_service,
                            created_at, rotated_at, next_due,
                            rotation_capability, metadata_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL,
                                'manual', ?)
                        """,
                        (
                            key_id,
                            key_name,
                            provider,
                            1 if enabled else 0,
                            lifecycle,
                            active_version,
                            timestamp,
                            json.dumps(
                                {
                                    "label": key_name,
                                    "aliases": [],
                                    "private_note": "not-returned",
                                }
                            ),
                        ),
                    )
                    connection.executemany(
                        """
                        INSERT INTO key_scope_memberships (
                            key_id, scope_type, scope_value
                        )
                        VALUES (?, ?, ?)
                        """,
                        [
                            (key_id, scope_type, scope_value)
                            for scope_type, scope_value in memberships
                        ],
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def insert_additional_key(
        self,
        *,
        key_id: str,
        key_name: str,
        enabled: bool = True,
        lifecycle_state: str = "active",
        active_version: int | None = 1,
    ) -> None:
        with database_connection(self.database) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, 'Example', ?, ?, ?, NULL,
                        '2026-12-08T00:00:00+00:00', NULL, NULL,
                        'manual', '{}')
                """,
                (
                    key_id,
                    key_name,
                    1 if enabled else 0,
                    lifecycle_state,
                    active_version,
                ),
            )
            connection.commit()

    def set_rule(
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

    def invoke(
        self,
        command: str,
        argv: list[str],
        *,
        environment: dict[str, str] | None = None,
        stdin_text: str = "",
    ) -> tuple[int, dict[str, object], str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = run_keys_command(
            argv,
            command=command,
            prog="keyrotator",
            environ=environment or {},
            stdin=io.StringIO(stdin_text),
            stdout=stdout,
            stderr=stderr,
        )
        payload = json.loads(stdout.getvalue()) if stdout.getvalue() else {}
        return code, payload, stdout.getvalue(), stderr.getvalue()

    def test_personal_provider_project_and_all_inventory_matrix(self) -> None:
        cases = (
            ("personal", "personal", {"personal-key"}),
            ("provider", "dashscope", {"provider-key", "disabled-key"}),
            ("project", "alpha", {"project-key"}),
            (
                "all",
                "*",
                {
                    "personal-key",
                    "provider-key",
                    "project-key",
                    "other-key",
                    "disabled-key",
                },
            ),
        )
        identity = self.authorizer.authenticate_agent(self.issued.credential)
        for scope_type, scope_value, expected in cases:
            with self.subTest(scope_type=scope_type):
                self.set_rule(
                    scope_type,
                    scope_value,
                    ("inventory",),
                )
                payload = self.authorizer.inventory(identity)
                self.assertEqual(
                    {
                        key["key_name"]
                        for key in payload["keys"]
                    },
                    expected,
                )
                self.assertEqual(payload["count"], len(expected))

    def test_default_deny_inventory_does_not_expose_unfiltered_count(
        self,
    ) -> None:
        identity = self.authorizer.authenticate_agent(self.issued.credential)

        payload = self.authorizer.inventory(identity)

        self.assertEqual(payload["keys"], [])
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["secret_values"], "never_returned")

    def test_unauthorized_and_nonexistent_are_indistinguishable(self) -> None:
        identity = self.authorizer.authenticate_agent(self.issued.credential)

        errors = []
        for selector in ("other-key", "does-not-exist"):
            with self.assertRaises(KeyNotAvailableError) as caught:
                self.authorizer.which(identity, selector=selector)
            errors.append(caught.exception.as_dict())

        self.assertEqual(errors[0], errors[1])
        self.assertEqual(errors[0]["error"], "KEY_NOT_AVAILABLE")

    def test_cli_unauthorized_and_nonexistent_share_payload(self) -> None:
        environment = {AGENT_CREDENTIAL_ENV: self.issued.credential}
        payloads = []
        for selector in ("other-key", "does-not-exist"):
            code, payload, stdout, stderr = self.invoke(
                "which",
                [
                    "--key",
                    selector,
                    "--db",
                    str(self.database),
                    "--json",
                ],
                environment=environment,
            )
            self.assertEqual((code, stderr), (1, ""))
            self.assertNotIn("Traceback", stdout)
            payloads.append(payload)
        self.assertEqual(payloads[0], payloads[1])

    def test_disabled_deleted_and_missing_versions_are_unavailable(self) -> None:
        self.insert_additional_key(
            key_id="deleted-id",
            key_name="deleted-key",
            lifecycle_state="deleted",
        )
        self.insert_additional_key(
            key_id="no-version-id",
            key_name="no-version-key",
            active_version=None,
        )
        self.set_rule("all", "*", ("inventory",))
        identity = self.authorizer.authenticate_agent(self.issued.credential)

        for selector in (
            "disabled-key",
            "deleted-key",
            "no-version-key",
        ):
            with self.subTest(selector=selector):
                with self.assertRaises(KeyUnavailableError) as caught:
                    self.authorizer.which(identity, selector=selector)
                self.assertEqual(caught.exception.code, "KEY_UNAVAILABLE")

    def test_scope_changes_are_visible_on_the_next_request(self) -> None:
        self.set_rule("provider", "dashscope", ("inventory",))
        identity = self.authorizer.authenticate_agent(self.issued.credential)
        self.assertEqual(
            self.authorizer.which(
                identity,
                selector="provider-key",
            )["key"]["key_name"],
            "provider-key",
        )

        self.set_rule("project", "alpha", ("inventory",))
        with self.assertRaises(KeyNotAvailableError):
            self.authorizer.which(identity, selector="provider-key")
        self.assertEqual(
            self.authorizer.which(
                identity,
                selector="project-key",
            )["key"]["key_name"],
            "project-key",
        )

    def test_which_returns_only_one_granted_key(self) -> None:
        self.set_rule("all", "*", ("inventory",))
        identity = self.authorizer.authenticate_agent(self.issued.credential)

        payload = self.authorizer.which(
            identity,
            selector="project-key",
        )

        self.assertEqual(payload["key"]["key_name"], "project-key")
        self.assertEqual(payload["key"]["key_id"], "project-id")
        self.assertNotIn("keys", payload)
        self.assertNotIn("private_note", json.dumps(payload))

    def test_scope_fields_fail_closed_in_api_and_cli(self) -> None:
        with self.assertRaises(ScopeFieldForbiddenError):
            self.authorizer.authenticate_agent(
                self.issued.credential,
                request_fields={"scope": "all"},
            )

        code, payload, stdout, stderr = self.invoke(
            "inventory",
            [
                "--scope",
                "all",
                "--db",
                str(self.database),
                "--json",
            ],
            environment={},
        )

        self.assertEqual((code, stderr), (1, ""))
        self.assertEqual(payload["error"], "SCOPE_FIELD_FORBIDDEN")
        self.assertNotIn("Traceback", stdout)

    def test_human_session_reads_metadata_without_secret_values(self) -> None:
        code, payload, stdout, stderr = self.invoke(
            "inventory",
            ["--db", str(self.database), "--json"],
            environment={
                HUMAN_SESSION_TOKEN_ENV: self.human_session.token,
            },
        )

        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(payload["count"], 5)
        self.assertEqual(payload["secret_values"], "never_returned")
        self.assertNotIn("private_note", stdout)

        code, selected, selected_stdout, selected_stderr = self.invoke(
            "which",
            [
                "--key",
                "personal-key",
                "--db",
                str(self.database),
                "--json",
            ],
            environment={
                HUMAN_SESSION_TOKEN_ENV: self.human_session.token,
            },
        )
        self.assertEqual((code, selected_stderr), (0, ""))
        self.assertEqual(selected["key"]["key_name"], "personal-key")
        self.assertNotIn("private_note", selected_stdout)

    def test_agent_credential_stdin_and_environment_paths(self) -> None:
        self.set_rule("all", "*", ("inventory",))
        stdin_code, stdin_payload, _stdout, stdin_stderr = self.invoke(
            "inventory",
            [
                "--credential-stdin",
                "--db",
                str(self.database),
                "--json",
            ],
            stdin_text=self.issued.credential,
        )
        env_code, env_payload, _env_stdout, env_stderr = self.invoke(
            "inventory",
            ["--db", str(self.database), "--json"],
            environment={
                AGENT_CREDENTIAL_ENV: self.issued.credential,
            },
        )

        self.assertEqual((stdin_code, stdin_stderr), (0, ""))
        self.assertEqual((env_code, env_stderr), (0, ""))
        self.assertEqual(stdin_payload, env_payload)

    def test_agent_credential_dedicated_fd_path(self) -> None:
        self.set_rule("all", "*", ("inventory",))
        read_fd, write_fd = os.pipe()
        try:
            os.write(
                write_fd,
                self.issued.credential.encode("ascii") + b"\n",
            )
        finally:
            os.close(write_fd)
        try:
            code, payload, _stdout, stderr = self.invoke(
                "inventory",
                [
                    "--credential-fd",
                    str(read_fd),
                    "--db",
                    str(self.database),
                    "--json",
                ],
                environment={},
            )
        finally:
            os.close(read_fd)

        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(payload["count"], 5)

    def test_get_and_exec_actions_are_evaluable_without_content_read(
        self,
    ) -> None:
        self.set_rule("provider", "dashscope", ("get", "exec"))
        identity = self.authorizer.authenticate_agent(self.issued.credential)

        self.assertEqual(
            self.authorizer.allowed_actions(
                identity,
                key_id="provider-id",
            ),
            ("get", "exec"),
        )
        authorized = self.authorizer.authorize_key(
            identity,
            selector="provider-key",
            action="get",
        )
        self.assertEqual(authorized.key_id, "provider-id")
        self.assertFalse(hasattr(authorized, "secret"))

    def test_no_credential_or_session_fails_closed_without_traceback(
        self,
    ) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, {}, clear=True),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = target_main(
                ["inventory", "--db", str(self.database), "--json"]
            )

        payload = json.loads(stdout.getvalue())
        self.assertEqual((code, stderr.getvalue()), (1, ""))
        self.assertEqual(payload["error"], "AUTH_REQUIRED")
        self.assertNotIn("Traceback", stdout.getvalue())

    def test_legacy_makucut_inventory_contract_remains_available(self) -> None:
        legacy_payload = {
            "keys": [],
            "count": 0,
            "secret_values": "never_returned",
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch(
                "makucut_keys.cli._inventory_payload",
                return_value=legacy_payload,
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = legacy_main(["inventory", "--json"])

        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(json.loads(stdout.getvalue()), legacy_payload)

    def test_legacy_inventory_without_registry_is_empty_and_successful(
        self,
    ) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch(
                "makucut_keys.cli.REGISTRY_PATH",
                Path(self.temp.name) / "missing-registry.json",
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            code = legacy_main(["inventory", "--json"])

        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {
                "keys": [],
                "count": 0,
                "secret_values": "never_returned",
            },
        )

    def test_hyphenated_legacy_module_entry_is_executable(self) -> None:
        environment = {
            "HOME": str(Path(self.temp.name) / "home"),
            "KEYROTATOR_REGISTRY": str(
                Path(self.temp.name) / "missing-registry.json"
            ),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(
                Path(__file__).resolve().parents[1] / "src"
            ),
        }
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "makucut-keys",
                "inventory",
                "--json",
            ],
            cwd=Path(self.temp.name),
            env=environment,
            check=False,
            text=True,
            capture_output=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout),
            {
                "keys": [],
                "count": 0,
                "secret_values": "never_returned",
            },
        )
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
