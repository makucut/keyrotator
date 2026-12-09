from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Mapping
from unittest.mock import patch

from keyrotator.auth.human import HumanAuthenticationResult
from keyrotator.auth.session import SessionManager
from keyrotator.cli.main import main
from keyrotator.errors import HandoffDescriptionInvalidError
from keyrotator.operator.server import (
    REQUEST_MARKER,
    SESSION_COOKIE,
    make_operator_server,
)
from keyrotator.operator.service import (
    LocalOperatorService,
    OperatorKeyConflictError,
)
from keyrotator.providers.models import SecretMaterial
from keyrotator.providers.openrouter import (
    OPENROUTER_MANAGEMENT_KEY_ENV,
    OpenRouterCredentialInspection,
    OpenRouterRotationAdapter,
    ProviderCredentialInvalidError,
    ProviderHttpResponse,
)
from keyrotator.state.db import database_connection
from keyrotator.state.handoff import HandoffCodeRepository


class MutableClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, *, days: int = 0) -> None:
        self.current += timedelta(days=days)


class MemorySecretStore:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def write(
        self,
        *,
        storage_service: str,
        version: int,
        value: str,
    ) -> None:
        self.values[f"{storage_service}.v{version}"] = value

    def delete(
        self,
        *,
        storage_service: str,
        version: int,
    ) -> None:
        self.values.pop(f"{storage_service}.v{version}", None)

    def exists(self, service: str) -> bool:
        return service in self.values


class SuccessfulAuthenticator:
    def __init__(self) -> None:
        self.calls = 0

    def authenticate(self, reason: str) -> HumanAuthenticationResult:
        self.calls += 1
        self.last_reason = reason
        return HumanAuthenticationResult(
            authenticated=True,
            reason_code="HUMAN_AUTH_SUCCEEDED",
        )


class StaticKeyInspector:
    def __init__(self) -> None:
        self.calls = 0

    def inspect_credential(
        self,
        credential: SecretMaterial,
    ) -> OpenRouterCredentialInspection:
        self.calls += 1
        if credential.reveal().startswith("management"):
            raise ProviderCredentialInvalidError("management key")
        return OpenRouterCredentialInspection(
            resource_id="provider-resource-" + "a" * 32,
            provider_name="OpenRouter test key",
            metadata={
                "expires_at": "2027-12-09T00:00:00Z",
                "limit": 25.0,
                "limit_remaining": 24.0,
                "usage": 1.0,
                "workspace_id": "workspace-test",
            },
        )


class RotationStub:
    def __init__(self) -> None:
        self.plan_calls: list[dict[str, object]] = []
        self.apply_calls: list[dict[str, object]] = []

    def plan(
        self,
        identity: Any,
        *,
        selector: str,
        backend_name: str,
    ) -> dict[str, object]:
        self.plan_calls.append(
            {
                "identity": identity,
                "selector": selector,
                "backend_name": backend_name,
            }
        )
        return {
            "key_id": selector,
            "key_name": "openrouter-production",
            "provider_id": "openrouter",
            "plan_digest": "sha256:" + "b" * 64,
            "backend": {"name": backend_name, "kind": "provider-api"},
            "mode": "automatic",
            "capability": "automatic",
            "rollback_kind": "previous-key",
            "expires_at": "2026-12-09T08:15:00Z",
            "steps": [
                {
                    "operation": "create",
                    "description": "create replacement",
                    "requires_human": False,
                }
            ],
            "previous_key_id": "must-not-return",
        }

    def apply(
        self,
        identity: Any,
        *,
        selector: str,
        backend_name: str,
        plan_digest: str,
        idempotency_id: str,
    ) -> dict[str, object]:
        self.apply_calls.append(
            {
                "identity": identity,
                "selector": selector,
                "backend_name": backend_name,
                "plan_digest": plan_digest,
                "idempotency_id": idempotency_id,
            }
        )
        return {
            "key_id": selector,
            "key_name": "openrouter-production",
            "state": "completed",
            "verified": True,
            "cleanup_state": "revoked",
            "rollback_kind": "previous-key",
            "plan_digest": plan_digest,
            "previous_key_id": "must-not-return",
            "next_key_id": "must-not-return-either",
            "secret_values": "never_returned",
        }


class OperatorServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        self.clock = MutableClock()
        self.token = "operator-human-session-" + ("h" * 40)
        self.session_manager = SessionManager(
            self.database,
            clock=self.clock,
            token_factory=lambda: self.token,
        )
        self.secrets = MemorySecretStore()
        self.inspector = StaticKeyInspector()
        self.rotation = RotationStub()
        self.authenticator = SuccessfulAuthenticator()
        self.management_patch = patch.dict(
            os.environ,
            {OPENROUTER_MANAGEMENT_KEY_ENV: "synthetic-management-key"},
        )
        self.management_patch.start()
        self.addCleanup(self.management_patch.stop)
        self.service = LocalOperatorService(
            self.database,
            authenticator=self.authenticator,
            session_manager=self.session_manager,
            secret_store=self.secrets,
            keychain=self.secrets,
            key_inspector=self.inspector,
            rotation_service=self.rotation,
            platform_name="Darwin",
            clock=self.clock,
        )
        self.service.session_ttl_seconds = 10 * 24 * 60 * 60
        login_token, _session = self.service.login()
        self.assertEqual(login_token, self.token)

    def add_openrouter_key(self, secret: str | None = None) -> dict[str, object]:
        return self.service.add_key(
            self.token,
            key_name="openrouter-production",
            provider_id="openrouter",
            secret_value=secret or ("sk-or-v1-" + "s" * 32),
            env_var="OPENROUTER_API_KEY",
            due_in_days=30,
        )

    def test_add_key_is_write_only_and_metadata_only(self) -> None:
        secret = "sk-or-v1-" + "a" * 32
        result = self.add_openrouter_key(secret)
        summary = self.service.summary(self.token)

        encoded = json.dumps(
            {"result": result, "summary": summary},
            sort_keys=True,
        )
        self.assertNotIn(secret, encoded)
        self.assertEqual(result["key"]["active_version"], 1)
        self.assertTrue(result["key"]["provider_resource_linked"])
        self.assertTrue(result["key"]["rotation_ready"])
        self.assertEqual(summary["counts"]["total"], 1)
        self.assertEqual(summary["counts"]["available"], 1)
        self.assertEqual(summary["counts"]["rotation_ready"], 1)
        self.assertEqual(summary["counts"]["due"], 0)
        with patch.dict(
            os.environ,
            {OPENROUTER_MANAGEMENT_KEY_ENV: ""},
            clear=False,
        ):
            unavailable = self.service.summary(self.token)
        self.assertFalse(unavailable["counts"]["rotation_ready"])
        self.assertEqual(
            unavailable["keys"][0]["rotation_reason"],
            "management-key-missing",
        )
        self.assertEqual(
            summary["keys"][0]["provider_metadata"]["limit"],
            25.0,
        )
        self.assertIn(secret, self.secrets.values.values())
        self.assertNotIn(secret.encode(), self.database.read_bytes())

        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            key = connection.execute(
                "SELECT next_due, rotation_capability FROM keys"
            ).fetchone()
            version = connection.execute(
                """
                SELECT provider_resource_id, verified_at
                FROM rotation_versions
                """
            ).fetchone()
            audit_rows = connection.execute(
                "SELECT metadata_json FROM audit_events"
            ).fetchall()
        self.assertEqual(
            key["next_due"],
            "2027-01-08T08:00:00Z",
        )
        self.assertEqual(key["rotation_capability"], "automatic")
        self.assertTrue(version["provider_resource_id"])
        self.assertEqual(version["verified_at"], "2026-12-09T08:00:00Z")
        self.assertNotIn(secret, " ".join(row["metadata_json"] for row in audit_rows))

    def test_duplicate_key_rolls_back_without_storing_second_secret(self) -> None:
        self.add_openrouter_key()
        second_secret = "sk-or-v1-" + "b" * 32
        with self.assertRaises(OperatorKeyConflictError):
            self.service.add_key(
                self.token,
                key_name="openrouter-production",
                provider_id="openrouter",
                secret_value=second_secret,
                env_var=None,
                due_in_days=30,
            )
        self.assertEqual(len(self.secrets.values), 1)
        self.assertNotIn(second_secret, self.secrets.values.values())

    def test_manual_standby_is_staged_and_activated_with_cleanup_warning(self) -> None:
        first_secret = "manual-provider-" + "a" * 24
        second_secret = "manual-provider-" + "b" * 24
        self.service.add_key(
            self.token,
            key_name="manual-production",
            provider_id="example-provider",
            secret_value=first_secret,
            env_var="EXAMPLE_API_KEY",
            due_in_days=1,
        )
        self.clock.advance(days=2)
        self.assertEqual(
            self.service.summary(self.token)["counts"]["due"],
            1,
        )

        staged = self.service.stage_standby_key(
            self.token,
            selector="manual-production",
            secret_value=second_secret,
            note="replace before the Provider console cleanup",
        )
        self.assertEqual(staged["standby"]["version"], 2)
        summary = self.service.summary(self.token)
        self.assertEqual(summary["keys"][0]["standby"]["version"], 2)
        self.assertEqual(
            summary["keys"][0]["standby"]["note"],
            "replace before the Provider console cleanup",
        )
        self.assertNotIn(second_secret, json.dumps(summary))

        activated = self.service.activate_standby_key(
            self.token,
            selector="manual-production",
        )
        self.assertEqual(activated["rotation"]["active_version"], 2)
        self.assertEqual(
            activated["rotation"]["cleanup_state"],
            "provider-delete-required",
        )
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            key = connection.execute(
                "SELECT active_version, next_due FROM keys"
            ).fetchone()
            states = connection.execute(
                """
                SELECT version, state
                FROM rotation_versions
                ORDER BY version
                """
            ).fetchall()
        self.assertEqual(key["active_version"], 2)
        self.assertEqual(key["next_due"], "2026-12-12T08:00:00Z")
        self.assertEqual(
            [(row["version"], row["state"]) for row in states],
            [(1, "manual-retired"), (2, "active")],
        )

    def test_described_handoff_code_is_hash_only_and_revocable(self) -> None:
        self.add_openrouter_key()
        issued = self.service.issue_handoff_code(
            self.token,
            selector="openrouter-production",
            description="交给 makucut-keys 做零费用联调，仅限本次任务",
            ttl="30m",
        )
        code = str(issued["code"])
        self.assertTrue(code.startswith("krh1."))
        self.assertEqual(
            issued["code_delivery"]["state"],
            "shown-once",
        )
        summary = self.service.summary(self.token)
        encoded_summary = json.dumps(summary, sort_keys=True)
        self.assertNotIn(code, encoded_summary)
        self.assertEqual(
            summary["handoff_codes"][0]["description"],
            "交给 makucut-keys 做零费用联调，仅限本次任务",
        )
        with database_connection(
            self.database,
            read_only=True,
        ) as connection:
            code_row = connection.execute(
                "SELECT code_id, code_hash FROM handoff_codes"
            ).fetchone()
            description_row = connection.execute(
                "SELECT description FROM handoff_code_descriptions"
            ).fetchone()
        self.assertEqual(
            code_row["code_hash"],
            hashlib.sha256(code.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(
            description_row["description"],
            "交给 makucut-keys 做零费用联调，仅限本次任务",
        )
        stored_record = HandoffCodeRepository(self.database).list()[0]
        self.assertNotIn("description", stored_record.metadata())
        self.assertNotIn(code.encode(), self.database.read_bytes())

        revoked = self.service.revoke_handoff_code(
            self.token,
            code_id=code_row["code_id"],
        )
        self.assertEqual(revoked["handoff_code"]["status"], "revoked")
        self.assertNotIn(
            code,
            json.dumps(self.service.summary(self.token), sort_keys=True),
        )

    def test_rotation_output_omits_resource_ids_and_refreshes_due(
        self,
    ) -> None:
        self.add_openrouter_key()
        plan = self.service.plan_rotation(
            self.token,
            selector="openrouter-production",
        )
        self.assertNotIn("previous_key_id", json.dumps(plan))
        digest = plan["plan"]["plan_digest"]
        applied = self.service.apply_rotation(
            self.token,
            selector="openrouter-production",
            plan_digest=digest,
            idempotency_id="operator-test-0001",
        )
        encoded = json.dumps(applied)
        self.assertNotIn("must-not-return", encoded)
        self.assertEqual(applied["rotation"]["cleanup_state"], "revoked")
        self.assertEqual(
            applied["rotation"]["next_due"],
            "2027-01-08T08:00:00Z",
        )

    def test_description_rejects_obvious_credential_content(self) -> None:
        self.add_openrouter_key()
        with self.assertRaises(HandoffDescriptionInvalidError):
            self.service.issue_handoff_code(
                self.token,
                selector="openrouter-production",
                description="sk-or-v1-" + "x" * 32,
                ttl="30m",
            )


class FakeProviderTransport:
    def __init__(
        self,
        responses: Mapping[
            tuple[str, str],
            list[ProviderHttpResponse],
        ],
    ) -> None:
        self.responses = {
            key: list(value) for key, value in responses.items()
        }
        self.calls: list[tuple[str, str]] = []

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Mapping[str, object] | None = None,
    ) -> ProviderHttpResponse:
        del headers, body
        path = url.removeprefix("https://openrouter.ai/api/v1")
        self.calls.append((method, path))
        return self.responses[(method, path)].pop(0)


class OpenRouterInspectionTests(unittest.TestCase):
    def test_credentials_are_verified_and_resource_link_is_non_secret(self) -> None:
        transport = FakeProviderTransport(
            {
                ("GET", "/key"): [
                    ProviderHttpResponse(
                        status=200,
                        body={
                            "data": {
                                "is_management_key": False,
                                "is_provisioning_key": False,
                                "label": "sk-or-v1-prefix...suffix",
                                "limit": 20,
                                "limit_remaining": 19,
                                "usage": 1,
                                "workspace_id": "workspace-test",
                            }
                        },
                    )
                ],
                ("GET", "/keys"): [
                    ProviderHttpResponse(
                        status=200,
                        body={
                            "data": [
                                {
                                    "hash": "provider-resource-hash",
                                    "label": "sk-or-v1-prefix...suffix",
                                    "name": "Production",
                                    "workspace_id": "workspace-test",
                                }
                            ]
                        },
                    )
                ],
            }
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            management_credential=lambda: SecretMaterial(
                "synthetic-management-key"
            ),
        )
        inspection = adapter.inspect_credential(
            SecretMaterial("sk-or-v1-" + "s" * 32)
        )
        self.assertEqual(
            inspection.resource_id,
            "provider-resource-hash",
        )
        self.assertEqual(inspection.provider_name, "Production")
        self.assertNotIn("label", inspection.metadata)
        self.assertEqual(transport.calls, [("GET", "/key"), ("GET", "/keys")])

    def test_management_key_cannot_be_imported_as_a_regular_key(self) -> None:
        transport = FakeProviderTransport(
            {
                ("GET", "/key"): [
                    ProviderHttpResponse(
                        status=200,
                        body={
                            "data": {
                                "is_management_key": True,
                                "is_provisioning_key": False,
                            }
                        },
                    )
                ]
            }
        )
        adapter = OpenRouterRotationAdapter(
            transport=transport,
            management_credential=lambda: None,
        )
        with self.assertRaises(ProviderCredentialInvalidError):
            adapter.inspect_credential(
                SecretMaterial("management-key-value")
            )


class OperatorHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "state" / "state.db"
        self.clock = MutableClock()
        self.token = "http-operator-session-" + ("h" * 40)
        self.secrets = MemorySecretStore()
        self.inspector = StaticKeyInspector()
        self.session_manager = SessionManager(
            self.database,
            clock=self.clock,
            token_factory=lambda: self.token,
        )
        self.service = LocalOperatorService(
            self.database,
            authenticator=SuccessfulAuthenticator(),
            session_manager=self.session_manager,
            secret_store=self.secrets,
            keychain=self.secrets,
            key_inspector=self.inspector,
            rotation_service=RotationStub(),
            platform_name="Darwin",
            clock=self.clock,
        )
        self.server = make_operator_server(self.service, port=0)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )
        self.thread.start()
        self.port = int(self.server.server_address[1])

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(
        self,
        method: str,
        path: str,
        *,
        body: object | None = None,
        cookie: str | None = None,
        origin: bool = True,
        marker: bool = True,
    ) -> tuple[int, Mapping[str, str], str]:
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=5,
        )
        headers: dict[str, str] = {}
        if origin:
            headers["Origin"] = f"http://127.0.0.1:{self.port}"
        if marker:
            headers[REQUEST_MARKER] = "1"
        if cookie:
            headers["Cookie"] = cookie
        encoded: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            encoded = json.dumps(body).encode("utf-8")
        try:
            connection.request(method, path, body=encoded, headers=headers)
            response = connection.getresponse()
            data = response.read().decode("utf-8")
            return response.status, dict(response.getheaders()), data
        finally:
            connection.close()

    def login_cookie(self) -> str:
        status, headers, body = self.request(
            "POST",
            "/api/session/login",
            body={},
        )
        self.assertEqual(status, 200)
        self.assertNotIn(self.token, body)
        cookie = SimpleCookie(headers["Set-Cookie"])[SESSION_COOKIE]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Strict")
        return f"{SESSION_COOKIE}={cookie.value}"

    def test_page_and_write_flow_are_loopback_only_and_secret_safe(self) -> None:
        status, headers, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Keyrotator 本机控制台", page)
        self.assertIn("交接码", page)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

        status, _headers, body = self.request("GET", "/api/summary")
        self.assertEqual(status, 401)
        self.assertIn("AUTH_REQUIRED", body)
        status, _headers, body = self.request("GET", "/api/session")
        self.assertEqual(status, 401)
        self.assertIn("HUMAN_SESSION_REQUIRED", body)

        cookie = self.login_cookie()
        secret = "sk-or-v1-" + "q" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/keys",
            body={
                "key_name": "openrouter-http",
                "provider_id": "openrouter",
                "secret_value": secret,
                "env_var": "OPENROUTER_API_KEY",
                "due_in_days": 30,
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        self.assertNotIn(secret, body)

        status, _headers, body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        self.assertEqual(json.loads(body)["counts"]["total"], 1)

        second_secret = "sk-or-v1-" + "r" * 32
        status, _headers, body = self.request(
            "POST",
            "/api/keys",
            body={
                "key_name": "cross-origin",
                "provider_id": "openrouter",
                "secret_value": second_secret,
                "due_in_days": 30,
            },
            cookie=cookie,
            origin=False,
        )
        self.assertEqual(status, 403)
        self.assertNotIn(second_secret, body)
        self.assertEqual(len(self.secrets.values), 1)

    def test_handoff_code_can_be_issued_and_revoked_from_page(
        self,
    ) -> None:
        cookie = self.login_cookie()
        self.service.add_key(
            self.token,
            key_name="openrouter-handoff",
            provider_id="openrouter",
            secret_value="sk-or-v1-" + "t" * 32,
            due_in_days=30,
        )
        status, _headers, body = self.request(
            "POST",
            "/api/handoffs",
            body={
                "selector": "openrouter-handoff",
                "description": "交给受委托 Agent 做一次联调",
                "ttl": "30m",
            },
            cookie=cookie,
        )
        self.assertEqual(status, 201)
        payload = json.loads(body)
        code = payload["code"]
        code_id = payload["handoff_code"]["code_id"]
        self.assertTrue(code.startswith("krh1."))
        self.assertEqual(
            payload["handoff_code"]["description"],
            "交给受委托 Agent 做一次联调",
        )

        status, _headers, summary_body = self.request(
            "GET",
            "/api/summary",
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertNotIn(code, summary_body)
        self.assertEqual(
            json.loads(summary_body)["handoff_codes"][0]["description"],
            "交给受委托 Agent 做一次联调",
        )

        status, _headers, body = self.request(
            "POST",
            "/api/handoffs/revoke",
            body={"code_id": code_id},
            cookie=cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body)["handoff_code"]["status"],
            "revoked",
        )

    def test_host_header_and_request_size_are_rejected(self) -> None:
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=5,
        )
        try:
            connection.putrequest("GET", "/", skip_host=True)
            connection.putheader("Host", "example.com")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode("utf-8")
        finally:
            connection.close()
        self.assertEqual(response.status, 403)
        self.assertIn("OPERATOR_LOOPBACK_ONLY", body)

        cookie = self.login_cookie()
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=5,
        )
        try:
            connection.putrequest("POST", "/api/keys")
            connection.putheader(
                "Origin",
                f"http://127.0.0.1:{self.port}",
            )
            connection.putheader(REQUEST_MARKER, "1")
            connection.putheader("Cookie", cookie)
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", "70000")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode("utf-8")
        finally:
            connection.close()
        self.assertEqual(response.status, 413)
        self.assertIn("OPERATOR_REQUEST_TOO_LARGE", body)


class OperatorCommandTests(unittest.TestCase):
    def test_help_lists_operator_without_restoring_dashboard(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("operator", stdout.getvalue())

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            dashboard_code = main(["dashboard", "--json"])
        self.assertEqual(dashboard_code, 69)
        self.assertIn(
            "MAKUCUT_KEYS_LEGACY_SURFACE_REMOVED",
            stdout.getvalue(),
        )


if __name__ == "__main__":
    unittest.main()
