from __future__ import annotations

import json
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import IO, Any, Mapping
from urllib.parse import urlparse

from keyrotator.auth.session import (
    HumanSessionExpiredError,
    HumanSessionInvalidError,
    HumanSessionRequiredError,
    HumanSessionRevokedError,
)
from keyrotator.auth.agents import AgentNameInvalidError
from keyrotator.auth.policy import AgentPolicyError
from keyrotator.errors import (
    AuthorizationRequiredError,
    IdempotencyConflictError,
    KeyrotatorError,
    StalePlanError,
)
from keyrotator.operator.service import (
    LocalOperatorService,
    OpenRouterManagementKeyInvalidError,
    OperatorAuthenticationFailedError,
    OperatorInputInvalidError,
    OperatorKeyConflictError,
    OperatorKeyValidationError,
    OperatorRequestTooLargeError,
    OperatorRotationUnavailableError,
    RotationAdapterConflictError,
    RotationAdapterInvalidError,
    RotationBindingInvalidError,
)
from keyrotator.operator.groups import (
    KeyGroupInvalidError,
    KeyGroupNotFoundError,
)
from keyrotator.resources import OPERATOR_PAGE_RESOURCE, read_resource_bytes
from keyrotator.state.agents import (
    AgentNameConflictError,
    AgentNotFoundError,
    AgentUnavailableError,
)


SESSION_COOKIE = "keyrotator_operator_session"
REQUEST_MARKER = "X-Keyrotator-Request"
MAX_REQUEST_BYTES = 64 * 1024
LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PORT = 8766


class OperatorHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        service: LocalOperatorService,
        page: bytes,
    ) -> None:
        self.service = service
        self.page = page
        self.write_lock = threading.Lock()
        super().__init__(server_address, handler)


class OperatorRequestHandler(BaseHTTPRequestHandler):
    server_version = "KeyrotatorOperator/0.1"
    sys_version = ""

    @property
    def operator_server(self) -> OperatorHTTPServer:
        return self.server  # type: ignore[return-value]

    def version_string(self) -> str:
        return self.server_version

    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def _expected_host(self) -> str:
        return f"{LOOPBACK_HOST}:{self.operator_server.server_address[1]}"

    def _request_is_local(self) -> bool:
        client_host = self.client_address[0]
        request_host = self.headers.get("Host", "").strip().casefold()
        return (
            client_host == LOOPBACK_HOST
            and request_host == self._expected_host().casefold()
        )

    def _write_origin_is_valid(self) -> bool:
        expected_origin = f"http://{self._expected_host()}"
        return (
            self.headers.get("Origin", "").strip() == expected_origin
            and self.headers.get(REQUEST_MARKER, "").strip() == "1"
        )

    def _security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        self.send_header(
            "Content-Security-Policy",
            (
                "default-src 'none'; "
                "script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; "
                "connect-src 'self'; "
                "img-src 'none'; "
                "font-src 'none'; "
                "base-uri 'none'; "
                "form-action 'self'; "
                "frame-ancestors 'none'"
            ),
        )

    def _send_bytes(
        self,
        body: bytes,
        *,
        status: int = HTTPStatus.OK,
        content_type: str,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        payload: object,
        *,
        status: int = HTTPStatus.OK,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        body = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        self._send_bytes(
            body,
            status=status,
            content_type="application/json; charset=utf-8",
            extra_headers=extra_headers,
        )

    def _send_error(
        self,
        error: Exception,
        *,
        status: int | None = None,
    ) -> None:
        if isinstance(error, KeyrotatorError):
            payload = error.as_dict()
        else:
            payload = {
                "ok": False,
                "error": "OPERATOR_REQUEST_FAILED",
                "message": "the local operator request failed",
            }
        if status is None:
            status = self._status_for_error(error)
        self._send_json(payload, status=status)

    @staticmethod
    def _status_for_error(error: Exception) -> int:
        if isinstance(
            error,
            (
                AuthorizationRequiredError,
                HumanSessionExpiredError,
                HumanSessionInvalidError,
                HumanSessionRequiredError,
                HumanSessionRevokedError,
            ),
        ):
            return HTTPStatus.UNAUTHORIZED
        if isinstance(error, OperatorAuthenticationFailedError):
            return HTTPStatus.FORBIDDEN
        if isinstance(error, OperatorRequestTooLargeError):
            return HTTPStatus.REQUEST_ENTITY_TOO_LARGE
        if isinstance(error, OperatorInputInvalidError):
            return HTTPStatus.BAD_REQUEST
        if isinstance(error, OperatorKeyConflictError):
            return HTTPStatus.CONFLICT
        if isinstance(error, OperatorKeyValidationError):
            return HTTPStatus.UNPROCESSABLE_ENTITY
        if isinstance(error, OpenRouterManagementKeyInvalidError):
            return HTTPStatus.UNPROCESSABLE_ENTITY
        if isinstance(
            error,
            (RotationAdapterInvalidError, RotationBindingInvalidError),
        ):
            return HTTPStatus.UNPROCESSABLE_ENTITY
        if isinstance(error, RotationAdapterConflictError):
            return HTTPStatus.CONFLICT
        if isinstance(error, OperatorRotationUnavailableError):
            return HTTPStatus.CONFLICT
        if isinstance(error, KeyGroupInvalidError):
            return HTTPStatus.BAD_REQUEST
        if isinstance(error, KeyGroupNotFoundError):
            return HTTPStatus.NOT_FOUND
        if isinstance(
            error,
            (AgentNameInvalidError, AgentPolicyError),
        ):
            return HTTPStatus.BAD_REQUEST
        if isinstance(error, AgentNameConflictError):
            return HTTPStatus.CONFLICT
        if isinstance(error, AgentNotFoundError):
            return HTTPStatus.NOT_FOUND
        if isinstance(error, AgentUnavailableError):
            return HTTPStatus.CONFLICT
        if isinstance(error, (IdempotencyConflictError, StalePlanError)):
            return HTTPStatus.CONFLICT
        if isinstance(error, KeyrotatorError):
            return HTTPStatus.BAD_REQUEST
        return HTTPStatus.INTERNAL_SERVER_ERROR

    def _session_token(self) -> str | None:
        cookie_header = self.headers.get("Cookie", "")
        for part in cookie_header.split(";"):
            name, separator, value = part.strip().partition("=")
            if separator and name == SESSION_COOKIE:
                return value
        return None

    def _require_local(self) -> bool:
        if self._request_is_local():
            return True
        self._send_json(
            {
                "ok": False,
                "error": "OPERATOR_LOOPBACK_ONLY",
                "message": "this page is available only on 127.0.0.1",
            },
            status=HTTPStatus.FORBIDDEN,
        )
        return False

    def do_GET(self) -> None:  # noqa: N802
        if not self._require_local():
            return
        path = urlparse(self.path).path
        if path == "/":
            self._send_bytes(
                self.operator_server.page,
                content_type="text/html; charset=utf-8",
            )
            return
        if path == "/api/health":
            self._send_json({"ok": True, "loopback_only": True})
            return
        if path == "/api/session":
            try:
                payload = self.operator_server.service.session(
                    self._session_token()
                )
            except KeyrotatorError as error:
                self._send_error(error)
                return
            except Exception:
                self._send_error(
                    RuntimeError("session lookup failed"),
                    status=HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json({"ok": True, **payload})
            return
        if path == "/api/summary":
            try:
                payload = self.operator_server.service.summary(
                    self._session_token()
                )
            except KeyrotatorError as error:
                self._send_error(error)
                return
            except Exception:
                self._send_error(
                    RuntimeError("operator summary failed"),
                    status=HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json(payload)
            return
        if path == "/favicon.ico":
            self._send_bytes(
                b"",
                status=HTTPStatus.NO_CONTENT,
                content_type="image/x-icon",
            )
            return
        self._send_json(
            {
                "ok": False,
                "error": "OPERATOR_NOT_FOUND",
                "message": "not found",
            },
            status=HTTPStatus.NOT_FOUND,
        )

    def _read_json_body(self) -> dict[str, object]:
        content_type = self.headers.get("Content-Type", "")
        if not content_type.casefold().startswith("application/json"):
            raise OperatorInputInvalidError(
                "the request must use application/json"
            )
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise OperatorInputInvalidError(
                "the request length is required"
            )
        try:
            length = int(raw_length)
        except ValueError:
            raise OperatorInputInvalidError(
                "the request length is invalid"
            ) from None
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise OperatorRequestTooLargeError(
                "the request is too large"
            )
        body = self.rfile.read(length)
        if not body:
            return {}
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise OperatorInputInvalidError(
                "the request body is invalid"
            ) from None
        if not isinstance(payload, dict):
            raise OperatorInputInvalidError(
                "the request body must be an object"
            )
        return payload

    def do_POST(self) -> None:  # noqa: N802
        if not self._require_local():
            return
        if not self._write_origin_is_valid():
            self._send_json(
                {
                    "ok": False,
                    "error": "OPERATOR_ORIGIN_REJECTED",
                    "message": "cross-origin requests are rejected",
                },
                status=HTTPStatus.FORBIDDEN,
            )
            return
        try:
            payload = self._read_json_body()
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("local authentication failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return

        path = urlparse(self.path).path
        token = self._session_token()
        service = self.operator_server.service
        if path == "/api/session/login":
            self._login(service)
            return
        if path == "/api/session/logout":
            self._logout(service, token)
            return
        if path == "/api/keys":
            self._add_key(service, token, payload)
            return
        if path == "/api/keys/update":
            self._update_key(service, token, payload)
            return
        if path == "/api/keys/delete":
            self._delete_key(service, token, payload)
            return
        if path == "/api/rotation/plan":
            self._plan(service, token, payload)
            return
        if path == "/api/rotation/apply":
            self._apply(service, token, payload)
            return
        if path == "/api/rotation/run-due":
            self._run_due(service, token, payload)
            return
        if path == "/api/rotation/adapters":
            self._create_adapter(service, token, payload)
            return
        if path == "/api/rotation/adapters/remove":
            self._remove_adapter(service, token, payload)
            return
        if path == "/api/standby/stage":
            self._stage_standby(service, token, payload)
            return
        if path == "/api/standby/activate":
            self._activate_standby(service, token, payload)
            return
        if path == "/api/handoffs":
            self._issue_handoff(service, token, payload)
            return
        if path == "/api/handoffs/revoke":
            self._revoke_handoff(service, token, payload)
            return
        if path == "/api/management/openrouter":
            self._set_management_key(service, token, payload)
            return
        if path == "/api/management/openrouter/remove":
            self._remove_management_key(service, token)
            return
        if path == "/api/groups":
            self._replace_group(service, token, payload)
            return
        if path == "/api/groups/delete":
            self._delete_group(service, token, payload)
            return
        if path == "/api/agents/register":
            self._register_agent(service, token, payload)
            return
        if path == "/api/agents/enrollments":
            self._create_agent_enrollment(service, token, payload)
            return
        if path == "/api/agents/enrollments/revoke":
            self._revoke_agent_enrollment(service, token, payload)
            return
        if path == "/api/agents/authorize":
            self._authorize_agent(service, token, payload)
            return
        if path == "/api/agents/authorize/clear":
            self._clear_agent_authorization(service, token, payload)
            return
        if path == "/api/agents/enrollments/receive-code":
            self._issue_enrollment_receive_code(service, token, payload)
            return
        if path == "/api/agents/credentials/handoff":
            self._issue_agent_credential_handoff(service, token, payload)
            return
        self._send_json(
            {
                "ok": False,
                "error": "OPERATOR_NOT_FOUND",
                "message": "not found",
            },
            status=HTTPStatus.NOT_FOUND,
        )

    def _login(self, service: LocalOperatorService) -> None:
        try:
            token, session = service.login()
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("local authentication failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        max_age = max(
            0,
            int(session["remaining_seconds"]),
        )
        cookie = (
            f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={max_age}"
        )
        self._send_json(
            {"ok": True, **session},
            extra_headers={"Set-Cookie": cookie},
        )

    def _logout(
        self,
        service: LocalOperatorService,
        token: str | None,
    ) -> None:
        try:
            payload = service.logout(token)
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("session logout failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        cookie = (
            f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; "
            "Path=/; Max-Age=0"
        )
        self._send_json(
            {"ok": True, **payload},
            extra_headers={"Set-Cookie": cookie},
        )

    def _add_key(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.add_key(
                    token,
                    key_name=payload.get("key_name"),
                    provider_id=payload.get("provider_id"),
                    secret_value=payload.get("secret_value"),
                    adapter_id=payload.get("adapter_id"),
                    env_var=payload.get("env_var"),
                    due_in_days=payload.get("due_in_days", 30),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("operator storage failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _update_key(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.update_key_metadata(
                    token,
                    selector=payload.get("selector"),
                    key_name=payload.get("key_name"),
                    label=payload.get("label"),
                    env_var=payload.get("env_var", ""),
                    adapter_id=payload.get("adapter_id"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("key metadata update failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _delete_key(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.delete_key(
                    token,
                    selector=payload.get("selector"),
                    confirm=payload.get("confirm") is True,
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("key deletion failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _create_adapter(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.create_rotation_adapter(
                    token,
                    adapter_name=payload.get("adapter_name"),
                    provider_preset_id=payload.get("provider_preset_id"),
                    secret_value=payload.get("secret_value"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("rotation adapter creation failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _remove_adapter(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.remove_rotation_adapter(
                    token,
                    adapter_id=payload.get("adapter_id"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("rotation adapter removal failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _run_due(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.run_due_rotations(
                    token,
                    limit=payload.get("limit", 10),
                    dry_run=payload.get("dry_run", False),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("due rotation scan failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _plan(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.plan_rotation(
                    token,
                    selector=payload.get("selector"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("operator rotation failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _stage_standby(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.stage_standby_key(
                    token,
                    selector=payload.get("selector"),
                    secret_value=payload.get("secret_value"),
                    note=payload.get("note"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("standby storage failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _activate_standby(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.activate_standby_key(
                    token,
                    selector=payload.get("selector"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("standby activation failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _issue_handoff(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.issue_handoff_code(
                    token,
                    selector=payload.get("selector"),
                    description=payload.get("description"),
                    ttl=payload.get("ttl", "8h"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("handoff code creation failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _revoke_handoff(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.revoke_handoff_code(
                    token,
                    code_id=payload.get("code_id"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("handoff code revocation failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _apply(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.apply_rotation(
                    token,
                    selector=payload.get("selector"),
                    plan_digest=payload.get("plan_digest"),
                    idempotency_id=payload.get("idempotency_id"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("operator rotation failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _set_management_key(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.set_openrouter_management_key(
                    token,
                    secret_value=payload.get("secret_value"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("management key storage failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _remove_management_key(
        self,
        service: LocalOperatorService,
        token: str | None,
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.remove_openrouter_management_key(token)
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("management key removal failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _replace_group(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.replace_key_group(
                    token,
                    name=payload.get("name"),
                    key_ids=payload.get("key_ids"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("key group storage failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _delete_group(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.delete_key_group(
                    token,
                    name=payload.get("name"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("key group deletion failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _register_agent(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.register_agent(
                    token,
                    name=payload.get("name"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("agent registration failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _create_agent_enrollment(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.create_agent_enrollment(
                    token,
                    agent_name=payload.get("agent_name"),
                    group_name=payload.get("group_name"),
                    allowed_actions=payload.get("allowed_actions"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("agent enrollment failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _issue_enrollment_receive_code(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        ttl = payload.get("ttl_seconds", 600)
        try:
            with self.operator_server.write_lock:
                result = service.issue_agent_enrollment_receive_code(
                    token,
                    enrollment_id=payload.get("enrollment_id"),
                    ttl_seconds=(ttl if isinstance(ttl, int) else 600),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("authorization handoff issuance failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def _revoke_agent_enrollment(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.revoke_agent_enrollment(
                    token,
                    enrollment_id=payload.get("enrollment_id"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("agent enrollment revocation failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _authorize_agent(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.authorize_agent_group(
                    token,
                    agent_name=payload.get("agent_name"),
                    group_name=payload.get("group_name"),
                    allowed_actions=payload.get("allowed_actions"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("agent authorization failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _clear_agent_authorization(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        try:
            with self.operator_server.write_lock:
                result = service.clear_agent_authorization(
                    token,
                    agent_name=payload.get("agent_name"),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("agent authorization clear failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result)

    def _issue_agent_credential_handoff(
        self,
        service: LocalOperatorService,
        token: str | None,
        payload: Mapping[str, object],
    ) -> None:
        ttl = payload.get("ttl_seconds", 600)
        try:
            with self.operator_server.write_lock:
                result = service.issue_agent_credential_handoff(
                    token,
                    agent_name=payload.get("agent_name"),
                    ttl_seconds=(ttl if isinstance(ttl, int) else 600),
                )
        except KeyrotatorError as error:
            self._send_error(error)
            return
        except Exception:
            self._send_error(
                RuntimeError("authorization handoff issuance failed"),
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )
            return
        self._send_json(result, status=HTTPStatus.CREATED)

    def do_OPTIONS(self) -> None:  # noqa: N802
        if not self._require_local():
            return
        self._send_json(
            {
                "ok": False,
                "error": "METHOD_NOT_ALLOWED",
                "message": "cross-origin requests are unsupported",
            },
            status=HTTPStatus.METHOD_NOT_ALLOWED,
            extra_headers={"Allow": "GET, POST"},
        )

    def do_PUT(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def _method_not_allowed(self) -> None:
        if not self._require_local():
            return
        self._send_json(
            {
                "ok": False,
                "error": "METHOD_NOT_ALLOWED",
                "message": "method not allowed",
            },
            status=HTTPStatus.METHOD_NOT_ALLOWED,
            extra_headers={"Allow": "GET, POST"},
        )


def make_operator_server(
    service: LocalOperatorService,
    *,
    port: int,
    page: bytes | None = None,
) -> OperatorHTTPServer:
    if not 0 <= port <= 65_535:
        raise ValueError("port must be between 0 and 65535")
    active_page = page or read_resource_bytes(OPERATOR_PAGE_RESOURCE)
    return OperatorHTTPServer(
        (LOOPBACK_HOST, port),
        OperatorRequestHandler,
        service=service,
        page=active_page,
    )


def serve_operator(
    *,
    service: LocalOperatorService | None = None,
    port: int = DEFAULT_PORT,
    open_browser: bool = False,
    auto_rotate: bool = False,
    auto_rotate_interval_seconds: int = 300,
    stdout: IO[str] | None = None,
    stderr: IO[str] | None = None,
    browser_open: Any | None = None,
) -> int:
    output = stdout or sys.stdout
    error_output = stderr or sys.stderr
    if auto_rotate_interval_seconds < 60:
        print(
            "keyrotator operator: auto-rotate interval must be at least 60 seconds",
            file=error_output,
        )
        return 1
    active_service = service or LocalOperatorService()
    try:
        server = make_operator_server(
            active_service,
            port=port,
        )
    except (OSError, ValueError) as error:
        print(f"keyrotator operator: {error}", file=error_output)
        return 1

    host, active_port = server.server_address[:2]
    url = f"http://{host}:{active_port}"
    print(f"keyrotator operator: {url}", file=output, flush=True)
    print(
        "本机页面仅监听 127.0.0.1；按 Ctrl+C 关闭。",
        file=output,
        flush=True,
    )
    if open_browser:
        opener = browser_open or webbrowser.open
        try:
            opener(url, new=2)
        except Exception:
            print(
                f"无法自动打开浏览器，请手动访问 {url}",
                file=error_output,
                flush=True,
            )
    scheduler_stop = threading.Event()
    scheduler_thread: threading.Thread | None = None
    if auto_rotate:
        def run_scheduler() -> None:
            while not scheduler_stop.is_set():
                try:
                    with server.write_lock:
                        active_service.run_due_rotations_unattended()
                except Exception:
                    print(
                        "keyrotator operator: automatic rotation scan failed",
                        file=error_output,
                        flush=True,
                    )
                if scheduler_stop.wait(auto_rotate_interval_seconds):
                    break

        scheduler_thread = threading.Thread(
            target=run_scheduler,
            name="keyrotator-auto-rotation",
            daemon=True,
        )
        scheduler_thread.start()
        print(
            f"自动轮转已启用，每 {auto_rotate_interval_seconds} 秒检查一次。",
            file=output,
            flush=True,
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        scheduler_stop.set()
        if scheduler_thread is not None:
            scheduler_thread.join(timeout=5)
        server.server_close()
    return 0
