from __future__ import annotations

import json
import subprocess
import sys
from datetime import date
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from keyrotator.resources import (
    DASHBOARD_RESOURCE,
    read_resource_bytes,
    resource_exists,
)

from .actions import MANUAL_STANDBY_ACTIONS, action_ready, run_rotation_action
from .actions import STANDBY_HINTS, stage_standby_secret
from .balances import BalanceRateLimited, get_balances, refresh_balances
from .config import REGISTRY_PATH, makucut_root
from .coverage import get_assets
from .registry import (
    enrich_extra_keys,
    enrich_registry,
    load_registry,
    mark_rotated,
    set_channel_enabled,
    set_extra_enabled,
)
from .state import StateStore

def dashboard_registry() -> dict[str, object]:
    raw_registry = load_registry(REGISTRY_PATH)
    registry = enrich_registry(raw_registry)
    registry["makucut_root"] = str(makucut_root())
    optional_keys = []
    for extra in enrich_extra_keys(raw_registry):
        item = dict(extra)
        item.update({
            "last_rotated": None,
            "next_due": None,
            "age_days": None,
            "days_left": None,
            "rotation_status": "optional",
            "mandatory": False,
            "can_rotate": False,
            "can_stage": False,
            "needs_key_input": False,
            "action_hint": item.get("action_hint") or "Non-mandatory reserved key.",
            "rotation_guidance": item.get("rotation_guidance") or (
                "Check exposure, usage, and access scope before enabling; "
                "not part of the mandatory 30-day rotation."
            ),
        })
        optional_keys.append(item)
    registry["keys"].extend(optional_keys)
    registry["counts"]["optional"] = len(optional_keys)
    registry["counts"]["total"] += len(optional_keys)
    for item in registry["keys"]:
        if item.get("mandatory") is False:
            item["can_rotate"] = False
            item["can_stage"] = False
            item["needs_key_input"] = False
            continue
        action = item.get("automation")
        enabled = bool(item.get("enabled", True))
        ready = enabled and bool(action and action_ready(str(action)))
        item["can_rotate"] = ready
        item["can_stage"] = enabled and str(action) in MANUAL_STANDBY_ACTIONS
        item["needs_key_input"] = bool(
            item["can_stage"]
            and not ready
            and item["rotation_status"] in {"unknown", "due_soon", "overdue"}
        )
        if action == "deepseek_site" and not ready:
            item["action_hint"] = (
                "Create a new key in the DeepSeek console, then paste it here."
            )
        elif action in STANDBY_HINTS and not ready:
            item["action_hint"] = STANDBY_HINTS[action]
        elif action == "openrouter_business" and not ready:
            item["action_hint"] = (
                "Store the OpenRouter Management Key in Keychain "
                "io.keyrotator.makucut.intl.OPENROUTER_MANAGEMENT_KEY."
            )
        elif action == "cloudflare_ai" and not ready:
            item["action_hint"] = (
                "Install/sign in to cf and ensure cloudflare/workers-ai-policy.json exists."
            )
    return registry


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "MakucutKeyDashboard/0.1"

    def _send_json(self, payload: object, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self) -> None:
        body = read_resource_bytes(DASHBOARD_RESOURCE)
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/":
            self._send_html()
            return
        if path == "/api/keys":
            self._send_json(dashboard_registry())
            return
        if path == "/api/health":
            self._send_json({"ok": True})
            return
        if path == "/api/assets":
            self._send_json(get_assets())
            return
        if path == "/api/balances":
            self._send_json(get_balances())
            return
        self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _validate_csrf(self) -> bool:
        """Reject requests whose Origin/Referer don't match our own address."""
        # DNS rebinding: Host must be localhost or loopback IP
        host = self.headers.get("Host", "")
        if host:
            hostname = host.split(":")[0].strip()
            if hostname not in {"127.0.0.1", "::1", "localhost", "[::1]"}:
                return False
        origin = self.headers.get("Origin", "")
        if origin:
            parsed = urlparse(origin)
            if parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
                return False
            if parsed.port and parsed.port != self.server.server_address[1]:
                return False
        referer = self.headers.get("Referer", "")
        if referer:
            parsed = urlparse(referer)
            if parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
                return False
            if parsed.port and parsed.port != self.server.server_address[1]:
                return False
        # If neither Origin nor Referer is present, still allow (same-origin fetch
        # from the dashboard page served on localhost should always send one).
        if not origin and not referer:
            return False
        return True

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path not in {
            "/api/rotate",
            "/api/standby",
            "/api/enabled",
            "/api/extra-enabled",
            "/api/balances/refresh",
        }:
            self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            return
        if self.client_address[0] not in {"127.0.0.1", "::1"}:
            self._send_json({"error": "localhost only"}, HTTPStatus.FORBIDDEN)
            return
        if not self._validate_csrf():
            self._send_json({"error": "cross-origin request rejected"}, HTTPStatus.FORBIDDEN)
            return

        length = int(self.headers.get("Content-Length", "0"))
        if length > 64 * 1024:
            self._send_json({"error": "request too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send_json({"error": "invalid json"}, HTTPStatus.BAD_REQUEST)
            return

        key_id = payload.get("id")
        secret = payload.get("secret")

        if path == "/api/balances/refresh":
            try:
                payload = refresh_balances()
            except BalanceRateLimited as error:
                self._send_json(
                    {
                        "error": "balance refresh is rate limited",
                        "retry_after": error.retry_after,
                    },
                    HTTPStatus.TOO_MANY_REQUESTS,
                )
                return
            except (OSError, RuntimeError, ValueError) as error:
                self._send_json(
                    {"error": str(error) or "balance refresh failed"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            else:
                self._send_json(payload)
            return

        if path == "/api/extra-enabled":
            enabled = payload.get("enabled")
            if not isinstance(enabled, bool):
                self._send_json({"error": "enabled must be boolean"}, HTTPStatus.BAD_REQUEST)
                return
            with StateStore() as store:
                try:
                    set_extra_enabled(REGISTRY_PATH, str(key_id), enabled)
                except (KeyError, OSError) as error:
                    store.record(
                        "dashboard-extra-enabled",
                        "failed",
                        {"key_id": key_id},
                    )
                    self._send_json(
                        {"error": str(error) or "failed to update extra key"},
                        HTTPStatus.BAD_REQUEST,
                    )
                else:
                    store.record(
                        "dashboard-extra-enabled",
                        "success",
                        {"key_id": key_id, "enabled": enabled},
                    )
                    self._send_json({"ok": True, "enabled": enabled})
            return

        registry = dashboard_registry()
        item = next(
            (candidate for candidate in registry["keys"] if candidate["id"] == key_id),
            None,
        )
        if item is None:
            self._send_json({"error": "unknown key"}, HTTPStatus.NOT_FOUND)
            return

        if path == "/api/enabled":
            enabled = payload.get("enabled")
            if not isinstance(enabled, bool):
                self._send_json({"error": "enabled must be boolean"}, HTTPStatus.BAD_REQUEST)
                return
            with StateStore() as store:
                try:
                    set_channel_enabled(REGISTRY_PATH, str(key_id), enabled)
                except (KeyError, OSError) as error:
                    store.record(
                        "dashboard-set-enabled",
                        "failed",
                        {"key_id": key_id},
                    )
                    self._send_json(
                        {"error": str(error) or "failed to update enabled state"},
                        HTTPStatus.BAD_REQUEST,
                    )
                else:
                    store.record(
                        "dashboard-set-enabled",
                        "success",
                        {"key_id": key_id, "enabled": enabled},
                    )
                    self._send_json({"ok": True, "enabled": enabled})
            return

        if not bool(item.get("enabled", True)):
            self._send_json(
                {"error": "channel is disabled", "hint": "Enable the channel first."},
                HTTPStatus.CONFLICT,
            )
            return

        if path == "/api/standby":
            action = str(item.get("automation"))
            if not isinstance(secret, str) or action not in MANUAL_STANDBY_ACTIONS:
                self._send_json(
                    {"error": "manual standby rotation is not available"},
                    HTTPStatus.CONFLICT,
                )
                return
            with StateStore() as store:
                try:
                    service = stage_standby_secret(action, secret)
                except (KeyError, OSError, RuntimeError, ValueError) as error:
                    store.record(
                        "dashboard-stage-standby",
                        "failed",
                        {"key_id": key_id},
                    )
                    self._send_json(
                        {"error": str(error) or "standby key staging failed"},
                        HTTPStatus.BAD_REQUEST,
                    )
                else:
                    store.record(
                        "dashboard-stage-standby",
                        "success",
                        {"key_id": key_id},
                    )
                    self._send_json({"ok": True, "service": service})
            return

        if not item["can_rotate"]:
            self._send_json(
                {
                    "error": "automation not implemented",
                    "hint": item.get("action_hint", "Follow the runbook."),
                },
                HTTPStatus.CONFLICT,
            )
            return

        action = str(item.get("automation"))
        with StateStore() as store:
            try:
                output = run_rotation_action(action)
            except Exception as error:
                store.record(
                    f"dashboard-{action}",
                    "failed",
                    {"key_id": key_id, "error": str(error)[:500]},
                )
                self._send_json(
                    {"ok": False, "output": str(error)},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
            else:
                mark_rotated(REGISTRY_PATH, key_id, today=date.today())
                store.record(
                    f"dashboard-{action}",
                    "success",
                    {"key_id": key_id},
                )
                self._send_json({"ok": True, "output": output})

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[dashboard] {self.address_string()} {fmt % args}", file=sys.stderr)


def serve(host: str = "127.0.0.1", port: int = 8787) -> int:
    if not REGISTRY_PATH.is_file():
        print(f"missing registry: {REGISTRY_PATH}", file=sys.stderr)
        return 1
    if not resource_exists(DASHBOARD_RESOURCE):
        print(
            f"missing packaged dashboard: {DASHBOARD_RESOURCE}",
            file=sys.stderr,
        )
        return 1
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"Makucut key dashboard: http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0

