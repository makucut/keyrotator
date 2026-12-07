from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from makucut_keys.access import (
    create_grant,
    get_grant,
    inventory,
    resolve_access,
    revoke_grant,
    run_with_secret,
)
from makucut_keys.cli import build_parser
from makucut_keys.state import StateStore


REGISTRY = {
    "rotation_days": 30,
    "keys": [{
        "id": "openrouter-business",
        "provider": "OpenRouter",
        "label": "Business Key",
        "profiles": ["intl"],
        "env_var": "OPENROUTER_API_KEY",
        "last_rotated": "2026-12-06",
        "next_due": "2027-01-05",
    }],
    "extra_keys": [],
}


class FakeKeychain:
    def __init__(self, secret: str = "real-secret") -> None:
        self.secret = secret

    def exists(self, service: str) -> bool:
        return True

    def get_password(self, service: str) -> str:
        return self.secret


def write_registry(path: Path) -> Path:
    registry_path = path / "registry.json"
    registry_path.write_text(json.dumps(REGISTRY), encoding="utf-8")
    return registry_path


class AccessInventoryTests(unittest.TestCase):
    def test_inventory_returns_metadata_without_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            registry_path = write_registry(Path(temp_dir))
            payload = inventory(registry_path, keychain=FakeKeychain())
        self.assertEqual(payload["count"], 1)
        item = payload["keys"][0]
        self.assertEqual(item["key_id"], "openrouter-business")
        self.assertEqual(item["env_var"], "OPENROUTER_API_KEY")
        self.assertEqual(item["availability"]["intl"], "keychain")
        self.assertNotIn("real-secret", json.dumps(payload))

    def test_provider_resolution_matches_openrouter(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            registry_path = write_registry(Path(temp_dir))
            item, env_var = resolve_access(
                provider="openrouter",
                profile="intl",
                registry_path=registry_path,
            )
        self.assertEqual(item["id"], "openrouter-business")
        self.assertEqual(env_var, "OPENROUTER_API_KEY")


class AccessGrantTests(unittest.TestCase):
    def test_grant_lifecycle_and_scopes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "grants.json"
            now = datetime(2026, 12, 6, tzinfo=UTC)
            grant = create_grant(
                agent="opencode",
                profile="intl",
                providers=["OpenRouter"],
                ttl="2h",
                path=path,
                now=now,
            )
            found = get_grant(grant["grant_id"], path=path, now=now + timedelta(minutes=1))
            self.assertEqual(found["providers"], ["openrouter"])
            revoked = revoke_grant(grant["grant_id"], path=path, now=now + timedelta(minutes=2))
            self.assertTrue(revoked["revoked_at"])
            with self.assertRaises(PermissionError):
                get_grant(grant["grant_id"], path=path, now=now + timedelta(minutes=3))
            self.assertLessEqual(path.stat().st_mode & 0o777, 0o600)


class AccessExecTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.registry_path = write_registry(Path(self.temp.name))
        self.state_path = Path(self.temp.name) / "state.db"
        self.store = StateStore(self.state_path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_exec_injects_key_and_redacts_audit(self) -> None:
        captured: dict[str, object] = {}

        def runner(command: list[str], env: dict[str, str]):
            captured["env_value"] = env["OPENROUTER_API_KEY"]
            return SimpleNamespace(returncode=0, stdout=b"ok\n", stderr=b"")

        exit_code = run_with_secret(
            provider="openrouter",
            profile="intl",
            command=["/usr/bin/env"],
            registry_path=self.registry_path,
            keychain=FakeKeychain(),
            store=self.store,
            runner=runner,
            force_grant=True,
        )
        self.assertEqual(exit_code, 0)
        self.assertEqual(captured["env_value"], "real-secret")
        record = self.store.recent(1)[0]
        self.assertEqual(record["action"], "secret-exec")
        self.assertEqual(record["metadata"]["source"], "keychain")
        self.assertEqual(record["metadata"]["command"], ["/usr/bin/env"])
        self.assertNotIn("real-secret", json.dumps(record))

    def test_exec_suppresses_leaked_output(self) -> None:
        def runner(_: list[str], __: dict[str, str]):
            return SimpleNamespace(returncode=0, stdout=b"value=real-secret\n", stderr=b"")

        exit_code = run_with_secret(
            provider="openrouter",
            profile="intl",
            command=["leak"],
            registry_path=self.registry_path,
            keychain=FakeKeychain(),
            store=self.store,
            runner=runner,
            force_grant=True,
        )
        self.assertEqual(exit_code, 126)
        record = self.store.recent(1)[0]
        self.assertTrue(record["metadata"]["output_suppressed"])
        self.assertNotIn("real-secret", json.dumps(record))

    def test_exec_parser_accepts_separator(self) -> None:
        args = build_parser().parse_args([
            "exec", "--profile", "intl", "--provider", "openrouter",
            "--", "/usr/bin/env",
        ])
        self.assertEqual(args.command, ["--", "/usr/bin/env"])


if __name__ == "__main__":
    unittest.main()
