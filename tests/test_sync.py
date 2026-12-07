from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from makucut_keys.sync import (
    SyncRunner,
    _merge_registry,
    _parse_rotation_date,
)


class FakeKeychain:
    def __init__(self, values: dict[str, str]) -> None:
        self.values = values

    def exists(self, service: str) -> bool:
        return service in self.values

    def get_password(self, service: str) -> str:
        return self.values[service]

    def set_password(self, service: str, value: str, *, label: str, comment: str) -> None:
        self.values[service] = value


class FakeRunner:
    def __init__(
        self,
        remote_values: dict[str, str],
        remote_registry: dict | None = None,
    ) -> None:
        self.remote_values = remote_values
        self.remote_registry = remote_registry
        self.written: list[tuple[str, str]] = []

    def __call__(self, command, **kwargs):
        if command[0] == "ssh":
            rest = command[2:]
            if rest[:2] == ["security", "find-generic-password"]:
                service = rest[rest.index("-s") + 1]
                if service in self.remote_values:
                    return subprocess.CompletedProcess(
                        command, 0, stdout=self.remote_values[service] + "\n", stderr=""
                    )
                return subprocess.CompletedProcess(command, 44, stdout="", stderr="not found")
            if rest[:1] == ["security"] and "-i" in rest:
                text = kwargs.get("input_text", "")
                self.written.append(("keychain", text))
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if rest[:2] == ["security", "add-generic-password"]:
                text = kwargs.get("input_text", "")
                self.written.append(("keychain", text))
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if rest[:2] == ["cat"] and "rotation-registry.json" in rest[-1]:
                if self.remote_registry:
                    return subprocess.CompletedProcess(
                        command, 0, stdout=json.dumps(self.remote_registry), stderr=""
                    )
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="no file")
            if rest[:1] == ["tee"]:
                text = kwargs.get("input_text", "")
                self.written.append(("registry", text))
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")


class TestParseRotationDate(unittest.TestCase):
    def test_valid_date(self):
        self.assertEqual(_parse_rotation_date("2026-12-06").isoformat(), "2026-12-06")

    def test_invalid_date(self):
        self.assertIsNone(_parse_rotation_date("not-a-date"))
        self.assertIsNone(_parse_rotation_date(None))
        self.assertIsNone(_parse_rotation_date(123))


class TestMergeRegistry(unittest.TestCase):
    def test_remote_newer_wins(self):
        local = {"keys": [{"id": "a", "last_rotated": "2026-12-01"}]}
        remote = {"keys": [{"id": "a", "last_rotated": "2026-12-06", "next_due": "2027-01-05"}]}
        merged, changes = _merge_registry(local, remote)
        self.assertEqual(merged["keys"][0]["last_rotated"], "2026-12-06")
        self.assertEqual(len(changes), 1)

    def test_local_newer_kept(self):
        local = {"keys": [{"id": "a", "last_rotated": "2026-12-06"}]}
        remote = {"keys": [{"id": "a", "last_rotated": "2026-12-01"}]}
        merged, changes = _merge_registry(local, remote)
        self.assertEqual(merged["keys"][0]["last_rotated"], "2026-12-06")
        self.assertEqual(len(changes), 0)


class TestSyncPlan(unittest.TestCase):
    def _make_runner(
        self,
        local_values: dict[str, str],
        remote_values: dict[str, str],
        tmp: str,
        remote_registry: dict | None = None,
    ) -> SyncRunner:
        from makucut_keys.config import KEYCHAIN_SERVICES

        keychain = FakeKeychain(local_values)
        runner = FakeRunner(remote_values, remote_registry)
        return SyncRunner(
            "test@remote",
            keychain=keychain,
            registry_path=Path(tmp) / "rotation-registry.json",
            runner=runner,
        )

    def test_same_values_are_skipped(self):
        with TemporaryDirectory() as tmp:
            runner = self._make_runner(
                {"svc-a": "same-value"},
                {"svc-a": "same-value"},
                tmp,
            )
            actions = runner.plan()
            self.assertEqual(actions[0].direction, "same")

    def test_only_local_pushes(self):
        with TemporaryDirectory() as tmp:
            # Use a service that both local and remote know about
            from makucut_keys.sync import KEYCHAIN_SERVICES
            svc = "io.keyrotator.cloudflare.workers-ai"
            runner = self._make_runner({svc: "local-val"}, {}, tmp)
            actions = runner.plan()
            match = [a for a in actions if a.service == svc]
            self.assertEqual(match[0].direction, "push")

    def test_only_remote_pulls(self):
        with TemporaryDirectory() as tmp:
            from makucut_keys.sync import KEYCHAIN_SERVICES
            svc = "io.keyrotator.cloudflare.workers-ai"
            runner = self._make_runner({}, {svc: "remote-val"}, tmp)
            actions = runner.plan()
            match = [a for a in actions if a.service == svc]
            self.assertEqual(match[0].direction, "pull")

    def test_different_values_with_registry_date_pushes(self):
        with TemporaryDirectory() as tmp:
            from makucut_keys.sync import KEYCHAIN_SERVICES
            svc = "io.keyrotator.cloudflare.workers-ai"  # cloudflare workers-ai -> cloudflare-ai
            registry_path = Path(tmp) / "rotation-registry.json"
            registry_path.write_text(json.dumps({
                "version": 1,
                "keys": [{"id": "cloudflare-ai", "last_rotated": "2026-12-06"}],
                "extra_keys": [],
            }), encoding="utf-8")
            keychain = FakeKeychain({svc: "new-local"})
            remote_runner = FakeRunner({svc: "old-remote"})
            runner = SyncRunner(
                "test@remote",
                keychain=keychain,
                registry_path=registry_path,
                runner=remote_runner,
            )
            actions = runner.plan()
            match = [a for a in actions if a.service == svc]
            self.assertEqual(match[0].direction, "push")
            self.assertIn("registry date", match[0].reason)

    def test_different_values_no_registry_date_skips(self):
        with TemporaryDirectory() as tmp:
            from makucut_keys.sync import KEYCHAIN_SERVICES
            svc = "io.keyrotator.makucut.deepseek.active"  # some service without key id mapping
            keychain = FakeKeychain({svc: "local"})
            remote_runner = FakeRunner({svc: "remote"})
            runner = SyncRunner(
                "test@remote",
                keychain=keychain,
                registry_path=Path(tmp) / "no-registry.json",
                runner=remote_runner,
            )
            actions = runner.plan()
            match = [a for a in actions if a.service == svc]
            self.assertEqual(match[0].direction, "skip")

    def test_force_push_overrides(self):
        with TemporaryDirectory() as tmp:
            from makucut_keys.sync import KEYCHAIN_SERVICES
            svc = "io.keyrotator.cloudflare.workers-ai"
            keychain = FakeKeychain({svc: "local"})
            remote_runner = FakeRunner({svc: "remote"})
            runner = SyncRunner(
                "test@remote",
                keychain=keychain,
                registry_path=Path(tmp) / "no-registry.json",
                runner=remote_runner,
            )
            actions = runner.plan(direction="push")
            match = [a for a in actions if a.service == svc]
            self.assertEqual(match[0].direction, "push")


class TestSyncExecute(unittest.TestCase):
    def test_dry_run_does_not_write(self):
        with TemporaryDirectory() as tmp:
            from makucut_keys.sync import KEYCHAIN_SERVICES
            svc = "io.keyrotator.cloudflare.workers-ai"
            keychain = FakeKeychain({svc: "local"})
            remote_runner = FakeRunner({}, remote_registry=None)
            runner = SyncRunner(
                "test@remote",
                keychain=keychain,
                registry_path=Path(tmp) / "no-registry.json",
                runner=remote_runner,
            )
            actions = runner.plan()
            applied = runner.execute(actions, dry_run=True)
            pushed = [a for a in applied if a.direction == "push"]
            self.assertEqual(len(remote_runner.written), 0)
            self.assertTrue(all(a.direction in ("push", "same", "skip", "pull") for a in applied))

    def test_push_writes_remote(self):
        with TemporaryDirectory() as tmp:
            from makucut_keys.sync import KEYCHAIN_SERVICES
            svc = "io.keyrotator.cloudflare.workers-ai"
            keychain = FakeKeychain({svc: "local-value"})
            remote_runner = FakeRunner({})
            runner = SyncRunner(
                "test@remote",
                keychain=keychain,
                registry_path=Path(tmp) / "no-registry.json",
                runner=remote_runner,
            )
            actions = runner.plan()
            applied = runner.execute(actions)
            pushed = [a for a in applied if a.direction == "pushed"]
            self.assertEqual(len(pushed), 1)
            self.assertGreater(len(remote_runner.written), 0)


if __name__ == "__main__":
    unittest.main()
