from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any

from keyrotator import __version__


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "installed" / "generic-contract.json"
TIMESTAMP = "2026-12-09T00:00:00+00:00"


def _credential(agent_id: str, secret: str) -> str:
    return f"kra1.{agent_id}.{secret}"


def _credential_material(
    agent_id: str,
    secret: str,
) -> tuple[str, str]:
    salt = hashlib.sha256(f"salt:{agent_id}".encode("ascii")).hexdigest()
    digest = hashlib.scrypt(
        secret.encode("ascii"),
        salt=bytes.fromhex(salt),
        n=2**14,
        r=8,
        p=1,
        dklen=32,
        maxmem=64 * 1024 * 1024,
    )
    return salt, digest.hex()


def _ignore_build_artifacts(
    _directory: str,
    names: list[str],
) -> set[str]:
    return {
        name
        for name in names
        if name
        in {
            ".git",
            ".venv",
            "build",
            "dist",
            "__pycache__",
        }
        or name.endswith(".egg-info")
    }


class InstalledGenericContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("uv") is None:
            raise unittest.SkipTest("uv is required for installed tests")
        cls.build_temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.build_temp.cleanup)
        build_root = Path(cls.build_temp.name)
        source = build_root / "source"
        shutil.copytree(
            ROOT,
            source,
            ignore=_ignore_build_artifacts,
        )
        cls.dist = build_root / "dist"
        cls.venv = build_root / "venv"
        cls.dist.mkdir()
        cls.clean_build_env = os.environ.copy()
        cls.clean_build_env.pop("PYTHONPATH", None)
        cls.clean_build_env["PYTHONDONTWRITEBYTECODE"] = "1"
        subprocess.run(
            [
                "uv",
                "build",
                "--wheel",
                "--out-dir",
                str(cls.dist),
                "--no-create-gitignore",
            ],
            cwd=source,
            env=cls.clean_build_env,
            text=True,
            capture_output=True,
            check=True,
            timeout=120,
            shell=False,
        )
        wheels = sorted(cls.dist.glob("keyrotator-*.whl"))
        if len(wheels) != 1:
            raise AssertionError(f"expected one keyrotator wheel, got {wheels}")
        subprocess.run(
            ["uv", "venv", "--python", sys.executable, str(cls.venv)],
            env=cls.clean_build_env,
            text=True,
            capture_output=True,
            check=True,
            timeout=120,
            shell=False,
        )
        cls.python = cls.venv / "bin" / "python"
        cls.executable = cls.venv / "bin" / "keyrotator"
        subprocess.run(
            [
                "uv",
                "pip",
                "install",
                "--python",
                str(cls.python),
                str(wheels[0]),
            ],
            env=cls.clean_build_env,
            text=True,
            capture_output=True,
            check=True,
            timeout=120,
            shell=False,
        )
        cls.fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.home = self.work / "home"
        self.external = self.work / "external"
        self.state = self.work / "state"
        self.config = self.work / "config"
        self.database = self.state / "state.db"
        self.home.mkdir()
        self.external.mkdir()
        self.config.mkdir()
        self.state.mkdir()
        self.environment = {
            "HOME": str(self.home),
            "PATH": f"{self.venv / 'bin'}:/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "KEYROTATOR_CONFIG_DIR": str(self.config),
            "KEYROTATOR_STATE_DIR": str(self.state),
            "KEYROTATOR_CACHE_DIR": str(self.work / "cache"),
            "KEYROTATOR_LOG_DIR": str(self.work / "logs"),
            "KEYROTATOR_LOCK_DIR": str(self.work / "lock"),
        }
        initialized = self.run_cli(
            [
                "inventory",
                "--db",
                str(self.database),
                "--credential-stdin",
                "--json",
            ],
            stdin_text=_credential(
                str(self.fixture["authorized_agent_id"]),
                str(self.fixture["agent_secret"]),
            ),
        )
        self.assertEqual(initialized.returncode, 1, initialized.stderr)
        self.assertEqual(
            json.loads(initialized.stdout)["error"],
            "AGENT_CREDENTIAL_INVALID",
        )
        self.seed_database()

    def run_cli(
        self,
        arguments: list[str],
        *,
        stdin_text: str | None = None,
        extra_environment: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        environment = dict(self.environment)
        environment.update(extra_environment or {})
        return subprocess.run(
            [str(self.executable), *arguments],
            cwd=self.external,
            env=environment,
            input=stdin_text,
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
            shell=False,
        )

    def seed_database(self) -> None:
        fixture = self.fixture
        authorized_credential = _credential(
            str(fixture["authorized_agent_id"]),
            str(fixture["agent_secret"]),
        )
        inventory_credential = _credential(
            str(fixture["inventory_agent_id"]),
            str(fixture["agent_secret"]),
        )
        authorized_salt, authorized_hash = _credential_material(
            str(fixture["authorized_agent_id"]),
            str(fixture["agent_secret"]),
        )
        inventory_salt, inventory_hash = _credential_material(
            str(fixture["inventory_agent_id"]),
            str(fixture["agent_secret"]),
        )
        self.credentials = {
            "authorized": authorized_credential,
            "inventory": inventory_credential,
        }
        human_token = str(fixture["human_session_token"])
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                """
                INSERT INTO keys (
                    key_id, key_name, provider_id, enabled, lifecycle_state,
                    active_version, storage_service, created_at, rotated_at,
                    next_due, rotation_capability, metadata_json
                )
                VALUES (?, ?, ?, 1, 'active', 1, NULL, ?, NULL, NULL,
                        'automatic', ?)
                """,
                (
                    fixture["key_id"],
                    fixture["key_name"],
                    fixture["provider_id"],
                    TIMESTAMP,
                    json.dumps(
                        {
                            "label": fixture["key_name"],
                            "aliases": [],
                        },
                        sort_keys=True,
                    ),
                ),
            )
            connection.execute(
                """
                INSERT INTO rotation_versions (
                    key_id, version, provider_resource_id, state,
                    created_at, verified_at, activated_at, retired_at,
                    rollback_until
                )
                VALUES (?, 1, 'fixture-resource-v1', 'active', ?, ?, ?,
                        NULL, NULL)
                """,
                (
                    fixture["key_id"],
                    TIMESTAMP,
                    TIMESTAMP,
                    TIMESTAMP,
                ),
            )
            connection.execute(
                """
                INSERT INTO key_scope_memberships (
                    key_id, scope_type, scope_value
                )
                VALUES (?, 'provider', ?)
                """,
                (fixture["key_id"], fixture["provider_id"]),
            )
            connection.executemany(
                """
                INSERT INTO agents (
                    agent_id, name, credential_salt, credential_hash,
                    status, created_at, rotated_at, revoked_at
                )
                VALUES (?, ?, ?, ?, 'active', ?, NULL, NULL)
                """,
                (
                    (
                        fixture["authorized_agent_id"],
                        fixture["authorized_agent_name"],
                        authorized_salt,
                        authorized_hash,
                        TIMESTAMP,
                    ),
                    (
                        fixture["inventory_agent_id"],
                        fixture["inventory_agent_name"],
                        inventory_salt,
                        inventory_hash,
                        TIMESTAMP,
                    ),
                ),
            )
            connection.executemany(
                """
                INSERT INTO agent_policy_rules (
                    policy_id, agent_id, scope_type, scope_value,
                    allowed_actions, created_at, created_by
                )
                VALUES (?, ?, 'all', '*', ?, ?, 'fixture-human')
                """,
                (
                    (
                        "policy-installed-contract",
                        fixture["authorized_agent_id"],
                        json.dumps(
                            [
                                "inventory",
                                "rotation_plan",
                                "rotation_apply",
                            ]
                        ),
                        TIMESTAMP,
                    ),
                    (
                        "policy-installed-inventory",
                        fixture["inventory_agent_id"],
                        json.dumps(["inventory"]),
                        TIMESTAMP,
                    ),
                ),
            )
            connection.execute(
                """
                INSERT INTO human_sessions (
                    session_hash, issued_at, expires_at, revoked_at
                )
                VALUES (?, ?, '2099-12-09T00:00:00+00:00', NULL)
                """,
                (
                    hashlib.sha256(human_token.encode("utf-8")).hexdigest(),
                    TIMESTAMP,
                ),
            )
            connection.commit()

    def invoke_json(
        self,
        arguments: list[str],
        *,
        stdin_text: str | None = None,
        extra_environment: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
        completed = self.run_cli(
            arguments,
            stdin_text=stdin_text,
            extra_environment=extra_environment,
        )
        self.assertTrue(completed.stdout, completed.stderr)
        return completed, json.loads(completed.stdout)

    def plan(
        self,
        *,
        backend: str | None = None,
        credential: str | None = None,
        profile: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
        selected_credential = credential or self.credentials["authorized"]
        return self.invoke_json(
            [
                "rotate",
                "plan",
                "--profile",
                profile or str(self.fixture["profile"]),
                "--key",
                str(self.fixture["key_name"]),
                "--backend",
                backend or str(self.fixture["backend"]),
                "--credential-stdin",
                "--db",
                str(self.database),
                "--json",
            ],
            stdin_text=selected_credential,
        )

    def apply(
        self,
        plan_digest: str,
        *,
        backend: str | None = None,
        idempotency_id: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
        return self.invoke_json(
            [
                "rotate",
                "apply",
                "--profile",
                str(self.fixture["profile"]),
                "--key",
                str(self.fixture["key_name"]),
                "--backend",
                backend or str(self.fixture["backend"]),
                "--plan-digest",
                plan_digest,
                "--idempotency-stdin",
                "--db",
                str(self.database),
                "--json",
            ],
            stdin_text=str(
                idempotency_id or self.fixture["idempotency_id"]
            ),
            extra_environment={
                "KEYROTATOR_AGENT_CREDENTIAL": self.credentials["authorized"],
            },
        )

    def audit_tail(self) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
        return self.invoke_json(
            [
                "audit",
                "tail",
                "--limit",
                "1000",
                "--session-stdin",
                "--db",
                str(self.database),
                "--json",
            ],
            stdin_text=str(self.fixture["human_session_token"]),
        )

    def assert_no_secret_material(self, *values: str) -> None:
        combined = "".join(values)
        self.assertNotIn(self.credentials["authorized"], combined)
        self.assertNotIn(self.credentials["inventory"], combined)
        self.assertNotIn(
            str(self.fixture["backend_secret_marker"]),
            combined,
        )
        self.assertNotRegex(combined, r"\bkra1\.")
        self.assertNotRegex(combined, r"\bsk-[A-Za-z0-9_-]{12,}")

    def test_installed_version_profile_and_stable_profile_failures(self) -> None:
        version = self.run_cli(["--version"])
        self.assertEqual((version.returncode, version.stderr), (0, ""))
        self.assertEqual(
            version.stdout.strip(),
            f"keyrotator {__version__}",
        )

        described = self.invoke_json(
            [
                "contract",
                "describe",
                "--profile",
                str(self.fixture["profile"]),
                "--json",
            ]
        )
        completed, payload = described
        self.assertEqual((completed.returncode, completed.stderr), (0, ""))
        self.assertTrue(payload["ok"])
        self.assertEqual(
            payload["data"]["profile"],
            {
                "contract_version": 1,
                "contract_revision": 2,
                "contract_profile": self.fixture["profile"],
            },
        )

        unsupported, unsupported_payload = self.invoke_json(
            [
                "contract",
                "describe",
                "--profile",
                "generic-integration.v2",
                "--json",
            ]
        )
        self.assertEqual((unsupported.returncode, unsupported.stderr), (3, ""))
        self.assertFalse(unsupported_payload["ok"])
        self.assertEqual(
            unsupported_payload["error"]["code"],
            "PROFILE_UNSUPPORTED",
        )
        self.assertNotIn("data", unsupported_payload)
        self.assert_no_secret_material(unsupported.stdout)

    def test_installed_inventory_and_which_keep_raw_v1_shapes(self) -> None:
        environment = {
            "KEYROTATOR_AGENT_CREDENTIAL": self.credentials["authorized"],
        }
        inventory, inventory_payload = self.invoke_json(
            ["inventory", "--db", str(self.database), "--json"],
            extra_environment=environment,
        )
        self.assertEqual((inventory.returncode, inventory.stderr), (0, ""))
        self.assertEqual(
            set(inventory_payload),
            {"ok", "keys", "count", "secret_values"},
        )
        self.assertEqual(inventory_payload["count"], 1)

        which, which_payload = self.invoke_json(
            [
                "which",
                "--key",
                str(self.fixture["key_name"]),
                "--db",
                str(self.database),
                "--json",
            ],
            extra_environment=environment,
        )
        self.assertEqual((which.returncode, which.stderr), (0, ""))
        self.assertEqual(
            set(which_payload),
            {"ok", "key", "secret_values"},
        )
        self.assertEqual(
            which_payload["secret_values"],
            "never_returned",
        )
        self.assert_no_secret_material(inventory.stdout, which.stdout)

    def test_installed_rotation_plan_apply_replay_and_stale_binding(self) -> None:
        planned, plan_payload = self.plan()
        self.assertEqual((planned.returncode, planned.stderr), (0, ""))
        self.assertEqual(plan_payload["data"]["mode"], "automatic")
        self.assertEqual(
            plan_payload["data"]["secret_values"],
            "never_returned",
        )
        digest = plan_payload["data"]["plan_digest"]
        self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")

        applied, apply_payload = self.apply(digest)
        replayed, replay_payload = self.apply(digest)
        self.assertEqual((applied.returncode, applied.stderr), (0, ""))
        self.assertEqual((replayed.returncode, replayed.stderr), (0, ""))
        self.assertEqual(apply_payload["data"], replay_payload["data"])
        self.assertEqual(apply_payload["data"]["state"], "completed")
        self.assertTrue(apply_payload["data"]["verified"])
        self.assertEqual(
            apply_payload["data"]["idempotency_id"],
            self.fixture["idempotency_id"],
        )

        changed_digest = digest[:-1] + ("0" if digest[-1] != "0" else "1")
        stale, stale_payload = self.apply(
            changed_digest,
            idempotency_id="idem-installed-stale-0001",
        )
        self.assertEqual((stale.returncode, stale.stderr), (4, ""))
        self.assertEqual(stale_payload["error"]["code"], "STALE_PLAN")

        second_plan, second_plan_payload = self.plan()
        self.assertEqual((second_plan.returncode, second_plan.stderr), (0, ""))
        changed_plan, changed_plan_payload = self.apply(
            second_plan_payload["data"]["plan_digest"],
        )
        self.assertEqual((changed_plan.returncode, changed_plan.stderr), (4, ""))
        self.assertEqual(
            changed_plan_payload["error"]["code"],
            "IDEMPOTENCY_CONFLICT",
        )
        self.assert_no_secret_material(
            planned.stdout,
            applied.stdout,
            replayed.stdout,
            stale.stdout,
            changed_plan.stdout,
        )

    def test_installed_backend_and_authorization_failures_are_metadata_only(
        self,
    ) -> None:
        planned, plan_payload = self.plan(
            backend=str(self.fixture["failing_backend"])
        )
        self.assertEqual((planned.returncode, planned.stderr), (0, ""))
        failed, failed_payload = self.apply(
            plan_payload["data"]["plan_digest"],
            backend=str(self.fixture["failing_backend"]),
            idempotency_id="idem-installed-backend-failure",
        )
        self.assertEqual((failed.returncode, failed.stderr), (1, ""))
        self.assertEqual(failed_payload["error"]["code"], "BACKEND_FAILED")
        self.assertNotIn("data", failed_payload)

        denied, denied_payload = self.plan(
            credential=self.credentials["inventory"],
        )
        self.assertEqual((denied.returncode, denied.stderr), (3, ""))
        self.assertEqual(denied_payload["error"]["code"], "KEY_ACCESS_DENIED")
        self.assertNotIn("data", denied_payload)
        self.assert_no_secret_material(planned.stdout, failed.stdout, denied.stdout)

    def test_protected_get_and_exec_require_auth_without_argv_secrets(self) -> None:
        get_result = self.run_cli(
            [
                "get",
                "--key",
                str(self.fixture["key_name"]),
                "--db",
                str(self.database),
            ]
        )
        exec_result = self.run_cli(
            [
                "exec",
                "--key",
                str(self.fixture["key_name"]),
                "--db",
                str(self.database),
                "--",
                "/usr/bin/true",
            ]
        )
        self.assertEqual(get_result.returncode, 1)
        self.assertEqual(exec_result.returncode, 1)
        self.assertIn("credential or human session", get_result.stderr)
        self.assertIn("credential or human session", exec_result.stderr)
        self.assert_no_secret_material(get_result.stdout, get_result.stderr)
        self.assert_no_secret_material(exec_result.stdout, exec_result.stderr)

    def test_installed_outputs_and_audit_are_metadata_only(self) -> None:
        planned, plan_payload = self.plan()
        applied, apply_payload = self.apply(
            plan_payload["data"]["plan_digest"],
            idempotency_id="idem-installed-audit-0001",
        )
        audited, audit_payload = self.audit_tail()
        self.assertEqual((planned.returncode, planned.stderr), (0, ""))
        self.assertEqual((applied.returncode, applied.stderr), (0, ""))
        self.assertEqual((audited.returncode, audited.stderr), (0, ""))
        self.assertEqual(
            apply_payload["data"]["secret_values"],
            "never_returned",
        )
        actions = {
            event["action"]
            for event in audit_payload["events"]
        }
        self.assertIn("rotation.plan", actions)
        self.assertIn("rotation.apply", actions)
        combined = planned.stdout + applied.stdout + audited.stdout
        self.assertIn("never_returned", combined)
        self.assert_no_secret_material(combined)

    def test_unsupported_rotation_profile_fails_without_traceback(self) -> None:
        completed, payload = self.plan(profile="generic-integration.v2")
        self.assertEqual((completed.returncode, completed.stderr), (3, ""))
        self.assertEqual(payload["error"]["code"], "PROFILE_UNSUPPORTED")
        self.assertNotIn("Traceback", completed.stdout)
        self.assert_no_secret_material(completed.stdout)


if __name__ == "__main__":
    unittest.main()
