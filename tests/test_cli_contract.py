from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from makucut_keys.access import inventory, run_with_secret
from makucut_keys.cli import build_parser, cmd_inventory, main


FIXTURES = Path(__file__).with_name("fixtures")
TERMINAL_SIZE = os.terminal_size((80, 24))


class FakeKeychain:
    def __init__(self, secret: str) -> None:
        self.secret = secret

    def exists(self, _service: str) -> bool:
        return True

    def get_password(self, _service: str) -> str:
        return self.secret


class RecordingStore:
    def __init__(self) -> None:
        self.records: list[dict[str, object]] = []

    def record(
        self,
        action: str,
        status: str,
        metadata: dict[str, object],
    ) -> int:
        self.records.append(
            {
                "action": action,
                "status": status,
                "metadata": metadata,
            }
        )
        return len(self.records)


class CliAndJsonContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cli_contract = json.loads(
            (FIXTURES / "cli_contract_v01.json").read_text(encoding="utf-8")
        )
        cls.json_contract = json.loads(
            (FIXTURES / "json_contract_v01.json").read_text(encoding="utf-8")
        )
        if cls.json_contract["contract_version"] != 2:
            raise AssertionError("expected JSON contract version 2")

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.registry_path = Path(self.temp.name) / "registry.json"
        self.registry_path.write_text(
            json.dumps(self.json_contract["inventory_registry"]),
            encoding="utf-8",
        )

    def _parse_capture(self, argv: list[str]) -> tuple[int | str | None, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        exit_code: int | str | None = None
        with patch("shutil.get_terminal_size", return_value=TERMINAL_SIZE):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                try:
                    build_parser().parse_args(argv)
                except SystemExit as error:
                    exit_code = error.code
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def _main_capture(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("shutil.get_terminal_size", return_value=TERMINAL_SIZE):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(argv)
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_help_version_and_exit_code_contract(self) -> None:
        help_cases = {
            "top_level": ["--help"],
            "exec": ["exec", "--help"],
            "audit_tail": ["audit", "tail", "--help"],
        }
        for name, argv in help_cases.items():
            with self.subTest(name=name):
                code, stdout, stderr = self._parse_capture(argv)
                self.assertEqual(code, self.cli_contract["exit_codes"]["success"])
                self.assertEqual(stdout, self.cli_contract["help_outputs"][name])
                self.assertEqual(stderr, "")

        code, stdout, stderr = self._main_capture([])
        self.assertEqual(code, self.cli_contract["exit_codes"]["success"])
        self.assertEqual(stdout, self.cli_contract["help_outputs"]["top_level"])
        self.assertEqual(stderr, "")

        code, stdout, stderr = self._parse_capture(["--version"])
        self.assertEqual(code, self.cli_contract["exit_codes"]["success"])
        self.assertEqual(stdout, self.cli_contract["version"] + "\n")
        self.assertEqual(stderr, "")

    def test_argparse_errors_and_runtime_exit_codes(self) -> None:
        cases = {
            "unknown_command": ["does-not-exist"],
            "missing_exec_requirements": ["exec"],
        }
        for name, argv in cases.items():
            with self.subTest(name=name):
                code, stdout, stderr = self._parse_capture(argv)
                self.assertEqual(
                    code,
                    self.cli_contract["exit_codes"]["invalid_arguments"],
                )
                self.assertEqual(stdout, "")
                self.assertEqual(stderr, self.cli_contract["errors"][name])

        code, stdout, stderr = self._main_capture(
            [
                "exec",
                "--profile",
                "intl",
                "--provider",
                "openrouter",
                "--force-grant",
            ]
        )
        self.assertEqual(code, self.cli_contract["exit_codes"]["runtime_error"])
        self.assertEqual(stdout, "")
        self.assertEqual(
            stderr,
            self.cli_contract["errors"]["missing_child_command"],
        )

    def test_inventory_json_matches_metadata_contract(self) -> None:
        payload = inventory(
            self.registry_path,
            keychain=FakeKeychain(
                self.json_contract["secure_exec"]["secret_value"]
            ),
        )

        self.assertEqual(payload, self.json_contract["inventory"])
        self.assertEqual(self.json_contract["contract_version"], 2)
        self.assertEqual(
            payload["keys"][0]["availability"]["intl"],
            "stored",
        )
        self.assertNotIn(
            self.json_contract["secure_exec"]["secret_value"],
            json.dumps(payload),
        )

        stdout = io.StringIO()
        with (
            patch("makucut_keys.cli.inventory", return_value=payload),
            redirect_stdout(stdout),
        ):
            exit_code = cmd_inventory(SimpleNamespace(json=True))

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            stdout.getvalue(),
            json.dumps(
                self.json_contract["inventory"],
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
            )
            + "\n",
        )

    def test_audit_tail_json_envelope(self) -> None:
        store = MagicMock()
        store.recent.return_value = self.json_contract["audit_tail"]
        with patch("makucut_keys.cli.StateStore", return_value=store):
            code, stdout, stderr = self._main_capture(
                ["audit", "tail", "--json"]
            )

        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(
            stdout,
            json.dumps(
                self.json_contract["audit_tail"],
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
            )
            + "\n",
        )
        store.recent.assert_called_once_with(20)

    def test_secure_exec_minimal_environment_and_audit_metadata(self) -> None:
        secure_exec = self.json_contract["secure_exec"]
        captured: dict[str, object] = {}

        def runner(
            command: list[str],
            environment: dict[str, str],
        ) -> SimpleNamespace:
            captured["command"] = command
            captured["environment"] = environment
            return SimpleNamespace(
                returncode=0,
                stdout=secure_exec["stdout"].encode("utf-8"),
                stderr=b"",
            )

        store = RecordingStore()
        stdout = SimpleNamespace(buffer=io.BytesIO())
        stderr = SimpleNamespace(buffer=io.BytesIO())
        fixed_uuid = SimpleNamespace(hex="fixed-session-id")
        with (
            patch.dict(os.environ, secure_exec["source_environment"], clear=True),
            patch("makucut_keys.access.uuid.uuid4", return_value=fixed_uuid),
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
        ):
            exit_code = run_with_secret(
                provider="openrouter",
                profile="intl",
                command=secure_exec["command"],
                registry_path=self.registry_path,
                keychain=FakeKeychain(secure_exec["secret_value"]),
                store=store,
                runner=runner,
                force_grant=True,
            )

        self.assertEqual(exit_code, 0)
        self.assertEqual(captured["command"], secure_exec["command"])
        self.assertEqual(
            captured["environment"],
            secure_exec["expected_environment"],
        )
        self.assertEqual(
            stdout.buffer.getvalue(),
            secure_exec["stdout"].encode("utf-8"),
        )
        self.assertEqual(stderr.buffer.getvalue(), b"")
        self.assertEqual(store.records, [secure_exec["audit"]])
        self.assertNotIn(
            secure_exec["secret_value"],
            json.dumps(store.records),
        )

    def test_exec_suppresses_leaked_output_and_records_redaction(self) -> None:
        secure_exec = self.json_contract["secure_exec"]
        secret = secure_exec["secret_value"]

        def runner(
            _command: list[str],
            _environment: dict[str, str],
        ) -> SimpleNamespace:
            return SimpleNamespace(
                returncode=0,
                stdout=f"value={secret}\n".encode("utf-8"),
                stderr=b"",
            )

        store = RecordingStore()
        stdout = SimpleNamespace(buffer=io.BytesIO())
        stderr = SimpleNamespace(buffer=io.BytesIO())
        fixed_uuid = SimpleNamespace(hex="fixed-session-id")
        with (
            patch.dict(os.environ, secure_exec["source_environment"], clear=True),
            patch("makucut_keys.access.uuid.uuid4", return_value=fixed_uuid),
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
        ):
            exit_code = run_with_secret(
                provider="openrouter",
                profile="intl",
                command=secure_exec["command"],
                registry_path=self.registry_path,
                keychain=FakeKeychain(secret),
                store=store,
                runner=runner,
                force_grant=True,
            )

        expected_metadata = dict(secure_exec["audit"]["metadata"])
        expected_metadata.update(
            {
                "exit_code": secure_exec["leaked_output"]["exit_code"],
                "output_suppressed": True,
            }
        )
        self.assertEqual(exit_code, secure_exec["leaked_output"]["exit_code"])
        self.assertEqual(stdout.buffer.getvalue(), b"")
        self.assertEqual(
            stderr.buffer.getvalue(),
            secure_exec["leaked_output"]["stderr"].encode("utf-8"),
        )
        self.assertEqual(
            store.records,
            [
                {
                    "action": "secret-exec",
                    "status": "failed",
                    "metadata": expected_metadata,
                }
            ],
        )
        self.assertNotIn(secret, json.dumps(store.records))

    def test_exec_propagates_child_exit_code(self) -> None:
        secure_exec = self.json_contract["secure_exec"]

        def runner(
            _command: list[str],
            _environment: dict[str, str],
        ) -> SimpleNamespace:
            return SimpleNamespace(
                returncode=secure_exec["child_exit_code"],
                stdout=b"",
                stderr=b"",
            )

        store = RecordingStore()
        stdout = SimpleNamespace(buffer=io.BytesIO())
        stderr = SimpleNamespace(buffer=io.BytesIO())
        fixed_uuid = SimpleNamespace(hex="fixed-session-id")
        with (
            patch.dict(os.environ, secure_exec["source_environment"], clear=True),
            patch("makucut_keys.access.uuid.uuid4", return_value=fixed_uuid),
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
        ):
            exit_code = run_with_secret(
                provider="openrouter",
                profile="intl",
                command=secure_exec["command"],
                registry_path=self.registry_path,
                keychain=FakeKeychain(secure_exec["secret_value"]),
                store=store,
                runner=runner,
                force_grant=True,
            )

        expected_metadata = dict(secure_exec["audit"]["metadata"])
        expected_metadata["exit_code"] = secure_exec["child_exit_code"]
        self.assertEqual(exit_code, secure_exec["child_exit_code"])
        self.assertEqual(store.records[0]["status"], "failed")
        self.assertEqual(store.records[0]["metadata"], expected_metadata)

    def test_known_failing_regressions_are_explicitly_deferred(self) -> None:
        regressions = {
            item["id"]: item
            for item in self.cli_contract["known_failing_regressions"]
        }
        self.assertEqual(
            set(regressions),
            {
                "stale-installed-symlink",
                "wheel-missing-runtime-resources",
                "dashboard-get-host-validation",
            },
        )
        for regression in regressions.values():
            self.assertEqual(regression["status"], "known_failing")
            self.assertTrue(regression["observed"])
            self.assertTrue(regression["expected_fix"])
            self.assertRegex(regression["deferred_to"], r"^KR-[0-9]{3}$")


if __name__ == "__main__":
    unittest.main()
