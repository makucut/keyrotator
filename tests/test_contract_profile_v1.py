from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/product/keyrotator-contract-generic-integration-profile-v1.md"
FENCE = re.compile(r"^```json\n(.*?)\n```$", re.MULTILINE | re.DOTALL)


class GenericIntegrationProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = DOC.read_text(encoding="utf-8")

    def test_profile_document_is_present(self) -> None:
        self.assertTrue(DOC.is_file())
        self.assertIn(
            "Status: release candidate in keyrotator 0.3.0",
            self.text,
        )
        self.assertIn("Contract revision: `2`", self.text)

    def test_profile_identity_uses_integer_v1_and_revision_2(self) -> None:
        self.assertIn('"contract_version": 1', self.text)
        self.assertIn('"contract_revision": 2', self.text)
        self.assertIn('"contract_profile": "generic-integration.v1"', self.text)
        self.assertNotIn('"contract_version": "1.0"', self.text)
        self.assertNotIn('"contract_version": "1.1"', self.text)

    def test_existing_inventory_and_which_are_explicitly_unwrapped(self) -> None:
        self.assertIn("`inventory` and `which` intentionally do **not** use", self.text)
        self.assertIn("the new generic-integration\nenvelope.", self.text)
        self.assertIn("command-specific parsers", self.text)
        self.assertIn("`schemas.which`", self.text)
        self.assertIn("`schemas.resolve` is forbidden.", self.text)
        self.assertIn("No `resolve` command is added.", self.text)

    def test_new_commands_use_protected_and_selector_compatible_inputs(self) -> None:
        self.assertIn("keyrotator contract describe", self.text)
        self.assertIn("keyrotator rotate plan", self.text)
        self.assertIn("keyrotator rotate apply", self.text)
        self.assertIn("KEYROTATOR_OPENROUTER_MANAGEMENT_KEY", self.text)
        self.assertIn('"cleanup_state": "revoked"', self.text)
        self.assertIn("--key SELECTOR", self.text)
        self.assertIn("--credential-fd FD", self.text)
        self.assertIn("--credential-stdin", self.text)
        self.assertIn("--session-stdin", self.text)
        self.assertIn("--idempotency-fd FD", self.text)
        self.assertIn("--idempotency-stdin", self.text)
        self.assertNotIn("--agent-ref", self.text)

    def test_stable_error_matrix_is_declared(self) -> None:
        for code in (
            "PROFILE_UNSUPPORTED",
            "PROFILE_MISMATCH",
            "BACKEND_UNAVAILABLE",
            "BACKEND_FAILED",
            "MANUAL_ACTION_REQUIRED",
            "STALE_PLAN",
            "IDEMPOTENCY_CONFLICT",
            "ROTATION_FAILED",
            "ROTATION_VERIFY_FAILED",
        ):
            self.assertIn(code, self.text)

    def test_installed_command_and_fixture_boundary_is_declared(self) -> None:
        self.assertIn("invoke installed commands only", self.text)
        self.assertIn("must not import either\nproduct source tree", self.text)
        self.assertIn("set `PYTHONPATH`", self.text)
        self.assertIn("keyrotator owns generic fixtures", self.text)
        self.assertIn("makucut-keys owns Makucut manifests", self.text)
        self.assertIn("All fixtures use synthetic placeholder values", self.text)

    def test_json_examples_are_valid_and_enveloped_where_required(self) -> None:
        documents = [json.loads(match) for match in FENCE.findall(self.text)]
        self.assertGreaterEqual(len(documents), 4)
        identity = documents[0]
        self.assertEqual(identity["contract_version"], 1)
        self.assertEqual(identity["contract_revision"], 2)
        self.assertEqual(identity["contract_profile"], "generic-integration.v1")
        for document in documents[1:]:
            self.assertEqual(document.get("schema_version"), "1.0")
            self.assertIsInstance(document.get("ok"), bool)
            self.assertIsInstance(document.get("warnings"), list)
            self.assertIn("error", document)


if __name__ == "__main__":
    unittest.main()
