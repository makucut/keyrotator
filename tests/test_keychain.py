from __future__ import annotations

import unittest
from types import SimpleNamespace

from makucut_keys.keychain import KeychainClient


class KeychainTests(unittest.TestCase):
    def test_exists_uses_metadata_only_lookup(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(command: list[str], **_: object) -> SimpleNamespace:
            calls.append(command)
            return SimpleNamespace(returncode=0)

        client = KeychainClient(runner=fake_runner)
        self.assertTrue(client.exists("io.keyrotator.test"))
        self.assertEqual(
            calls[0],
            [
                "security",
                "find-generic-password",
                "-s",
                "io.keyrotator.test",
            ],
        )

    def test_missing_security_binary_is_false(self) -> None:
        def fake_runner(command: list[str], **_: object) -> SimpleNamespace:
            raise FileNotFoundError

        client = KeychainClient(runner=fake_runner)
        self.assertFalse(client.exists("io.keyrotator.test"))


if __name__ == "__main__":
    unittest.main()

