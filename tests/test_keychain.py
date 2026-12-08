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

    def test_missing_security_binary_is_a_probe_failure(self) -> None:
        def fake_runner(command: list[str], **_: object) -> SimpleNamespace:
            raise FileNotFoundError

        client = KeychainClient(runner=fake_runner)
        with self.assertRaises(FileNotFoundError):
            client.exists("io.keyrotator.test")

    def test_missing_item_is_not_stored(self) -> None:
        def fake_runner(command: list[str], **_: object) -> SimpleNamespace:
            return SimpleNamespace(
                returncode=44,
                stderr="The specified item could not be found in the keychain.",
            )

        client = KeychainClient(runner=fake_runner)
        self.assertFalse(client.exists("io.keyrotator.test"))

    def test_unexpected_probe_error_is_not_misreported(self) -> None:
        def fake_runner(command: list[str], **_: object) -> SimpleNamespace:
            return SimpleNamespace(
                returncode=1,
                stderr="User interaction is not allowed.",
            )

        client = KeychainClient(runner=fake_runner)
        with self.assertRaises(RuntimeError):
            client.exists("io.keyrotator.test")


if __name__ == "__main__":
    unittest.main()

