from __future__ import annotations

import unittest
from types import SimpleNamespace

from keyrotator.access.secret_store import MacOSKeychainSecretStore
from keyrotator.keychain import KeychainClient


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

    def test_set_password_uses_generic_account_name(self) -> None:
        commands: list[tuple[list[str], str]] = []

        def fake_runner(
            command: list[str],
            **options: object,
        ) -> SimpleNamespace:
            commands.append((command, str(options.get("input", ""))))
            return SimpleNamespace(returncode=0)

        client = KeychainClient(runner=fake_runner)
        client.set_password(
            "io.keyrotator.test",
            "synthetic-value",
            label="Synthetic label",
            comment="Synthetic comment",
        )

        self.assertEqual(commands[0][0], ["security", "-i"])
        self.assertIn('-a "keyrotator"', commands[0][1])
        self.assertNotIn("makucut", commands[0][1].lower())

    def test_rotation_write_uses_next_versioned_service(self) -> None:
        commands: list[tuple[list[str], str]] = []

        def fake_runner(
            command: list[str],
            **options: object,
        ) -> SimpleNamespace:
            commands.append((command, str(options.get("input", ""))))
            return SimpleNamespace(returncode=0)

        store = MacOSKeychainSecretStore(
            keychain=KeychainClient(runner=fake_runner),
        )
        store.write(
            storage_service="io.keyrotator.test.v1",
            version=2,
            value="synthetic-rotation-value",
        )
        store.delete(
            storage_service="io.keyrotator.test.v1",
            version=2,
        )

        self.assertIn(
            '-s "io.keyrotator.test.v2"',
            commands[0][1],
        )
        self.assertNotIn(
            "synthetic-rotation-value",
            " ".join(commands[0][0]),
        )
        self.assertEqual(
            commands[1][0],
            [
                "security",
                "delete-generic-password",
                "-s",
                "io.keyrotator.test.v2",
            ],
        )


if __name__ == "__main__":
    unittest.main()

