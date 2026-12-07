from __future__ import annotations

import unittest

from makucut_keys.cli import build_parser


class CliTests(unittest.TestCase):
    def test_deepseek_is_dry_run_unless_apply(self) -> None:
        parser = build_parser()
        default_args = parser.parse_args(["deepseek-switch"])
        apply_args = parser.parse_args(["deepseek-switch", "--apply"])
        self.assertFalse(default_args.apply)
        self.assertTrue(apply_args.apply)


if __name__ == "__main__":
    unittest.main()

