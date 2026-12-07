from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from makucut_keys.dashboard import DashboardHandler


class FakeServer:
    server_address = ("127.0.0.1", 8787)


def make_handler(headers: dict[str, str]) -> DashboardHandler:
    handler = object.__new__(DashboardHandler)
    handler.headers = {k: v for k, v in headers.items()}
    handler.server = FakeServer()
    handler.client_address = ("127.0.0.1", 12345)
    return handler


class TestDashboardCSRF(unittest.TestCase):
    def test_same_origin_allowed(self):
        h = make_handler({
            "Host": "127.0.0.1:8787",
            "Origin": "http://127.0.0.1:8787",
            "Referer": "http://127.0.0.1:8787/",
        })
        self.assertTrue(h._validate_csrf())

    def test_cross_origin_rejected(self):
        h = make_handler({
            "Host": "127.0.0.1:8787",
            "Origin": "https://evil.example.com",
        })
        self.assertFalse(h._validate_csrf())

    def test_missing_origin_and_referer_rejected(self):
        h = make_handler({"Host": "127.0.0.1:8787"})
        self.assertFalse(h._validate_csrf())

    def test_dns_rebinding_rejected(self):
        h = make_handler({
            "Host": "evil.example.com:8787",
            "Origin": "http://evil.example.com:8787",
        })
        self.assertFalse(h._validate_csrf())

    def test_localhost_origin_allowed(self):
        h = make_handler({
            "Host": "localhost:8787",
            "Origin": "http://localhost:8787",
        })
        self.assertTrue(h._validate_csrf())


if __name__ == "__main__":
    unittest.main()
