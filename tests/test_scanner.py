#!/usr/bin/env python3
"""End-to-end tests against the local intentionally-vulnerable demo app."""
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import demo_app  # noqa: E402
from sql_injection_scanner import Scanner  # noqa: E402


class TestSQLiScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), demo_app.Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.scanner = Scanner(delay=0)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_detects_vulnerable_param(self):
        findings = self.scanner.probe_param(f"{self.base}/item?id=1", "id", "1")
        types = {f["type"] for f in findings}
        self.assertIn("error-based", types)
        self.assertIn("boolean-based", types)

    def test_safe_param_not_flagged(self):
        findings = self.scanner.probe_param(f"{self.base}/safe-item?id=1", "id", "1")
        self.assertEqual(findings, [])

    def test_auth_bypass_detected(self):
        findings = self.scanner.probe_login(f"{self.base}/login")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "auth-bypass")


if __name__ == "__main__":
    unittest.main(verbosity=2)
