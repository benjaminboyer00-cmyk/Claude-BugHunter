"""Transport-level proof (audit P0 §1): a request the network policy refuses never
reaches opener.open(). A simple status-0 return is NOT accepted as proof — we assert
the opener was never invoked for a blocked URL, and WAS invoked for an authorised one."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cbh import cli


class _Resp:
    status = 200
    headers = {}

    def read(self, n=None):
        return b"{}"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _RecOpener:
    """Records every open() so a test can prove whether the request was sent."""
    def __init__(self):
        self.calls = []

    def open(self, req, timeout=None):
        self.calls.append(getattr(req, "full_url", str(req)))
        return _Resp()


class TransportNetguard(unittest.TestCase):
    def setUp(self):
        self.rec = _RecOpener()
        self._orig = cli.urllib.request.build_opener
        cli.urllib.request.build_opener = lambda *a, **k: self.rec

    def tearDown(self):
        cli.urllib.request.build_opener = self._orig

    # --- authz transport ---
    def test_authz_blocked_public_never_opened(self):
        fetch = cli._make_authz_fetch(scope=None)      # no scope -> fail closed
        self.assertEqual(fetch("GET", "http://93.184.216.34/x", {}), (0, {}, ""))
        self.assertEqual(self.rec.calls, [])           # NEVER sent

    def test_authz_userinfo_never_opened(self):
        fetch = cli._make_authz_fetch(scope=None)
        self.assertEqual(fetch("GET", "http://u:p@127.0.0.1/x", {}), (0, {}, ""))
        self.assertEqual(self.rec.calls, [])

    def test_authz_loopback_get_is_sent(self):
        fetch = cli._make_authz_fetch(scope=None)
        status, _, _ = fetch("GET", "http://127.0.0.1:8000/x", {})
        self.assertEqual(status, 200)
        self.assertEqual(len(self.rec.calls), 1)       # authorised -> actually sent

    # --- workflow transport ---
    def test_workflow_mutation_no_scope_non_loopback_never_opened(self):
        fetch = cli._make_workflow_fetch(scope=None, allow_intrusive=True)
        self.assertEqual(fetch("POST", "http://10.1.2.3/x", {}, {"a": 1}), (0, {}, ""))
        self.assertEqual(self.rec.calls, [])

    def test_workflow_loopback_mutation_with_intrusive_is_sent(self):
        fetch = cli._make_workflow_fetch(scope=None, allow_intrusive=True)
        status, _, _ = fetch("POST", "http://127.0.0.1:8000/x", {}, {"a": 1})
        self.assertEqual(status, 200)
        self.assertEqual(len(self.rec.calls), 1)


if __name__ == "__main__":
    unittest.main()
