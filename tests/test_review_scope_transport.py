"""Audit fix A — the review/workflow/consolidate transport enforces scope for EVERY
request, and (no scope.md) refuses intrusive writes to non-lab hosts. This guards the
URLs that individual review functions don't scope-check (residual 'control', each
conditional-lock 'drive' step)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cbh import cli


class FakeScope:
    def __init__(self, allow):
        self.allow = allow

    def in_scope_host(self, url):
        return self.allow


class TestScopeTransport(unittest.TestCase):
    def test_lab_host_classifier(self):
        self.assertTrue(cli._is_lab_host_url("http://127.0.0.1:8000/x"))
        self.assertTrue(cli._is_lab_host_url("http://localhost/x"))
        self.assertTrue(cli._is_lab_host_url("http://10.1.2.3/x"))      # RFC-1918
        self.assertFalse(cli._is_lab_host_url("http://evil.example.com/x"))
        self.assertFalse(cli._is_lab_host_url("http://93.184.216.34/x"))

    def test_out_of_scope_refused_at_transport(self):
        # fix A: scope is now passed to the transport; an out-of-scope URL never leaves.
        fetch = cli._make_workflow_fetch(scope=FakeScope(False), allow_intrusive=True)
        self.assertEqual(fetch("GET", "http://anything.test/x", {}, None), (0, {}, ""))
        self.assertEqual(fetch("POST", "http://anything.test/x", {}, None), (0, {}, ""))

    def test_no_scope_refuses_intrusive_write_to_nonlab(self):
        fetch = cli._make_workflow_fetch(scope=None, allow_intrusive=True)
        # mutating method to a PUBLIC host with no scope.md -> refused before any send
        self.assertEqual(fetch("POST", "http://evil.example.com/x", {}, {"a": 1}), (0, {}, ""))
        self.assertEqual(fetch("DELETE", "http://93.184.216.34/x", {}, None), (0, {}, ""))

    def test_no_scope_still_refuses_mutation_without_intrusive(self):
        fetch = cli._make_workflow_fetch(scope=None, allow_intrusive=False)
        self.assertEqual(fetch("POST", "http://127.0.0.1:8000/x", {}, {"a": 1}), (0, {}, ""))


if __name__ == "__main__":
    unittest.main()
