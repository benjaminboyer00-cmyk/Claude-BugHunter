"""Audit round 2 P0: http_get is netguard-gated (recon policy + rebinding + fail-closed),
and the autonomous agent refuses an unconfined launch by default."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cbh import cli
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "engine"))
import agent


class HttpGetPolicy(unittest.TestCase):
    def test_internal_metadata_refused_without_sending(self):
        status, _, msg = cli.http_get("http://169.254.169.254/latest/meta-data")
        self.assertEqual(status, 0)
        self.assertIn("network policy", msg)

    def test_userinfo_refused(self):
        status, _, _ = cli.http_get("http://user:pass@example.com/x")
        self.assertEqual(status, 0)

    def test_private_without_scope_refused(self):
        status, _, _ = cli.http_get("http://10.1.2.3/x")
        self.assertEqual(status, 0)

    def test_non_http_scheme_refused(self):
        status, _, _ = cli.http_get("file:///etc/passwd")
        self.assertEqual(status, 0)

    def test_fail_closed_when_netguard_missing(self):
        orig = cli._load_netguard
        cli._load_netguard = lambda: None
        try:
            status, _, msg = cli.http_get("http://93.184.216.34/x")   # public, non-loopback
            self.assertEqual(status, 0)
            self.assertIn("fail-closed", msg)
        finally:
            cli._load_netguard = orig


class AgentIsolationGate(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.pop(k, None) for k in
                       ("CBH_AGENT_ISOLATED", "CBH_AGENT_NETNS", "CBH_EGRESS_PROXY",
                        "HTTPS_PROXY", "https_proxy", "CBH_AGENT_ALLOW_UNCONFINED",
                        "CBH_AGENT_REQUIRE_ISOLATION")}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)

    def test_refuses_unconfined_by_default(self):
        res = agent.run_agent("task")
        self.assertFalse(res.get("scope_safe"))
        self.assertIn("network-isolation-unavailable", res.get("error", ""))

    def test_isolated_marker_allows_launch_path(self):
        os.environ["CBH_AGENT_ISOLATED"] = "1"
        isolated, _ = agent.network_isolation_status()
        self.assertTrue(isolated)


if __name__ == "__main__":
    unittest.main()
