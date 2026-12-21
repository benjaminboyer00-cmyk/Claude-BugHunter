"""Audit fix D — centralized per-host throttle + circuit breaker + request journal."""
import json, os, sys, tempfile, time, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cbh import cli


class TestHttpGuard(unittest.TestCase):
    def test_lab_host_not_throttled(self):
        g = cli._HttpGuard(rate=1)            # 1s interval — would be obvious if applied
        t0 = time.monotonic()
        self.assertTrue(g.before("http://127.0.0.1/a"))
        self.assertTrue(g.before("http://127.0.0.1/b"))
        self.assertLess(time.monotonic() - t0, 0.2)   # no sleep for a lab host

    def test_real_host_is_throttled(self):
        g = cli._HttpGuard(rate=50)           # 20 ms per host
        g.before("http://real.test/a")
        t0 = time.monotonic()
        g.before("http://real.test/b")        # must wait ~20 ms
        self.assertGreaterEqual(time.monotonic() - t0, 0.015)

    def test_per_host_independent(self):
        g = cli._HttpGuard(rate=50)
        g.before("http://a.test/x")
        t0 = time.monotonic()
        g.before("http://b.test/x")           # different host -> no wait
        self.assertLess(time.monotonic() - t0, 0.01)

    def test_journal_writes_jsonl(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "http.jsonl")
            g = cli._HttpGuard(rate=None, log_path=p)
            g.after("GET", "http://h/x", 200)
            g.after("POST", "http://h/y", 403)
            lines = [json.loads(l) for l in open(p)]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["status"], 200)
            self.assertEqual(lines[1]["method"], "POST")
            self.assertEqual(lines[1]["url"], "http://h/y")

    def test_circuit_breaker_opens_then_refuses(self):
        g = cli._HttpGuard(rate=None, breaker_threshold=3)
        for _ in range(3):
            g.after("GET", "http://flaky.test/x", 0)   # 0 == timeout/conn error
        self.assertFalse(g.before("http://flaky.test/x"))   # circuit open -> refuse send
        self.assertTrue(g.before("http://healthy.test/x"))  # other host unaffected

    def test_rate_default_conservative(self):
        os.environ.pop("CBH_HTTP_RATE", None)
        self.assertLessEqual(cli._http_rate_default(), 25)   # audit: not 25+/s by default


if __name__ == "__main__":
    unittest.main()
