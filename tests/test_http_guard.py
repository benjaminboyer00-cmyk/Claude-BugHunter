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


# --------------------------------------------- audit P1 §5/§6: concurrency + journal
import threading
import time as _time
import json as _json


def test_concurrent_requests_respect_rate_same_host():
    g = cli._HttpGuard(rate=200)                 # interval 5ms
    url = "http://93.184.216.34/x"               # real (non-loopback) host
    start = _time.monotonic()
    ts = [threading.Thread(target=lambda: g.before(url)) for _ in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    elapsed = _time.monotonic() - start
    # 6 sends at 5ms spacing -> at least ~5 intervals must have elapsed (no bypass)
    assert elapsed >= 5 * 0.005 * 0.9, elapsed


def test_distinct_hosts_are_independent():
    g = cli._HttpGuard(rate=20)                  # interval 50ms
    # first reserve a slot on host A, then host B must not wait on A's interval
    g.before("http://93.184.216.34/x")
    start = _time.monotonic()
    g.before("http://198.51.100.7/x")            # different host
    assert (_time.monotonic() - start) < 0.04


def test_loopback_not_throttled():
    g = cli._HttpGuard(rate=1)                   # 1s interval would be obvious
    start = _time.monotonic()
    for _ in range(3):
        g.before("http://127.0.0.1:8000/x")
    assert (_time.monotonic() - start) < 0.2


def test_private_host_is_throttled():
    g = cli._HttpGuard(rate=100)                 # interval 10ms
    start = _time.monotonic()
    g.before("http://10.1.2.3/x")
    g.before("http://10.1.2.3/x")
    assert (_time.monotonic() - start) >= 0.009   # private != loopback -> throttled


def test_journal_redacts_secrets_and_records_blocked():
    import os
    logp = os.path.join("/tmp/claude-1000/s/391830955263/scratchpad", "httpguard_audit.jsonl")
    if os.path.exists(logp):
        os.remove(logp)
    g = cli._HttpGuard(rate=None, log_path=logp)
    g.after("GET", "http://127.0.0.1/cb?access_token=CANARYTOKEN123&page=2", 200)
    g.blocked("POST", "http://u:p@93.184.216.34/x?code=OAUTHCODE999", "no-scope:remote-refused")
    with open(logp, encoding="utf-8") as f:
        raw = f.read()
    assert "CANARYTOKEN123" not in raw
    assert "OAUTHCODE999" not in raw
    assert "u:p@" not in raw                      # userinfo stripped
    assert "<redacted>" in raw
    events = [_json.loads(l) for l in raw.splitlines()]
    assert any(e["result"] == "blocked" for e in events)
    assert any(e["result"] == "sent" and e["status"] == 200 for e in events)
    # restrictive perms
    assert (os.stat(logp).st_mode & 0o777) == 0o600


def test_concurrent_journal_is_valid_jsonl():
    import os
    logp = os.path.join("/tmp/claude-1000/s/391830955263/scratchpad", "httpguard_concurrent.jsonl")
    if os.path.exists(logp):
        os.remove(logp)
    g = cli._HttpGuard(rate=None, log_path=logp)

    def worker(i):
        g.after("GET", f"http://127.0.0.1/r{i}", 200)

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    with open(logp, encoding="utf-8") as f:
        lines = [l for l in f.read().splitlines() if l.strip()]
    assert len(lines) == 20
    for l in lines:
        _json.loads(l)                            # every line parses


def test_mandatory_log_fail_closed_when_write_breaks_at_runtime():
    import os
    logf = os.path.join("/tmp/claude-1000/s/391830955263/scratchpad", "mand_log.jsonl")
    if os.path.exists(logf):
        os.remove(logf)
    os.environ["CBH_HTTP_LOG_REQUIRED"] = "1"
    try:
        g = cli._HttpGuard(rate=None, log_path=logf)
        assert g.before("http://127.0.0.1/x") is True          # healthy
        g.log_path = "/tmp/claude-1000/s/391830955263/scratchpad"                                       # a directory -> writes now fail
        g.after("GET", "http://127.0.0.1/x", 200)              # _journal OSError -> latch broken
        assert g._log_broken is True
        assert g.before("http://127.0.0.1/x") is False         # fail-closed: refuse further sends
    finally:
        os.environ.pop("CBH_HTTP_LOG_REQUIRED", None)
