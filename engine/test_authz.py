"""Tests for engine/authz.py — differential authorization + authorization graph."""
import authz


IDS = [
    {"name": "unauth", "headers": {}},
    {"name": "userA", "headers": {"Authorization": "A"}},
    {"name": "userB", "headers": {"Authorization": "B"}},
]


def _run(fetch, targets, scope=None):
    return authz.report(authz.probe_matrix(IDS, targets, fetch, scope=scope))


def test_horizontal_idor_same_body():
    body = '{"basket":1,"owner":"A"}'

    def fetch(method, url, headers):
        if headers.get("Authorization") in ("A", "B"):
            return 200, {}, body          # any token returns A's basket
        return 401, {}, "no"
    rep = _run(fetch, [{"url": "http://x/basket/1", "owner": "userA", "allowed": ["userA"]}])
    idor = [a for a in rep["anomalies"] if a["type"] == "horizontal-idor"]
    assert len(idor) == 1
    assert idor[0]["identity"] == "userB"
    assert idor[0]["same_as_owner"] is True
    assert idor[0]["severity"] == "high"


def test_missing_authentication():
    def fetch(method, url, headers):
        return 200, {}, "public-looking but should be authed"
    rep = _run(fetch, [{"url": "http://x/me", "owner": "userA", "allowed": ["userA"]}])
    types = [a["type"] for a in rep["anomalies"]]
    assert "missing-authentication" in types
    unauth = [a for a in rep["anomalies"] if a["identity"] == "unauth"][0]
    assert unauth["type"] == "missing-authentication"


def test_broken_authorization_not_identical_body():
    def fetch(method, url, headers):
        auth = headers.get("Authorization")
        if auth == "A":
            return 200, {}, "AAAA-owner-view"
        if auth == "B":
            return 200, {}, "BBBB-different-but-granted"   # granted, body differs
        return 401, {}, "no"
    rep = _run(fetch, [{"url": "http://x/doc/1", "owner": "userA", "allowed": ["userA"]}])
    b = [a for a in rep["anomalies"] if a["identity"] == "userB"]
    assert len(b) == 1
    assert b[0]["type"] == "broken-authorization"   # not identical -> not labelled IDOR
    assert b[0]["same_as_owner"] is False


def test_allowed_identity_not_flagged():
    def fetch(method, url, headers):
        return (200, {}, "data") if headers.get("Authorization") else (401, {}, "no")
    rep = _run(fetch, [{"url": "http://x/shared", "allowed": ["userA", "userB"]}])
    # both authed users are allowed; only unauth is denied -> zero anomalies
    assert rep["anomalies"] == []


def test_denied_everywhere_no_anomaly():
    def fetch(method, url, headers):
        return 403, {}, "Forbidden"
    rep = _run(fetch, [{"url": "http://x/admin", "allowed": ["admin"]}])
    assert rep["anomalies"] == []


def test_empty_2xx_is_not_granted():
    def fetch(method, url, headers):
        return 204, {}, ""        # 204/empty is not data access
    rep = _run(fetch, [{"url": "http://x/ping", "allowed": ["userA"]}])
    assert rep["anomalies"] == []


def test_scope_skips_out_of_scope_target():
    class FakeScope:
        def in_scope_host(self, url):
            return "in-scope" in url
        def reject_reason(self, url):
            return "out of scope"
    called = []

    def fetch(method, url, headers):
        called.append(url)
        return 200, {}, "data"
    targets = [
        {"url": "http://in-scope/x", "allowed": ["userA"]},
        {"url": "http://evil/x", "allowed": ["userA"]},
    ]
    matrix = authz.probe_matrix(IDS, targets, fetch, scope=FakeScope())
    assert all("evil" not in u for u in called)          # never fetched
    skipped = [r for r in matrix if r.get("skipped")]
    assert len(skipped) == 1 and "evil" in skipped[0]["target"]["url"]


def test_graph_marks_expected_and_anomalous_edges():
    body = "ownerdata"

    def fetch(method, url, headers):
        return (200, {}, body) if headers.get("Authorization") else (401, {}, "no")
    rep = _run(fetch, [{"url": "http://x/r", "owner": "userA", "allowed": ["userA"]}])
    edges = {(e["identity"], e["anomalous"]) for e in rep["graph"]["edges"]}
    assert ("userA", False) in edges     # owner, expected
    assert ("userB", True) in edges      # granted but not allowed -> anomalous edge
    assert ("unauth", False) in edges    # denied -> not anomalous


def test_fingerprint_whitespace_insensitive():
    assert authz._fingerprint('{"a": 1}') == authz._fingerprint('{"a":    1}\n')
    assert authz._fingerprint("") == ""
