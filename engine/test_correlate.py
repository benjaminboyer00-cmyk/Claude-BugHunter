"""Tests for engine/correlate.py — cross-endpoint correlation (reuses authz)."""
import correlate


IDS = [{"name": "unauth", "headers": {}},
       {"name": "userA", "headers": {"Authorization": "A"}},
       {"name": "userB", "headers": {"Authorization": "B"}}]


def test_harvest_ids_json_nested_and_list():
    body = '{"data":[{"id":10,"BasketId":6},{"id":11}],"meta":{"traceId":"abc"}}'
    got = {(i["value"], i["key"]) for i in correlate.harvest_ids(body)}
    assert ("10", "id") in got
    assert ("6", "BasketId") in got
    assert ("11", "id") in got
    assert ("abc", "traceId") in got


def test_harvest_ignores_non_id_keys():
    body = '{"name":"alice","quantity":5,"price":9.9}'
    assert correlate.harvest_ids(body) == []


def test_harvest_uuid_fallback_for_non_json():
    body = "set-cookie: sid=550e8400-e29b-41d4-a716-446655440000; Path=/"
    vals = {i["value"] for i in correlate.harvest_ids(body)}
    assert "550e8400-e29b-41d4-a716-446655440000" in vals


def test_expand_targets_substitutes_and_sets_owner():
    ts = correlate.expand_targets("http://x/item/{id}", [{"value": "10", "key": "id"}],
                                  owner="userA")
    assert ts[0]["url"] == "http://x/item/10"
    assert ts[0]["owner"] == "userA" and ts[0]["allowed"] == ["userA"]


def test_correlate_finds_cross_endpoint_idor():
    producer = '{"data":[{"id":10,"BasketId":6}]}'
    owner_body = '{"id":10,"owner":"A"}'

    def fetch(method, url, headers):
        if "/item/10" in url:
            return (200, {}, owner_body) if headers.get("Authorization") else (401, {}, "no")
        return 404, {}, ""
    rep = correlate.correlate([producer], "http://x/item/{id}", IDS, fetch,
                              owner="userA", allowed=["userA"])
    types = {a["type"] for a in rep["anomalies"]}
    assert "cross-endpoint/horizontal-idor" in types
    assert all(a["type"].startswith("cross-endpoint/") for a in rep["anomalies"])
    assert rep["summary"]["harvested_ids"] >= 2   # id 10 + BasketId 6


def test_correlate_no_anomaly_when_sink_enforces_ownership():
    producer = '{"data":[{"id":10}]}'

    def fetch(method, url, headers):
        # only userA (owner's token) may read item 10
        if "/item/10" in url and headers.get("Authorization") == "A":
            return 200, {}, "owner-data"
        return 403, {}, "forbidden"
    rep = correlate.correlate([producer], "http://x/item/{id}", IDS, fetch,
                              owner="userA", allowed=["userA"])
    assert rep["anomalies"] == []


def test_correlate_scope_gates_sink(monkeypatch):
    class FakeScope:
        def in_scope_host(self, url):
            return "in-scope" in url
        def reject_reason(self, url):
            return "out of scope"
    producer = '{"id":1}'
    hits = []

    def fetch(method, url, headers):
        hits.append(url)
        return 200, {}, "x"
    correlate.correlate([producer], "http://evil/item/{id}", IDS, fetch, scope=FakeScope(),
                        owner="userA", allowed=["userA"])
    assert all("evil" not in u for u in hits)   # out-of-scope sink never fetched
