"""Tests for engine/workflow.py — business-logic / state-machine checks."""
import workflow


def test_subst_preserves_native_type_for_exact_token():
    ctx = {"id": 9}
    assert workflow._subst("{id}", ctx) == 9           # int preserved
    assert workflow._subst("x/{id}/y", ctx) == "x/9/y"  # embedded stringifies


def test_extract_dotted_json():
    out = workflow._extract({"tok": "json:authentication.token", "bid": "json:authentication.bid"},
                            '{"authentication":{"token":"ey..","bid":6}}')
    assert out == {"tok": "ey..", "bid": 6}


def test_happy_path_threads_context():
    def fetch(method, url, headers, body):
        if url.endswith("/add"):
            return 200, {}, '{"data":{"id":42}}'
        if "/item/42" in url:
            return 200, {}, "ok"
        return 404, {}, ""
    steps = [
        {"name": "add", "method": "POST", "url": "http://x/add", "body": {},
         "extract": {"itemId": "json:data.id"}},
        {"name": "use", "method": "GET", "url": "http://x/item/{itemId}"},
    ]
    res = workflow.run_happy_path(steps, fetch)
    assert res["ctx"]["itemId"] == 42
    assert [t["ok"] for t in res["trace"]] == [True, True]


def test_missing_business_control_detected():
    def fetch(method, url, headers, body):
        # accepts ANY quantity, including negative -> control missing
        return 200, {}, '{"data":{"quantity":%s}}' % (body or {}).get("quantity")
    steps = [{"name": "setqty", "method": "PUT", "url": "http://x/item/1",
              "body": {"quantity": 1},
              "invariants": [{"name": "qty-positive", "mutate": {"quantity": -100},
                              "expect_reject": True, "severity": "high"}]}]
    rep = workflow.analyze(steps, fetch)
    a = [x for x in rep["anomalies"] if x["type"] == "missing-business-control"]
    assert len(a) == 1
    assert a[0]["violation"] == {"quantity": -100}
    assert a[0]["severity"] == "high"


def test_business_control_enforced_not_flagged():
    def fetch(method, url, headers, body):
        q = (body or {}).get("quantity", 1)
        if isinstance(q, int) and q < 1:
            return 400, {}, "invalid quantity"     # control enforced
        return 200, {}, "ok"
    steps = [{"name": "setqty", "method": "PUT", "url": "http://x/item/1",
              "body": {"quantity": 1},
              "invariants": [{"name": "qty-positive", "mutate": {"quantity": -100}}]}]
    rep = workflow.analyze(steps, fetch)
    assert rep["anomalies"] == []
    assert len(rep["hypotheses"]) == 1           # hypothesis still recorded as tested


def test_missing_precondition_detected():
    def fetch(method, url, headers, body):
        return 200, {}, "done"                   # accepts even with orderId empty
    steps = [{"name": "pay", "method": "POST", "url": "http://x/pay",
              "body": {"orderId": "{oid}"}, "requires": ["oid"]}]
    rep = workflow.analyze(steps, fetch, ctx={"oid": "ABC"})
    a = [x for x in rep["anomalies"] if x["type"] == "missing-precondition"]
    assert len(a) == 1 and a[0]["requires"] == ["oid"]


def test_precondition_enforced_not_flagged():
    def fetch(method, url, headers, body):
        return (200, {}, "ok") if (body or {}).get("orderId") else (400, {}, "missing order")
    steps = [{"name": "pay", "method": "POST", "url": "http://x/pay",
              "body": {"orderId": "{oid}"}, "requires": ["oid"]}]
    rep = workflow.analyze(steps, fetch, ctx={"oid": "ABC"})
    assert [a for a in rep["anomalies"] if a["type"] == "missing-precondition"] == []


def test_hypotheses_emitted_even_without_anomaly():
    def fetch(method, url, headers, body):
        return 400, {}, "rejected"
    steps = [{"name": "s", "method": "PUT", "url": "http://x/s", "body": {"q": 1},
              "invariants": [{"name": "c", "mutate": {"q": -1}}], "requires": []}]
    rep = workflow.analyze(steps, fetch)
    assert rep["hypotheses"] and rep["anomalies"] == []
