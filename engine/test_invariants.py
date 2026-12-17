"""Tests for engine/invariants.py — candidate invariants + trust-boundary violations (L2)."""
import invariants
from appmodel import INFERRED, HYPOTHESIS


def _obs(url, body):
    return {"url": url, "method": "GET", "resp_body": body}


def test_single_unusual_value_is_not_a_candidate():
    # one -100 observation must NOT become a confirmed (or even candidate) invariant
    c = invariants.mine_field_invariants([_obs("http://x/api/BasketItems/10",
                                               '{"data":{"id":10,"quantity":-100}}')])
    assert all(not (x["field"] == "quantity") for x in c), c


def test_positive_baseline_yields_candidate_hypothesis():
    base = [_obs(f"http://x/api/BasketItems/{n}", '{"data":{"id":%d,"quantity":%d}}' % (n, q))
            for n, q in [(1, 1), (2, 3), (3, 5)]]
    cands = invariants.mine_field_invariants(base)
    q = [c for c in cands if c["field"] == "quantity"]
    assert q and q[0]["statement"] == "BasketItems.quantity > 0"
    assert q[0]["confidence"] == HYPOTHESIS       # never "confirmed" from data alone
    assert q[0]["support"] == 3


def test_violation_is_needs_confirmation_not_confirmed():
    base = [_obs(f"http://x/api/BasketItems/{n}", '{"data":{"id":%d,"quantity":%d}}' % (n, q))
            for n, q in [(1, 1), (2, 3), (3, 5)]]
    cands = invariants.mine_field_invariants(base)
    viol = invariants.check_field_invariants(
        cands, base + [_obs("http://x/api/BasketItems/9", '{"data":{"id":9,"quantity":-100}}')])
    assert viol
    v = [x for x in viol if x["field"] == "quantity"][0]
    assert v["confidence"] == HYPOTHESIS
    assert v["severity_hint"] == "needs-confirmation"
    assert "-100" in v["evidence"]


def test_enum_candidate():
    base = [_obs(f"http://x/api/Orders/{n}", '{"data":{"id":%d,"status":"%s"}}' % (n, s))
            for n, s in [(1, "open"), (2, "closed"), (3, "open"), (4, "closed")]]
    cands = invariants.mine_field_invariants(base)
    e = [c for c in cands if c["kind"] == "field-enum" and c["field"] == "status"]
    assert e and set(e[0]["domain"]["values"]) == {"open", "closed"}


def test_timestamp_and_id_fields_are_skipped():
    base = [_obs(f"http://x/api/Users/{n}",
                 '{"data":{"id":%d,"UserId":%d,"createdAt":"2026-01-0%d","age":%d}}' % (n, n, n, 20 + n))
            for n in (1, 2, 3)]
    cands = invariants.mine_field_invariants(base)
    fields = {c["field"] for c in cands}
    assert "createdAt" not in fields and "id" not in fields and "UserId" not in fields
    assert "age" in fields      # a genuine business value is kept


def test_transitive_ownership_resolution():
    model = {
        "observations": [],
        "resources": {
            "basket": {"instances": {"6": {"seen_by": {"userA": 200},
                                           "owner": {"identity": "userA", "confidence": INFERRED}}}},
            "BasketItems": {"instances": {"10": {"seen_by": {"userA": 200}, "owner": None,
                                                 "refs": {"BasketId": "6"}}}},
        },
        "relations": {"references": [
            {"from": "BasketItems:10", "field": "BasketId", "to_resource": "Basket", "to_instance": "6"}]},
    }
    added = invariants.resolve_transitive_owners(model)
    assert added == 1
    owner = model["resources"]["BasketItems"]["instances"]["10"]["owner"]
    assert owner["identity"] == "userA"
    assert owner["rule"] == "transitive-ownership-via-BasketId"
    assert owner["confidence"] == INFERRED


def test_isolation_flags_horizontal_and_public_as_hypothesis():
    model = {
        "observations": [],
        "resources": {
            "basket": {"owner_field": "UserId", "instances": {
                "6": {"seen_by": {"userA": 200, "userB": 200, "unauth": 200},
                      "owner": {"identity": "userA", "confidence": INFERRED}}}}},
        "relations": {"references": []},
    }
    viol = invariants.check_isolation(model)
    kinds = {v["kind"] for v in viol}
    assert kinds == {"horizontal-access", "public-exposure"}
    assert all(v["confidence"] == HYPOTHESIS and v["severity_hint"] == "needs-confirmation" for v in viol)
    # owner itself is never flagged
    assert all(v["accessed_by"] != "userA" for v in viol)


def test_analyze_summary_states_nothing_confirmed():
    model = {"observations": [], "resources": {}, "relations": {"references": []}}
    r = invariants.analyze(model)
    assert "HYPOTHESIS" in r["summary"]["note"]
    assert r["violations"] == [] and r["candidates"] == []
