"""Tests for engine/hypothesis.py — model-driven, compilable vulnerability hypotheses (L3)."""
import hypothesis


def _model():
    return {
        "observations": [
            {"identity": "userA", "method": "GET", "url": "http://x/rest/basket/6", "status": 200,
             "resp_body": '{"data":{"id":6,"UserId":26,"Products":[{"id":2,"BasketItem":{"id":10}}]}}'},
            {"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
             "resp_body": '{"data":{"id":10,"BasketId":6,"quantity":1}}'},
        ],
        "resources": {
            "basket": {"owner_field": "UserId", "instances": {
                "6": {"seen_by": {"userA": 200, "userB": 200}, "provenance": ["obs#0"],
                      "owner": {"identity": "userA", "confidence": "inferred",
                                "rule": "owner-field-matches-identity-jwt"}}}},
            "BasketItems": {"instances": {
                "10": {"seen_by": {"userA": 200, "userB": 200}, "provenance": ["obs#1"],
                       "owner": None, "refs": {"BasketId": "6"}}}},
        },
        "endpoints": {"GET /api/BasketItems/{id}": {"resource": "BasketItems"},
                      "GET /rest/basket/{id}": {"resource": "basket"}},
        "relations": {
            "references": [{"from": "BasketItems:10", "field": "BasketId",
                            "to_resource": "Basket", "to_instance": "6"}],
            "produces": [{"from": "GET /rest/basket/{id}", "to": "GET /api/BasketItems/{id}",
                          "via_id": "10", "confidence": "hypothesis", "provenance": ["x"]}]},
    }


IDS = [{"name": "userA", "headers": {"Authorization": "Bearer A"}},
       {"name": "userB", "headers": {"Authorization": "Bearer B"}},
       {"name": "unauth", "headers": {}}]


def test_generates_horizontal_authz_card_with_all_required_fields():
    cards = hypothesis.generate(_model(), identities=IDS, scope_md="scope.md")
    h = [c for c in cards if c["class"] == "horizontal-authz" and "basket:6" in c["resources"]][0]
    for field in ("observations", "features", "identities", "resources", "preconditions",
                  "expected", "suspect", "discriminating_test", "confirm_if", "invalidate_if",
                  "impact", "confidence", "compiled", "executable"):
        assert field in h, field


def test_horizontal_compiles_to_runnable_authz_plan():
    cards = hypothesis.generate(_model(), identities=IDS)
    h = [c for c in cards if c["class"] == "horizontal-authz" and "basket:6" in c["resources"]][0]
    assert h["compiled"]["bench"] == "authz"
    tgt = h["compiled"]["plan"]["targets"][0]
    assert tgt["owner"] == "userA" and tgt["allowed"] == ["userA"]
    assert tgt["url"] == "http://x/rest/basket/6"
    assert {i["name"] for i in h["compiled"]["plan"]["identities"]} == {"userA", "userB", "unauth"}
    assert h["executable"] is True


def test_confidence_high_when_peer_already_got_200():
    # userB already 200 on basket:6 in seen_by -> stronger prior
    cards = hypothesis.generate(_model(), identities=IDS)
    h = [c for c in cards if c["class"] == "horizontal-authz" and "basket:6" in c["resources"]][0]
    assert h["confidence"] == "high"


def test_transitive_ownership_makes_basketitems_testable():
    cards = hypothesis.generate(_model(), identities=IDS)
    assert any(c["class"] == "horizontal-authz" and "BasketItems:10" in c["resources"] for c in cards)


def test_business_invariant_compiles_to_workflow_with_reject_probe():
    cards = hypothesis.generate(_model(), identities=IDS)
    b = [c for c in cards if c["class"] == "business-invariant"][0]
    step = b["compiled"]["plan"]["steps"][0]
    assert step["method"] == "PUT"
    inv = step["invariants"][0]
    assert inv["expect_reject"] is True and inv["mutate"]["quantity"] == -100


def test_missing_owner_compiles_to_correlate():
    cards = hypothesis.generate(_model(), identities=IDS)
    m = [c for c in cards if c["class"] == "missing-owner-check"][0]
    plan = m["compiled"]["plan"]
    assert plan["sources"] and plan["sink"].endswith("/api/BasketItems/{id}")
    assert plan["owner"] in {"userA", "userB"}


def test_not_executable_without_credentials():
    cards = hypothesis.generate(_model(), identities=[{"name": "userA", "headers": {}},
                                                      {"name": "userB", "headers": {}}])
    assert all(c["executable"] is False for c in cards if c["compiled"])


def test_no_horizontal_card_without_peers():
    m = _model()
    cards = hypothesis.generate(m, identities=[{"name": "userA", "headers": {"Authorization": "A"}}])
    assert not any(c["class"] == "horizontal-authz" for c in cards)


def test_every_compiled_card_targets_a_real_bench():
    cards = hypothesis.generate(_model(), identities=IDS)
    for c in cards:
        if c["compiled"]:
            assert c["compiled"]["bench"] in {"authz", "workflow", "correlate", "verifier"}


def _multitenant_model():
    """A doc instance reachable on TWO endpoints; owner known; multi-tenant identities."""
    return {
        "observations": [
            {"identity": "alice", "method": "GET", "url": "http://x/api/projects/100/documents/1000",
             "status": 200, "resp_body": '{"data":{"id":1000,"projectId":100,"ownerId":1}}'},
            {"identity": "alice", "method": "GET", "url": "http://x/api/documents/1000",
             "status": 200, "resp_body": '{"data":{"id":1000,"projectId":100,"ownerId":1}}'},
        ],
        "resources": {"documents": {"owner_field": "ownerId", "instances": {
            "1000": {"seen_by": {"alice": 200, "carol": 200}, "provenance": ["obs#0"],
                     "owner": {"identity": "alice", "confidence": "inferred",
                               "rule": "owner-field-matches-identity-jwt"}}}}},
        "endpoints": {"GET /api/documents/{id}": {"resource": "documents"},
                      "GET /api/projects/{id}/documents/{id}": {"resource": "documents"}},
        "relations": {"references": [], "produces": []},
    }


MT_IDS = [{"name": "alice", "headers": {"Authorization": "Bearer A"}},
          {"name": "bob", "headers": {"Authorization": "Bearer B"}},
          {"name": "carol", "headers": {"Authorization": "Bearer C"}},
          {"name": "unauth", "headers": {}}]


def test_horizontal_emits_one_card_per_distinct_endpoint():
    cards = hypothesis.generate(_multitenant_model(), identities=MT_IDS, scope_md="s.md")
    urls = sorted(c["compiled"]["plan"]["targets"][0]["url"]
                  for c in cards if c["class"] == "horizontal-authz" and "documents:1000" in c["resources"])
    assert urls == ["http://x/api/documents/1000", "http://x/api/projects/100/documents/1000"]


def test_divergent_card_is_compiled_and_runnable():
    cards = hypothesis.generate(_multitenant_model(), identities=MT_IDS, scope_md="s.md")
    d = [c for c in cards if c["class"] == "divergent-authz"][0]
    assert d["executable"] is True and d["compiled"]["bench"] == "authz"
    tgt_urls = {t["url"] for t in d["compiled"]["plan"]["targets"]}
    assert len(tgt_urls) == 2
