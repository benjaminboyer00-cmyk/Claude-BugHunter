"""Tests for engine/appmodel.py — progressive, evidence-based application model."""
import base64
import json

import appmodel


def _jwt(uid, email, role=None):
    claims = {"data": {"id": uid, "email": email, "role": role}}
    p = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "h." + p + ".s"


IDENTS = [{"name": "userA", "headers": {"Authorization": "Bearer " + _jwt(26, "a@lab", "customer")}},
          {"name": "userB", "headers": {"Authorization": "Bearer " + _jwt(27, "b@lab")}}]


def test_templatize_and_resource_of():
    assert appmodel.templatize("/api/BasketItems/10") == ("/api/BasketItems/{id}", ["10"])
    assert appmodel.resource_of("/api/BasketItems/10") == ("BasketItems", "10")
    assert appmodel.resource_of("/api/Products") == ("Products", None)
    assert appmodel.resource_of("/rest/basket/6") == ("basket", "6")


def test_identity_is_observed_from_jwt():
    m = appmodel.build_model([], identities=IDENTS)
    a = m["identities"]["userA"]
    assert a["user_id"] == "26" and a["email"] == "a@lab" and a["role"] == "customer"
    assert a["confidence"] == appmodel.OBSERVED


def test_owner_resolution_is_inferred_with_rule():
    obs = [{"identity": "userA", "method": "GET", "url": "http://x/rest/basket/6",
            "status": 200, "resp_body": '{"data":{"id":6,"UserId":26}}', "source": "probe"}]
    m = appmodel.build_model(obs, identities=IDENTS)
    owner = m["resources"]["basket"]["instances"]["6"]["owner"]
    assert owner["value"] == "26"
    assert owner["identity"] == "userA"
    assert owner["confidence"] == appmodel.INFERRED
    assert owner["rule"] == "owner-field-matches-identity-jwt"


def test_producer_consumer_edges_honest_confidence():
    obs = [
        {"identity": "userA", "method": "GET", "url": "http://x/rest/basket/6", "status": 200,
         "resp_body": '{"data":{"id":6,"Products":[{"id":2,"BasketItem":{"id":10}}]}}', "source": "probe"},
        {"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
         "resp_body": '{"data":{"id":10,"BasketId":6}}', "source": "probe"},
    ]
    edges = appmodel.build_model(obs, identities=IDENTS)["relations"]["produces"]
    # named FK (BasketId -> basket) is a real flow: INFERRED
    named = [e for e in edges if e["to"] == "GET /rest/basket/{id}" and e["via_key"] == "BasketId"]
    assert named and named[0]["confidence"] == appmodel.INFERRED
    assert named[0]["rule"] == "named-fk-matches-consumer"
    # a bare nested integer id matching by value only is a HYPOTHESIS, never asserted
    bare = [e for e in edges if e["to"] == "GET /api/BasketItems/{id}"]
    assert bare and all(e["confidence"] == appmodel.HYPOTHESIS for e in bare)
    assert all("UNVERIFIED" in e["rule"] for e in bare)


def test_integer_id_value_collision_is_not_asserted():
    # product id 26 and user id 26 collide by value — must NOT be an inferred flow
    obs = [
        {"identity": "userA", "method": "GET", "url": "http://x/api/Products", "status": 200,
         "resp_body": '{"data":[{"id":26,"name":"p"}]}', "source": "probe"},
        {"identity": "userA", "method": "GET", "url": "http://x/api/Users/26", "status": 200,
         "resp_body": '{"data":{"id":26,"email":"a@lab"}}', "source": "probe"},
    ]
    edges = appmodel.build_model(obs, identities=IDENTS)["relations"]["produces"]
    coincident = [e for e in edges if e["from"] == "GET /api/Products" and e["to"] == "GET /api/Users/{id}"]
    assert coincident and all(e["confidence"] == appmodel.HYPOTHESIS for e in coincident)


def test_foreign_key_reference_inferred():
    obs = [{"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
            "resp_body": '{"data":{"id":10,"BasketId":6,"ProductId":2}}', "source": "probe"}]
    m = appmodel.build_model(obs, identities=IDENTS)
    refs = m["relations"]["references"]
    assert any(r["field"] == "BasketId" and r["to_resource"].lower() == "basket" for r in refs), refs
    assert all(r["confidence"] == appmodel.INFERRED for r in refs)


def test_state_transition_observed_not_phantom():
    # nested array with repeated 'id' keys must NOT create phantom transitions
    obs = [
        {"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
         "resp_body": '{"data":{"id":10,"quantity":1,"items":[{"id":1},{"id":2}]}}', "source": "probe"},
        {"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
         "resp_body": '{"data":{"id":10,"quantity":-100,"items":[{"id":1},{"id":2}]}}', "source": "probe"},
    ]
    m = appmodel.build_model(obs, identities=IDENTS)
    tr = m["state_transitions"]
    assert len(tr) == 1
    assert tr[0]["field"] == "quantity" and tr[0]["from"] == 1 and tr[0]["to"] == -100
    assert tr[0]["confidence"] == appmodel.OBSERVED


def test_sensitive_fields_observed():
    obs = [{"identity": "userA", "method": "GET", "url": "http://x/api/Users/26", "status": 200,
            "resp_body": '{"data":{"id":26,"email":"a@lab","token":"xyz","password":"$2a$"}}', "source": "probe"}]
    m = appmodel.build_model(obs, identities=IDENTS)
    assert set(m["sensitive_fields"]) >= {"email", "token", "password"}


def test_trust_boundary_is_hypothesis_only():
    obs = [{"identity": "userA", "method": "GET", "url": "http://x/rest/basket/6", "status": 200,
            "resp_body": '{"data":{"id":6,"UserId":26}}', "source": "probe"}]
    m = appmodel.build_model(obs, identities=IDENTS)
    assert m["trust_boundaries"], "a resource with an owner field must yield a boundary hypothesis"
    assert all(b["confidence"] == appmodel.HYPOTHESIS for b in m["trust_boundaries"])


def test_merge_is_evolutive_and_nondestructive():
    obs1 = [{"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
             "resp_body": '{"data":{"id":10,"BasketId":6}}', "source": "probe"}]
    m = appmodel.build_model(obs1, identities=IDENTS)
    n_before = len(m["observations"])
    obs2 = [{"identity": "userB", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
             "resp_body": '{"data":{"id":10,"BasketId":6}}', "source": "probe"}]
    m2 = appmodel.merge(m, obs2, IDENTS)
    assert len(m2["observations"]) == n_before + 1          # append-only
    seen = m2["resources"]["BasketItems"]["instances"]["10"]["seen_by"]
    assert "userA" in seen and "userB" in seen              # earlier fact preserved


def test_unexplored_flags_non_differential_and_unseen_methods():
    obs = [{"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
            "resp_body": '{"data":{"id":10,"BasketId":6}}', "source": "probe"}]
    m = appmodel.build_model(obs, identities=IDENTS)
    whats = {u["what"] for u in m["unexplored"]}
    assert "endpoint-not-differential" in whats   # only userA probed, not userB
    assert "resource-methods-unseen" in whats     # only GET observed


def test_observe_scope_gates_and_uses_injected_fetch():
    calls = []

    class FakeScope:
        def in_scope_host(self, url):
            return "in-scope" in url

    def fetch(method, url, headers):
        calls.append(url)
        return 200, {}, '{"data":{"id":1}}'

    obs = appmodel.observe([{"name": "userA", "headers": {}}],
                           ["http://in-scope/a", "http://evil/b"], fetch, scope=FakeScope())
    assert all("evil" not in u for u in calls)                 # out-of-scope never fetched
    assert any(o["source"] == "skipped-oos" for o in obs)
