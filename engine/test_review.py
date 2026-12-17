"""Tests for engine/review.py — adversarial reviewer (L4)."""
import base64
import json

import review


def _jwt(uid):
    p = base64.urlsafe_b64encode(json.dumps({"data": {"id": uid}}).encode()).decode().rstrip("=")
    return "h." + p + ".s"


def _authz_card(url="http://x/api/Users/26"):
    return {"id": "H1", "class": "horizontal-authz", "title": "t",
            "compiled": {"bench": "authz", "plan": {
                "identities": [{"name": "unauth", "headers": {}},
                               {"name": "userA", "headers": {"Authorization": "Bearer " + _jwt(26)}},
                               {"name": "userB", "headers": {"Authorization": "Bearer " + _jwt(27)}}],
                "targets": [{"url": url, "owner": "userA", "allowed": ["userA"]}]}}}


OWNER_BODY = '{"data":{"id":26,"UserId":26,"email":"a@lab.local"}}'


def test_horizontal_confirmed_on_real_cross_user_read():
    def fetch(method, url, headers, body=None):
        if headers.get("Authorization", "").startswith("Bearer "):
            return 200, {}, OWNER_BODY     # both userA and userB see the same
        return 401, {}, "no"
    v = review.review_card(_authz_card(), fetch)
    assert v["verdict"] == "confirmed"
    assert v["impact_demonstrated"] is True       # email field present
    assert v["peer"] == "userB"


def test_horizontal_refuted_when_public():
    def fetch(method, url, headers, body=None):
        return 200, {}, OWNER_BODY                # unauth too -> public
    v = review.review_card(_authz_card(), fetch)
    assert v["verdict"] == "refuted"
    assert "public" in v["legitimate_explanation"]


def test_horizontal_unconfirmed_when_owner_cannot_access():
    def fetch(method, url, headers, body=None):
        return 404, {}, "nope"
    v = review.review_card(_authz_card(), fetch)
    assert v["verdict"] == "unconfirmed"


def test_horizontal_unconfirmed_when_no_peer_gets_owner_content():
    def fetch(method, url, headers, body=None):
        if headers.get("Authorization") == "Bearer " + _jwt(26):
            return 200, {}, OWNER_BODY
        return 403, {}, "forbidden"               # peers denied -> not an IDOR
    v = review.review_card(_authz_card(), fetch)
    assert v["verdict"] == "unconfirmed"


def _wf_card():
    return {"id": "H8", "class": "business-invariant",
            "compiled": {"bench": "workflow", "plan": {"steps": [{
                "url": "http://x/api/BasketItems/10", "method": "PUT",
                "headers": {"Authorization": "Bearer " + _jwt(26)},
                "body": {"quantity": 1}, "invariants": [{"mutate": {"quantity": -100}}]}]}}}


def test_business_unconfirmed_without_intrusive():
    def fetch(method, url, headers, body=None):
        return 200, {}, "{}"
    v = review.review_card(_wf_card(), fetch, allow_intrusive=False)
    assert v["verdict"] == "unconfirmed"
    assert any(c["check"] == "intrusive-required" for c in v["checks"])


def test_business_confirmed_when_value_persists():
    store = {"quantity": 1}

    def fetch(method, url, headers, body=None):
        if method == "GET":
            return 200, {}, json.dumps({"data": dict(store)})
        store.update(body or {})
        return 200, {}, "{}"
    v = review.review_card(_wf_card(), fetch, allow_intrusive=True)
    assert v["verdict"] == "confirmed"
    assert store["quantity"] == 1        # lab restored


def test_business_refuted_when_write_rejected():
    def fetch(method, url, headers, body=None):
        if method == "GET":
            return 200, {}, json.dumps({"data": {"quantity": 1}})
        return 400, {}, "bad request"
    v = review.review_card(_wf_card(), fetch, allow_intrusive=True)
    assert v["verdict"] == "refuted"
    assert "rejected" in v["legitimate_explanation"]


def test_business_refuted_when_server_clamps():
    def fetch(method, url, headers, body=None):
        if method == "GET":
            return 200, {}, json.dumps({"data": {"quantity": 0}})   # clamped, never -100
        return 200, {}, "{}"
    v = review.review_card(_wf_card(), fetch, allow_intrusive=True)
    assert v["verdict"] == "refuted"
    assert "clamp" in v["legitimate_explanation"]


def test_uncompiled_card_is_unconfirmed():
    v = review.review_card({"id": "H3", "class": "divergent-authz", "compiled": None,
                            "reason_not_compiled": "needs shared instance"}, lambda *a: None)
    assert v["verdict"] == "unconfirmed" and "shared instance" in v["reason"]


def test_peer_self_read_is_refuted():
    # userB fetches a Users record that is userB's OWN (id 27) -> not a violation
    own = '{"data":{"id":27,"email":"b@lab.local","role":"customer"}}'

    def fetch(method, url, headers, body=None):
        if headers.get("Authorization", "").startswith("Bearer "):
            return 200, {}, own          # userA and userB both get the same body
        return 401, {}, "no"
    v = review.review_card(_authz_card(url="http://x/api/Users/27"), fetch)
    assert v["verdict"] == "refuted"
    assert "own resource" in v["legitimate_explanation"]


def test_third_party_owner_confirmed_but_flagged():
    # resource owned by user 1 (neither userA=26 nor userB=27): still a cross-user read
    body = '{"data":{"id":1,"UserId":1,"createdAt":"2026-12-17T09:00:26Z"}}'

    def fetch(method, url, headers, body_=None):
        if headers.get("Authorization", "").startswith("Bearer "):
            return 200, {}, body
        return 401, {}, "no"
    v = review.review_card(_authz_card(url="http://x/rest/basket/1"), fetch)
    assert v["verdict"] == "confirmed"
    assert v["third_party_owner"] is True
    assert v["resource_owner_id"] == "1"
    # the year '2026' must NOT be mistaken for owner id 26
    to = [c for c in v["checks"] if c["check"] == "true-ownership"][0]
    assert to["result"] == "warn" and "third party" in to["detail"]


def test_scope_gates_review():
    class S:
        def in_scope_host(self, url):
            return False

    def fetch(method, url, headers, body=None):
        raise AssertionError("must not fetch out of scope")
    v = review.review_card(_authz_card(), fetch, scope=S())
    assert v["verdict"] == "unconfirmed"
