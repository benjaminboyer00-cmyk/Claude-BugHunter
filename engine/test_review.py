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


def _jwt_t(uid, tenant):
    p = base64.urlsafe_b64encode(
        json.dumps({"data": {"id": uid, "orgId": tenant}}).encode()).decode().rstrip("=")
    return "h." + p + ".s"


def _tenant_card(url="http://x/api/messages/500"):
    return {"id": "H1", "class": "horizontal-authz", "title": "t",
            "compiled": {"bench": "authz", "plan": {
                "identities": [{"name": "unauth", "headers": {}},
                               {"name": "userA", "headers": {"Authorization": "Bearer " + _jwt_t(26, "T1")}},
                               {"name": "userB", "headers": {"Authorization": "Bearer " + _jwt_t(27, "T1")}}],
                "targets": [{"url": url, "owner": "userA", "allowed": ["userA"]}]}}}


MSG_BODY = '{"data":{"id":500,"ownerId":26,"body":"secret"}}'


def test_intra_tenant_confirmed_when_resource_is_per_user_isolated():
    # Same-tenant peer reads the owner's message. The /me listing proves per-user
    # isolation (owner sees 500, peer does not) -> a real intra-tenant isolation break.
    def fetch(method, url, headers, body=None):
        auth = headers.get("Authorization", "")
        if url.endswith("/api/me/messages"):
            if auth == "Bearer " + _jwt_t(26, "T1"):
                return 200, {}, '{"data":[{"id":500}]}'   # owner's own listing has 500
            return 200, {}, '{"data":[{"id":777}]}'         # peer's own listing lacks 500
        if auth.startswith("Bearer "):
            return 200, {}, MSG_BODY                        # both members read the instance
        return 401, {}, "no"
    v = review.review_card(_tenant_card(), fetch)
    assert v["verdict"] == "confirmed"
    assert v["intra_tenant_isolation"] is True
    assert v["cross_tenant"] is False


def test_intra_tenant_unconfirmed_when_resource_is_shared():
    # Same-tenant peer reads it, but the /me listing lists 500 for BOTH -> intended
    # workspace sharing, not an isolation break.
    def fetch(method, url, headers, body=None):
        if url.endswith("/api/me/messages"):
            return 200, {}, '{"data":[{"id":500}]}'         # everyone's listing has 500
        if headers.get("Authorization", "").startswith("Bearer "):
            return 200, {}, MSG_BODY
        return 401, {}, "no"
    v = review.review_card(_tenant_card(), fetch)
    assert v["verdict"] == "unconfirmed"
    assert v.get("same_tenant_only") is True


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


# ---------------------------------------------------------------- tenant discipline (L4)
import base64 as _b64


def _jwt_org(uid, org):
    p = _b64.urlsafe_b64encode(json.dumps({"data": {"id": uid, "orgId": org}}).encode()).decode().rstrip("=")
    return "h." + p + ".s"


def _multitenant_card(url, cls="horizontal-authz", targets=None):
    ids = [{"name": "unauth", "headers": {}},
           {"name": "alice", "headers": {"Authorization": "Bearer " + _jwt_org(1, "A")}},
           {"name": "bob", "headers": {"Authorization": "Bearer " + _jwt_org(2, "A")}},
           {"name": "carol", "headers": {"Authorization": "Bearer " + _jwt_org(3, "B")}}]
    plan = {"identities": ids, "targets": targets or [{"url": url, "owner": "alice", "allowed": ["alice"]}]}
    return {"id": "H1", "class": cls, "title": "t", "compiled": {"bench": "authz", "plan": plan}}


DOC = '{"data":{"id":1000,"projectId":100,"ownerId":1,"content":"alpha"}}'


def test_same_tenant_cross_owner_read_is_not_confirmed():
    # bob (org A) reads alice's (org A) doc -> may be intended org sharing, carol (B) denied.
    def fetch(method, url, headers, body=None):
        org = review._tenant(headers)
        if org in ("A",):
            return 200, {}, DOC
        return 403, {}, "forbidden"          # carol (B) and unauth blocked
    v = review.review_card(_multitenant_card("http://x/api/projects/100"), fetch)
    assert v["verdict"] == "unconfirmed"
    assert v.get("same_tenant_only") is True


def test_cross_tenant_read_is_confirmed_and_prefers_the_cross_tenant_peer():
    # bob (A) AND carol (B) both read alice's doc -> the cross-tenant peer is the violation.
    def fetch(method, url, headers, body=None):
        if headers.get("Authorization"):
            return 200, {}, DOC
        return 401, {}, "no"
    v = review.review_card(_multitenant_card("http://x/api/documents/1000"), fetch)
    assert v["verdict"] == "confirmed"
    assert v["peer"] == "carol" and v["cross_tenant"] is True
    assert v["resource_owner_id"] == "1"


def test_divergent_authz_confirmed_when_one_path_leaks_cross_tenant():
    strict = "http://x/api/projects/100/documents/1000"
    loose = "http://x/api/documents/1000"

    def fetch(method, url, headers, body=None):
        org = review._tenant(headers)
        if url == strict:
            return (200, {}, DOC) if org == "A" else (403, {}, "forbidden")  # org-scoped
        if url == loose:
            return (200, {}, DOC) if headers.get("Authorization") else (401, {}, "no")  # any auth user
        return 404, {}, "nf"
    card = _multitenant_card(loose, cls="divergent-authz",
                             targets=[{"url": strict, "owner": "alice", "allowed": ["alice"]},
                                      {"url": loose, "owner": "alice", "allowed": ["alice"]}])
    v = review.review_card(card, fetch)
    assert v["verdict"] == "confirmed"
    assert v["peer"] == "carol" and v["cross_tenant"] is True
    assert v["permissive_path"] == loose and v["restrictive_path"] == strict


def test_divergent_authz_unconfirmed_when_paths_agree():
    def fetch(method, url, headers, body=None):
        org = review._tenant(headers)
        return (200, {}, DOC) if org == "A" else (403, {}, "forbidden")   # both paths org-scoped alike
    card = _multitenant_card("http://x/api/documents/1000", cls="divergent-authz",
                             targets=[{"url": "http://x/api/projects/100/documents/1000", "owner": "alice"},
                                      {"url": "http://x/api/documents/1000", "owner": "alice"}])
    assert review.review_card(card, fetch)["verdict"] == "unconfirmed"
