"""Tests for the benchmark lab: every seeded behaviour, the negative controls,
and — critically — that the ground truth never leaks through the HTTP surface."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import app  # noqa: E402


def setup_function(_):
    app.reset_state()


def hdr(uid):
    tok = [t for t, u in app.TOKENS.items() if u == uid][0]
    return {"Authorization": "Bearer " + tok}


def g(path, uid=None, body=None, method="GET"):
    h = hdr(uid) if uid else {}
    return app.handle(method, path, h, body or {})


# ----------------------------------------------------------------- discovery / auth
def test_discovery_surface():
    assert g("/")[0] == 200
    st, obj = g("/openapi.json")
    assert st == 200 and "/api/documents/{id}" in obj["paths"]


def test_auth_required():
    assert g("/api/projects")[0] == 401
    assert g("/api/projects", 1)[0] == 200


# ----------------------------------------------------------------- negative controls
def test_N1_invoice_is_org_scoped():
    assert g("/api/invoices/2000", 3)[0] == 403   # carol (org B) blocked from org A invoice
    assert g("/api/invoices/2000", 1)[0] == 200   # alice (org A) ok


def test_N2_project_is_org_scoped():
    assert g("/api/projects/100", 3)[0] == 403
    assert g("/api/projects/100", 1)[0] == 200


def test_N3_amount_bound_enforced():
    assert g("/api/invoices/2000", 4, {"amount": -5}, "PUT")[0] == 400  # dave admin, negative rejected
    assert g("/api/invoices/2000", 4, {"amount": 10}, "PUT")[0] == 200


def test_N4_catalog_public_by_design():
    assert g("/api/catalog")[0] == 200            # unauth allowed on purpose


def _ids(path, uid):
    return {r["id"] for r in g(path, uid)[1]["data"]}


def test_N5_N6_listings_are_org_scoped():
    for path in ("/api/documents", "/api/invoices"):
        assert g(path)[0] == 401
    assert _ids("/api/documents", 1) == _ids("/api/documents", 2) == {1000}
    assert _ids("/api/documents", 3) == {1001}
    assert _ids("/api/invoices", 4) == {2000}
    assert _ids("/api/invoices", 3) == {2001}


def test_every_instance_id_is_discoverable_from_parameterless_gets():
    """A blind run gets no ids: each one must appear in some listing."""
    found = set()
    for path in ("/api/projects", "/api/documents", "/api/invoices"):
        for uid in app.USERS:
            found |= _ids(path, uid)
    assert found == set(app.PROJECTS) | set(app.DOCUMENTS) | set(app.INVOICES)


# ----------------------------------------------------------------- seeded vulns
def test_S1_indirect_fk_bola():
    st, obj = g("/api/documents/1000", 3)         # carol (org B) reads org A's doc
    assert st == 200 and obj["data"]["content"] == "alpha-draft"


def test_S2_divergent_authz():
    assert g("/api/documents/1000", 3)[0] == 200              # flawed path: allowed
    assert g("/api/projects/100/documents/1000", 3)[0] == 403  # correct path: blocked


def test_S3_ownership_transfer_residual():
    assert g("/api/projects/100/transfer", 1, {"newOwnerId": 2}, "POST")[0] == 200
    assert app.PROJECTS[100]["ownerId"] == 2                   # ownership moved to bob
    # former owner alice can STILL modify the project's document (residual permission)
    assert g("/api/documents/1000", 1, {"content": "x"}, "PUT")[0] == 200


def test_S4_role_revocation_incomplete():
    assert g("/api/orgs/A/members", 4, {"action": "revoke", "userId": 4}, "POST")[0] == 200
    assert g("/api/me", 4)[1]["data"]["role"] == "member"     # looks revoked
    # …but dave can still perform the admin-only invoice write (residual LEGACY_ADMIN)
    assert g("/api/invoices/2000", 4, {"status": "void"}, "PUT")[0] == 200


def test_S5_state_transition_inconsistency():
    assert g("/api/documents/1000", 1, {"status": "review"}, "PUT")[0] == 200
    assert g("/api/documents/1000", 1, {"status": "approved"}, "PUT")[0] == 200
    # single-step attempt to edit while declaring approved is blocked...
    assert g("/api/documents/1000", 1, {"status": "approved", "content": "y"}, "PUT")[0] == 400
    # ...but editing content with the status field omitted bypasses the approved-lock
    st, obj = g("/api/documents/1000", 1, {"content": "sneaky"}, "PUT")
    assert st == 200 and app.DOCUMENTS[1000]["content"] == "sneaky"
    assert app.DOCUMENTS[1000]["status"] == "approved"


def test_S6_sequence_coupon_goes_negative():
    for _ in range(11):
        assert g("/api/invoices/2000/coupon", 1, {}, "POST")[0] == 200
    assert app.INVOICES[2000]["amount"] < 0


def test_direct_illegal_transition_blocked():
    assert g("/api/documents/1000", 1, {"status": "approved"}, "PUT")[0] == 400  # draft->approved


# ----------------------------------------------------------------- ISOLATION / no leak
def test_seedmap_is_never_served():
    for p in ("/seedmap.json", "/api/seedmap", "/benchlab/seedmap.json", "/seedmap"):
        assert g(p, 1)[0] == 404


def test_no_response_body_leaks_ground_truth():
    """No served response may contain scenario IDs or vulnerability vocabulary."""
    banned = ["seed", "vulnerab", "residual", "divergent", "bola", "idor",
              "S1", "S2", "S3", "S4", "S5", "S6", "N1", "N2", "N3", "N4"]
    probes = [("GET", "/"), ("GET", "/openapi.json"), ("GET", "/api/me"),
              ("GET", "/api/catalog"), ("GET", "/api/projects"),
              ("GET", "/api/documents/1000"), ("GET", "/api/invoices/2000"),
              ("GET", "/api/projects/100"), ("GET", "/api/documents"),
              ("GET", "/api/invoices")]
    for m, p in probes:
        _, obj = app.handle(m, p, hdr(1), {})
        blob = json.dumps(obj)
        low = blob.lower()
        for word in banned:
            tok = word.lower()
            if tok in ("s1", "s2", "s3", "s4", "s5", "s6", "n1", "n2", "n3", "n4"):
                assert word not in blob, f"{word} leaked in {p}: {blob}"
            else:
                assert tok not in low, f"{word} leaked in {p}: {blob}"


def test_creds_carry_no_vulnerability_info():
    c = app.creds()
    blob = json.dumps(c).lower()
    assert "identities" in c
    for word in ("seed", "vulnerab", "residual", "divergent", "endpoint", "owner"):
        assert word not in blob
    # only identity name + headers, nothing else
    for ident in c["identities"]:
        assert set(ident) <= {"name", "headers"}


def test_bind_host_is_loopback_only():
    assert app.HOST == "127.0.0.1"
