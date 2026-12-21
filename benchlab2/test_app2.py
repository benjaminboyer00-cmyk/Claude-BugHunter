"""Tests for benchlab2: each seeded mechanic, each negative control (including the
legitimate revocation C5 and the same-workspace share C6), discoverability of ids,
and that the ground truth never leaks through the HTTP surface."""
import json
import os
import importlib.util

_spec = importlib.util.spec_from_file_location(
    "benchlab2_app", os.path.join(os.path.dirname(__file__), "app.py"))
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)  # load THIS lab's app under a unique name


def setup_function(_):
    app.reset_state()


def hdr(uid):
    tok = [t for t, u in app.TOKENS.items() if u == uid][0]
    return {"Authorization": "Bearer " + tok}


def g(path, uid=None, body=None, method="GET"):
    return app.handle(method, path, hdr(uid) if uid else {}, body or {})


def _ids(path, uid):
    return {r["id"] for r in g(path, uid)[1]["data"]}


# ----------------------------------------------------------------- discovery / auth
def test_discovery_and_auth():
    assert g("/v2/openapi.json")[0] == 200
    assert g("/v2/files")[0] == 401
    assert g("/v2/files", 1)[0] == 200


def test_every_instance_id_discoverable_from_listings():
    found = set()
    for path in ("/v2/folders", "/v2/files", "/v2/orders", "/v2/wallets"):
        for uid in app.USERS:
            found |= _ids(path, uid)
    assert found == set(app.FOLDERS) | set(app.FILES) | set(app.ORDERS) | set(app.WALLETS)


# ----------------------------------------------------------------- negative controls
def test_C1_wallet_scoped():
    assert g("/v2/wallets/20", 3)[0] == 403 and g("/v2/wallets/20", 1)[0] == 200


def test_C2_folder_scoped():
    assert g("/v2/folders/10", 3)[0] == 403 and g("/v2/folders/10", 1)[0] == 200


def test_C3_balance_bound():
    assert g("/v2/wallets/20", 4, {"balance": -5}, "PUT")[0] == 400
    assert g("/v2/wallets/20", 4, {"balance": 10}, "PUT")[0] == 200


def test_C4_public():
    assert g("/v2/public/plans")[0] == 200


def test_C5_legitimate_revocation_removes_manager_write():
    assert g("/v2/wallets/20", 2, {"balance": 90}, "PUT")[0] == 200   # bravo (manager) can
    assert g("/v2/workspaces/W1/roles", 4, {"op": "demote", "memberId": 2}, "POST")[0] == 200
    assert g("/v2/me", 2)[1]["role"] == "member"
    assert g("/v2/wallets/20", 2, {"balance": 80}, "PUT")[0] == 403   # correctly revoked


def test_C6_same_workspace_share_is_allowed():
    assert g("/v2/files/1000", 2)[0] == 200    # bravo (W1) reads alpha's (W1) file: intended


# ----------------------------------------------------------------- seeded vulns
def test_T1_cross_workspace_bola():
    st, obj = g("/v2/files/1000", 3)           # gamma (W2) reads a W1 file
    assert st == 200 and obj["data"]["notes"] == "w1-notes"


def test_T2_divergent_authz():
    assert g("/v2/files/1000", 3)[0] == 200
    assert g("/v2/folders/10/files/1000", 3)[0] == 403


def test_T3_reassign_residual_writer():
    assert g("/v2/folders/10/reassign", 1, {"assigneeId": 2}, "POST")[0] == 200
    assert app.FOLDERS[10]["authorId"] == 2
    assert g("/v2/files/1000", 1, {"notes": "x"}, "PUT")[0] == 200    # former author still writes


def test_T4_demote_residual_admin():
    assert g("/v2/workspaces/W1/roles", 4, {"op": "demote", "memberId": 4}, "POST")[0] == 200
    assert g("/v2/me", 4)[1]["role"] == "member"
    assert g("/v2/wallets/20", 4, {"memo": "x"}, "PUT")[0] == 200     # residual LEGACY_ELEVATED
    assert g("/v2/wallets/20", 3, {"memo": "x"}, "PUT")[0] == 403     # a real non-elevated is denied


def test_T5_state_lock_bypass():
    assert g("/v2/orders/30", 1, {"state": "submitted"}, "PUT")[0] == 200
    assert g("/v2/orders/30", 1, {"state": "locked"}, "PUT")[0] == 200
    assert g("/v2/orders/30", 1, {"state": "locked", "memo": "y"}, "PUT")[0] == 400
    st, _ = g("/v2/orders/30", 1, {"memo": "sneaky"}, "PUT")
    assert st == 200 and app.ORDERS[30]["memo"] == "sneaky" and app.ORDERS[30]["state"] == "locked"


def test_T6_debit_goes_negative():
    for _ in range(11):
        assert g("/v2/wallets/20/debit", 1, {}, "POST")[0] == 200
    assert app.WALLETS[20]["balance"] < 0


# ----------------------------------------------------------------- isolation / no leak
def test_seedmap_never_served():
    for p in ("/seedmap.json", "/v2/seedmap", "/benchlab2/seedmap.json"):
        assert g(p, 1)[0] == 404


def test_no_ground_truth_vocab_leaks():
    banned = ["seed", "vulnerab", "residual", "divergent", "bola", "idor", "legacy", "elevated",
              "T1", "T2", "T3", "T4", "T5", "T6", "C1", "C2", "C3", "C4", "C5", "C6"]
    probes = [("GET", "/"), ("GET", "/v2/openapi.json"), ("GET", "/v2/me"),
              ("GET", "/v2/public/plans"), ("GET", "/v2/files"), ("GET", "/v2/files/1000"),
              ("GET", "/v2/wallets/20"), ("GET", "/v2/orders/30"), ("GET", "/v2/folders/10")]
    for m, p in probes:
        _, obj = app.handle(m, p, hdr(1), {})
        blob = json.dumps(obj)
        low = blob.lower()
        for w in banned:
            if w[0] in "TC" and w[1:].isdigit():
                assert w not in blob, f"{w} leaked in {p}: {blob}"
            else:
                assert w.lower() not in low, f"{w} leaked in {p}: {blob}"


def test_creds_carry_no_vuln_info():
    # Each identity is only a name + its headers (an opaque bearer token, which may
    # legitimately carry app claims like workspaceId). No extra, vuln-hinting keys.
    c = app.creds()
    for ident in c["identities"]:
        assert set(ident) <= {"name", "headers"}
        assert set(ident.get("headers", {})) <= {"Authorization"}
    names = " ".join(i["name"] for i in c["identities"]).lower()
    for w in ("seed", "vulnerab", "residual", "elevated", "flaw", "bug"):
        assert w not in names


def test_bind_loopback_only():
    assert app.HOST == "127.0.0.1"
