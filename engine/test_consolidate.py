"""Tests for engine/consolidate.py — semantic finding consolidation + HTTP PoC.

Covers (objective 10): real duplicates, truly-independent vulns, ambiguous cases,
redaction, reset flag, and replayable-PoC percentage against an in-memory lab.
"""
import consolidate


# ---- fixtures -----------------------------------------------------------------
def _horiz(cid, url, owner="userA"):
    return {"id": cid, "class": "horizontal-authz", "preconditions": [],
            "compiled": {"bench": "authz", "plan": {
                "identities": [{"name": "unauth", "headers": {}},
                               {"name": "userA", "headers": {"Authorization": "Bearer A"}},
                               {"name": "userB", "headers": {"Authorization": "Bearer B"}}],
                "targets": [{"url": url, "method": "GET", "owner": owner, "allowed": [owner]}]}}}


def _correlate(cid, sink, owner="userA"):
    return {"id": cid, "class": "missing-owner-check", "preconditions": [],
            "compiled": {"bench": "correlate", "plan": {
                "identities": [{"name": "userA", "headers": {"Authorization": "Bearer A"}}],
                "sources": [{"url": "http://h/api/x"}], "sink": sink, "owner": owner,
                "allowed": [owner]}}}


def _v(cid, **meta):
    return {"id": cid, "verdict": "confirmed", "checks": [], **meta}


# ---- 1. real duplicates : Juice Shop 8 cards -> 3 root causes ------------------
def test_duplicates_collapse_8_to_3():
    hyp = [
        _horiz("H1", "http://h/rest/basket/13"), _horiz("H2", "http://h/rest/basket/14"),
        _correlate("H4", "http://h/rest/basket/{id}"),
        _horiz("H3", "http://h/api/BasketItems/12"),
        _correlate("H5", "http://h/api/BasketItems/{id}"),
        _correlate("H8", "http://h/api/BasketItems/{id}"),
        _correlate("H6", "http://h/api/Users/{id}"), _correlate("H7", "http://h/api/Users/{id}"),
    ]
    verd = [_v(c["id"]) for c in hyp]
    findings = consolidate.cluster(verd, hyp)
    assert len(findings) == 3, [f["endpoint_template"] for f in findings]
    expected = [{"H1", "H2", "H4"}, {"H3", "H5", "H8"}, {"H6", "H7"}]
    m = consolidate.evaluate(findings, expected)
    assert m == {"regroupements_corrects": 3, "fusions_abusives": 0, "doublons_non_detectes": 0}


# ---- 2. truly independent : never merged on URL / class / resource alone -------
def test_independent_vulns_stay_separate():
    hyp = [_horiz("H1", "http://h/rest/basket/1"), _correlate("H2", "http://h/api/Users/{id}")]
    findings = consolidate.cluster([_v("H1"), _v("H2")], hyp)
    assert len(findings) == 2


def test_same_url_different_class_not_merged():
    # same endpoint, but one is object-authz and one is a business-invariant write:
    # different families -> different root causes (no merge on URL alone)
    hyp = [
        _horiz("H1", "http://h/api/orders/5"),
        {"id": "H2", "class": "business-invariant",
         "compiled": {"bench": "workflow", "plan": {"identities": [],
            "steps": [{"url": "http://h/api/orders/5", "method": "PUT"}]}}},
    ]
    findings = consolidate.cluster([_v("H1"), _v("H2")], hyp)
    assert len(findings) == 2
    assert {f["class_family"] for f in findings} == {"broken-object-authz", "business"}


# ---- 3. ambiguous : same endpoint, different authz dimension -> separate + linked
def test_ambiguous_same_sink_different_dimension_linked_not_merged():
    hyp = [_horiz("H1", "http://h/api/msg/5"), _horiz("H2", "http://h/api/msg/9")]
    verd = [_v("H1", cross_tenant=True), _v("H2", intra_tenant_isolation=True)]
    findings = consolidate.cluster(verd, hyp)
    assert len(findings) == 2, "cross-tenant and intra-tenant on the same sink must NOT merge"
    assert findings[0]["related_rc_ids"] == [findings[1]["rc_id"]]
    assert findings[1]["related_rc_ids"] == [findings[0]["rc_id"]]


# ---- 4. stable root-cause id across runs --------------------------------------
def test_rc_id_is_stable():
    c = _horiz("H1", "http://h/rest/basket/13")
    a, _, _ = consolidate.root_cause_key(c, _v("H1"))
    b, _, _ = consolidate.root_cause_key(_horiz("H9", "http://h/rest/basket/99"), _v("H9"))
    assert a == b          # same template+family+dimension -> same stable id


# ---- 5. replay + reproducible PoC % (in-memory lab, no network) ---------------
OWNER_BODY = ('{"id":33,"UserId":33,"email":"victim@lab.local",'
              '"token":"eyJhbGc.' + "a" * 20 + '.sig","hash":"' + "b" * 40 + '"}')


def _lab_fetch(method, url, headers, body=None):
    auth = (headers or {}).get("Authorization")
    if auth in ("Bearer A", "Bearer B"):     # owner and a cross-user peer see the same
        return 200, {}, OWNER_BODY
    return 401, {}, "no"


def test_consolidate_replay_reproduces_and_scores_100():
    hyp = [_horiz("H1", "http://h/rest/basket/13")]
    emitted, findings, metrics = consolidate.consolidate(
        [_v("H1")], hyp, _lab_fetch, scope=None, allow_intrusive=False)
    assert metrics["cartes_initiales"] == 1
    assert metrics["causes_racines_consolidees"] == 1
    assert metrics["findings_emis"] == 1
    assert metrics["pct_poc_rejouables"] == 100.0
    assert emitted[0]["reproduced"] is True
    assert emitted[0]["poc"]["steps"], "a PoC transcript was captured"


def test_non_reproducing_finding_is_held_back():
    # a card whose plan cannot confirm against the lab (peer denied) -> not emitted
    def deny_fetch(method, url, headers, body=None):
        if (headers or {}).get("Authorization") == "Bearer A":
            return 200, {}, OWNER_BODY
        return 403, {}, "forbidden"      # no peer gets owner content -> unconfirmed
    hyp = [_horiz("H1", "http://h/rest/basket/13")]
    emitted, findings, metrics = consolidate.consolidate([_v("H1")], hyp, deny_fetch)
    assert metrics["findings_emis"] == 0
    assert metrics["pct_poc_rejouables"] == 0.0
    assert findings[0]["reproduced"] is False


# ---- 6. redaction : no secret / PII in the rendered PoC -----------------------
def test_poc_redacts_secrets_and_pii():
    hyp = [_horiz("H1", "http://h/rest/basket/13")]
    emitted, _, _ = consolidate.consolidate([_v("H1")], hyp, _lab_fetch)
    md = emitted[0]["poc_markdown"]
    assert "Bearer A" not in md and "Bearer B" not in md
    assert "victim@lab.local" not in md
    assert "eyJhbGc" not in md
    assert "b" * 40 not in md
    assert "<redacted" in md          # redaction markers present


# ---- 7. reset flag for stateful findings --------------------------------------
def test_stateful_finding_requires_reset():
    card = {"id": "M6", "class": "conditional-lock", "preconditions": [],
            "compiled": {"bench": "stateful", "plan": {"identities": [],
                "url": "http://h/api/orders/30", "status_field": "state",
                "terminal": "locked", "content_field": "memo", "drive": []}}}
    findings = consolidate.cluster([_v("M6")], [card])
    assert findings[0]["requires_reset"] is True
    assert findings[0]["class_family"] == "state-lock"


# ==============================================================================
# Itération 1.1 — rejeu stateful avec reset lab-only
# ==============================================================================
import json as _json


class _StatefulLab:
    """In-memory lab with a reset(): an order (conditional-lock bug) and a wallet
    (accumulation bug). Debit is refused while the order is locked, so a finding that
    locks the order CONTAMINATES a later debit finding unless the state is reset."""

    def __init__(self, buggy=True, base="http://127.0.0.1:9/lab"):
        self.buggy = buggy
        self.base = base
        self.reset()

    def reset(self):
        self.order = {"id": 30, "state": "draft", "memo": ""}
        self.wallet = {"id": 40, "balance": 100}

    def url(self, p):
        return self.base + p

    def __call__(self, method, url, headers, body=None):
        p = url[len(self.base):] if url.startswith(self.base) else url
        if p == "/orders/30" and method == "GET":
            return 200, {}, _json.dumps({"data": self.order})
        if p == "/orders/30" and method == "PUT":
            b = body or {}
            if "state" in b:
                if b["state"] == "locked" and self.order["state"] == "locked":
                    return 400, {}, "already locked"
                self.order["state"] = b["state"]
                return 200, {}, _json.dumps({"data": self.order})
            # no state field in the edit
            if self.buggy or self.order["state"] != "locked":
                if "memo" in b:
                    self.order["memo"] = b["memo"]
                return 200, {}, _json.dumps({"data": self.order})
            return 400, {}, "locked"
        if p == "/wallets/40" and method == "GET":
            return 200, {}, _json.dumps({"data": self.wallet})
        if p == "/wallets/40/debit" and method == "POST":
            if self.order["state"] == "locked":
                return 403, {}, "order locked"           # cross-resource coupling
            self.wallet["balance"] -= (body or {}).get("amount", 0)
            return 200, {}, _json.dumps({"data": self.wallet})
        return 404, {}, "nf"


def _idents():
    return [{"name": "owner", "headers": {"Authorization": "Bearer O"}}]


def _lock_card(base="http://127.0.0.1:9/lab"):
    u = base + "/orders/30"
    return {"id": "L1", "class": "conditional-lock", "preconditions": [],
            "compiled": {"bench": "stateful", "plan": {
                "pattern": "conditional-lock", "identities": _idents(), "as": "owner",
                "url": u, "status_field": "state", "terminal": "locked", "content_field": "memo",
                "drive": [{"method": "PUT", "url": u, "body": {"state": "submitted"}},
                          {"method": "PUT", "url": u, "body": {"state": "locked"}}]}}}


def _accum_card(base="http://127.0.0.1:9/lab"):
    return {"id": "A1", "class": "accumulation", "preconditions": [],
            "compiled": {"bench": "stateful", "plan": {
                "pattern": "accumulation", "identities": _idents(), "as": "owner",
                "action": {"method": "POST", "url": base + "/wallets/40/debit", "body": {"amount": 40}},
                "read": {"url": base + "/wallets/40"}, "field": "balance", "floor": 0, "repeats": 5}}}


def _reset(fn):
    return consolidate.LabReset(reset_fn=fn)


# 1 + 4. reset réussi -> rejeu réussi, vérifié
def test_11_reset_ok_replay_verified():
    lab = _StatefulLab()
    calls = {"n": 0}

    def rfn():
        calls["n"] += 1
        lab.reset()
    emitted, findings, m = consolidate.consolidate(
        [_v("L1")], [_lock_card()], lab, allow_intrusive=True, reset=_reset(rfn))
    assert calls["n"] == 1
    assert m["findings_emis"] == 1
    assert findings[0]["replay_kind"] == "stateful-reset-verified"
    assert m["pct_rejouable_stateful"] == 100.0
    assert emitted[0]["poc"]["final_state"]["status"] == 200


# 2. reset échoué -> refus, non émis
def test_11_reset_failure_refuses_replay():
    lab = _StatefulLab()

    def rfn():
        raise RuntimeError("boom")
    emitted, findings, m = consolidate.consolidate(
        [_v("L1")], [_lock_card()], lab, allow_intrusive=True, reset=_reset(rfn))
    assert m["findings_emis"] == 0
    assert findings[0]["replay_kind"] == "not-replayable"
    assert findings[0]["reason"].startswith("reset:reset-failed")


# 3. état initial incorrect -> refus
def test_11_wrong_initial_state_refuses_replay():
    lab = _StatefulLab()
    lab.order["state"] = "locked"          # already terminal before we start

    def rfn():
        pass                                # reset that does NOT restore
    emitted, findings, m = consolidate.consolidate(
        [_v("L1")], [_lock_card()], lab, allow_intrusive=True, reset=_reset(rfn))
    assert m["findings_emis"] == 0
    assert findings[0]["replay_kind"] == "not-replayable"
    assert findings[0]["reason"].startswith("precondition:")


# 5. rejeu échoué (lab corrigé : reset+init OK mais non reproduit)
def test_11_fixed_lab_replay_not_reproduced():
    lab = _StatefulLab(buggy=False)
    emitted, findings, m = consolidate.consolidate(
        [_v("L1")], [_lock_card()], lab, allow_intrusive=True, reset=_reset(lab.reset))
    assert m["findings_emis"] == 0
    assert findings[0]["replay_kind"] == "not-replayable"
    assert findings[0]["reason"] == "replay-not-reproduced"


# 6. deux PoC stateful successives : contamination SANS reset, propre AVEC reset
def test_11_two_stateful_contamination_without_reset():
    lab = _StatefulLab()
    verd = [_v("L1"), _v("A1")]            # lock first, then debit (coupled)
    cards = [_lock_card(), _accum_card()]
    # sans reset : le verrou posé par L1 fait échouer le débit de A1
    _, f_no, m_no = consolidate.consolidate(verd, cards, lab, allow_intrusive=True, reset=None)
    assert m_no["pct_rejouable_stateful"] == 50.0, [x["replay_kind"] for x in f_no]
    # avec reset : chaque rejeu repart propre -> 2/2
    lab2 = _StatefulLab()
    _, f_ok, m_ok = consolidate.consolidate(verd, cards, lab2, allow_intrusive=True,
                                            reset=_reset(lab2.reset))
    assert m_ok["pct_rejouable_stateful"] == 100.0
    assert m_ok["findings_emis"] == 2


# 7. cible non-lab : reset REFUSÉ, jamais appelé
def test_11_no_reset_on_non_lab_target():
    base = "http://app.example.com/lab"      # not loopback/private
    lab = _StatefulLab(base=base)
    calls = {"n": 0}

    def rfn():
        calls["n"] += 1
    emitted, findings, m = consolidate.consolidate(
        [_v("L1")], [_lock_card(base)], lab, allow_intrusive=True, reset=_reset(rfn))
    assert calls["n"] == 0, "reset must NEVER run against a non-lab target"
    assert findings[0]["reason"] == "reset:refused-nonlab"
    assert m["findings_emis"] == 0


# mesures séparées présentes
def test_11_separate_stateless_stateful_rates():
    lab = _StatefulLab()
    _, _, m = consolidate.consolidate([_v("L1")], [_lock_card()], lab,
                                      allow_intrusive=True, reset=_reset(lab.reset))
    assert "pct_rejouable_stateless" in m and "pct_rejouable_stateful" in m
    assert m["stateful_total"] == 1 and m["stateless_total"] == 0


# ==============================================================================
# Audit fix B — reset URL must itself be lab-local; redirects refused
# ==============================================================================
class _LabAnyReset(_StatefulLab):
    """targets_all_lab() is satisfied (all targets loopback) so the ONLY thing gating
    the reset is the reset_url check itself."""
    pass


def test_fixB_reset_url_allowed_loopback_default():
    assert consolidate._reset_url_allowed("http://127.0.0.1:9/reset", False) is True
    assert consolidate._reset_url_allowed("http://localhost/reset", False) is True


def test_fixB_reset_url_public_always_refused():
    assert consolidate._reset_url_allowed("http://evil.example.com/reset", False) is False
    assert consolidate._reset_url_allowed("http://93.184.216.34/reset", True) is False


def test_fixB_reset_url_private_needs_optin():
    assert consolidate._reset_url_allowed("http://10.0.0.5/reset", False) is False   # default: loopback only
    assert consolidate._reset_url_allowed("http://10.0.0.5/reset", True) is True     # explicit opt-in


def test_fixB_public_reset_url_refused_even_when_targets_are_lab():
    # targets all loopback -> targets_all_lab passes; the reset_url guard must still refuse.
    lab = _StatefulLab()  # loopback base
    reset = consolidate.LabReset(reset_url="http://attacker.example.com/reset")
    _, findings, _ = consolidate.consolidate([_v("L1")], [_lock_card()], lab,
                                             allow_intrusive=True, reset=reset)
    assert findings[0]["replay_kind"] == "not-replayable"
    assert findings[0]["reason"] == "reset:reset-url-nonlab"


# ==============================================================================
# Item 1 — stateful postcondition verified on the final state
# ==============================================================================
def test_postcondition_accumulation_verified_on_success():
    lab = _StatefulLab()
    _, findings, _ = consolidate.consolidate([_v("A1")], [_accum_card()], lab,
                                             allow_intrusive=True, reset=_reset(lab.reset))
    poc = findings[0]["poc"]
    assert poc["postcondition"]["ok"] is True          # final balance < floor persists
    assert "postcondition-failed" not in (findings[0].get("reason") or "")


class _AccumNoPersistLab(_StatefulLab):
    """Debit has no lasting effect (balance resets to 100 on every read): the single
    action still 'has effect' transiently so review may confirm, but the final state
    does NOT show the violation -> postcondition must fail."""
    def __call__(self, method, url, headers, body=None):
        p = url[len(self.base):] if url.startswith(self.base) else url
        if p == "/wallets/40" and method == "GET":
            return 200, {}, _json.dumps({"data": {"id": 40, "balance": 100}})
        return super().__call__(method, url, headers, body)


def test_postcondition_flags_when_violation_does_not_persist():
    lab = _AccumNoPersistLab()
    _, findings, _ = consolidate.consolidate([_v("A1")], [_accum_card()], lab,
                                             allow_intrusive=True, reset=_reset(lab.reset))
    poc = findings[0].get("poc")
    if poc is not None:   # emitted only if review confirmed the transient effect
        assert poc["postcondition"]["ok"] is False
        assert "postcondition-failed" in findings[0]["reason"]


# --------------------------------------------------- audit P0 §2: reset hardening
def test_p0s2_reset_ipv6_loopback_allowed():
    assert consolidate._reset_url_allowed("http://[::1]:9/reset", False) is True


def test_p0s2_reset_non_http_scheme_refused():
    assert consolidate._reset_url_allowed("file:///tmp/reset", True) is False
    assert consolidate._reset_url_allowed("gopher://127.0.0.1/reset", True) is False


def test_p0s2_reset_userinfo_refused():
    # credentials in the authority are refused even for a loopback host
    assert consolidate._reset_url_allowed("http://user:pass@127.0.0.1/reset", True) is False


def test_p0s2_reset_link_local_and_multicast_refused():
    assert consolidate._reset_url_allowed("http://169.254.169.254/reset", True) is False
    assert consolidate._reset_url_allowed("http://224.0.0.1/reset", True) is False


def test_p0s2_reset_invalid_port_refused():
    assert consolidate._reset_url_allowed("http://127.0.0.1:99999/reset", True) is False


def test_p0s2_structural_reason_surface():
    ok, why = consolidate._reset_url_structurally_ok("http://u:p@127.0.0.1/reset")
    assert ok is False and "userinfo" in why
