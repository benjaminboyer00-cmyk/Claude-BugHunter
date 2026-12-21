"""Audit P1 §4.5 — strict postcondition evaluation and §3 submission eligibility.

These tests exercise _postcondition_ok / _cmp / _submission_eligible DIRECTLY with a
controllable fetch, so the test fails if the validation code is bypassed (they do not
silently accept the absence of a PoC or postcondition)."""
import json

import consolidate


def _card(cls, plan):
    return {"class": cls, "compiled": {"plan": plan}}


def _fetch(status, body):
    """A fetch(method,url,headers,body)->(status,headers,body) returning fixed values."""
    def f(method, url, headers, body_=None):
        return status, {}, body
    return f


# ---------------------------------------------------------------- _cmp -------
def test_cmp_unknown_operator_is_none():
    assert consolidate._cmp(5, "~=", 10) is None          # no implicit == fallback


def test_cmp_numeric_op_requires_numbers():
    assert consolidate._cmp("5", "<", 10) is None
    assert consolidate._cmp(5, "<", "10") is None


def test_cmp_bool_excluded_from_numeric():
    assert consolidate._cmp(True, "==", 1) is None        # bool is not a number here
    assert consolidate._cmp(True, "<", 2) is None


def test_cmp_valid():
    assert consolidate._cmp(-5, "<", 0) is True
    assert consolidate._cmp(5, "<", 0) is False
    assert consolidate._cmp("locked", "==", "locked") is True


# ----------------------------------------------- accumulation family ---------
_ACC = {"read": {"url": "http://127.0.0.1/w/1"}, "as": "A", "field": "balance", "floor": 0,
        "identities": [{"name": "A", "headers": {}}]}


def test_accumulation_pass_when_below_floor_persists():
    pc = consolidate._postcondition_ok(_card("accumulation", _ACC),
                                       _fetch(200, json.dumps({"balance": -5})), None)
    assert pc["status"] == "pass" and pc["ok"] is True
    assert pc["evidence"]["observed"] == -5 and pc["evidence"]["op"] == "<"


def test_accumulation_fail_when_floor_not_crossed():
    pc = consolidate._postcondition_ok(_card("accumulation", _ACC),
                                       _fetch(200, json.dumps({"balance": 100})), None)
    assert pc["status"] == "fail" and pc["ok"] is False


def test_accumulation_unknown_when_field_absent():
    pc = consolidate._postcondition_ok(_card("accumulation", _ACC),
                                       _fetch(200, json.dumps({"other": 1})), None)
    assert pc["status"] == "unknown"


def test_accumulation_unknown_when_non_numeric():
    pc = consolidate._postcondition_ok(_card("accumulation", _ACC),
                                       _fetch(200, json.dumps({"balance": "lots"})), None)
    assert pc["status"] == "unknown"


def test_read_non_2xx_is_unknown():
    for code in (401, 403, 404, 429, 500):
        pc = consolidate._postcondition_ok(_card("accumulation", _ACC),
                                           _fetch(code, json.dumps({"balance": -5})), None)
        assert pc["status"] == "unknown", code


def test_invalid_json_is_unknown():
    pc = consolidate._postcondition_ok(_card("accumulation", _ACC),
                                       _fetch(200, "<html>not json</html>"), None)
    assert pc["status"] == "unknown"


# ----------------------------------------------- conditional-lock family -----
# §4.3: prove BOTH the terminal state persists AND the unauthorized modification
# persisted. The written value comes from the L4 verdict (written_field/written_value).
_LOCK = {"url": "http://127.0.0.1/o/1", "as": "A", "status_field": "state", "terminal": "locked",
         "content_field": "memo", "identities": [{"name": "A", "headers": {}}]}
_LOCK_VERDICT = {"verdict": "confirmed", "written_field": "memo", "written_value": "__bypass__"}


def test_lock_pass_when_terminal_and_modification_persist():
    pc = consolidate._postcondition_ok(
        _card("conditional-lock", _LOCK),
        _fetch(200, json.dumps({"state": "locked", "memo": "__bypass__"})), None, _LOCK_VERDICT)
    assert pc["status"] == "pass"


def test_lock_fail_when_modification_did_not_persist():
    # terminal is still present, but the bypass write did NOT persist -> not proof
    pc = consolidate._postcondition_ok(
        _card("conditional-lock", _LOCK),
        _fetch(200, json.dumps({"state": "locked", "memo": "original"})), None, _LOCK_VERDICT)
    assert pc["status"] == "fail"


def test_lock_fail_when_terminal_lost():
    pc = consolidate._postcondition_ok(
        _card("conditional-lock", _LOCK),
        _fetch(200, json.dumps({"state": "open", "memo": "__bypass__"})), None, _LOCK_VERDICT)
    assert pc["status"] == "fail"


def test_lock_unknown_without_l4_written_value():
    # terminal present but no recorded written value -> cannot prove persistence
    pc = consolidate._postcondition_ok(
        _card("conditional-lock", _LOCK),
        _fetch(200, json.dumps({"state": "locked", "memo": "x"})), None, {"verdict": "confirmed"})
    assert pc["status"] == "unknown"


def test_lock_unknown_when_status_field_absent():
    pc = consolidate._postcondition_ok(
        _card("conditional-lock", _LOCK),
        _fetch(200, json.dumps({"x": 1})), None, _LOCK_VERDICT)
    assert pc["status"] == "unknown"


# ----------------------------------------------- residual-access family ------
# §4.3: residual is proven ONLY when the L4 verdict shows the control CHANGED an authz
# fact AND the capability still worked (capability-revoked == 'fail' == not revoked).
_RES = {"capability": {"method": "DELETE", "url": "http://127.0.0.1/cap"}, "principal": "P",
        "fact_sources": ["http://127.0.0.1/fact"], "identities": [{"name": "P", "headers": {}}]}


def _res_verdict(control, changed, revoked):
    return {"verdict": "confirmed", "checks": [
        {"check": "control-applied", "result": control},
        {"check": "authz-fact-changed", "result": changed},
        {"check": "capability-revoked", "result": revoked}]}


def test_residual_pass_when_control_changed_and_capability_still_works():
    pc = consolidate._postcondition_ok(_card("residual-access", _RES), _fetch(200, "{}"), None,
                                       _res_verdict("pass", "pass", "fail"))  # fail = not revoked
    assert pc["status"] == "pass"


def test_residual_fail_when_capability_revoked():
    pc = consolidate._postcondition_ok(_card("residual-access", _RES), _fetch(200, "{}"), None,
                                       _res_verdict("pass", "pass", "pass"))  # pass = revoked
    assert pc["status"] == "fail"


def test_residual_unknown_when_no_authorization_change_proven():
    # the audit's key point: no proven control change is NEVER residual access
    pc = consolidate._postcondition_ok(_card("residual-access", _RES), _fetch(200, "{}"), None,
                                       _res_verdict("pass", "fail", "fail"))
    assert pc["status"] == "unknown"


def test_residual_unknown_without_verdict():
    pc = consolidate._postcondition_ok(_card("residual-access", _RES), _fetch(200, "{}"), None, None)
    assert pc["status"] == "unknown"


# ----------------------------------------------- custom declared postcondition
def test_custom_valid():
    plan = dict(_ACC, postcondition={"field": "balance", "op": "<", "value": 0})
    pc = consolidate._postcondition_ok(_card("accumulation", plan),
                                       _fetch(200, json.dumps({"balance": -3})), None)
    assert pc["status"] == "pass"


def test_custom_malformed_unknown_op():
    plan = dict(_ACC, postcondition={"field": "balance", "op": "~=", "value": 0})
    pc = consolidate._postcondition_ok(_card("accumulation", plan),
                                       _fetch(200, json.dumps({"balance": -3})), None)
    assert pc["status"] == "unknown" and "malformed" in pc["detail"]


def test_custom_missing_value():
    plan = dict(_ACC, postcondition={"field": "balance", "op": "<"})
    pc = consolidate._postcondition_ok(_card("accumulation", plan),
                                       _fetch(200, json.dumps({"balance": -3})), None)
    assert pc["status"] == "unknown"


def test_custom_field_absent():
    plan = dict(_ACC, postcondition={"field": "ghost", "op": "<", "value": 0})
    pc = consolidate._postcondition_ok(_card("accumulation", plan),
                                       _fetch(200, json.dumps({"balance": -3})), None)
    assert pc["status"] == "unknown"


# ----------------------------------------------- submission eligibility ------
def test_eligible_stateless_reproduced():
    assert consolidate._submission_eligible(
        {"reproduced": True, "replay_kind": "stateless"}) is True


def test_eligible_stateful_requires_pass():
    base = {"reproduced": True, "replay_kind": "stateful-reset-verified"}
    assert consolidate._submission_eligible(dict(base, postcondition={"status": "pass"})) is True
    assert consolidate._submission_eligible(dict(base, postcondition={"status": "fail"})) is False
    assert consolidate._submission_eligible(dict(base, postcondition={"status": "unknown"})) is False
    assert consolidate._submission_eligible(base) is False     # no postcondition at all


def test_not_eligible_stateful_no_reset():
    assert consolidate._submission_eligible(
        {"reproduced": True, "replay_kind": "stateful-no-reset"}) is False


def test_not_eligible_when_not_reproduced():
    assert consolidate._submission_eligible(
        {"reproduced": False, "replay_kind": "stateless"}) is False
