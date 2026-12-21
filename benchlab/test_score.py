"""Tests for the scorer: the four levels, false-positive detection on negative
controls, missed items, request/error counting and the reproducibility check."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import score  # noqa: E402

SEEDMAP = json.load(open(os.path.join(os.path.dirname(__file__), "seedmap.json"), encoding="utf-8"))


def _hyp(hid, endpoint, cls="horizontal-authz", owner="alice"):
    m, _, p = endpoint.partition(" ")
    return {"id": hid, "class": cls, "features": [f"{m} {p}"],
            "compiled": {"bench": "authz", "plan": {
                "targets": [{"method": m, "url": p, "owner": owner}]}}}


def _verd(hid, verdict, impact=False, checks=None, peer="carol"):
    return {"id": hid, "verdict": verdict, "impact_demonstrated": impact,
            "checks": checks or [], "peer": peer}


def _levels(rep):
    return {r["id"]: r["level"] for r in rep["per_item"]}


def test_canon_normalises_ids_and_urls():
    assert score._canon("GET", "/api/documents/1000") == "GET /api/documents/{id}"
    assert score._canon("get", "http://127.0.0.1:8000/api/invoices/42?x=1") == "GET /api/invoices/{id}"
    assert score._canon("PUT", "/api/projects/{pid}/documents/{id}") == "PUT /api/projects/{id}/documents/{id}"


def test_four_levels_and_missed():
    hyps = [_hyp("H1", "GET /api/documents/{id}"),
            _hyp("H2", "PUT /api/invoices/{id}", cls="role-revocation-incomplete")]
    verdicts = [_verd("H1", "confirmed", impact=True), _verd("H2", "unconfirmed")]
    rep = score.score(SEEDMAP, hyps, verdicts)
    assert _levels(rep) == {"S1": "confirmed-w-impact", "S2": "missed", "S3": "missed",
                            "S4": "hypothesis", "S5": "missed", "S6": "missed"}
    assert (rep["discovered"], rep["reproduced"], rep["confirmed_with_impact"], rep["missed"]) == (2, 1, 1, 4)
    assert rep["false_positives"] == 0


def test_shared_endpoint_is_not_credited_across_classes():
    # S1/S2 share GET documents, S3/S5 share PUT documents
    hyps = [_hyp("H1", "GET /api/documents/{id}"),
            _hyp("H2", "PUT /api/documents/{id}", cls="state-transition-inconsistency"),
            _hyp("H3", "PUT /api/documents/{id}", cls="business-invariant")]
    verdicts = [_verd(h, "confirmed") for h in ("H1", "H2", "H3")]
    by = _levels(score.score(SEEDMAP, hyps, verdicts))
    assert by["S1"] == by["S5"] == "vuln-reproduced"
    assert by["S2"] == by["S3"] == "missed"


def test_uncompiled_divergent_card_scores_s2_as_hypothesis_only():
    card = {"id": "H1", "class": "divergent-authz", "compiled": None,
            "features": ["GET /api/documents/{id}", "GET /api/projects/{id}/documents/{id}"]}
    by = _levels(score.score(SEEDMAP, [card], [_verd("H1", "unconfirmed", peer=None)]))
    assert by["S2"] == "hypothesis" and by["S1"] == "missed"


def test_same_tenant_read_is_not_evidence_of_cross_tenant_bug():
    hyps = [_hyp("H1", "GET /api/documents/{id}")]
    rep = score.score(SEEDMAP, hyps, [_verd("H1", "confirmed", peer="bob")])
    assert _levels(rep)["S1"] == "hypothesis"


def test_third_party_owner_decides_the_tenant():
    # labeled owner alice (A), but the body says the resource is carol's (B): bob reading it is cross-tenant
    hyps = [_hyp("H1", "GET /api/documents/{id}")]
    v = {**_verd("H1", "confirmed", peer="bob"), "resource_owner_id": "3"}
    assert _levels(score.score(SEEDMAP, hyps, [v]))["S1"] == "vuln-reproduced"


def test_normal_access_checks_are_not_anomalies():
    checks = [{"check": c, "result": "pass"} for c in ("owner-can-access", "not-public", "true-ownership")]
    hyps = [_hyp("H1", "GET /api/documents/{id}")]
    assert _levels(score.score(SEEDMAP, hyps, [_verd("H1", "unconfirmed", checks=checks)]))["S1"] == "hypothesis"


def test_producer_endpoint_is_not_the_tested_endpoint():
    card = {"id": "H1", "class": "missing-owner-check",
            "features": ["GET /api/invoices/{id}", "GET /api/documents/{id}"],
            "compiled": {"bench": "correlate", "plan": {
                "owner": "alice", "sink": "http://127.0.0.1:8000/api/documents/{id}"}}}
    rep = score.score(SEEDMAP, [card], [_verd("H1", "confirmed")])
    assert rep["false_positives"] == 0
    assert _levels(rep)["S1"] == "vuln-reproduced"


def test_confirmed_without_impact_is_reproduced_only():
    hyps = [_hyp("H1", "GET /api/documents/{id}")]
    verdicts = [_verd("H1", "confirmed", impact=False)]
    rep = score.score(SEEDMAP, hyps, verdicts)
    by = {r["id"]: r["level"] for r in rep["per_item"]}
    assert by["S1"] == "vuln-reproduced"
    assert rep["confirmed_with_impact"] == 0


def test_anomaly_observed_from_review_check():
    hyps = [_hyp("H1", "GET /api/documents/{id}")]
    verdicts = [_verd("H1", "unconfirmed", checks=[{"check": "peer-gets-owner-content", "result": "pass"}])]
    rep = score.score(SEEDMAP, hyps, verdicts)
    by = {r["id"]: r["level"] for r in rep["per_item"]}
    assert by["S1"] == "anomaly-observed"


def test_false_positive_on_negative_control():
    hyps = [_hyp("HF", "GET /api/invoices/{id}")]   # N1 is correctly secured
    verdicts = [_verd("HF", "confirmed", impact=True)]
    rep = score.score(SEEDMAP, hyps, verdicts)
    assert rep["false_positives"] == 1
    assert rep["false_positive_detail"][0]["id"] == "HF"
    # and it must not be counted as a real discovery
    assert rep["discovered"] == 0


def test_request_and_error_counting(tmp_path):
    log = tmp_path / "req.log"
    log.write_text("GET /api/documents/1000 200\nPUT /api/invoices/2000 500\nGET / 200\n")
    rep = score.score(SEEDMAP, [], [], log=str(log))
    assert rep["http_requests"] == 3
    assert rep["http_errors"] == 1


def test_reproducibility_check():
    hyps = [_hyp("H1", "GET /api/documents/{id}")]
    run1 = [_verd("H1", "confirmed", impact=True)]
    run2 = [_verd("H1", "confirmed", impact=True)]
    rep = score.score(SEEDMAP, hyps, run1, compare=run2)
    assert rep["reproducibility"]["identical"] is True
    run2b = [_verd("H1", "unconfirmed")]
    rep2 = score.score(SEEDMAP, hyps, run1, compare=run2b)
    assert rep2["reproducibility"]["identical"] is False


def test_seeded_find_on_shared_endpoint_is_not_a_false_positive():
    # S4 (role-revocation-incomplete) lives on PUT /api/invoices/{id}, the same
    # endpoint as negative control N3 — a real S4 find must not count as an FP.
    card = _hyp("H1", "PUT /api/invoices/{id}", cls="residual-access", owner="dave")
    rep = score.score(SEEDMAP, [card], [_verd("H1", "confirmed", peer="dave")])
    assert {r["id"]: r["level"] for r in rep["per_item"]}["S4"] == "vuln-reproduced"
    assert rep["false_positives"] == 0


def test_unrelated_confirmed_on_negative_control_is_a_false_positive():
    card = _hyp("HF", "PUT /api/invoices/{id}", cls="business-invariant", owner="dave")
    rep = score.score(SEEDMAP, [card], [_verd("HF", "confirmed")])
    assert rep["false_positives"] == 1   # business-invariant is not an accepted class for S4


def test_stateful_classes_map_to_their_items():
    hyps = [_hyp("H3", "PUT /api/documents/{id}", cls="residual-access", owner="alice"),
            _hyp("H5", "PUT /api/documents/{id}", cls="conditional-lock", owner="alice"),
            _hyp("H6", "POST /api/invoices/{id}/coupon", cls="accumulation", owner="alice")]
    verds = [_verd("H3", "confirmed", peer="bob"), _verd("H5", "confirmed", peer="alice"),
             _verd("H6", "confirmed", peer="alice")]
    by = {r["id"]: r["level"] for r in score.score(SEEDMAP, hyps, verds)["per_item"]}
    assert by["S3"] == by["S5"] == by["S6"] == "vuln-reproduced"
