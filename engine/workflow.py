#!/usr/bin/env python3
"""workflow.py — business-logic / state-machine intelligence (P1).

Additive, deterministic, injectable-fetch (unit-testable without network, no LLM).

A workflow is an ordered list of STEPS (endpoints). The engine:
  1. runs the happy path in order, building a context of variables extracted from
     responses (an order id, a token…), substituted into later steps as `{var}`;
  2. probes each step's declared BUSINESS CONTROLS and PRECONDITIONS, and reports
     the ones the server fails to enforce — i.e. logic/state flaws, not payloads:

  - missing-business-control : a step accepts a value that violates a declared
    invariant (e.g. quantity = -100, price changed, status forced) — HTTP 2xx when
    it should reject. This is the "contrôle métier insuffisant" case.
  - missing-precondition : a step is accepted with a required prior-state variable
    cleared (step-skip / out-of-order) — the "incohérence entre étapes" case.

Each anomaly carries a deterministic, testable HYPOTHESIS string, the happy-path
result, and the probe result, so a human can replay it.
"""
import copy
import json as _json

TWO_XX = range(200, 300)


def _subst(obj, ctx):
    """Recursively replace '{var}' tokens in strings using ctx. A string that is
    exactly '{var}' keeps the native type of ctx[var]; embedded tokens stringify."""
    if isinstance(obj, str):
        if obj.startswith("{") and obj.endswith("}") and obj.count("{") == 1:
            key = obj[1:-1]
            return ctx.get(key, obj)
        out = obj
        for k, v in ctx.items():
            out = out.replace("{" + k + "}", str(v))
        return out
    if isinstance(obj, dict):
        return {k: _subst(v, ctx) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_subst(v, ctx) for v in obj]
    return obj


def _dig(data, dotted):
    cur = data
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _extract(spec, body_text):
    """Pull variables from a JSON response body. spec: {var: 'json:a.b.c'}."""
    out = {}
    if not spec:
        return out
    try:
        data = _json.loads(body_text)
    except (ValueError, TypeError):
        return out
    for var, path in spec.items():
        if path.startswith("json:"):
            val = _dig(data, path[5:])
            if val is not None:
                out[var] = val
    return out


def _do(step, fetch, ctx, body_override=None, drop_vars=()):
    """Issue one step with the current ctx. Returns (status, body_text, extracted).
    A dropped var (precondition probe) is sent EMPTY, not left as a literal '{var}',
    so the probe really tests 'required value absent', not 'bogus value present'."""
    sub_ctx = dict(ctx)
    for v in drop_vars:
        sub_ctx[v] = ""
    method = (step.get("method") or "GET").upper()
    url = _subst(step["url"], sub_ctx)
    headers = _subst(step.get("headers") or {}, sub_ctx)
    body = step.get("body") if body_override is None else body_override
    body = _subst(body, sub_ctx) if body is not None else None
    status, _h, body_text = fetch(method, url, headers, body)
    return status, (body_text or ""), _extract(step.get("extract"), body_text or "")


def run_happy_path(steps, fetch, ctx=None):
    """Execute steps in order, threading extracted vars into ctx. Returns a trace."""
    ctx = dict(ctx or {})
    trace = []
    for step in steps:
        expect = step.get("expect_status") or list(TWO_XX)
        status, body, extracted = _do(step, fetch, ctx)
        ctx.update(extracted)
        trace.append({"name": step.get("name"), "status": status,
                      "ok": status in expect, "extracted": extracted})
    return {"ctx": ctx, "trace": trace}


def _accepted(status, step):
    """A probe was ACCEPTED (bad, when it should be rejected) = happy-path success."""
    expect = step.get("expect_status") or list(TWO_XX)
    return status in expect


def analyze(steps, fetch, ctx=None):
    """Run the happy path, then probe each step's invariants and preconditions.
    Returns {happy, anomalies, hypotheses, summary}. Deterministic."""
    happy = run_happy_path(steps, fetch, ctx)
    base_ctx = happy["ctx"]
    anomalies, hypotheses = [], []

    for step in steps:
        name = step.get("name")
        # --- business-control invariants ---
        for inv in step.get("invariants") or []:
            mutated = copy.deepcopy(step.get("body") or {})
            for field, bad in (inv.get("mutate") or {}).items():
                mutated[field] = bad
            status, body, _ = _do(step, fetch, base_ctx, body_override=mutated)
            accepted = _accepted(status, step)
            hyp = inv.get("hypothesis") or (
                f"Step '{name}' should reject {inv.get('mutate')} "
                f"(invariant: {inv.get('name')}); if accepted, a business control is missing.")
            hypotheses.append({"step": name, "check": inv.get("name"), "hypothesis": hyp,
                               "tested": True})
            if inv.get("expect_reject", True) and accepted:
                anomalies.append({
                    "type": "missing-business-control",
                    "severity": inv.get("severity", "medium"),
                    "step": name, "check": inv.get("name"),
                    "violation": inv.get("mutate"),
                    "status": status,
                    "evidence": f"{(step.get('method') or 'GET').upper()} {step['url']} "
                                f"with {inv.get('mutate')} -> {status} (accepted; expected reject)",
                    "hypothesis": hyp,
                })
        # --- precondition / step-order ---
        reqs = step.get("requires") or []
        if reqs:
            status, body, _ = _do(step, fetch, base_ctx, drop_vars=tuple(reqs))
            accepted = _accepted(status, step)
            hyp = (f"Step '{name}' should require {reqs}; if accepted without it, "
                   f"the state precondition is not enforced (step-skip).")
            hypotheses.append({"step": name, "check": "precondition:" + ",".join(reqs),
                               "hypothesis": hyp, "tested": True})
            if accepted:
                anomalies.append({
                    "type": "missing-precondition",
                    "severity": step.get("precondition_severity", "medium"),
                    "step": name, "requires": reqs, "status": status,
                    "evidence": f"{(step.get('method') or 'GET').upper()} {step['url']} "
                                f"without {reqs} -> {status} (accepted; precondition not enforced)",
                    "hypothesis": hyp,
                })

    _SEV = {"high": 0, "medium": 1, "low": 2}
    anomalies.sort(key=lambda a: (_SEV.get(a["severity"], 9), a["step"]))
    return {
        "happy": happy["trace"],
        "anomalies": anomalies,
        "hypotheses": hypotheses,
        "summary": {"steps": len(steps), "hypotheses": len(hypotheses),
                    "anomalies": len(anomalies),
                    "by_type": {t: sum(1 for a in anomalies if a["type"] == t)
                                for t in sorted({a["type"] for a in anomalies})}},
    }


if __name__ == "__main__":  # offline self-test, no network
    STATE = {"items": {}}

    def fake_fetch(method, url, headers, body):
        # /add creates an item; /item/{id} updates quantity with NO validation (bug);
        # /pay requires an orderId in state (enforced).
        if url.endswith("/add") and method == "POST":
            STATE["items"]["9"] = {"q": body.get("quantity", 1)}
            return 200, {}, '{"status":"success","data":{"id":9}}'
        if "/item/" in url and method == "PUT":
            STATE["items"]["9"]["q"] = body.get("quantity")
            return 200, {}, '{"status":"success","data":{"quantity":%s}}' % body.get("quantity")
        if url.endswith("/pay") and method == "POST":
            return (200, {}, "paid") if body and body.get("orderId") else (400, {}, "no order")
        return 404, {}, ""

    steps = [
        {"name": "add", "method": "POST", "url": "http://x/add",
         "body": {"quantity": 1}, "extract": {"itemId": "json:data.id"}},
        {"name": "setqty", "method": "PUT", "url": "http://x/item/{itemId}",
         "body": {"quantity": 1},
         "invariants": [{"name": "quantity-positive", "mutate": {"quantity": -100},
                         "expect_reject": True, "severity": "high"}]},
        {"name": "pay", "method": "POST", "url": "http://x/pay",
         "body": {"orderId": "{itemId}"}, "requires": ["itemId"]},
    ]
    rep = analyze(steps, fake_fetch)
    types = {a["type"] for a in rep["anomalies"]}
    assert "missing-business-control" in types, rep["anomalies"]
    # /pay correctly enforces its precondition -> must NOT be flagged
    assert "missing-precondition" not in types, rep["anomalies"]
    print("workflow.py self-test: PASS —", rep["summary"])
