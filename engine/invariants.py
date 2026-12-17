#!/usr/bin/env python3
"""invariants.py — candidate invariants & trust-boundary violations (L2).

Additive, deterministic, no LLM. Consumes an L1 appmodel (engine/appmodel.py).

Mines rules that SEEM always respected in the observations (field domains,
immutability, enums, per-owner / tenant isolation, owner consistency), then
flags situations where they no longer hold. Two hard rules from the doctrine,
enforced here:

  * A candidate invariant is NEVER "confirmed" from the data alone. A single
    unusual value is not a vulnerability. Everything this module emits is a
    HYPOTHESIS to be confirmed later (L4 adversarial reviewer / the existing
    `validate` agent / a human) — it adds no LLM call itself.
  * A statistical inconsistency is distinguished from a security violation:
    each violation is labelled "needs-confirmation" with a note that a
    legitimate explanation may exist.

It also resolves TRANSITIVE ownership (a BasketItem whose BasketId points to a
basket owned by userA is, by inference, userA's), so isolation checks catch
cross-endpoint access that no single endpoint reveals.
"""
import re
from urllib.parse import urlparse

try:
    from appmodel import (INFERRED, HYPOTHESIS, _direct_scalars,
                          _parse_json, resource_of, _res_norm)
except ImportError:  # pragma: no cover
    from engine.appmodel import (INFERRED, HYPOTHESIS, _direct_scalars,
                                 _parse_json, resource_of, _res_norm)

MIN_SUPPORT = 3        # observations needed before a field rule is even a candidate
ENUM_MAX = 5           # at most this many distinct values to call a field an enum
_NEEDS_CONFIRM = ("observed inconsistency — may be a real security violation OR a "
                  "legitimate behaviour; confirm with L4 adversarial review / the "
                  "validate agent / a human")

# Fields never mined as business values: timestamps and bare/foreign identifiers.
_SKIP_FIELD = re.compile(r"(^id$|_?id$|.*at$|.*time.*|.*date.*|createdAt|updatedAt|deletedAt)", re.I)


def _records(body):
    """The resource records inside a response body (handles a list envelope)."""
    if isinstance(body, dict):
        for w in ("data", "result", "rows", "items"):
            if w in body:
                inner = body[w]
                if isinstance(inner, list):
                    return [r for r in inner if isinstance(r, dict)]
                if isinstance(inner, dict):
                    return [inner]
        return [body]
    if isinstance(body, list):
        return [r for r in body if isinstance(r, dict)]
    return []


def _iter_bodies(observations):
    for i, o in enumerate(observations):
        body = _parse_json(o.get("resp_body"))
        if body is None:
            continue
        rname = resource_of(urlparse(o.get("url") or "").path)[0]
        yield i, o, rname, body


def mine_field_invariants(observations):
    """Candidate field-level invariants mined from the observed records."""
    numeric = {}   # (resource, field) -> list[(value, obs_idx)]
    strings = {}   # (resource, field) -> list[(value, obs_idx)]
    for i, _o, rname, body in _iter_bodies(observations):
        if not rname:
            continue
        for rec in _records(body):
            for k, v in _direct_scalars(rec).items():
                if _SKIP_FIELD.search(k):
                    continue
                if isinstance(v, bool):
                    continue
                if isinstance(v, (int, float)):
                    numeric.setdefault((rname, k), []).append((v, i))
                elif isinstance(v, str) and v:
                    strings.setdefault((rname, k), []).append((v, i))

    candidates = []
    for (rname, field), vals in numeric.items():
        nums = [v for v, _ in vals]
        if len(nums) < MIN_SUPPORT:
            continue
        mn, mx = min(nums), max(nums)
        all_int = all(float(n).is_integer() for n in nums)
        if mn > 0:
            stmt = f"{rname}.{field} > 0"
        elif mn >= 0:
            stmt = f"{rname}.{field} >= 0"
        else:
            stmt = f"{rname}.{field} in [{mn}, {mx}]"
        candidates.append({
            "kind": "field-domain", "resource": rname, "field": field,
            "statement": stmt, "support": len(nums), "confidence": HYPOTHESIS,
            "domain": {"min": mn, "max": mx, "all_int": all_int,
                       "positive": mn > 0, "nonneg": mn >= 0},
            "provenance": [f"obs#{i}" for _, i in vals[:6]]})
    for (rname, field), vals in strings.items():
        distinct = sorted({v for v, _ in vals})
        if len(vals) >= MIN_SUPPORT and len(distinct) <= ENUM_MAX:
            candidates.append({
                "kind": "field-enum", "resource": rname, "field": field,
                "statement": f"{rname}.{field} in {distinct}", "support": len(vals),
                "confidence": HYPOTHESIS, "domain": {"values": distinct},
                "provenance": [f"obs#{i}" for _, i in vals[:6]]})
    return candidates


def check_field_invariants(candidates, observations):
    """Records that break a candidate => observed inconsistencies (hypotheses)."""
    violations = []
    by_res = {}
    for i, _o, rname, body in _iter_bodies(observations):
        if rname:
            by_res.setdefault(rname, []).append((i, body))
    for c in candidates:
        for i, body in by_res.get(c["resource"], []):
            for rec in _records(body):
                scal = _direct_scalars(rec)
                if c["field"] not in scal:
                    continue
                v = scal[c["field"]]
                if isinstance(v, bool) or v is None:
                    continue
                bad = None
                if c["kind"] == "field-domain" and isinstance(v, (int, float)):
                    d = c["domain"]
                    if d["positive"] and v <= 0:
                        bad = f"{c['field']}={v} breaks '> 0'"
                    elif d["nonneg"] and v < 0:
                        bad = f"{c['field']}={v} breaks '>= 0'"
                    elif not d["nonneg"] and (v < d["min"] or v > d["max"]):
                        bad = f"{c['field']}={v} outside observed range [{d['min']},{d['max']}]"
                elif c["kind"] == "field-enum" and isinstance(v, str):
                    if v not in c["domain"]["values"]:
                        bad = f"{c['field']}={v!r} not in observed enum {c['domain']['values']}"
                if bad:
                    violations.append({
                        "kind": "invariant-violation", "of": c["statement"],
                        "resource": c["resource"], "field": c["field"],
                        "evidence": bad, "observation": f"obs#{i}",
                        "confidence": HYPOTHESIS, "severity_hint": "needs-confirmation",
                        "note": _NEEDS_CONFIRM})
    return violations


def resolve_transitive_owners(model):
    """INFERRED: give an instance an owner via a foreign-key edge to an instance
    that already has an owner (BasketItem.BasketId -> basket#6 owned by userA).
    Mutates the model's resources in place; returns the count added."""
    resources = model.get("resources", {})
    # index owner identity by (normalized resource, instance)
    owner_of = {}
    for rname, r in resources.items():
        for inst, ins in r.get("instances", {}).items():
            oid = (ins.get("owner") or {}).get("identity")
            if oid:
                owner_of[(_res_norm(rname), str(inst))] = oid
    added = 0
    for edge in model.get("relations", {}).get("references", []):
        src = edge.get("from", "")                     # "BasketItems:10"
        if ":" not in src:
            continue
        sres, sinst = src.split(":", 1)
        tgt_owner = owner_of.get((_res_norm(edge.get("to_resource", "")),
                                  str(edge.get("to_instance"))))
        if not tgt_owner:
            continue
        ins = resources.get(sres, {}).get("instances", {}).get(sinst)
        if ins is not None and not (ins.get("owner") or {}).get("identity"):
            ins["owner"] = {"identity": tgt_owner, "confidence": INFERRED,
                            "rule": f"transitive-ownership-via-{edge.get('field')}",
                            "provenance": edge.get("provenance", [])}
            added += 1
    return added


def mine_isolation_invariants(model):
    """Per-owner / tenant isolation candidates, from resources that have an owner."""
    out = []
    for rname, r in model.get("resources", {}).items():
        owned = [inst for inst, ins in r.get("instances", {}).items()
                 if (ins.get("owner") or {}).get("identity")]
        if owned:
            out.append({"kind": "owner-isolation", "resource": rname,
                        "field": r.get("owner_field"), "confidence": HYPOTHESIS,
                        "support": len(owned),
                        "statement": f"instances of '{rname}' should be reachable only by their owner"})
    return out


def check_isolation(model):
    """Observed access inconsistencies: a non-owner (or unauth) that got a 2xx on a
    resource instance with a known owner. Hypotheses — not confirmed violations."""
    GRANT = {200, 201, 206}
    violations = []
    for rname, r in model.get("resources", {}).items():
        for inst, ins in r.get("instances", {}).items():
            owner = (ins.get("owner") or {}).get("identity")
            if not owner:
                continue
            how = (ins.get("owner") or {}).get("rule", "owner-field")
            for who, status in (ins.get("seen_by") or {}).items():
                if who == owner or status not in GRANT:
                    continue
                kind = "public-exposure" if who == "unauth" else "horizontal-access"
                violations.append({
                    "kind": kind, "resource": rname, "instance": inst,
                    "owner": owner, "accessed_by": who, "status": status,
                    "evidence": f"{who} got {status} on {rname}:{inst} owned by {owner} "
                                f"(ownership: {how})",
                    "confidence": HYPOTHESIS, "severity_hint": "needs-confirmation",
                    "note": _NEEDS_CONFIRM})
    return violations


def analyze(model, extra_observations=None):
    """Full L2 pass over an L1 model. Returns candidates + violations, all tagged
    hypothesis. Resolves transitive ownership first so isolation sees it."""
    resolve_transitive_owners(model)
    obs = list(model.get("observations", [])) + list(extra_observations or [])
    field_cands = mine_field_invariants(obs)
    iso_cands = mine_isolation_invariants(model)
    field_viol = check_field_invariants(field_cands, obs)
    iso_viol = check_isolation(model)
    return {
        "candidates": field_cands + iso_cands,
        "violations": field_viol + iso_viol,
        "summary": {
            "field_candidates": len(field_cands),
            "isolation_candidates": len(iso_cands),
            "violations": len(field_viol) + len(iso_viol),
            "by_kind": _count([v["kind"] for v in field_viol + iso_viol]),
            "note": "every item is a HYPOTHESIS; nothing here is a confirmed vulnerability",
        },
    }


def _count(items):
    out = {}
    for it in items:
        out[it] = out.get(it, 0) + 1
    return out


if __name__ == "__main__":  # offline self-test, no network
    # A single unusual value must NOT yield a confirmed invariant (< MIN_SUPPORT).
    one = mine_field_invariants([
        {"url": "http://x/api/BasketItems/10", "resp_body": '{"data":{"id":10,"quantity":-100}}'}])
    assert all(c["kind"] != "field-domain" or c["field"] != "quantity" for c in one), one

    # Baseline of positive quantities => candidate 'quantity > 0' (hypothesis, not confirmed).
    base = [{"url": f"http://x/api/BasketItems/{n}", "resp_body": '{"data":{"id":%d,"quantity":%d}}' % (n, q)}
            for n, q in [(1, 1), (2, 3), (3, 5)]]
    cands = mine_field_invariants(base)
    qcand = [c for c in cands if c["field"] == "quantity"]
    assert qcand and qcand[0]["statement"] == "BasketItems.quantity > 0"
    assert qcand[0]["confidence"] == HYPOTHESIS

    # A -100 observation violates that candidate => inconsistency (hypothesis).
    viol = check_field_invariants(qcand, base + [
        {"url": "http://x/api/BasketItems/9", "resp_body": '{"data":{"id":9,"quantity":-100}}'}])
    assert viol and viol[0]["severity_hint"] == "needs-confirmation", viol

    # Transitive ownership + isolation.
    model = {
        "observations": [],
        "resources": {
            "basket": {"owner_field": "UserId", "instances": {
                "6": {"seen_by": {"userA": 200, "userB": 200, "unauth": 200},
                      "owner": {"identity": "userA", "confidence": INFERRED}}}},
            "BasketItems": {"instances": {
                "10": {"seen_by": {"userA": 200, "userB": 200}, "owner": None, "refs": {"BasketId": "6"}}}},
        },
        "relations": {"references": [
            {"from": "BasketItems:10", "field": "BasketId", "to_resource": "Basket", "to_instance": "6"}]},
    }
    r = analyze(model)
    kinds = {v["kind"] for v in r["violations"]}
    assert "horizontal-access" in kinds and "public-exposure" in kinds, r["violations"]
    # BasketItems:10 got a transitive owner, so userB reading it is flagged too.
    assert any(v["resource"] == "BasketItems" and v["accessed_by"] == "userB"
               for v in r["violations"]), r["violations"]
    print("invariants.py self-test: PASS —", r["summary"])
