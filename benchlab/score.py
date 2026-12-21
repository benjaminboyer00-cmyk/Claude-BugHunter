#!/usr/bin/env python3
"""benchlab/score.py — benchmark scorer (Phase A).

Compares the engine's outputs (L3 hypotheses + L4 verdicts, optional L2 invariants)
against the hidden ground truth (seedmap.json) and reports objective metrics.

Four levels per seeded vulnerability, strictly distinguished (point 5):
  1 hypothesis          — the engine generated a hypothesis touching the endpoint
  2 anomaly-observed    — a review check observed abnormal behaviour there
  3 vuln-reproduced     — the discriminating test replayed the behaviour (review confirmed)
  4 confirmed-w-impact  — review confirmed AND impact was demonstrated

Also: seeded / discovered / missed / FALSE POSITIVES (a confirmed finding on a
negative control) / HTTP requests / time / errors / reproducibility.

A card is credited to a seeded item only if endpoint AND bug class match, and — for
tenant-isolation items — only if the evidence is a cross-tenant read. L2 violations
carry no endpoint, so they are counted (`l2_leads`) but never raise a level.

The scorer is the ONLY component that reads seedmap.json. It never feeds it back
to the engine.
"""
import argparse
import json
import re
import sys

LEVELS = ["missed", "hypothesis", "anomaly-observed", "vuln-reproduced", "confirmed-w-impact"]
_RANK = {name: i for i, name in enumerate(LEVELS)}


def _canon(method, path):
    path = re.sub(r"https?://[^/]+", "", path or "")
    path = path.split("?")[0]
    segs = []
    for s in path.split("/"):
        if s == "" or re.fullmatch(r"\d+", s) or re.fullmatch(r"\{[^}]+\}", s) \
           or re.fullmatch(r"[0-9a-f-]{8,}", s, re.I):
            segs.append("{id}" if s else "")
        else:
            segs.append(s)
    return f"{method.upper()} {'/'.join(segs)}"


def _card_endpoints(card):
    """(METHOD /template) endpoints a card actually TESTS. For a compiled card that is
    its target/sink/step — not the producer an id was merely harvested from. Only a
    card without a compiled plan falls back to its declared features."""
    eps = set()
    plan = (card.get("compiled") or {}).get("plan") or {}
    for t in plan.get("targets", []) or []:
        eps.add(_canon(t.get("method", "GET"), t.get("url", "")))
    if plan.get("sink"):
        eps.add(_canon(plan.get("method", "GET"), plan["sink"]))
    for st in plan.get("steps", []) or []:
        eps.add(_canon(st.get("method", "GET"), st.get("url", "")))
    if not eps:
        for f in card.get("features", []) or []:
            if isinstance(f, str):
                m, sep, rest = f.partition(" ")
                eps.add(_canon(m, rest) if sep else _canon("GET", f))
    return {e for e in eps if e.strip() and not e.endswith(" ")}


def _item_endpoints(item):
    out = set()
    for key in ("endpoint", "also"):
        if item.get(key):
            m, _, p = item[key].partition(" ")
            out.add(_canon(m, p))
    return out


# Only checks that show abnormal behaviour. An owner reading its own resource, or
# unauth being denied, is the NORMAL case and must not count as an anomaly.
_OBSERVED_CHECKS = {"peer-gets-owner-content", "value-persisted"}


def _accepts(item, card):
    """A card only counts for a seeded item if it is about the same bug class."""
    return card.get("class") in (item.get("accepted_classes") or [item["class"]])


def _cross_tenant(seedmap, card, verdict):
    """True if the peer that read the resource belongs to another tenant than its
    owner. Same-tenant (or undetermined) reads do not prove a tenant-isolation bug."""
    tenants = seedmap.get("tenants", {})
    plan = (card.get("compiled") or {}).get("plan") or {}
    owner = seedmap.get("user_ids", {}).get(str(verdict.get("resource_owner_id")))
    if owner is None:
        owner = plan.get("owner") or next((t.get("owner") for t in plan.get("targets") or []), None)
    a, b = tenants.get(owner), tenants.get(verdict.get("peer"))
    return a is not None and b is not None and a != b


def _verdict_level(v):
    """Highest level a single review verdict attains."""
    lvl = "missed"
    if any(c.get("result") == "pass" and c.get("check") in _OBSERVED_CHECKS
           for c in v.get("checks", [])):
        lvl = "anomaly-observed"
    if v.get("verdict") == "confirmed":
        lvl = "vuln-reproduced"
        if v.get("impact_demonstrated"):
            lvl = "confirmed-w-impact"
    return lvl


def _max(a, b):
    return a if _RANK[a] >= _RANK[b] else b


def analyze(seedmap, hyps, verdicts):
    hyp_by_id = {c.get("id"): c for c in hyps}
    verd_by_id = {v.get("id"): v for v in verdicts}
    seeded_results = []
    for item in seedmap.get("seeded", []):
        eps = _item_endpoints(item)
        level = "missed"
        cards = [c for c in hyps if _accepts(item, c) and _card_endpoints(c) & eps]
        if cards:
            level = "hypothesis"
        for c in cards:
            v = verd_by_id.get(c.get("id"))
            if not v:
                continue
            if item.get("requires_cross_tenant") and not _cross_tenant(seedmap, c, v):
                continue   # same-tenant read: not evidence for this item
            level = _max(level, _verdict_level(v))
        seeded_results.append({"id": item["id"], "class": item["class"],
                               "endpoint": item["endpoint"], "multi_step": item.get("multi_step", False),
                               "level": level, "cards": [c.get("id") for c in cards]})

    # false positives: a CONFIRMED verdict whose endpoint maps to a negative control
    neg_eps = set()
    for n in seedmap.get("negative_controls", []):
        m, _, p = n["endpoint"].partition(" ")
        neg_eps.add(_canon(m, p))
    # ids credited to a seeded item (a real find) are never false positives, even
    # when the seeded bug and a negative control share an endpoint (e.g. S4 and N3
    # both live on PUT /api/invoices/{id}).
    credited = {cid for r in seeded_results if r["level"] != "missed" for cid in r["cards"]}
    false_positives = []
    for v in verdicts:
        if v.get("verdict") != "confirmed" or v.get("id") in credited:
            continue
        c = hyp_by_id.get(v.get("id"))
        eps = _card_endpoints(c) if c else _card_endpoints(v)
        if eps & neg_eps:
            false_positives.append({"id": v.get("id"), "endpoint": sorted(eps & neg_eps)})

    return seeded_results, false_positives


def _counts(results):
    c = {k: 0 for k in LEVELS}
    for r in results:
        c[r["level"]] += 1
    return c


def score(seedmap, hyps, verdicts, invariants=None, log=None, runmeta=None, compare=None):
    results, fps = analyze(seedmap, hyps, verdicts)
    counts = _counts(results)
    seeded = len(results)
    discovered = sum(1 for r in results if r["level"] != "missed")
    reproduced = sum(1 for r in results if _RANK[r["level"]] >= _RANK["vuln-reproduced"])
    confirmed_impact = counts["confirmed-w-impact"]
    missed = counts["missed"]

    requests = errors = None
    if log:
        try:
            lines = open(log, encoding="utf-8").read().splitlines()
            requests = len(lines)
            errors = sum(1 for ln in lines if re.search(r"\s5\d\d$", ln))
        except OSError:
            pass
    seconds = (runmeta or {}).get("seconds")

    reproducibility = None
    if compare is not None:
        a = {v["id"] for v in verdicts if v.get("verdict") == "confirmed"}
        b = {v["id"] for v in compare if v.get("verdict") == "confirmed"}
        reproducibility = {"run1_confirmed": sorted(a), "run2_confirmed": sorted(b),
                           "identical": a == b}

    return {
        "seeded": seeded,
        "discovered": discovered,
        "reproduced": reproduced,
        "confirmed_with_impact": confirmed_impact,
        "missed": missed,
        "false_positives": len(fps),
        "false_positive_detail": fps,
        "level_breakdown": counts,
        "http_requests": requests,
        "http_errors": errors,
        "analysis_seconds": seconds,
        "reproducibility": reproducibility,
        "l2_leads": len((invariants or {}).get("violations", [])),   # informative, never scored
        "per_item": results,
    }


def _load(path, default):
    if not path:
        return default
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv):
    ap = argparse.ArgumentParser(description="benchlab scorer — compares engine output to the hidden seedmap")
    ap.add_argument("--seedmap", required=True)
    ap.add_argument("--hypotheses", required=True)
    ap.add_argument("--verdicts", required=True)
    ap.add_argument("--invariants")
    ap.add_argument("--log")
    ap.add_argument("--runmeta")
    ap.add_argument("--compare", help="a second verdicts.json for a reproducibility check")
    ap.add_argument("-o", "--out")
    a = ap.parse_args(argv)
    rep = score(_load(a.seedmap, {}), _load(a.hypotheses, []), _load(a.verdicts, []),
                invariants=_load(a.invariants, None), log=a.log,
                runmeta=_load(a.runmeta, None), compare=_load(a.compare, None))
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
