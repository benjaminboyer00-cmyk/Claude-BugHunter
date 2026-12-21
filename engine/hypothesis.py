#!/usr/bin/env python3
"""hypothesis.py — model-driven vulnerability hypotheses (L3).

Additive, deterministic, no LLM. The core of the complex-vuln strategy: instead of
firing a predefined payload list, it REASONS over the L1 appmodel (+ L2 invariants)
to produce falsifiable hypotheses, each COMPILED into a runnable plan for an
existing bench (authz.py / workflow.py / correlate.py / verifier.py).

Each hypothesis card carries exactly what the doctrine requires:
  observations, features, identities, resources, preconditions, expected behaviour,
  suspect behaviour, discriminating test, confirm_if, invalidate_if, impact,
  confidence — and `compiled` (a ready plan) + `executable`.

Hard rule: a test that cannot actually be run is not emitted as executable. When a
reasoning pattern has no concrete, runnable test in the model, it is omitted (or
surfaced with executable=false and the reason) — never faked.
"""
import itertools
from urllib.parse import urlparse

try:
    from invariants import resolve_transitive_owners
except ImportError:  # pragma: no cover
    from engine.invariants import resolve_transitive_owners


def _origin(url):
    p = urlparse(url or "")
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""


def _templatize_path(path):
    import re
    out = []
    for seg in path.split("/"):
        if seg and (seg.isdigit() or re.match(r"^[0-9a-f-]{8,}$", seg, re.I)):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out)


def _indexes(observations):
    """Concrete URLs we actually observed, so compiled plans use real endpoints."""
    inst_url, ep_url, origin = {}, {}, ""
    from appmodel import resource_of  # local import to avoid hard dep at module load
    for o in observations:
        url = o.get("url") or ""
        if not origin:
            origin = _origin(url)
        path = urlparse(url).path
        res, inst = resource_of(path)
        if res and inst and o.get("status") not in (None, 404):
            # Keep EVERY distinct URL that reaches this instance, not just the first.
            # The same instance is often addressable on several endpoints (e.g. both
            # /api/documents/1000 and /api/projects/100/documents/1000); keeping only
            # one hides an endpoint whose authorization may differ.
            urls = inst_url.setdefault((res, inst), [])
            if url not in urls:
                urls.append(url)
        key = f"{(o.get('method') or 'GET').upper()} {_templatize_path(path)}"
        ep_url.setdefault(key, url)
    return inst_url, ep_url, origin


def _numeric_business_fields(observations):
    """Per-resource numeric fields that look like business values (not ids/timestamps)."""
    from appmodel import resource_of, _parse_json, _direct_scalars
    from invariants import _records, _SKIP_FIELD
    out = {}
    for o in observations:
        body = _parse_json(o.get("resp_body"))
        if body is None:
            continue
        res = resource_of(urlparse(o.get("url") or "").path)[0]
        if not res:
            continue
        for rec in _records(body):
            for k, v in _direct_scalars(rec).items():
                if _SKIP_FIELD.search(k) or isinstance(v, bool):
                    continue
                if isinstance(v, (int, float)):
                    out.setdefault(res, set()).add(k)
    return out


def _peers(idmeta, owner):
    return [n for n in idmeta if n not in (owner, "unauth")]


def generate(model, invariants=None, identities=None, scope_md=None, captures=None):
    """Return a list of hypothesis cards, highest-confidence first. `identities` is
    the list of {name, headers} with real credentials, so compiled plans are
    runnable; without it, plans carry identity names only and are not executable.
    `captures` is an optional list of observed write exchanges (a proxy log of
    legitimate actions) that unlocks the multi-step / stateful hypotheses."""
    resolve_transitive_owners(model)   # maximise known ownership before reasoning
    obs = model.get("observations", [])
    inst_url, ep_url, origin = _indexes(obs)
    idlist = identities or model.get("_identities_meta") or []
    idmeta = {i["name"]: i for i in idlist}
    have_creds = any(i.get("headers") for i in idlist)
    numfields = _numeric_business_fields(obs)
    hid = itertools.count(1)

    cards = []
    cards += _gen_horizontal(model, inst_url, idmeta, have_creds, scope_md, hid)
    cards += _gen_missing_owner(model, ep_url, origin, idmeta, have_creds, scope_md, hid)
    cards += _gen_divergent(model, inst_url, idmeta, have_creds, scope_md, hid)
    cards += _gen_business(model, numfields, inst_url, idmeta, have_creds, scope_md, hid)

    # multi-step / stateful hypotheses, only when a proxy log of write actions exists.
    if captures:
        try:
            from stateful import generate as stateful_generate
        except ImportError:  # pragma: no cover
            from engine.stateful import generate as stateful_generate
        cards += stateful_generate(model, captures, identities=idlist, scope_md=scope_md)

    rank = {"high": 3, "medium": 2, "low": 1}
    cards.sort(key=lambda c: rank.get(c["confidence"], 0), reverse=True)
    return cards


def _authz_identities(idmeta):
    return [{"name": n, "headers": m.get("headers", {})} for n, m in idmeta.items()]


def _gen_horizontal(model, inst_url, idmeta, have_creds, scope_md, hid):
    cards = []
    for rname, r in model.get("resources", {}).items():
        for inst, ins in r.get("instances", {}).items():
            owner = (ins.get("owner") or {}).get("identity")
            if not owner:
                continue
            peers = _peers(idmeta, owner)
            if not peers:
                continue
            urls = inst_url.get((rname, inst)) or []
            if not urls:
                continue
            seen = ins.get("seen_by") or {}
            already = any(seen.get(p) in (200, 201, 206) for p in peers)
            how = (ins.get("owner") or {}).get("rule", "owner-field")
            # One card per DISTINCT endpoint the instance is reachable on: an authz
            # flaw on one path is invisible on another, so each must be tested.
            for url in urls:
                plan = {"scope_md": scope_md, "identities": _authz_identities(idmeta),
                        "targets": [{"url": url, "method": "GET", "owner": owner, "allowed": [owner]}]}
                cards.append({
                "id": f"H{next(hid)}", "class": "horizontal-authz",
                "title": f"{rname}:{inst} may be readable by a non-owner (BOLA) via {urlparse(url).path}",
                "observations": (ins.get("provenance") or [])[:4],
                "features": [url], "identities": [owner] + peers, "resources": [f"{rname}:{inst}"],
                "preconditions": [f"authenticated as a non-owner identity ({', '.join(peers)})"],
                "expected": f"only the owner ({owner}) can read {rname}:{inst}",
                "suspect": f"a non-owner retrieves {rname}:{inst} with the owner's content",
                "discriminating_test": f"GET {url} as {owner} and as each peer; compare status + body",
                "confirm_if": "a non-owner (cross-tenant where tenants exist) gets 2xx with the owner's body",
                "invalidate_if": "non-owners get 401/403/404 or a different (own) resource",
                "impact": "horizontal access / IDOR-BOLA: cross-user data exposure",
                "confidence": "high" if already else "medium",
                "compiled": {"bench": "authz", "plan": plan},
                "executable": have_creds,
                "ownership_basis": how,
            })
    return cards


def _gen_missing_owner(model, ep_url, origin, idmeta, have_creds, scope_md, hid):
    """A resource id produced by one endpoint and consumed by another that may not
    check its owner -> a cross-endpoint correlation test."""
    cards = []
    # which identity owns instances of a resource (any one) — for the sink expectation
    res_owner = {}
    for rname, r in model.get("resources", {}).items():
        for ins in r.get("instances", {}).values():
            o = (ins.get("owner") or {}).get("identity")
            if o:
                res_owner.setdefault(rname.lower(), o)
    for e in model.get("relations", {}).get("produces", []):
        if "{id}" not in e.get("to", ""):
            continue
        prod_url = ep_url.get(e["from"])
        sink_path = e["to"].split(" ", 1)[-1]
        if not prod_url or not origin:
            continue
        # consumer resource name from the template
        cres = [s for s in sink_path.split("/") if s and s != "{id}"]
        cres = cres[-1] if cres else ""
        owner = res_owner.get(cres.lower()) or next((n for n in idmeta if n != "unauth"), None)
        if not owner:
            continue
        strong = e.get("confidence") == "inferred"
        plan = {"scope_md": scope_md, "identities": _authz_identities(idmeta),
                "sources": [{"url": prod_url, "as": owner}],
                "sink": origin + sink_path, "owner": owner, "allowed": [owner]}
        cards.append({
            "id": f"H{next(hid)}", "class": "missing-owner-check",
            "title": f"ids from [{e['from']}] used by [{e['to']}] may skip an ownership check",
            "observations": e.get("provenance", []),
            "features": [e["from"], e["to"]], "identities": list(idmeta), "resources": [cres],
            "preconditions": [f"an id is obtainable from {e['from']} as {owner}"],
            "expected": f"{e['to']} returns a resource only to its owner",
            "suspect": f"{e['to']} serves an id harvested elsewhere to a non-owner",
            "discriminating_test": f"harvest ids from {e['from']}, replay against the sink as each identity",
            "confirm_if": "a non-owner gets 2xx on a harvested id owned by someone else",
            "invalidate_if": "the sink denies non-owners (401/403/404)",
            "impact": "cross-endpoint IDOR/BOLA invisible when the sink is fuzzed alone",
            "confidence": "medium" if strong else "low",
            "compiled": {"bench": "correlate", "plan": plan},
            "executable": have_creds,
            "flow_confidence": e.get("confidence"),
        })
    return cards


def _gen_divergent(model, inst_url, idmeta, have_creds, scope_md, hid):
    """The same resource reachable via >1 endpoint template may enforce authz
    differently on each path."""
    cards = []
    ep_by_res = {}
    for key, ep in model.get("endpoints", {}).items():
        if "{id}" in key and ep.get("resource"):
            ep_by_res.setdefault(ep["resource"], set()).add(key)
    for rname, keys in ep_by_res.items():
        if len(keys) < 2:
            continue
        # A compilable, reviewable plan needs the SAME instance reachable on >=2 of
        # those endpoints, plus a known owner (so the reviewer has a reference view).
        chosen = None
        for inst, ins in model.get("resources", {}).get(rname, {}).get("instances", {}).items():
            owner = (ins.get("owner") or {}).get("identity")
            urls = inst_url.get((rname, inst)) or []
            if owner and len({urlparse(u).path for u in urls}) >= 2:
                chosen = (inst, owner, urls)
                break
        if chosen:
            inst, owner, urls = chosen
            plan = {"scope_md": scope_md, "identities": _authz_identities(idmeta),
                    "targets": [{"url": u, "method": "GET", "owner": owner, "allowed": [owner]} for u in urls]}
            cards.append({
                "id": f"H{next(hid)}", "class": "divergent-authz",
                "title": f"'{rname}':{inst} is reachable via {len(urls)} paths that may enforce authz differently",
                "observations": (ins.get("provenance") or [])[:4],
                "features": sorted(keys), "identities": list(idmeta), "resources": [f"{rname}:{inst}"],
                "preconditions": ["the same resource instance is addressable on each endpoint"],
                "expected": "every path enforces the same ownership check",
                "suspect": "one path is stricter than another for the same resource",
                "discriminating_test": f"request {rname}:{inst} on each path as a non-owner; compare",
                "confirm_if": "one endpoint grants a non-owner (cross-tenant) what another denies",
                "invalidate_if": "all endpoints agree",
                "impact": "authorization bypass via an alternate endpoint",
                "confidence": "medium",
                "compiled": {"bench": "authz", "plan": plan}, "executable": have_creds,
            })
            continue
        cards.append({
            "id": f"H{next(hid)}", "class": "divergent-authz",
            "title": f"'{rname}' is reachable via {len(keys)} endpoints that may enforce authz differently",
            "observations": [], "features": sorted(keys), "identities": list(idmeta),
            "resources": [rname],
            "preconditions": ["the same resource instance is addressable on each endpoint"],
            "expected": "every path enforces the same ownership check",
            "suspect": "one path is stricter than another for the same resource",
            "discriminating_test": "request the same instance on each endpoint as a non-owner; compare",
            "confirm_if": "one endpoint grants a non-owner what another denies",
            "invalidate_if": "all endpoints agree",
            "impact": "authorization bypass via an alternate endpoint",
            "confidence": "medium",
            "compiled": None, "executable": False,
            "reason_not_compiled": "no single instance seen on >=2 paths with a known owner; "
                                   "probe one shared instance on each endpoint first",
        })
    return cards


def _gen_business(model, numfields, inst_url, idmeta, have_creds, scope_md, hid):
    """A numeric business field on an owned, modifiable resource may lack bounds."""
    cards = []
    for rname, fields in numfields.items():
        r = model.get("resources", {}).get(rname, {})
        owned = [(inst, (ins.get("owner") or {}).get("identity"))
                 for inst, ins in r.get("instances", {}).items()
                 if (ins.get("owner") or {}).get("identity")]
        if not owned:
            continue
        inst, owner = owned[0]
        urls = inst_url.get((rname, inst)) or []
        if not urls:
            continue
        url = urls[0]
        headers = idmeta.get(owner, {}).get("headers", {})
        for field in sorted(fields):
            plan = {
                "scope_md": scope_md,
                "context": {},
                "steps": [{
                    "name": f"set-{field}", "method": "PUT", "url": url, "headers": headers,
                    "body": {field: 1},
                    "invariants": [{
                        "name": f"{field}-within-bounds", "mutate": {field: -100},
                        "expect_reject": True, "severity": "medium",
                        "hypothesis": f"{rname}.{field} may lack a server-side lower bound; a negative "
                                      f"value accepted here can corrupt downstream state (totals, limits)."}],
                }],
            }
            cards.append({
                "id": f"H{next(hid)}", "class": "business-invariant",
                "title": f"{rname}.{field} may lack a server-side bound check",
                "observations": [f"numeric field '{field}' observed on owned {rname}:{inst}"],
                "features": [f"PUT {url}"], "identities": [owner], "resources": [f"{rname}:{inst}"],
                "preconditions": [f"{owner} owns {rname}:{inst} and can modify it"],
                "expected": f"the server rejects an out-of-range {field} (e.g. negative)",
                "suspect": f"the server stores an out-of-range {field}",
                "discriminating_test": f"PUT {url} with {field} = -100 as {owner}; re-read it",
                "confirm_if": f"the write succeeds (2xx) and the out-of-range {field} persists",
                "invalidate_if": "the write is rejected (4xx) or clamped",
                "impact": "business-logic violation (price/total/limit tampering)",
                "confidence": "medium",
                "compiled": {"bench": "workflow", "plan": plan},
                "executable": have_creds,
                "note": "intrusive: requires --allow-intrusive when run",
            })
    return cards


if __name__ == "__main__":  # offline self-test, no network
    model = {
        "observations": [
            {"identity": "userA", "method": "GET", "url": "http://x/rest/basket/6", "status": 200,
             "resp_body": '{"data":{"id":6,"UserId":26,"Products":[{"id":2,"BasketItem":{"id":10}}]}}'},
            {"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10", "status": 200,
             "resp_body": '{"data":{"id":10,"BasketId":6,"quantity":1}}'},
        ],
        "resources": {
            "basket": {"owner_field": "UserId", "instances": {
                "6": {"seen_by": {"userA": 200, "userB": 200}, "provenance": ["obs#0"],
                      "owner": {"identity": "userA", "confidence": "inferred", "rule": "owner-field-matches-identity-jwt"}}}},
            "BasketItems": {"instances": {
                "10": {"seen_by": {"userA": 200, "userB": 200}, "provenance": ["obs#1"],
                       "owner": None, "refs": {"BasketId": "6"}}}},
        },
        "endpoints": {"GET /api/BasketItems/{id}": {"resource": "BasketItems"},
                      "GET /rest/basket/{id}": {"resource": "basket"}},
        "relations": {"references": [
            {"from": "BasketItems:10", "field": "BasketId", "to_resource": "Basket", "to_instance": "6"}],
            "produces": [{"from": "GET /rest/basket/{id}", "to": "GET /api/BasketItems/{id}",
                          "via_id": "10", "confidence": "hypothesis", "provenance": ["x"]}]},
    }
    ids = [{"name": "userA", "headers": {"Authorization": "Bearer A"}},
           {"name": "userB", "headers": {"Authorization": "Bearer B"}},
           {"name": "unauth", "headers": {}}]
    cards = generate(model, identities=ids, scope_md="scope.md")
    classes = {c["class"] for c in cards}
    assert "horizontal-authz" in classes, classes
    assert "business-invariant" in classes, classes
    assert "missing-owner-check" in classes, classes
    # transitive ownership made BasketItems:10 testable for horizontal authz
    assert any(c["class"] == "horizontal-authz" and "BasketItems:10" in c["resources"] for c in cards)
    # every compiled card targets a real bench and is runnable with creds
    for c in cards:
        if c["compiled"]:
            assert c["compiled"]["bench"] in {"authz", "workflow", "correlate", "verifier"}
            assert c["executable"] is True
    print("hypothesis.py self-test: PASS —",
          {"cards": len(cards), "by_class": {k: sum(1 for c in cards if c["class"] == k) for k in classes}})
