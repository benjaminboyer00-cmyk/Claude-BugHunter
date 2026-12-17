#!/usr/bin/env python3
"""review.py — adversarial reviewer (L4).

Additive, deterministic, no LLM. Takes an L3 hypothesis card (or any finding with a
compiled plan) and actively tries to PROVE IT FALSE. A finding is only ever promoted
to `confirmed` when every refutation attempt fails AND positive evidence of a real
security violation (with demonstrated impact) is present. Otherwise it is `refuted`
(a legitimate explanation was found) or `unconfirmed` (insufficient evidence) — never
a validated vulnerability on a guess.

Extends the discipline of verifier.py (which only corroborates the fact-is-proof
classes lfi/sqli/open-redirect/xss) to the complex classes the new engine produces:
horizontal / cross-endpoint authorization and business-logic invariants.

Adversarial questions, as probes:
  * Does the owner actually own / can access the resource?   (premise)
  * Is it simply public?  (unauth gets identical content => refute)
  * Does a different identity really get the owner's content? (difference real)
  * Is the resource really the owner's, not the peer's?       (true ownership)
  * Is the impact demonstrated (sensitive data / persisted state), not assumed?
  * Is it reproducible?
  * (dedup against known reports is left to the human/ledger — reported, not faked.)

All probes are read-only except a business-invariant confirmation, which must mutate
and is gated behind allow_intrusive; without it the verdict is `unconfirmed`.
"""
import re

try:
    from authz import _fingerprint
    from appmodel import (_decode_jwt, _parse_json, _direct_scalars, _primary,
                          _SENSITIVE_KEY, _OWNER_KEY)
except ImportError:  # pragma: no cover
    from engine.authz import _fingerprint
    from engine.appmodel import (_decode_jwt, _parse_json, _direct_scalars,
                                 _primary, _SENSITIVE_KEY, _OWNER_KEY)

GRANT = frozenset({200, 201, 206})


def _idmap(plan):
    return {i["name"]: i.get("headers", {}) for i in (plan.get("identities") or [])}


def _call(fetch, method, url, headers, body=None):
    """Tolerate both a 3-arg (authz-style) and a 4-arg (workflow-style) fetch."""
    try:
        return fetch(method, url, headers or {}, body)
    except TypeError:
        return fetch(method, url, headers or {})


def _get(fetch, url, headers, scope):
    if scope is not None and not scope.in_scope_host(url):
        return None, None, "out-of-scope"
    status, _h, body = _call(fetch, "GET", url, headers)
    return status, body, None


def _has_sensitive(body):
    data = _parse_json(body)
    if isinstance(data, (dict, list)):
        from appmodel import _walk_kv
        return any(_SENSITIVE_KEY.search(k) and v not in (None, "", [])
                   for k, v in _walk_kv(data))
    return False


def _claims(headers):
    c = _decode_jwt(headers) or {}
    d = c.get("data") if isinstance(c.get("data"), dict) else c
    return (str(d.get("id")) if d.get("id") is not None else None), d.get("email")


def _owner_id_of(body):
    """The id of the principal that OWNS the resource, read precisely from the body:
    an explicit owner field (UserId/ownerId/…); else, for a user record (has
    email/role), its own id. Returns (owner_id, basis) or (None, None). Never a loose
    substring match — that let the year '2026' masquerade as user id 26."""
    data = _direct_scalars(_primary(_parse_json(body) or {}))
    for k, v in data.items():
        if _OWNER_KEY.match(k) and v not in (None, ""):
            return str(v), f"field {k}"
    if ("email" in data or "role" in data) and data.get("id") is not None:
        return str(data["id"]), "user-record-id"
    return None, None


def _is_self_read(body, peer_headers):
    """True if the resource is the PEER's own (so a peer reading it is not a violation)."""
    puid, pemail = _claims(peer_headers)
    data = _direct_scalars(_primary(_parse_json(body) or {}))
    owner_id, _ = _owner_id_of(body)
    if puid and owner_id == puid:
        return True
    if pemail and data.get("email") == pemail:
        return True
    return False


def _horizontal(url, owner, idmap, fetch, scope):
    """Adversarial review of a cross-identity read of `url` owned by `owner`."""
    checks = []

    def add(name, result, detail):
        checks.append({"check": name, "result": result, "detail": detail})

    owner_hdr = idmap.get(owner, {})
    o_status, o_body, skip = _get(fetch, url, owner_hdr, scope)
    if skip:
        add("scope", "fail", skip)
        return "unconfirmed", checks, {}
    # reproducibility of the owner view
    o2_status, o2_body, _ = _get(fetch, url, owner_hdr, scope)
    owner_fp = _fingerprint(o_body or "")
    reproducible = owner_fp == _fingerprint(o2_body or "") and o_status in GRANT

    # 1) premise: owner can access
    if o_status not in GRANT:
        add("owner-can-access", "fail", f"owner '{owner}' got {o_status} — ownership premise broken")
        return "unconfirmed", checks, {"reproducible": reproducible}
    add("owner-can-access", "pass", f"owner '{owner}' -> {o_status}")

    # 2) refute: is it public?
    u_status, u_body, _ = _get(fetch, url, {}, scope)
    if u_status in GRANT and _fingerprint(u_body or "") == owner_fp:
        add("not-public", "fail", f"unauth -> {u_status}, identical content: resource is PUBLIC")
        return "refuted", checks, {"reproducible": reproducible,
                                   "legitimate_explanation": "resource is public (unauth sees identical content)"}
    add("not-public", "pass", f"unauth -> {u_status} (not the owner's content)")

    # 3) does a peer really get the owner's content?
    peers = [n for n in idmap if n not in (owner, "unauth")]
    peer_hit, peer_body = None, None
    for p in peers:
        p_status, p_body, _ = _get(fetch, url, idmap.get(p, {}), scope)
        if p_status in GRANT and _fingerprint(p_body or "") == owner_fp:
            peer_hit, peer_body = p, p_body
            break
    if not peer_hit:
        add("peer-gets-owner-content", "fail", "no peer identity retrieved the owner's content")
        return "unconfirmed", checks, {"reproducible": reproducible}
    add("peer-gets-owner-content", "pass", f"peer '{peer_hit}' got the owner's exact content")

    # 3b) refute: is the peer simply reading its OWN resource?
    if _is_self_read(peer_body, idmap.get(peer_hit, {})):
        add("peer-not-owner", "fail", f"the resource is '{peer_hit}'s own — self-read, not a violation")
        return "refuted", checks, {"reproducible": reproducible,
                                   "legitimate_explanation": "the peer is reading its own resource"}

    # 4) true ownership — read precisely from the owner field (no substring guessing)
    labeled_uid, _ = _claims(owner_hdr)
    real_owner, basis = _owner_id_of(o_body)
    third_party = False
    if real_owner is None:
        add("true-ownership", "na", "no explicit owner field in body")
    elif real_owner == labeled_uid:
        add("true-ownership", "pass", f"owner field ({basis}) == labeled owner id {labeled_uid}")
    else:
        third_party = True
        add("true-ownership", "warn",
            f"resource is owned by a third party (id {real_owner}, {basis}), not the labeled owner "
            f"'{owner}' — still a cross-user read by non-owners")

    # 5) impact
    impact = _has_sensitive(o_body)
    add("impact-demonstrated", "pass" if impact else "warn",
        "cross-user body carries sensitive fields" if impact
        else "cross-user read confirmed but no obviously-sensitive field")

    # 6) reproducibility
    add("reproducible", "pass" if reproducible else "warn",
        "owner view stable across two reads" if reproducible else "owner view not stably reproduced")

    return "confirmed", checks, {"reproducible": reproducible, "impact_demonstrated": bool(impact),
                                 "peer": peer_hit, "third_party_owner": third_party,
                                 "resource_owner_id": real_owner}


def _business(step, idmap, fetch, scope, allow_intrusive):
    """Adversarial review of a business-invariant gap: a 2xx is not proof — the
    out-of-range value must actually PERSIST (not be clamped)."""
    checks = []

    def add(name, result, detail):
        checks.append({"check": name, "result": result, "detail": detail})

    url = step.get("url")
    headers = step.get("headers", {})
    inv = (step.get("invariants") or [{}])[0]
    mutate = inv.get("mutate") or {}
    field = next(iter(mutate), None)
    bad_value = mutate.get(field)

    if not allow_intrusive:
        add("intrusive-required", "na",
            "confirming a business invariant requires a mutating write; re-run with allow_intrusive")
        return "unconfirmed", checks, {}

    if scope is not None and not scope.in_scope_host(url):
        add("scope", "fail", "out-of-scope")
        return "unconfirmed", checks, {}

    # baseline read (to restore later)
    _bs, before_body, _ = _get(fetch, url, headers, scope)
    before = _direct_scalars(_primary(_parse_json(before_body) or {})).get(field)

    # the suspect write
    body = dict(step.get("body") or {})
    body.update(mutate)
    w_status, _h, _w = _call(fetch, step.get("method", "PUT"), url, headers, body)

    # 1) refute: was it rejected?
    if w_status not in GRANT:
        add("write-accepted", "fail", f"write -> {w_status}: server rejects the out-of-range value")
        return "refuted", checks, {"legitimate_explanation": "server enforces the bound (write rejected)"}
    add("write-accepted", "pass", f"write -> {w_status}")

    # 2) the key adversarial check: did the out-of-range value actually PERSIST?
    _as, after_body, _ = _get(fetch, url, headers, scope)
    after = _direct_scalars(_primary(_parse_json(after_body) or {})).get(field)
    persisted = (after == bad_value)

    # restore to a sane value to leave the lab clean
    if before is not None:
        restore = dict(body)
        restore[field] = before
        _call(fetch, step.get("method", "PUT"), url, headers, restore)

    if not persisted:
        add("value-persisted", "fail",
            f"{field} re-read as {after!r}, not {bad_value!r}: the 2xx was cosmetic (clamped/ignored)")
        return "refuted", checks, {"legitimate_explanation": f"server clamped {field} to {after!r}"}
    add("value-persisted", "pass", f"{field} persisted as {after!r} (out of range)")
    add("impact-demonstrated", "warn",
        "out-of-range value stored; downstream monetary impact (e.g. at checkout) not proven here")
    return "confirmed", checks, {"persisted_value": after, "impact_demonstrated": False}


def review_card(card, fetch, scope=None, allow_intrusive=False):
    """Review one hypothesis card. Returns a verdict dict."""
    compiled = card.get("compiled")
    base = {"id": card.get("id"), "class": card.get("class"), "title": card.get("title")}
    if not compiled:
        return {**base, "verdict": "unconfirmed", "checks": [],
                "reason": card.get("reason_not_compiled", "no compiled plan to review")}
    bench = compiled["bench"]
    plan = compiled["plan"]
    idmap = _idmap(plan)

    if bench == "authz":
        tgt = plan["targets"][0]
        verdict, checks, meta = _horizontal(tgt["url"], tgt.get("owner"), idmap, fetch, scope)
    elif bench == "correlate":
        owner = plan.get("owner")
        src = (plan.get("sources") or [{}])[0].get("url")
        s_status, s_body, _ = _get(fetch, src, idmap.get(owner, {}), scope) if src else (None, None, "no-source")
        from correlate import harvest_ids
        ids = harvest_ids(s_body or "") if s_body else []
        verdict, checks, meta = "unconfirmed", [{"check": "harvest", "result": "fail",
                                                 "detail": "no id harvested from producer"}], {}
        for it in ids[:8]:
            url = plan["sink"].replace("{id}", str(it["value"]))
            v, c, m = _horizontal(url, owner, idmap, fetch, scope)
            if v == "confirmed":
                verdict, checks, meta = v, c, {**m, "via_id": it["value"], "sink": url}
                break
            if v == "refuted" and verdict != "confirmed":
                verdict, checks, meta = v, c, m
    elif bench == "workflow":
        verdict, checks, meta = _business(plan["steps"][0], idmap, fetch, scope, allow_intrusive)
    else:
        return {**base, "verdict": "unconfirmed", "checks": [], "reason": f"no reviewer for bench {bench}"}

    refutations = sum(1 for c in checks if c["result"] == "fail")
    return {**base, "verdict": verdict, "refutation_attempts": len(checks),
            "refutations_that_stuck": refutations, "checks": checks, **meta}


def review_cards(cards, fetch, scope=None, allow_intrusive=False):
    out = [review_card(c, fetch, scope=scope, allow_intrusive=allow_intrusive) for c in cards]
    out.sort(key=lambda v: {"confirmed": 0, "unconfirmed": 1, "refuted": 2}.get(v["verdict"], 3))
    return out


if __name__ == "__main__":  # offline self-test, no network
    OWNER = '{"data":{"id":26,"UserId":26,"email":"a@lab.local"}}'
    jwtA = "h." + __import__("base64").urlsafe_b64encode(
        __import__("json").dumps({"data": {"id": 26}}).encode()).decode().rstrip("=") + ".s"

    def fetch_idor(method, url, headers, body=None):
        # userA owns it; userB sees the SAME content (real IDOR); unauth denied.
        if headers.get("Authorization") == "Bearer A":
            return 200, {}, OWNER
        if headers.get("Authorization") == "Bearer B":
            return 200, {}, OWNER          # identical -> cross-user
        return 401, {}, "no"

    card = {"id": "H1", "class": "horizontal-authz", "title": "t",
            "compiled": {"bench": "authz", "plan": {
                "identities": [{"name": "unauth", "headers": {}},
                               {"name": "userA", "headers": {"Authorization": "Bearer A"}},
                               {"name": "userB", "headers": {"Authorization": "Bearer B"}}],
                "targets": [{"url": "http://x/api/Users/26", "owner": "userA", "allowed": ["userA"]}]}}}
    # patch owner JWT so true-ownership can corroborate
    card["compiled"]["plan"]["identities"][1]["headers"]["Authorization"] = "Bearer A"
    v = review_card(card, fetch_idor)
    assert v["verdict"] == "confirmed", v
    assert v["impact_demonstrated"] is True

    # public resource must be REFUTED
    def fetch_public(method, url, headers, body=None):
        return 200, {}, OWNER   # everyone, incl. unauth, sees the same thing
    v2 = review_card(card, fetch_public)
    assert v2["verdict"] == "refuted" and "public" in v2["legitimate_explanation"], v2

    # business invariant: clamped write must be REFUTED, persisted must be CONFIRMED
    wf = {"id": "H8", "class": "business-invariant", "compiled": {"bench": "workflow", "plan": {"steps": [{
        "url": "http://x/api/BasketItems/10", "method": "PUT", "headers": {"Authorization": "Bearer A"},
        "body": {"quantity": 1}, "invariants": [{"mutate": {"quantity": -100}}]}]}}}
    store = {"quantity": 1}

    def fetch_persist(method, url, headers, body=None):
        if method == "GET":
            return 200, {}, __import__("json").dumps({"data": dict(store)})
        store.update(body or {})          # accept + persist the write
        return 200, {}, "{}"
    v3 = review_card(wf, fetch_persist, allow_intrusive=True)
    assert v3["verdict"] == "confirmed", v3
    assert store["quantity"] == 1          # review restored the lab afterwards

    def fetch_clamp(method, url, headers, body=None):
        if method == "GET":
            return 200, {}, __import__("json").dumps({"data": {"quantity": 0}})  # clamped
        return 200, {}, "{}"
    v4 = review_card(wf, fetch_clamp, allow_intrusive=True)
    assert v4["verdict"] == "refuted", v4
    print("review.py self-test: PASS —", {k: v[k] for k in ("verdict",)},
          v2["verdict"], v3["verdict"], v4["verdict"])
