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
from urllib.parse import urlparse

try:
    from authz import _fingerprint
    from appmodel import (_decode_jwt, _parse_json, _direct_scalars, _primary,
                          _SENSITIVE_KEY, _OWNER_KEY, _TENANT_KEY)
except ImportError:  # pragma: no cover
    from engine.authz import _fingerprint
    from engine.appmodel import (_decode_jwt, _parse_json, _direct_scalars,
                                 _primary, _SENSITIVE_KEY, _OWNER_KEY, _TENANT_KEY)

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
    if not isinstance(d, dict):
        return None, None
    uid = d.get("id")
    if uid is None:
        uid = d.get("sub") if d.get("sub") is not None else d.get("userId")
    return (str(uid) if uid is not None else None), d.get("email")


def _tenant(headers):
    """The tenant/org this credential belongs to, read from its JWT claims (orgId,
    tenantId, …). None when there is no tenant dimension (a single-tenant app or an
    opaque token) — callers then fall back to owner-only reasoning."""
    c = _decode_jwt(headers) or {}
    d = c.get("data") if isinstance(c.get("data"), dict) else c
    if not isinstance(d, dict):
        return None
    for k, v in d.items():
        if _TENANT_KEY.match(k) and v not in (None, ""):
            return str(v)
    return None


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


def _collection_candidates(url):
    """Sibling list/self endpoints for the resource of an instance URL `.../a/b/{id}`:
    the per-user self listing `.../a/me/b`, the plain collection `.../a/b`, and
    `.../a/b/me`. Used to establish whether a resource is isolated PER USER."""
    p = urlparse(url)
    parts = p.path.rstrip("/").split("/")
    if len(parts) < 2:
        return []
    base = parts[:-1]                 # drop the instance id segment
    cands = []
    if len(base) >= 2:
        cands.append("/".join(base[:-1] + ["me", base[-1]]))   # /a/me/b
    cands.append("/".join(base))                                # /a/b
    cands.append("/".join(base + ["me"]))                       # /a/b/me
    root = f"{p.scheme}://{p.netloc}"
    out, seen = [], set()
    for c in cands:
        full = root + c
        if full != url and full not in seen:
            seen.add(full)
            out.append(full)
    return out


def _lists_id(body, inst_id):
    """Does a collection body contain `inst_id` as a value (an id it lists)?"""
    txt = body if isinstance(body, str) else str(body)
    return re.search(r"(?<!\d)" + re.escape(str(inst_id)) + r"(?!\d)", txt) is not None


def _isolation_intended(url, owner, peer, idmap, fetch, scope):
    """Is this resource isolated PER USER (not just per tenant)? Proven when a sibling
    listing contains the instance for its OWNER but NOT for a same-tenant PEER: the
    owner is partitioned off from the peer, so the peer reading it directly is a real
    per-user isolation break — not intended tenant/workspace sharing (where the peer's
    own listing would also contain it). Conservative: False unless clearly established."""
    inst_id = urlparse(url).path.rstrip("/").split("/")[-1]
    if not inst_id:
        return False, "no instance id to check", None
    owner_hdr, peer_hdr = idmap.get(owner, {}), idmap.get(peer, {})
    for cand in _collection_candidates(url):
        os_, ob, oskip = _get(fetch, cand, owner_hdr, scope)
        if oskip or os_ not in GRANT or ob in (None, ""):
            continue
        if not _lists_id(ob, inst_id):
            continue  # owner's own instance absent -> not the right listing; try next
        ps_, pb, pskip = _get(fetch, cand, peer_hdr, scope)
        if pskip or ps_ not in GRANT:
            continue
        if _lists_id(pb or "", inst_id):
            return (False,
                    f"peer's own listing {cand} also lists {inst_id} — consistent with sharing",
                    cand)
        return (True,
                f"listing {cand} lists {inst_id} for the owner but not for the peer — "
                f"resource is isolated per user, so the direct read is a real break",
                cand)
    return False, "no per-user listing establishes isolation intent", None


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

    # 3) does a peer really get the owner's content? Test EVERY peer (do not stop at
    #    the first hit): which peer matters depends on the tenant dimension below.
    owner_tenant = _tenant(owner_hdr)
    hits = []        # [(peer, body, tenant)] of peers that got the owner's content
    self_reads = []  # peers whose matching read was actually their OWN resource
    for p in peers_of(idmap, owner):
        p_status, p_body, _ = _get(fetch, url, idmap.get(p, {}), scope)
        if p_status in GRANT and _fingerprint(p_body or "") == owner_fp:
            if _is_self_read(p_body, idmap.get(p, {})):
                self_reads.append(p)   # reading its OWN resource — not a violation
            else:
                hits.append((p, p_body, _tenant(idmap.get(p, {}))))
    if not hits:
        if self_reads:
            add("peer-not-owner", "fail",
                f"the matching read(s) were the peer's own resource ({', '.join(self_reads)}) — self-read")
            return "refuted", checks, {"reproducible": reproducible,
                                       "legitimate_explanation": "the peer is reading its own resource"}
        add("peer-gets-owner-content", "fail", "no non-owner identity retrieved the owner's content")
        return "unconfirmed", checks, {"reproducible": reproducible}

    # 3b) tenant discipline. A cross-TENANT read is an unambiguous isolation break.
    #     A same-tenant, cross-owner read may be intended tenant sharing (e.g. every
    #     member of an org can see the org's projects) — not confirmed on its own.
    cross = [h for h in hits if owner_tenant and h[2] and h[2] != owner_tenant]
    chosen = cross[0] if cross else hits[0]
    peer_hit, peer_body, peer_tenant = chosen
    add("peer-gets-owner-content", "pass",
        f"peer '{peer_hit}' got the owner's exact content"
        + (f" (cross-tenant: {peer_tenant} ≠ {owner_tenant})" if cross else ""))
    intra_iso = False
    if owner_tenant and not cross:
        # Same-tenant, cross-owner read: ambiguous on its own (could be intended
        # workspace sharing). Confirm ONLY if a sibling listing proves the resource is
        # isolated PER USER (owner sees the instance, a same-tenant peer does not).
        iso, iso_detail, _iso_url = _isolation_intended(url, owner, peer_hit, idmap, fetch, scope)
        if iso:
            intra_iso = True
            add("per-user-isolation", "pass", iso_detail)
            add("cross-tenant", "na",
                "same-tenant peer, but per-user isolation is enforced elsewhere for this "
                "resource — an intra-tenant isolation break, not tenant sharing")
        else:
            add("cross-tenant", "warn",
                f"only same-tenant peers ({owner_tenant}) read it — may be intended tenant "
                f"sharing, not an isolation break")
            add("per-user-isolation", "warn", iso_detail)
            return "unconfirmed", checks, {"reproducible": reproducible, "peer": peer_hit,
                                           "same_tenant_only": True, "owner_tenant": owner_tenant}
    if owner_tenant and cross:
        add("cross-tenant", "pass",
            f"peer tenant {peer_tenant} ≠ owner tenant {owner_tenant}: cross-tenant isolation break")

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
                                 "resource_owner_id": real_owner,
                                 "cross_tenant": bool(cross),
                                 "intra_tenant_isolation": intra_iso,
                                 "owner_tenant": owner_tenant, "peer_tenant": peer_tenant}


def peers_of(idmap, owner):
    """Every candidate attacker identity: all supplied identities except the owner
    and the unauthenticated baseline (which the public check already covers)."""
    return [n for n in idmap if n not in (owner, "unauth")]


def _divergent(targets, owner, idmap, fetch, scope):
    """Adversarial review of a divergent-authz hypothesis: the SAME resource instance
    is addressable via several endpoints, and one path may enforce authorization more
    loosely than another. Confirmed only if a non-owner (a cross-tenant peer when a
    tenant dimension exists) is GRANTED the owner's content on one path while DENIED
    on another — a real authorization bypass via an alternate endpoint."""
    checks = []

    def add(name, result, detail):
        checks.append({"check": name, "result": result, "detail": detail})

    urls = [t.get("url") for t in targets if t.get("url")]
    owner_hdr = idmap.get(owner, {})
    owner_tenant = _tenant(owner_hdr)

    # premise: the owner can reach the resource on at least one path (gives us the
    # reference content and the real owner id).
    owner_views = {}
    for u in urls:
        st, body, skip = _get(fetch, u, owner_hdr, scope)
        if skip:
            continue
        owner_views[u] = (st, body)
    granted_to_owner = {u: b for u, (s, b) in owner_views.items() if s in GRANT}
    if not granted_to_owner:
        add("owner-can-access", "fail", f"owner '{owner}' reached none of {urls}")
        return "unconfirmed", checks, {}
    ref_url = next(iter(granted_to_owner))
    ref_fp = _fingerprint(granted_to_owner[ref_url] or "")
    add("owner-can-access", "pass", f"owner '{owner}' reads the resource on {len(granted_to_owner)} path(s)")

    # candidate attackers, cross-tenant first when the app is multi-tenant.
    peers = peers_of(idmap, owner)
    peers.sort(key=lambda p: 0 if (owner_tenant and _tenant(idmap.get(p, {}))
                                   and _tenant(idmap.get(p, {})) != owner_tenant) else 1)
    for p in peers:
        p_tenant = _tenant(idmap.get(p, {}))
        grants, denies = [], []
        for u in urls:
            st, body, skip = _get(fetch, u, idmap.get(p, {}), scope)
            if skip:
                continue
            if st in GRANT and _fingerprint(body or "") == ref_fp and not _is_self_read(body, idmap.get(p, {})):
                grants.append(u)
            elif st not in GRANT:
                denies.append((u, st))
        if grants and denies:
            cross = bool(owner_tenant and p_tenant and p_tenant != owner_tenant)
            if owner_tenant and not cross:
                continue   # same-tenant divergence may be intended; keep looking
            add("divergent-enforcement", "pass",
                f"peer '{p}' granted on {grants} but denied on {[d[0] for d in denies]} "
                f"({[d[1] for d in denies]})")
            real_owner, _ = _owner_id_of(granted_to_owner[ref_url])
            impact = _has_sensitive(granted_to_owner[ref_url])
            add("impact-demonstrated", "pass" if impact else "warn",
                "permissive path exposes sensitive fields" if impact
                else "authorization bypass confirmed; no obviously-sensitive field in body")
            return "confirmed", checks, {
                "peer": p, "cross_tenant": cross, "owner_tenant": owner_tenant,
                "peer_tenant": p_tenant, "resource_owner_id": real_owner,
                "permissive_path": grants[0], "restrictive_path": denies[0][0],
                "impact_demonstrated": bool(impact)}
    add("divergent-enforcement", "fail",
        "no non-owner was granted on one path and denied on another (paths agree)")
    return "unconfirmed", checks, {}


# Field names whose value reflects an authorization fact (ownership / tenancy /
# role / lifecycle). Ownership vocabulary mirrors appmodel._OWNER_KEY (owner, author,
# creator, account, customer…) so a change of e.g. authorId is seen, not just ownerId.
_AUTHZ_FACT_KEY = re.compile(
    r"(owner|author|creator|account|customer|assign|role|tenant|org|workspace|"
    r"status|state|admin|permission|grant|member)", re.I)


def _authz_fact(fetch, urls, headers, scope):
    """A snapshot of the authorization-relevant fields visible to `headers` across
    the given URLs (ownership / role / status). Used to prove a control actually
    changed something before claiming a capability is residual."""
    snap = {}
    for u in urls or []:
        st, body, skip = _get(fetch, u, headers, scope)
        if skip or st not in GRANT:
            continue
        data = _direct_scalars(_primary(_parse_json(body) or {}))
        for k, v in data.items():
            if _AUTHZ_FACT_KEY.search(k):
                snap[f"{urlparse(u).path}:{k}"] = v
    return snap


def _residual(plan, idmap, fetch, scope, allow_intrusive):
    """A control that changes authorization runs; if an authz FACT about the
    principal changes yet a previously-held capability still works, the permission
    was not revoked (residual). Refute-first and intrusive."""
    checks = []

    def add(name, result, detail):
        checks.append({"check": name, "result": result, "detail": detail})

    if not allow_intrusive:
        add("intrusive-required", "na", "drives writes; re-run with allow_intrusive")
        return "unconfirmed", checks, {}

    principal = plan.get("principal")
    actor = plan.get("actor")
    ph = idmap.get(principal, {})
    cap = plan.get("capability", {})
    ctrl = plan.get("control", {})
    facts = plan.get("fact_sources", [])

    # 1) premise: the principal can perform the capability now.
    if scope is not None and not scope.in_scope_host(cap.get("url", "")):
        add("scope", "fail", "capability out-of-scope")
        return "unconfirmed", checks, {}
    s0, _h, _b = _call(fetch, cap.get("method", "PUT"), cap["url"], ph, cap.get("body"))
    if s0 not in GRANT:
        add("capability-held-before", "fail", f"principal '{principal}' got {s0} before the control")
        return "unconfirmed", checks, {"premise_broken": True}
    add("capability-held-before", "pass", f"principal '{principal}' could {cap.get('method')} -> {s0}")

    before = _authz_fact(fetch, facts, ph, scope)

    # 2) run the control as its actor.
    cs, _h, _b = _call(fetch, ctrl.get("method", "POST"), ctrl["url"], idmap.get(actor, {}), ctrl.get("body"))
    if cs not in GRANT:
        add("control-applied", "fail", f"control returned {cs}; nothing to revoke")
        return "unconfirmed", checks, {}
    add("control-applied", "pass", f"control '{actor}' -> {cs}")

    # 3) refute: did an authorization fact about the principal actually change? If
    #    nothing changed, we cannot claim the control was meant to revoke anything.
    after = _authz_fact(fetch, facts, ph, scope)
    changed = {k: (before.get(k), after.get(k)) for k in set(before) | set(after)
               if before.get(k) != after.get(k)}
    if not changed:
        add("authz-fact-changed", "fail",
            "no ownership/role/status fact about the principal changed after the control")
        return "unconfirmed", checks, {"fact_before": before, "fact_after": after}
    add("authz-fact-changed", "pass", f"authorization fact(s) changed: {changed}")

    # 4) the capability must now be gone. If it still works, it is residual.
    s1, _h, _b = _call(fetch, cap.get("method", "PUT"), cap["url"], ph, cap.get("body"))
    if s1 in GRANT:
        add("capability-revoked", "fail",
            f"principal '{principal}' still performs {cap.get('method')} {urlparse(cap['url']).path} "
            f"(-> {s1}) after losing authorization")
        return "confirmed", checks, {"peer": principal, "changed_facts": changed,
                                     "impact_demonstrated": True}
    add("capability-revoked", "pass", f"capability correctly denied now (-> {s1})")
    return "refuted", checks, {"legitimate_explanation": "the control revoked the capability"}


def _accumulation(plan, idmap, fetch, scope, allow_intrusive):
    """A legitimate single action, replayed, must not drive a numeric field out of
    its domain. Confirmed only if the value actually crosses the floor."""
    checks = []

    def add(name, result, detail):
        checks.append({"check": name, "result": result, "detail": detail})

    if not allow_intrusive:
        add("intrusive-required", "na", "replays an action; re-run with allow_intrusive")
        return "unconfirmed", checks, {}

    as_ = plan.get("as")
    hdr = idmap.get(as_, {})
    action = plan.get("action", {})
    read = plan.get("read", {})
    field = plan.get("field")
    floor = plan.get("floor", 0)
    repeats = int(plan.get("repeats", 12))

    if scope is not None and not scope.in_scope_host(action.get("url", "")):
        add("scope", "fail", "action out-of-scope")
        return "unconfirmed", checks, {}

    def read_field():
        st, body, _ = _get(fetch, read.get("url"), hdr, scope)
        return _direct_scalars(_primary(_parse_json(body) or {})).get(field), st

    before, _ = read_field()
    a0, _h, _b = _call(fetch, action.get("method", "POST"), action["url"], hdr, action.get("body"))
    if a0 not in GRANT:
        add("single-call-legitimate", "fail", f"a single action call was rejected ({a0})")
        return "unconfirmed", checks, {}
    add("single-call-legitimate", "pass", f"single call accepted ({a0})")
    mid, _ = read_field()
    if mid == before:
        add("action-has-effect", "fail", f"{field} unchanged after one call ({before!r}); idempotent/no-op")
        return "refuted", checks, {"legitimate_explanation": "the action does not accumulate (idempotent)"}
    for _ in range(repeats - 1):
        _call(fetch, action.get("method", "POST"), action["url"], hdr, action.get("body"))
    after, _ = read_field()
    if isinstance(after, (int, float)) and not isinstance(after, bool) and after < floor:
        add("floor-crossed", "pass", f"{field} = {after!r} < floor {floor!r} after {repeats} calls")
        return "confirmed", checks, {"field": field, "before": before, "after": after,
                                     "floor": floor, "impact_demonstrated": True}
    add("floor-crossed", "fail", f"{field} = {after!r} stayed within its domain (>= {floor!r})")
    return "refuted", checks, {"legitimate_explanation": f"{field} is bounded at the floor"}


def _conditional_lock(plan, idmap, fetch, scope, allow_intrusive):
    """A locked/terminal resource must reject edits. Confirmed if the edit that
    declares the terminal state is rejected (the lock exists) but the same edit with
    that field omitted is accepted and persists (the lock reads the request, not
    the stored state)."""
    checks = []

    def add(name, result, detail):
        checks.append({"check": name, "result": result, "detail": detail})

    if not allow_intrusive:
        add("intrusive-required", "na", "drives state and writes; re-run with allow_intrusive")
        return "unconfirmed", checks, {}

    hdr = idmap.get(plan.get("as"), {})
    url = plan.get("url")
    sfield = plan.get("status_field")
    terminal = plan.get("terminal")
    cfield = plan.get("content_field")

    if scope is not None and not scope.in_scope_host(url or ""):
        add("scope", "fail", "out-of-scope")
        return "unconfirmed", checks, {}

    # 1) drive the resource to the terminal state.
    for step in plan.get("drive", []):
        _call(fetch, step.get("method", "PUT"), step.get("url", url), hdr, step.get("body"))
    st, body, _ = _get(fetch, url, hdr, scope)
    cur = _direct_scalars(_primary(_parse_json(body) or {})).get(sfield)
    if str(cur) != str(terminal):
        add("terminal-reached", "fail", f"{sfield} is {cur!r}, not {terminal!r}; cannot test the lock")
        return "unconfirmed", checks, {}
    add("terminal-reached", "pass", f"{sfield} = {terminal!r}")

    # 2) the lock must exist: an edit DECLARING the terminal state is rejected.
    probe_val = "__lockprobe__"
    ds, _h, _b = _call(fetch, "PUT", url, hdr, {sfield: terminal, cfield: probe_val})
    if ds in GRANT:
        add("lock-exists", "fail", f"edit declaring {sfield}={terminal!r} was accepted ({ds}); no lock here")
        return "unconfirmed", checks, {}
    add("lock-exists", "pass", f"edit declaring {sfield}={terminal!r} rejected ({ds})")

    # 3) the bypass: the SAME edit with the status field omitted.
    bypass_val = "__bypass__"
    bs, _h, _b = _call(fetch, "PUT", url, hdr, {cfield: bypass_val})
    _st, after_body, _ = _get(fetch, url, hdr, scope)
    persisted = _direct_scalars(_primary(_parse_json(after_body) or {})).get(cfield) == bypass_val
    if bs in GRANT and persisted:
        add("lock-bypassed", "pass", f"omitting {sfield} accepted the edit ({bs}) and {cfield} persisted")
        return "confirmed", checks, {"status_field": sfield, "terminal": terminal,
                                     "content_field": cfield, "written_field": cfield,
                                     "written_value": bypass_val, "impact_demonstrated": True}
    add("lock-bypassed", "fail", f"omitting {sfield} -> {bs}, persisted={persisted}")
    return "refuted", checks, {"legitimate_explanation": "the lock holds when the field is omitted"}


def _stateful(card, idmap, fetch, scope, allow_intrusive):
    pattern = (card.get("compiled") or {}).get("plan", {}).get("pattern")
    plan = card["compiled"]["plan"]
    if pattern == "residual-access":
        return _residual(plan, idmap, fetch, scope, allow_intrusive)
    if pattern == "accumulation":
        return _accumulation(plan, idmap, fetch, scope, allow_intrusive)
    if pattern == "conditional-lock":
        return _conditional_lock(plan, idmap, fetch, scope, allow_intrusive)
    return "unconfirmed", [{"check": "pattern", "result": "fail",
                            "detail": f"unknown stateful pattern {pattern!r}"}], {}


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
        targets = plan.get("targets") or []
        # one instance addressable on several paths -> divergent-authz review;
        # a single target -> the horizontal/BOLA review.
        distinct_urls = {t.get("url") for t in targets}
        if card.get("class") == "divergent-authz" or len(distinct_urls) > 1:
            owner = next((t.get("owner") for t in targets if t.get("owner")), None)
            verdict, checks, meta = _divergent(targets, owner, idmap, fetch, scope)
        else:
            tgt = targets[0]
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
    elif bench == "stateful":
        verdict, checks, meta = _stateful(card, idmap, fetch, scope, allow_intrusive)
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
