#!/usr/bin/env python3
"""stateful.py — multi-step / stateful vulnerability hypotheses (L3-multi).

Additive, deterministic, no LLM. The single-shot hypothesis engine (hypothesis.py)
reasons about one request at a time. Many high-value bugs only appear across a
SEQUENCE of requests, and only become visible once you know which write requests
the application actually accepts. A read-only crawl never learns those; a real
hunter learns them from using the app (a proxy log). So this layer consumes, in
addition to the L1 model, a list of OBSERVED write exchanges — `captures` — which
are ordinary, legitimate actions (transfer a project, apply a coupon, move a
document through its states). The captures say what requests EXIST; they never say
where a bug is.

From those, three GENERAL patterns are synthesised (token / shape / relation
driven — never a hard-coded route or value):

  * residual-access      — an authorization-changing control (a token like
    transfer / revoke / role / grant / share in the path or body) runs, an
    authorization FACT about a principal observably changes (it stops owning the
    resource, or its role is downgraded), yet a capability that should have been
    removed still works. Covers ownership-transfer-residual and
    incomplete-role-revocation.
  * accumulation         — a sub-resource action with a numeric effect, legitimate
    once, is replayed; a numeric field leaves its observed/mined domain (e.g. a
    balance goes negative) because the server lacks idempotency or a floor.
  * conditional-lock     — a resource is driven to a terminal/locked state; a write
    that declares that state is rejected (the lock exists), but the same write with
    the lock-triggering field omitted is accepted and persists (the lock is decided
    from the request, not the stored state).

Each card carries the usual falsifiable fields plus a `compiled` plan for the
"stateful" reviewer in review.py, which drives the sequence refute-first and
confirms only on positive, reproduced evidence. All driving is intrusive and gated
behind --allow-intrusive + scope in the CLI/reviewer.
"""
import itertools
import re
from urllib.parse import urlparse

try:
    from appmodel import resource_of, _decode_jwt, templatize
except ImportError:  # pragma: no cover
    from engine.appmodel import resource_of, _decode_jwt, templatize

# Path/body tokens that mark a control which CHANGES authorization state.
_AUTHZ_MUTATION = re.compile(
    r"(transfer|revoke|grant|role|owner|member|share|permission|assign|"
    r"deactivate|reactivate|promote|demote|invite|remove)", re.I)
# Enum values that read as a terminal / locked lifecycle state. Intermediate states
# (submitted, pending, review…) are deliberately NOT here: a lock is the LAST state.
_TERMINAL_STATE = re.compile(r"^(approved|locked|final|finalized|published|closed|"
                             r"completed|settled|paid|archived)$", re.I)
# A field name that scopes to a tenant (same vocabulary as the app model).
_TENANT_KEY = re.compile(r"^(tenant|org|organization|organisation|workspace|company|team|group)_?id$", re.I)
_MUT_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_2XX = range(200, 300)


def _identity_index(identities):
    """name -> headers, and user_id(str) -> name, decoded from each JWT credential."""
    headers, uid_to_name, tenant_of = {}, {}, {}
    for i in identities or []:
        name = i.get("name")
        if name is None:
            continue
        headers[name] = i.get("headers", {})
        claims = _decode_jwt(i.get("headers") or {}) or {}
        data = claims.get("data") if isinstance(claims.get("data"), dict) else claims
        if isinstance(data, dict):
            uid = data.get("id")
            if uid is None:
                uid = data.get("sub") if data.get("sub") is not None else data.get("userId")
            if uid is not None:
                uid_to_name[str(uid)] = name
            for k, v in data.items():
                if _TENANT_KEY.match(k) and v not in (None, ""):
                    tenant_of[name] = str(v)
    return headers, uid_to_name, tenant_of


def _path(url):
    return urlparse(url or "").path


def _norm(s):
    return re.sub(r"s$", "", (s or "").strip().lower())


def _writes(captures):
    return [c for c in captures if (c.get("method") or "").upper() in _MUT_METHODS
            and (c.get("status") in _2XX if c.get("status") is not None else True)]


def _fk_governed(model, target_res, target_inst):
    """Instances linked to the control's target via a foreign-key reference, e.g.
    a document whose projectId == the transferred project -> it is governed by the
    project's ownership."""
    out = set()
    for e in (model.get("relations") or {}).get("references", []):
        if _norm(e.get("to_resource")) == _norm(target_res) and str(e.get("to_instance")) == str(target_inst):
            out.add(e.get("from"))        # "documents:1000"
    return out


def _tenant_governed(model, tenant_value):
    """Instances whose body carried a tenant field equal to the control's tenant."""
    out = set()
    for rname, r in (model.get("resources") or {}).items():
        for inst, ins in (r.get("instances") or {}).items():
            tv = (ins.get("tenant") or {}).get("value")
            if tv is not None and str(tv) == str(tenant_value):
                out.add(f"{rname}:{inst}")
    return out


def _tenant_in_path(path, known_tenants):
    for seg in path.split("/"):
        if seg in known_tenants:
            return seg
    return None


def _res_inst(spec):
    """'documents:1000' -> ('documents','1000')."""
    rname, _, inst = (spec or "").partition(":")
    return rname, inst


def _instance_url(url):
    """The GET URL of the instance a control acts on: the path truncated right after
    its last id segment. '/api/projects/100/transfer' -> '/api/projects/100'. None
    when the path carries no id segment (e.g. /api/orgs/A/members)."""
    pr = urlparse(url or "")
    segs = pr.path.split("/")
    last = None
    for i, s in enumerate(segs):
        if s and (s.isdigit() or re.match(r"^[0-9a-f-]{8,}$", s, re.I)):
            last = i
    if last is None:
        return None
    return f"{pr.scheme}://{pr.netloc}" + "/".join(segs[:last + 1])


def generate(model, captures, identities=None, scope_md=None):
    """Return multi-step hypothesis cards (highest-confidence first). `captures` is
    a list of observed write exchanges: {identity, method, url, req_body, status}."""
    identities = identities or model.get("_identities_meta") or []
    headers, uid_to_name, tenant_of = _identity_index(identities)
    captures = captures or []
    writes = _writes(captures)
    known_tenants = set(tenant_of.values())
    hid = itertools.count(1)

    self_url = _self_endpoint(model, uid_to_name)
    cards = []
    cards += _gen_residual(model, writes, headers, uid_to_name, tenant_of, known_tenants, scope_md, hid, self_url)
    cards += _gen_accumulation(model, writes, headers, scope_md, hid)
    cards += _gen_conditional_lock(model, captures, headers, scope_md, hid)
    for c in cards:
        c["id"] = f"M{c['id']}"
    return cards


def _self_endpoint(model, uid_to_name):
    """A URL that returns the CALLER's own record (id + role), e.g. /api/me — the
    place a role change becomes visible. Detected generically: a no-path-id endpoint
    whose body id equals the requesting identity's own id for >=2 identities."""
    try:
        from appmodel import _parse_json, _direct_scalars, _primary
    except ImportError:  # pragma: no cover
        from engine.appmodel import _parse_json, _direct_scalars, _primary
    hits = {}
    for o in model.get("observations", []):
        if o.get("status") not in _2XX:
            continue
        path = _path(o.get("url"))
        _r, inst = resource_of(path)
        if inst is not None:          # a self endpoint addresses no instance id
            continue
        data = _direct_scalars(_primary(_parse_json(o.get("resp_body")) or {}))
        name = o.get("identity")
        if name and str(data.get("id")) == {v: k for k, v in uid_to_name.items()}.get(name):
            hits.setdefault(path, set()).add(name)
    best = max((p for p in hits if len(hits[p]) >= 2), key=lambda p: len(hits[p]), default=None)
    if not best:
        return None
    origin = next((f"{urlparse(o['url']).scheme}://{urlparse(o['url']).netloc}"
                   for o in model.get("observations", []) if o.get("url")), "")
    return origin + best


# --------------------------------------------------------------------- residual-access
def _gen_residual(model, writes, headers, uid_to_name, tenant_of, known_tenants, scope_md, hid, self_url=None):
    cards = []
    controls = [c for c in writes
                if _AUTHZ_MUTATION.search(_path(c["url"]))
                or any(_AUTHZ_MUTATION.search(str(k)) for k in (c.get("req_body") or {}))]
    for ctrl in controls:
        cpath = _path(ctrl["url"])
        actor = ctrl.get("identity")
        body = ctrl.get("req_body") or {}
        # principals this control is ABOUT: the actor, plus any identity named by an id in the body.
        affected = {actor} if actor else set()
        for v in body.values():
            if str(v) in uid_to_name:
                affected.add(uid_to_name[str(v)])
        # what the control governs: FK children of its target instance, and/or a tenant it names.
        tgt_res, tgt_inst = resource_of(cpath)
        governed = set()
        if tgt_inst is not None:
            governed |= _fk_governed(model, tgt_res, tgt_inst)
        tval = _tenant_in_path(cpath, known_tenants) or next(
            (str(v) for v in body.values() if str(v) in known_tenants), None)
        if tval:
            governed |= _tenant_governed(model, tval)
        if not governed:
            continue
        # a capability = a captured write by one of the affected principals on a governed instance.
        for w in writes:
            if w is ctrl:
                continue
            p = w.get("identity")
            if p not in affected:
                continue
            wr_res, wr_inst = resource_of(_path(w["url"]))
            if f"{wr_res}:{wr_inst}" not in governed and f"{_norm(wr_res)}:{wr_inst}" not in {
                    f"{_norm(a)}:{b}" for a, b in map(_res_inst, governed)}:
                continue
            plan = {
                "scope_md": scope_md, "pattern": "residual-access",
                "identities": [{"name": n, "headers": h} for n, h in headers.items()],
                "principal": p, "actor": actor,
                "capability": {"method": w.get("method", "PUT"), "url": w["url"],
                               "body": w.get("req_body") or {}},
                "control": {"method": ctrl.get("method", "POST"), "url": ctrl["url"], "body": body},
                # authz facts to re-read for the principal: the control's TARGET
                # instance (where ownership moves), a self endpoint (where a role
                # change shows), and the governed resource itself. Deduplicated.
                "fact_sources": list(dict.fromkeys(
                    u for u in [_instance_url(ctrl["url"]), self_url, w["url"]] if u)),
                "governed": f"{wr_res}:{wr_inst}",
            }
            cards.append({
                "id": next(hid), "class": "residual-access",
                "title": f"{p} may keep '{w.get('method','PUT')} {_path(w['url'])}' after "
                         f"'{_path(cpath)}' changes authorization",
                "observations": [f"captured: {actor} {ctrl.get('method')} {cpath}",
                                 f"captured: {p} {w.get('method')} {_path(w['url'])} -> {w.get('status')}"],
                "features": [f"{w.get('method','PUT')} {templatize(_path(w['url']))[0]}"],
                "identities": sorted(affected), "resources": [f"{wr_res}:{wr_inst}"],
                "preconditions": [f"{p} can perform the write before the control"],
                "expected": f"after the control, {p} loses the right to {w.get('method')} {_path(w['url'])}",
                "suspect": f"{p} still performs it (residual permission not cleared by the control)",
                "discriminating_test": "write as principal (expect ok) → run control → confirm an authz "
                                       "fact about the principal changed → write again",
                "confirm_if": "the authorization fact changed yet the write still succeeds (2xx)",
                "invalidate_if": "the write is now denied, or no authz fact actually changed",
                "impact": "privilege/ownership not revoked: stale write access to another principal's data",
                "confidence": "medium",
                "compiled": {"bench": "stateful", "plan": plan},
                "executable": bool(headers),
                "note": "intrusive: drives writes; requires --allow-intrusive",
            })
    return cards


# ----------------------------------------------------------------------- accumulation
def _gen_accumulation(model, writes, headers, scope_md, hid):
    cards = []
    # numeric fields per resource, from the model's observed instances.
    numfields = {}
    for rname, r in (model.get("resources") or {}).items():
        for ins in (r.get("instances") or {}).values():
            for k, v in (ins.get("refs") or {}).items():
                pass
    # read numeric business fields straight from observations (direct scalars).
    try:
        from appmodel import _parse_json, _direct_scalars, _primary
    except ImportError:  # pragma: no cover
        from engine.appmodel import _parse_json, _direct_scalars, _primary
    for o in model.get("observations", []):
        body = _parse_json(o.get("resp_body"))
        if body is None:
            continue
        rname, inst = resource_of(_path(o.get("url")))
        if not rname:
            continue
        for k, v in _direct_scalars(_primary(body)).items():
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                continue
            if re.search(r"(id$|_id$|count|qty|quantity|index|page|size|limit|offset)", k, re.I):
                continue
            numfields.setdefault(rname, {}).setdefault(k, v)
    for w in writes:
        wpath = _path(w["url"])
        # a sub-action: .../<resource>/<id>/<verb> with no body-supplied amount.
        parts = [p for p in wpath.split("/") if p]
        if len(parts) < 2:
            continue
        verb = parts[-1]
        if verb.isdigit() or re.match(r"^[0-9a-f-]{8,}$", verb, re.I):
            continue    # ends in an id, not a verb -> not a sub-action
        parent_res, parent_inst = resource_of("/".join(parts[:-1]).join(("/", "")))
        fields = numfields.get(parent_res) or {}
        if parent_inst is None or not fields:
            continue
        field = sorted(fields)[0]
        parent_url = w["url"].rsplit("/", 1)[0]
        floor = _mined_floor(model, parent_res, field)
        plan = {
            "scope_md": scope_md, "pattern": "accumulation",
            "identities": [{"name": n, "headers": h} for n, h in headers.items()],
            "as": w.get("identity"),
            "action": {"method": w.get("method", "POST"), "url": w["url"], "body": w.get("req_body") or {}},
            "read": {"method": "GET", "url": parent_url},
            "field": field, "floor": floor, "repeats": 12,
        }
        cards.append({
            "id": next(hid), "class": "accumulation",
            "title": f"repeating '{_path(w['url'])}' may drive {parent_res}.{field} past its floor ({floor})",
            "observations": [f"captured: {w.get('identity')} {w.get('method')} {wpath} -> {w.get('status')}",
                             f"observed: {parent_res}.{field} domain >= {floor}"],
            "features": [f"{w.get('method','POST')} {templatize(wpath)[0]}"],
            "identities": [w.get("identity")], "resources": [f"{parent_res}:{parent_inst}"],
            "preconditions": ["a single call is legitimate (accepted)"],
            "expected": f"{field} never leaves its domain (>= {floor}) however often the action runs",
            "suspect": f"no idempotency / no floor: a sequence drives {field} below {floor}",
            "discriminating_test": f"read {field} → replay the action N times → re-read {field}",
            "confirm_if": f"{field} crosses the floor ({field} < {floor}) after the sequence",
            "invalidate_if": f"{field} is clamped at the floor, or the action is idempotent",
            "impact": "monetary/limit corruption via an unbounded repeated action",
            "confidence": "medium",
            "compiled": {"bench": "stateful", "plan": plan},
            "executable": bool(headers),
            "note": "intrusive: replays the action; requires --allow-intrusive",
        })
    return cards


def _mined_floor(model, resource, field):
    """A lower bound for `field` if the model's values are all >= 0, else 0 as the
    natural floor for a monetary/limit field."""
    try:
        from appmodel import _parse_json, _direct_scalars, _primary
    except ImportError:  # pragma: no cover
        from engine.appmodel import _parse_json, _direct_scalars, _primary
    vals = []
    for o in model.get("observations", []):
        body = _parse_json(o.get("resp_body"))
        if body is None:
            continue
        rname, _ = resource_of(_path(o.get("url")))
        if rname != resource:
            continue
        v = _direct_scalars(_primary(body)).get(field)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            vals.append(v)
    return 0 if (not vals or min(vals) >= 0) else min(vals)


# ------------------------------------------------------------------- conditional-lock
def _gen_conditional_lock(model, captures, headers, scope_md, hid):
    cards = []
    try:
        from appmodel import _parse_json, _direct_scalars, _primary
    except ImportError:  # pragma: no cover
        from engine.appmodel import _parse_json, _direct_scalars, _primary
    # group captured writes by target instance, in order.
    by_inst = {}
    for c in captures:
        if (c.get("method") or "").upper() not in _MUT_METHODS:
            continue
        rname, inst = resource_of(_path(c["url"]))
        if rname and inst:
            by_inst.setdefault((rname, inst), []).append(c)
    for (rname, inst), seq in by_inst.items():
        # find the enum/status field driven through a terminal value, and a separate
        # content write that does NOT carry that field.
        status_field = None
        for c in seq:
            for k, v in (c.get("req_body") or {}).items():
                if isinstance(v, str) and _TERMINAL_STATE.match(v):
                    status_field = k
        if not status_field:
            continue
        drive = [c for c in seq if status_field in (c.get("req_body") or {})]
        content_writes = [c for c in seq
                          if status_field not in (c.get("req_body") or {}) and (c.get("req_body") or {})]
        if not drive or not content_writes:
            continue
        url = drive[-1]["url"]
        actor = drive[-1].get("identity")
        hdr_name = actor
        content_field = next(iter(content_writes[-1]["req_body"]))
        terminal = next(v for c in drive for k, v in (c.get("req_body") or {}).items()
                        if k == status_field and isinstance(v, str) and _TERMINAL_STATE.match(v))
        plan = {
            "scope_md": scope_md, "pattern": "conditional-lock",
            "identities": [{"name": n, "headers": h} for n, h in headers.items()],
            "as": hdr_name, "url": url, "status_field": status_field, "terminal": terminal,
            "content_field": content_field,
            "drive": [{"method": c.get("method", "PUT"), "url": c["url"], "body": c.get("req_body")}
                      for c in drive],
        }
        cards.append({
            "id": next(hid), "class": "conditional-lock",
            "title": f"{rname}:{inst} '{status_field}={terminal}' lock may be bypassable by omitting the field",
            "observations": [f"captured: driven to {status_field}={terminal} on {_path(url)}",
                             f"captured: content write on '{content_field}'"],
            "features": [f"PUT {templatize(_path(url))[0]}"],
            "identities": [hdr_name], "resources": [f"{rname}:{inst}"],
            "preconditions": [f"the resource is in the terminal state {status_field}={terminal}"],
            "expected": f"a locked ({terminal}) resource rejects content edits",
            "suspect": f"the lock is decided from the request's {status_field}, so omitting it edits a locked resource",
            "discriminating_test": f"drive to {terminal} → edit with {status_field}={terminal} (expect reject) "
                                   f"→ edit {content_field} with {status_field} omitted",
            "confirm_if": "the field-declaring edit is rejected but the field-omitting edit is accepted and persists",
            "invalidate_if": "the omitting edit is also rejected, or no lock exists",
            "impact": "integrity: a finalized/approved record can still be modified",
            "confidence": "medium",
            "compiled": {"bench": "stateful", "plan": plan},
            "executable": bool(headers),
            "note": "intrusive: drives state and writes; requires --allow-intrusive",
        })
    return cards


if __name__ == "__main__":   # offline self-test, no network
    import json
    import base64

    def jwt(uid, org):
        p = base64.urlsafe_b64encode(json.dumps({"data": {"id": uid, "orgId": org}}).encode()).decode().rstrip("=")
        return "h." + p + ".s"

    ids = [{"name": "alice", "headers": {"Authorization": "Bearer " + jwt(1, "A")}},
           {"name": "bob", "headers": {"Authorization": "Bearer " + jwt(2, "A")}},
           {"name": "dave", "headers": {"Authorization": "Bearer " + jwt(4, "A")}}]
    model = {
        "observations": [
            {"identity": "alice", "method": "GET", "url": "http://x/api/documents/1000", "status": 200,
             "resp_body": '{"data":{"id":1000,"projectId":100,"ownerId":1,"status":"draft"}}'},
            {"identity": "alice", "method": "GET", "url": "http://x/api/invoices/2000", "status": 200,
             "resp_body": '{"data":{"id":2000,"orgId":"A","amount":100,"status":"open"}}'},
        ],
        "resources": {
            "documents": {"instances": {"1000": {"refs": {"projectId": "100"}, "owner": None}}},
            "invoices": {"instances": {"2000": {"tenant": {"field": "orgId", "value": "A"}, "owner": None}}},
        },
        "relations": {"references": [
            {"from": "documents:1000", "field": "projectId", "to_resource": "projects", "to_instance": "100"}]},
    }
    captures = [
        {"identity": "alice", "method": "PUT", "url": "http://x/api/documents/1000",
         "req_body": {"content": "v1"}, "status": 200},
        {"identity": "alice", "method": "POST", "url": "http://x/api/projects/100/transfer",
         "req_body": {"newOwnerId": 2}, "status": 200},
        {"identity": "dave", "method": "PUT", "url": "http://x/api/invoices/2000",
         "req_body": {"status": "void"}, "status": 200},
        {"identity": "dave", "method": "POST", "url": "http://x/api/orgs/A/members",
         "req_body": {"action": "revoke", "userId": 4}, "status": 200},
        {"identity": "alice", "method": "POST", "url": "http://x/api/invoices/2000/coupon",
         "req_body": {}, "status": 200},
        {"identity": "alice", "method": "PUT", "url": "http://x/api/documents/1000",
         "req_body": {"status": "review"}, "status": 200},
        {"identity": "alice", "method": "PUT", "url": "http://x/api/documents/1000",
         "req_body": {"status": "approved"}, "status": 200},
    ]
    cards = generate(model, captures, identities=ids, scope_md="s.md")
    classes = {c["class"] for c in cards}
    assert "residual-access" in classes, classes
    assert "accumulation" in classes, classes
    assert "conditional-lock" in classes, classes
    # residual covers BOTH the transfer (alice/doc) and the revoke (dave/invoice)
    res = [c for c in cards if c["class"] == "residual-access"]
    princ = {c["compiled"]["plan"]["principal"] for c in res}
    assert {"alice", "dave"} <= princ, princ
    acc = [c for c in cards if c["class"] == "accumulation"][0]
    assert acc["compiled"]["plan"]["field"] == "amount"
    lock = [c for c in cards if c["class"] == "conditional-lock"][0]
    assert lock["compiled"]["plan"]["terminal"].lower() == "approved"
    assert lock["compiled"]["plan"]["content_field"] == "content"
    print("stateful.py self-test: PASS —",
          {"cards": len(cards), "by_class": {k: sum(1 for c in cards if c["class"] == k) for k in classes}})
