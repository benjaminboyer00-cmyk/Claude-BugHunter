#!/usr/bin/env python3
"""appmodel.py — progressive, evidence-based model of a target application (L1).

Additive, deterministic, no LLM. Builds a representation of an application from
what was ACTUALLY observed (recon endpoints, HTTP captures, JSON responses,
supplied credentials), so the later layers (hypothesis engine, adversarial
reviewer) can reason about relations instead of a human hand-writing every plan.

Design rules demanded by the doctrine, enforced throughout:

  * Three confidence tiers on every element, never mixed:
      - "observed"   : a fact (we saw it in a response / in a supplied token).
      - "inferred"   : derived by a named rule from observations.
      - "hypothesis" : an unconfirmed guess to be tested later.
    A supposed relation is NEVER presented as established.
  * Provenance is kept for every element: the observation indices (and the rule)
    that produced it, so the model can explain WHY a relation exists.
  * Evolutive: observations are append-only ground truth; every derived structure
    is RECOMPUTED from the full observation set on each merge. A new observation
    enriches the model and never overwrites earlier information.

Reuses: correlate.harvest_ids (id extraction), scope (gating, in the CLI),
the authz-style 3-arg fetch (in the CLI). Pure except `observe()`'s injected fetch.
"""
import base64
import json
import re
from urllib.parse import urlparse

try:
    from correlate import harvest_ids
except ImportError:  # pragma: no cover
    from engine.correlate import harvest_ids

OBSERVED, INFERRED, HYPOTHESIS = "observed", "inferred", "hypothesis"

_NUM = re.compile(r"^\d+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
# A field whose value identifies the owning principal of a resource.
_OWNER_KEY = re.compile(r"^(user|owner|account|customer|author|creator)_?id$", re.I)
# A field that scopes a resource to a tenant / org / workspace.
_TENANT_KEY = re.compile(r"^(tenant|org|organization|organisation|workspace|company|team|group)_?id$", re.I)
# A field that references another resource (foreign key), e.g. BasketId, ProductId.
_REF_KEY = re.compile(r"^(?!id$)([A-Za-z]+)_?id$", re.I)
# A field whose value is sensitive if exposed.
_SENSITIVE_KEY = re.compile(
    r"(token|password|passwd|secret|api[_-]?key|private[_-]?key|session|"
    r"email|ssn|credit|card|cvv|iban|otp|mfa)", re.I)


def _is_id_segment(seg):
    return bool(_NUM.match(seg) or _UUID.match(seg))


def templatize(path):
    """('/api/BasketItems/{id}', ['10']) — path with id segments parameterized."""
    out, ids = [], []
    for seg in path.split("/"):
        if seg and _is_id_segment(seg):
            out.append("{id}")
            ids.append(seg)
        else:
            out.append(seg)
    return "/".join(out), ids


def resource_of(path):
    """(resource_name, instance_id|None) from a URL path.
    /api/BasketItems/10 -> ('BasketItems','10'); /api/Products -> ('Products',None)."""
    parts = [p for p in path.split("/") if p]
    res, inst = None, None
    for i, p in enumerate(parts):
        if _is_id_segment(p):
            inst = p
            res = parts[i - 1] if i > 0 else res
    if res is None:
        non_id = [p for p in parts if not _is_id_segment(p)]
        res = non_id[-1] if non_id else None
    return res, inst


def _parse_json(text):
    if isinstance(text, (dict, list)):
        return text
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _walk_kv(obj):
    """Yield (key, scalar_value) for every scalar leaf under a key in a JSON tree."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from _walk_kv(v)
            else:
                yield k, v
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_kv(v)


def _primary(body):
    """The object that represents the resource instance itself: unwrap a single
    {'data':{...}} / {'user':{...}} / {'result':{...}} envelope, else the body."""
    if isinstance(body, dict):
        for wrap in ("data", "user", "result"):
            inner = body.get(wrap)
            if isinstance(inner, dict):
                return inner
    return body if isinstance(body, dict) else {}


def _direct_scalars(obj):
    """Only the instance's OWN scalar fields (no nested sub-resources), so a
    repeated key inside a nested array cannot masquerade as a field change."""
    return {k: v for k, v in obj.items() if not isinstance(v, (dict, list))}


def _decode_jwt(headers):
    """Observed fact from a supplied credential: the JWT payload claims, if the
    Authorization header carries a Bearer JWT. No network, best-effort."""
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = str(v)
    m = re.match(r"\s*Bearer\s+([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)", auth)
    if not m:
        return None
    try:
        payload = m.group(1).split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, TypeError):
        return None


def empty_model():
    return {
        "observations": [],
        "endpoints": {},
        "resources": {},
        "identities": {},
        "sensitive_fields": {},
        "trust_boundaries": [],
        "relations": {"produces": [], "references": [], "lifecycle": []},
        "state_transitions": [],
        "unexplored": [],
    }


def build_model(observations, identities=None):
    """Build a fresh model from scratch. Equivalent to merge into an empty model."""
    return merge(empty_model(), observations, identities)


def merge(model, observations, identities=None):
    """Append observations (append-only) and RECOMPUTE every derived structure
    from the full set. Evolutive and non-destructive. `identities` is the list of
    {name, headers} used, so credentials (JWTs) become observed identity facts."""
    model = model or empty_model()
    model["observations"].extend(observations or [])
    model["_identities_meta"] = identities or model.get("_identities_meta") or []
    _recompute(model)
    return model


def _prov(idx, extra=""):
    return f"obs#{idx}" + (f": {extra}" if extra else "")


def _recompute(model):
    obs = model["observations"]
    endpoints, resources, sensitive = {}, {}, {}
    produced_by, consumed_by = {}, {}   # id value -> set of endpoint keys

    for i, o in enumerate(obs):
        url = o.get("url") or ""
        method = (o.get("method") or "GET").upper()
        path = urlparse(url).path or url
        tmpl, path_ids = templatize(path)
        key = f"{method} {tmpl}"
        ep = endpoints.setdefault(key, {
            "method": method, "template": tmpl, "resource": resource_of(path)[0],
            "identities": {}, "sources": set(), "confidence": OBSERVED, "provenance": []})
        idy = o.get("identity")
        if o.get("status") is not None:
            ep["identities"][str(idy)] = o.get("status")
        ep["sources"].add(o.get("source") or "capture")
        ep["provenance"].append(_prov(i, f"{idy} {method} {path} -> {o.get('status')}"))

        res_name, inst = resource_of(path)
        body = _parse_json(o.get("resp_body"))

        # ids this endpoint CONSUMES (in its own path) and PRODUCES (in its body).
        # Keep the consumer resource and the producing key: a bare integer id that
        # merely matches by value is a coincidence, not a real data flow.
        for v in path_ids:
            consumed_by.setdefault(v, []).append((key, res_name))
        if body is not None:
            for it in harvest_ids(json.dumps(body)):
                produced_by.setdefault(it["value"], []).append((key, it["key"]))

        if res_name:
            r = resources.setdefault(res_name, {
                "instances": {}, "methods": set(), "owner_field": None,
                "ref_fields": set(), "confidence": OBSERVED, "provenance": []})
            r["methods"].add(method)
            r["provenance"].append(_prov(i, f"{method} {path}"))
            if inst is not None and o.get("status") not in (None, 404):
                ins = r["instances"].setdefault(inst, {
                    "seen_by": {}, "owner": None, "refs": {}, "provenance": []})
                if idy is not None and o.get("status") is not None:
                    ins["seen_by"][str(idy)] = o.get("status")
                ins["provenance"].append(_prov(i))
                # owner / tenant / reference fields from THIS instance's OWN fields
                if body is not None:
                    for k, val in _direct_scalars(_primary(body)).items():
                        if _OWNER_KEY.match(k) and val not in (None, ""):
                            ins["owner"] = {"field": k, "value": str(val),
                                            "confidence": OBSERVED, "provenance": [_prov(i)]}
                            r["owner_field"] = k
                        elif _TENANT_KEY.match(k) and val not in (None, ""):
                            ins["owner"] = ins["owner"] or {}
                            ins.setdefault("tenant", {"field": k, "value": str(val),
                                                      "confidence": OBSERVED, "provenance": [_prov(i)]})
                        elif _REF_KEY.match(k) and isinstance(val, (int, str)) and str(val).isdigit():
                            ins["refs"][k] = str(val)
                            r["ref_fields"].add(k)

        # sensitive fields anywhere in the body (observed)
        if body is not None:
            for k, val in _walk_kv(body):
                if _SENSITIVE_KEY.search(k) and val not in (None, "", []):
                    sensitive.setdefault(k, {"confidence": OBSERVED, "provenance": []})
                    if _prov(i) not in sensitive[k]["provenance"]:
                        sensitive[k]["provenance"].append(_prov(i))

    identities = _recompute_identities(model, resources)
    produces = _recompute_produces(produced_by, consumed_by)
    references = _recompute_references(resources)
    lifecycle = _recompute_lifecycle(resources)
    _resolve_ownership(resources, identities)
    transitions = _recompute_transitions(obs)
    boundaries = _recompute_boundaries(resources)
    unexplored = _recompute_unexplored(endpoints, resources, model.get("_identities_meta") or [])

    # freeze sets to sorted lists for JSON
    for ep in endpoints.values():
        ep["sources"] = sorted(ep["sources"])
    for r in resources.values():
        r["methods"] = sorted(r["methods"])
        r["ref_fields"] = sorted(r["ref_fields"])

    model["endpoints"] = endpoints
    model["resources"] = resources
    model["identities"] = identities
    model["sensitive_fields"] = sensitive
    model["relations"] = {"produces": produces, "references": references, "lifecycle": lifecycle}
    model["state_transitions"] = transitions
    model["trust_boundaries"] = boundaries
    model["unexplored"] = unexplored


def _recompute_identities(model, resources):
    """Observed identity facts: decode each supplied credential's JWT. Fallback:
    a response body carrying an email + id while authenticated."""
    out = {}
    for meta in model.get("_identities_meta") or []:
        name = meta.get("name")
        if name is None:
            continue
        claims = _decode_jwt(meta.get("headers") or {})
        if claims:
            data = claims.get("data") if isinstance(claims.get("data"), dict) else claims
            uid = data.get("id") or claims.get("id") or claims.get("sub")
            out[name] = {
                "user_id": str(uid) if uid is not None else None,
                "email": data.get("email"),
                "role": data.get("role") or claims.get("role"),
                "confidence": OBSERVED,
                "provenance": [f"JWT payload of identity '{name}'"],
            }
    return out


def _resolve_ownership(resources, identities):
    """INFERRED: tie a resource instance to an identity when its owner field value
    equals that identity's user_id. Records the rule and both provenances."""
    uid_to_name = {v["user_id"]: n for n, v in identities.items() if v.get("user_id")}
    for r in resources.values():
        for ins in r["instances"].values():
            owner = ins.get("owner")
            if owner and owner.get("value") in uid_to_name:
                owner["identity"] = uid_to_name[owner["value"]]
                owner["confidence"] = INFERRED
                owner["rule"] = "owner-field-matches-identity-jwt"


def _res_norm(s):
    return re.sub(r"s$", "", (s or "").strip().lower())


def _recompute_produces(produced_by, consumed_by):
    """Producer->consumer edges: an id emitted by endpoint A then used in endpoint
    B's path. Confidence is HONEST about value collisions:
      - UUID value, or producing key names the consumer resource (BasketId->basket)
        => INFERRED (a real data flow).
      - a bare integer 'id' that only matches by value => HYPOTHESIS (coincidence
        until a test proves the flow). Never asserted as a fact."""
    edges = {}
    for value, producers in produced_by.items():
        consumers = consumed_by.get(value)
        if not consumers:
            continue
        is_uuid = bool(_UUID.match(value))
        for pe, pkey in producers:
            for ce, cres in consumers:
                if pe == ce:
                    continue
                fk = re.sub(r"_?id$", "", pkey or "", flags=re.I)
                strong = is_uuid or (fk and _res_norm(fk) == _res_norm(cres))
                conf = INFERRED if strong else HYPOTHESIS
                rule = ("uuid-flow" if is_uuid else
                        "named-fk-matches-consumer" if strong else
                        "id-value-coincidence-UNVERIFIED")
                k = (pe, ce)
                prev = edges.get(k)
                if prev is None or (conf == INFERRED and prev["confidence"] == HYPOTHESIS):
                    edges[k] = {"from": pe, "to": ce, "via_id": value, "via_key": pkey,
                                "confidence": conf, "rule": rule,
                                "provenance": [f"id {value} (key {pkey}) produced by [{pe}], "
                                               f"consumed by [{ce}]"]}
    return list(edges.values())


def _recompute_references(resources):
    """INFERRED foreign-key edges: a resource instance whose body carries e.g.
    BasketId=6 references the 'Basket' resource instance 6 (indirect ownership)."""
    edges = []
    for rname, r in resources.items():
        for inst, ins in r["instances"].items():
            for field, val in (ins.get("refs") or {}).items():
                target = re.sub(r"_?id$", "", field, flags=re.I)
                edges.append({"from": f"{rname}:{inst}", "field": field,
                              "to_resource": target, "to_instance": val,
                              "confidence": INFERRED, "rule": "foreign-key-field",
                              "provenance": ins.get("provenance", [])[:1]})
    return edges


def _recompute_lifecycle(resources):
    """INFERRED lifecycle ops from HTTP method semantics, per resource."""
    op = {"GET": "read", "POST": "create", "PUT": "modify",
          "PATCH": "modify", "DELETE": "delete"}
    out = []
    for rname, r in resources.items():
        ops = sorted({op[m] for m in r["methods"] if m in op})
        if ops:
            out.append({"resource": rname, "ops": ops,
                        "confidence": INFERRED, "rule": "http-method-semantics"})
    return out


def _recompute_transitions(obs):
    """OBSERVED state transitions: the same resource instance showing a scalar
    field change value across two observations."""
    history = {}   # (resource,instance,field) -> [(idx,value)]
    for i, o in enumerate(obs):
        path = urlparse(o.get("url") or "").path
        rname, inst = resource_of(path)
        body = _parse_json(o.get("resp_body"))
        if not (rname and inst and body is not None):
            continue
        for k, v in _direct_scalars(_primary(body)).items():
            if isinstance(v, (str, int, float, bool)):
                history.setdefault((rname, inst, k), []).append((i, v))
    out = []
    for (rname, inst, field), seq in history.items():
        for (ia, va), (ib, vb) in zip(seq, seq[1:]):
            if va != vb:
                out.append({"resource": rname, "instance": inst, "field": field,
                            "from": va, "to": vb, "confidence": OBSERVED,
                            "provenance": [_prov(ia), _prov(ib)]})
    return out


def _recompute_boundaries(resources):
    """HYPOTHESIS trust boundaries worth testing — never asserted as real."""
    out = []
    for rname, r in resources.items():
        if r.get("owner_field"):
            out.append({"type": "per-owner-isolation", "resource": rname,
                        "field": r["owner_field"], "confidence": HYPOTHESIS,
                        "rule": "resource-has-owner-field",
                        "statement": f"instances of '{rname}' should be accessible only to their owner "
                                     f"(via {r['owner_field']})"})
        for ins in r["instances"].values():
            if ins.get("tenant"):
                out.append({"type": "tenant-isolation", "resource": rname,
                            "field": ins["tenant"]["field"], "confidence": HYPOTHESIS,
                            "rule": "resource-has-tenant-field",
                            "statement": f"'{rname}' should be isolated per {ins['tenant']['field']}"})
                break
    return out


def _recompute_unexplored(endpoints, resources, identities_meta):
    """What the model still cannot explain — the queue for the hypothesis engine."""
    todo = []
    known = {m.get("name") for m in identities_meta if m.get("name")}
    for key, ep in endpoints.items():
        seen_ids = {k for k in ep["identities"] if k != "None"}
        if ep["sources"] == ["recon"] or not seen_ids:
            todo.append({"what": "endpoint-never-probed-authenticated", "endpoint": key,
                         "why": "discovered but not exercised by any identity"})
        elif known and not known.issubset(seen_ids):
            todo.append({"what": "endpoint-not-differential", "endpoint": key,
                         "why": f"probed as {sorted(seen_ids)} but not all of {sorted(known)}"})
    for rname, r in resources.items():
        missing = {"create", "modify", "delete"} - set(
            o for lc in [r["methods"]] for o in [])
        unseen = {"POST", "PUT", "PATCH", "DELETE"} - set(r["methods"])
        if unseen:
            todo.append({"what": "resource-methods-unseen", "resource": rname,
                         "why": f"never observed: {sorted(unseen)}"})
        for inst, ins in r["instances"].items():
            if ins.get("owner") is None and ins.get("tenant") is None:
                todo.append({"what": "resource-instance-owner-unknown",
                             "resource": f"{rname}:{inst}",
                             "why": "no owner/tenant field detected in its body"})
    return todo


def observe(identities, seeds, fetch, scope=None, include_unauth=True):
    """Read-only GET each seed as each identity (+ optional unauth baseline).
    `fetch(method, url, headers) -> (status, headers, body)`. Scope-gated.
    Returns a list of observation dicts (facts)."""
    pool = list(identities)
    if include_unauth and not any((i.get("name") == "unauth") for i in pool):
        pool = pool + [{"name": "unauth", "headers": {}}]
    out = []
    for idy in pool:
        for url in seeds:
            if scope is not None and not scope.in_scope_host(url):
                out.append({"identity": idy.get("name"), "method": "GET", "url": url,
                            "status": None, "resp_body": None, "source": "skipped-oos"})
                continue
            status, _h, body = fetch("GET", url, idy.get("headers", {}))
            out.append({"identity": idy.get("name"), "method": "GET", "url": url,
                        "status": status, "resp_body": body, "source": "probe"})
    return out


def recon_observations(urls, method="GET"):
    """Turn recon-discovered URLs into existence-only observations (no identity)."""
    return [{"identity": None, "method": method, "url": u, "status": None,
             "resp_body": None, "source": "recon"} for u in urls]


if __name__ == "__main__":  # offline self-test, no network
    # Two identities (JWT-bearing), basket produces a BasketItem id consumed by /api/BasketItems/{id}.
    def _jwt(uid, email):
        import base64 as b64
        p = b64.urlsafe_b64encode(json.dumps({"data": {"id": uid, "email": email}}).encode()).decode().rstrip("=")
        return f"h.{p}.s"

    idents = [{"name": "userA", "headers": {"Authorization": "Bearer " + _jwt(26, "a@lab")}},
              {"name": "userB", "headers": {"Authorization": "Bearer " + _jwt(27, "b@lab")}}]
    obs = [
        {"identity": "userA", "method": "GET", "url": "http://x/rest/basket/6",
         "status": 200, "resp_body": '{"data":{"id":6,"UserId":26,"Products":[{"id":2,"BasketItem":{"id":10}}]}}',
         "source": "probe"},
        {"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10",
         "status": 200, "resp_body": '{"data":{"id":10,"BasketId":6,"ProductId":2,"quantity":1}}', "source": "probe"},
        {"identity": "userA", "method": "GET", "url": "http://x/api/BasketItems/10",
         "status": 200, "resp_body": '{"data":{"id":10,"BasketId":6,"ProductId":2,"quantity":-100}}', "source": "probe"},
        {"identity": "userA", "method": "GET", "url": "http://x/api/Users/26",
         "status": 200, "resp_body": '{"data":{"id":26,"email":"a@lab","token":"xyz"}}', "source": "probe"},
    ]
    m = build_model(obs, identities=idents)
    assert m["identities"]["userA"]["user_id"] == "26", m["identities"]
    basket = m["resources"]["basket"]["instances"]["6"]
    assert basket["owner"]["identity"] == "userA", basket["owner"]
    assert any(e["rule"] == "foreign-key-field" and e["to_resource"].lower() == "basket"
               for e in m["relations"]["references"]), m["relations"]["references"]
    assert any(t["field"] == "quantity" and t["to"] == -100 for t in m["state_transitions"]), m["state_transitions"]
    assert "email" in m["sensitive_fields"] and "token" in m["sensitive_fields"]
    assert any(b["type"] == "per-owner-isolation" for b in m["trust_boundaries"])
    # merge is evolutive: adding an observation does not drop earlier facts
    n = merge(m, [{"identity": "userB", "method": "GET", "url": "http://x/api/BasketItems/10",
                   "status": 200, "resp_body": '{"data":{"id":10,"BasketId":6}}', "source": "probe"}], idents)
    assert "userB" in n["resources"]["BasketItems"]["instances"]["10"]["seen_by"]
    assert n["identities"]["userA"]["user_id"] == "26"  # earlier fact preserved
    print("appmodel.py self-test: PASS —",
          {"resources": list(n["resources"]), "identities": list(n["identities"]),
           "produces": len(n["relations"]["produces"]), "transitions": len(n["state_transitions"]),
           "boundaries": len(n["trust_boundaries"]), "unexplored": len(n["unexplored"])})
