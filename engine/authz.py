#!/usr/bin/env python3
"""authz.py — differential authorization testing + authorization graph (P2/P3).

Additive, deterministic, no network of its own: the HTTP `fetch` is injected, so
the detector is unit-testable with canned responses and the CLI supplies a real
scope-gated urllib fetch. No LLM calls — this is pure code.

Idea: replay the SAME request under several IDENTITIES (unauth, user A, user B,
admin…) and compare the captured facts. An access GRANTED to an identity that is
not expected to have it is an authorization anomaly:

  - missing-authentication : `unauth` is granted a resource authed users get.
  - horizontal-idor        : a peer identity gets the *exact* owner resource
                             (response body identical to the owner's).
  - broken-authorization   : an identity not on the allow-list is granted access
                             (vertical / BFLA / forced-browse), body not proven
                             identical to an owner.

The authorization graph is identities × resources with observed-access edges —
the "expected vs observed" surface the mission asks for.

This finds LOGIC/ACCESS-CONTROL flaws from behaviour, never from a known payload.
"""
import hashlib

# A 2xx that returns a real body = access was granted. 204/empty is not "data".
GRANTED_STATUS = frozenset({200, 201, 206})
# Methods that only read. Mutating methods are gated off by default (non-destructive).
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _fingerprint(body):
    """Stable fingerprint of a response body, whitespace-normalised so cosmetic
    differences don't hide an identical resource. Empty body -> ''. """
    if not body:
        return ""
    norm = " ".join(str(body).split())
    return hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest()


def _allowed_set(target):
    """Identities expected to be granted this target: explicit `allowed`, else the
    `owner` alone, else empty (nothing is expected to have access)."""
    if target.get("allowed") is not None:
        return set(target["allowed"])
    if target.get("owner"):
        return {target["owner"]}
    return set()


def probe_matrix(identities, targets, fetch, scope=None):
    """Replay every target under every identity. Pure except for the injected
    `fetch(method, url, headers) -> (status:int, headers:dict, body:str)`.

    identities: [{"name": str, "headers": {..}}]
    targets:    [{"url": str, "method"?: "GET", "owner"?: name, "allowed"?: [name]}]
    Returns a matrix: [{"target":..., "captures": {name: {status,len,fp,granted}}}].
    An out-of-scope target is recorded as skipped (never fetched)."""
    matrix = []
    for t in targets:
        url = t["url"]
        method = (t.get("method") or "GET").upper()
        row = {"target": t, "captures": {}}
        if scope is not None and not scope.in_scope_host(url):
            row["skipped"] = scope.reject_reason(url) or "out-of-scope"
            matrix.append(row)
            continue
        for idy in identities:
            status, _headers, body = fetch(method, url, idy.get("headers") or {})
            body = body or ""
            row["captures"][idy["name"]] = {
                "status": status,
                "len": len(body),
                "fp": _fingerprint(body),
                "granted": status in GRANTED_STATUS and bool(body.strip()),
            }
        matrix.append(row)
    return matrix


def analyze(matrix):
    """Deterministic anomaly detection over a probe matrix. No network.
    Returns a list of anomaly dicts, most-severe-looking first (stable order)."""
    anomalies = []
    for row in matrix:
        if row.get("skipped"):
            continue
        t = row["target"]
        caps = row.get("captures", {})
        allowed = _allowed_set(t)
        owner = t.get("owner")
        owner_cap = caps.get(owner) if owner else None
        owner_fp = owner_cap["fp"] if owner_cap else None
        owner_granted = bool(owner_cap and owner_cap["granted"])
        for name, c in caps.items():
            if not c["granted"] or name in allowed:
                continue
            same = bool(owner_fp) and c["fp"] == owner_fp
            if name == "unauth":
                atype, severity = "missing-authentication", "high"
            elif same and owner_granted:
                atype, severity = "horizontal-idor", "high"
            else:
                atype, severity = "broken-authorization", "medium"
            evidence = "%s -> %s (%dB)" % (name, c["status"], c["len"])
            if same:
                evidence += ", body identical to owner %r" % owner
            anomalies.append({
                "type": atype,
                "severity": severity,
                "identity": name,
                "target": t["url"],
                "method": (t.get("method") or "GET").upper(),
                "status": c["status"],
                "same_as_owner": same,
                "owner": owner,
                "allowed": sorted(allowed),
                "evidence": evidence,
            })
    _SEV = {"high": 0, "medium": 1, "low": 2}
    anomalies.sort(key=lambda a: (_SEV.get(a["severity"], 9), a["target"], a["identity"]))
    return anomalies


def build_graph(matrix):
    """Authorization graph: identities + resources as nodes, observed access as
    edges. This is the expected-vs-observed surface (expected = target allow-list)."""
    identities, resources, edges = [], [], []
    for row in matrix:
        if row.get("skipped"):
            continue
        res = row["target"]["url"]
        if res not in resources:
            resources.append(res)
        allowed = _allowed_set(row["target"])
        for name, c in row.get("captures", {}).items():
            if name not in identities:
                identities.append(name)
            edges.append({
                "identity": name,
                "resource": res,
                "status": c["status"],
                "granted": c["granted"],
                "expected": name in allowed,
                "anomalous": c["granted"] and name not in allowed,
            })
    return {"identities": identities, "resources": resources, "edges": edges}


def report(matrix):
    """Bundle the graph + anomalies + a compact matrix for a deterministic run."""
    anomalies = analyze(matrix)
    return {
        "graph": build_graph(matrix),
        "anomalies": anomalies,
        "summary": {
            "targets": sum(1 for r in matrix if not r.get("skipped")),
            "skipped": sum(1 for r in matrix if r.get("skipped")),
            "anomalies": len(anomalies),
            "by_type": {ty: sum(1 for a in anomalies if a["type"] == ty)
                        for ty in sorted({a["type"] for a in anomalies})},
        },
    }


if __name__ == "__main__":  # offline self-test, no network
    ids = [{"name": "unauth", "headers": {}},
           {"name": "userA", "headers": {"Authorization": "A"}},
           {"name": "userB", "headers": {"Authorization": "B"}}]
    # userA owns basket 1; userB must NOT read it, unauth must NOT read it.
    OWNER_BODY = '{"basket":1,"items":["secret"]}'

    def fake_fetch(method, url, headers):
        auth = headers.get("Authorization")
        if url.endswith("/basket/1"):
            if auth in ("A", "B"):          # BUG: any token reads basket 1 (IDOR)
                return 200, {}, OWNER_BODY
            return 401, {}, "Unauthorized"
        if url.endswith("/admin"):
            return (200, {}, "ADMIN") if auth == "A" else (403, {}, "Forbidden")
        return 404, {}, ""

    targets = [
        {"url": "http://x/basket/1", "owner": "userA", "allowed": ["userA"]},
        {"url": "http://x/admin", "allowed": ["admin"]},
    ]
    rep = report(probe_matrix(ids, targets, fake_fetch))
    types = {a["type"] for a in rep["anomalies"]}
    assert "horizontal-idor" in types, rep["anomalies"]
    assert any(a["identity"] == "userB" and a["same_as_owner"] for a in rep["anomalies"])
    assert "broken-authorization" in types  # userA reaches /admin, not on allow-list
    print("authz.py self-test: PASS —", rep["summary"])
