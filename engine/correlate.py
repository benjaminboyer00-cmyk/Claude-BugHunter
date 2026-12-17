#!/usr/bin/env python3
"""correlate.py — cross-endpoint correlation (P4).

Additive, deterministic, injectable-fetch, no LLM. Reuses the P3/P2 substrate
(engine/authz.py) instead of re-implementing differential probing.

Idea: a flaw invisible when one endpoint is tested alone becomes visible when you
CHAIN endpoints. A *producer* endpoint leaks identifiers (ids in a listing, a
foreign userId in a response); a *sink* endpoint consumes an id in its path/query
(`/resource/{id}`). Harvest the ids a producer exposes, substitute them into the
sink, and run the authz differential: access the sink grants to an identity that
should not own that id is a cross-endpoint IDOR/BOLA — one you could not find by
fuzzing the sink in isolation (you would not know a valid foreign id).

    producer responses --harvest--> ids --expand--> sink targets --authz--> anomalies
"""
import json as _json
import re

try:  # reuse the differential/authz engine — do not duplicate it
    from authz import probe_matrix, analyze, build_graph
except ImportError:  # pragma: no cover
    from engine.authz import probe_matrix, analyze, build_graph

# Keys whose value is an identifier worth chaining into a sink.
_ID_KEY = re.compile(r"(^id$|id$|_id$|uuid$|guid$|ref$|token$)", re.I)
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)


def harvest_ids(body_text, max_ids=200):
    """Deterministically pull id-like values from a response body.
    JSON: any key whose name matches id-naming (id, *Id, *_id, uuid, …). Non-JSON:
    fall back to UUIDs found in the text. Returns a de-duplicated [{value, key}]."""
    out, seen = [], set()

    def add(value, key):
        v = str(value)
        if v and v not in seen and len(out) < max_ids:
            seen.add(v)
            out.append({"value": v, "key": key})

    try:
        data = _json.loads(body_text)
    except (ValueError, TypeError):
        for m in _UUID.findall(body_text or ""):
            add(m, "uuid")
        return out

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, (str, int)) and _ID_KEY.search(k):
                    add(v, k)
                else:
                    walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    walk(data)
    return out


def expand_targets(sink_template, id_items, owner=None, allowed=None, method="GET"):
    """One authz target per harvested id, substituting {id} into the sink URL.
    `owner`/`allowed` describe who SHOULD be able to reach the sink for these ids."""
    allow = allowed if allowed is not None else ([owner] if owner else [])
    targets = []
    for it in id_items:
        targets.append({
            "url": sink_template.replace("{id}", str(it["value"])),
            "method": method,
            "owner": owner,
            "allowed": list(allow),
            "source_key": it["key"],
        })
    return targets


def correlate(source_bodies, sink_template, identities, fetch,
              scope=None, owner=None, allowed=None, method="GET"):
    """Harvest ids from already-captured producer response bodies, expand into sink
    targets, and run the authz differential over them. Pure except for `fetch`.

    source_bodies: [str] (producer responses). Returns a report dict with the
    harvested ids, the authz graph, and cross-endpoint anomalies (tagged)."""
    ids, seen = [], set()
    for body in source_bodies:
        for it in harvest_ids(body):
            if it["value"] not in seen:
                seen.add(it["value"])
                ids.append(it)
    targets = expand_targets(sink_template, ids, owner=owner, allowed=allowed, method=method)
    matrix = probe_matrix(identities, targets, fetch, scope=scope)
    anomalies = analyze(matrix)
    for a in anomalies:
        a["type"] = "cross-endpoint/" + a["type"]
        a["chained_from"] = "harvested id -> " + sink_template
    return {
        "harvested": ids,
        "sink": sink_template,
        "targets": [t["url"] for t in targets],
        "graph": build_graph(matrix),
        "anomalies": anomalies,
        "summary": {
            "harvested_ids": len(ids),
            "sink_targets": len(targets),
            "anomalies": len(anomalies),
            "by_type": {t: sum(1 for a in anomalies if a["type"] == t)
                        for t in sorted({a["type"] for a in anomalies})},
        },
    }


if __name__ == "__main__":  # offline self-test, no network
    # producer leaks two basket-item ids; sink /api/BasketItems/{id} is IDOR.
    producer = '{"data":[{"id":10,"BasketId":6},{"id":11,"BasketId":7}]}'
    ids = harvest_ids(producer)
    assert {i["value"] for i in ids} >= {"10", "11", "6", "7"}, ids

    OWNER_ITEM = '{"data":{"id":10,"BasketId":6,"owner":"A"}}'

    def fetch(method, url, headers):
        # any authenticated identity can read any BasketItems/{id} (IDOR)
        if "/BasketItems/10" in url:
            return (200, {}, OWNER_ITEM) if headers.get("Authorization") else (401, {}, "no")
        return 404, {}, ""

    identities = [{"name": "unauth", "headers": {}},
                  {"name": "userA", "headers": {"Authorization": "A"}},
                  {"name": "userB", "headers": {"Authorization": "B"}}]
    rep = correlate([producer], "http://x/api/BasketItems/{id}", identities, fetch,
                    owner="userA", allowed=["userA"])
    types = {a["type"] for a in rep["anomalies"]}
    assert any(t.startswith("cross-endpoint/") for t in types), rep["anomalies"]
    assert any(a["identity"] == "userB" for a in rep["anomalies"])
    print("correlate.py self-test: PASS —", rep["summary"])
