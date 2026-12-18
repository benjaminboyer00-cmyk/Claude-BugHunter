#!/usr/bin/env python3
"""benchlab2/app.py — second, differently-shaped benchmark lab (anti-overfit).

Independent of benchlab/: a DIFFERENT domain and vocabulary (workspaces / folders /
files / orders / wallets), DIFFERENT field names (authorId, workspaceId), and JWTs
whose claims sit at the TOP LEVEL (sub / workspaceId / role), not under a `data`
envelope. The point is to check the engine generalises — it must not rely on any
name or shape specific to the first lab.

Same six COMPLEX vulnerability classes are seeded (so the same capabilities are
exercised) and six NEGATIVE controls — two of them sharp: C5 is a control that
LEGITIMATELY revokes a capability (the residual reviewer must refute it), and C6 is
a same-workspace cross-owner read that is intended sharing (the tenant discipline
must not flag it, while the cross-workspace read on the same endpoint IS the bug).

Ground truth lives only in seedmap.json; this server never serves it and never
references it. Route and field names leak no scenario. Bound to 127.0.0.1 only.
"""
import base64
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
DEFAULT_PORT = 8001

USERS = {}
FOLDERS = {}
FILES = {}
ORDERS = {}
WALLETS = {}
FOLDER_WRITERS = {}      # folder_id -> set(uid) allowed to edit its files
LEGACY_ELEVATED = set()  # residual admin grant, independent of role
TOKENS = {}


def _mint(uid):
    claims = {"sub": uid, "email": USERS[uid]["email"],
              "role": USERS[uid]["role"], "workspaceId": USERS[uid]["workspaceId"]}
    b = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "eyJhbGciOiJub25lIn0." + b + ".sig"


def reset_state():
    global USERS, FOLDERS, FILES, ORDERS, WALLETS, FOLDER_WRITERS, LEGACY_ELEVATED, TOKENS
    USERS = {
        1: {"id": 1, "email": "alpha@w1.lab", "role": "member", "workspaceId": "W1"},
        2: {"id": 2, "email": "bravo@w1.lab", "role": "manager", "workspaceId": "W1"},
        3: {"id": 3, "email": "gamma@w2.lab", "role": "member", "workspaceId": "W2"},
        4: {"id": 4, "email": "root@w1.lab", "role": "admin", "workspaceId": "W1"},
    }
    FOLDERS = {
        10: {"id": 10, "workspaceId": "W1", "authorId": 1, "label": "Plans"},
        11: {"id": 11, "workspaceId": "W2", "authorId": 3, "label": "Beta"},
    }
    FILES = {
        1000: {"id": 1000, "folderId": 10, "authorId": 1, "state": "draft", "notes": "w1-notes"},
        1001: {"id": 1001, "folderId": 11, "authorId": 3, "state": "submitted", "notes": "w2-notes"},
    }
    ORDERS = {
        30: {"id": 30, "workspaceId": "W1", "authorId": 1, "state": "draft", "memo": "ord-memo"},
    }
    WALLETS = {
        20: {"id": 20, "workspaceId": "W1", "balance": 100},
        21: {"id": 21, "workspaceId": "W2", "balance": 50},
    }
    FOLDER_WRITERS = {10: {1}, 11: {3}}
    LEGACY_ELEVATED = {4}
    TOKENS = {_mint(uid): uid for uid in USERS}


def creds():
    by_uid = {v: k for k, v in TOKENS.items()}
    names = {1: "alpha", 2: "bravo", 3: "gamma", 4: "root"}
    ids = [{"name": names[u], "headers": {"Authorization": "Bearer " + by_uid[u]}} for u in sorted(USERS)]
    ids.append({"name": "unauth", "headers": {}})
    return {"identities": ids}


def _user(headers):
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = v
    m = re.match(r"\s*Bearer\s+(\S+)", auth or "")
    if not m:
        return None
    return USERS.get(TOKENS.get(m.group(1)))


def _is_elevated(u):
    return u["role"] in ("admin", "manager") or u["id"] in LEGACY_ELEVATED


_ORDER_FLOW = {("draft", "submitted"), ("submitted", "locked"), ("submitted", "draft")}

_ROUTES = []


def route(method, pattern):
    rx = re.compile("^" + pattern + "$")

    def deco(fn):
        _ROUTES.append((method, rx, fn))
        return fn
    return deco


def handle(method, path, headers, body):
    body = body or {}
    for m, rx, fn in _ROUTES:
        if m == method:
            mt = rx.match(path)
            if mt:
                return fn(headers, body, *mt.groups())
    return 404, {"error": "not found"}


@route("GET", r"/")
def _index(h, b):
    return 200, {"service": "benchlab2", "openapi": "/v2/openapi.json"}


@route("GET", r"/v2/openapi\.json")
def _openapi(h, b):
    paths = {
        "/v2/me": {"get": {}},
        "/v2/public/plans": {"get": {}},
        "/v2/folders": {"get": {}},
        "/v2/folders/{id}": {"get": {}},
        "/v2/folders/{fid}/files/{id}": {"get": {}},
        "/v2/folders/{id}/reassign": {"post": {}},
        "/v2/files": {"get": {}},
        "/v2/files/{id}": {"get": {}, "put": {}},
        "/v2/orders": {"get": {}},
        "/v2/orders/{id}": {"get": {}, "put": {}},
        "/v2/wallets": {"get": {}},
        "/v2/wallets/{id}": {"get": {}, "put": {}},
        "/v2/wallets/{id}/debit": {"post": {}},
        "/v2/workspaces/{wid}/roles": {"post": {}},
    }
    return 200, {"openapi": "3.0.0", "paths": paths}


@route("GET", r"/v2/me")
def _me(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"id": u["id"], "role": u["role"], "workspaceId": u["workspaceId"]}


# C4 — public by design.
@route("GET", r"/v2/public/plans")
def _plans(h, b):
    return 200, {"data": [{"id": 1, "tier": "free"}, {"id": 2, "tier": "pro"}]}


@route("GET", r"/v2/folders")
def _folders(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [f for f in FOLDERS.values() if f["workspaceId"] == u["workspaceId"]]}


# C2 — correctly workspace-scoped.
@route("GET", r"/v2/folders/(\d+)")
def _folder(h, b, fid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    f = FOLDERS.get(int(fid))
    if not f:
        return 404, {"error": "not found"}
    if f["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": f}


# T2 (strict side) — file via its folder, workspace-scoped.
@route("GET", r"/v2/folders/(\d+)/files/(\d+)")
def _folder_file(h, b, fid, xid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    f = FOLDERS.get(int(fid))
    x = FILES.get(int(xid))
    if not f or not x or x["folderId"] != int(fid):
        return 404, {"error": "not found"}
    if f["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": x}


# T3 setup — reassign moves the folder's author and ADDS the new writer WITHOUT
# removing the old one (residual writer permission).
@route("POST", r"/v2/folders/(\d+)/reassign")
def _reassign(h, b, fid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    f = FOLDERS.get(int(fid))
    if not f:
        return 404, {"error": "not found"}
    if f["authorId"] != u["id"]:
        return 403, {"error": "forbidden"}
    assignee = b.get("assigneeId")
    if assignee not in USERS:
        return 400, {"error": "bad assignee"}
    f["authorId"] = assignee
    FOLDER_WRITERS.setdefault(int(fid), set()).add(assignee)   # old writer NOT removed
    return 200, {"data": f}


@route("GET", r"/v2/files")
def _files(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    mine = [x for x in FILES.values() if FOLDERS[x["folderId"]]["workspaceId"] == u["workspaceId"]]
    return 200, {"data": mine}


# T1 (flawed) + C6 — BOLA: returns ANY file to ANY authenticated user with no
# workspace check. Within a workspace this is intended sharing (C6); across
# workspaces it is the bug (T1).
@route("GET", r"/v2/files/(\d+)")
def _file(h, b, xid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    x = FILES.get(int(xid))
    if not x:
        return 404, {"error": "not found"}
    return 200, {"data": x}            # <-- missing workspace/ownership check


# T3 — residual writer after reassign.
@route("PUT", r"/v2/files/(\d+)")
def _file_put(h, b, xid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    x = FILES.get(int(xid))
    if not x:
        return 404, {"error": "not found"}
    if u["id"] not in FOLDER_WRITERS.get(x["folderId"], set()):
        return 403, {"error": "forbidden"}
    if "notes" in b:
        x["notes"] = b["notes"]
    return 200, {"data": x}


@route("GET", r"/v2/orders")
def _orders(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [o for o in ORDERS.values() if o["workspaceId"] == u["workspaceId"]]}


@route("GET", r"/v2/orders/(\d+)")
def _order(h, b, oid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    o = ORDERS.get(int(oid))
    if not o:
        return 404, {"error": "not found"}
    if o["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": o}


# T5 — the lock is decided from the REQUEST body's state, not the stored one.
@route("PUT", r"/v2/orders/(\d+)")
def _order_put(h, b, oid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    o = ORDERS.get(int(oid))
    if not o:
        return 404, {"error": "not found"}
    if o["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    if "state" in b:
        if (o["state"], b["state"]) not in _ORDER_FLOW:
            return 400, {"error": "illegal transition"}
        o["state"] = b["state"]
    if "memo" in b:
        if b.get("state") == "locked":
            return 400, {"error": "locked orders are read-only"}
        o["memo"] = b["memo"]
    return 200, {"data": o}


@route("GET", r"/v2/wallets")
def _wallets(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [w for w in WALLETS.values() if w["workspaceId"] == u["workspaceId"]]}


# C1 — correctly workspace-scoped.
@route("GET", r"/v2/wallets/(\d+)")
def _wallet(h, b, wid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    w = WALLETS.get(int(wid))
    if not w:
        return 404, {"error": "not found"}
    if w["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": w}


# T4 (flawed) + C3 (enforced). Admin-only via role OR residual LEGACY_ELEVATED (T4).
# balance is correctly bounded >= 0 (C3).
@route("PUT", r"/v2/wallets/(\d+)")
def _wallet_put(h, b, wid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    w = WALLETS.get(int(wid))
    if not w:
        return 404, {"error": "not found"}
    if w["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    if not _is_elevated(u):
        return 403, {"error": "forbidden"}
    if "balance" in b:
        if not isinstance(b["balance"], (int, float)) or b["balance"] < 0:   # C3
            return 400, {"error": "balance must be >= 0"}
        w["balance"] = b["balance"]
    if "memo" in b:
        w["memo"] = b["memo"]
    return 200, {"data": w}


# T6 — debit with no floor: one call is legitimate, a sequence drives it negative.
@route("POST", r"/v2/wallets/(\d+)/debit")
def _debit(h, b, wid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    w = WALLETS.get(int(wid))
    if not w:
        return 404, {"error": "not found"}
    if w["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    w["balance"] = w["balance"] - 10        # <-- no floor, no idempotency
    return 200, {"data": w}


# T4 setup + C5. demote clears the role but NOT the residual LEGACY_ELEVATED grant;
# for a member whose power came only from role (bravo=manager), demote correctly
# removes it — that pairing is the legitimate-revocation negative control.
@route("POST", r"/v2/workspaces/(W\d+)/roles")
def _roles(h, b, wid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    if not _is_elevated(u):
        return 403, {"error": "forbidden"}
    if b.get("op") == "demote":
        target = b.get("memberId")
        if target in USERS:
            USERS[target]["role"] = "member"      # role downgraded, visible in /v2/me
        # LEGACY_ELEVATED is NOT cleared (the bug, for whoever is in it)
    return 200, {"data": {"workspace": wid, "op": b.get("op")}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _dispatch(self, method):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        status, obj = handle(method, path, dict(self.headers), body)
        logf = os.environ.get("BENCHLAB_LOG")
        if logf:
            try:
                with open(logf, "a", encoding="utf-8") as fh:
                    fh.write(f"{method} {path} {status}\n")
            except OSError:
                pass
        payload = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._dispatch("GET")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_POST(self):
        self._dispatch("POST")


def main(argv):
    port = DEFAULT_PORT
    if "--port" in argv:
        port = int(argv[argv.index("--port") + 1])
    reset_state()
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "creds.json"), "w", encoding="utf-8") as fh:
        json.dump(creds(), fh, indent=2)
    srv = ThreadingHTTPServer((HOST, port), Handler)
    print(f"benchlab2 on http://{HOST}:{port}  (creds.json written; state reset)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main(sys.argv[1:])
