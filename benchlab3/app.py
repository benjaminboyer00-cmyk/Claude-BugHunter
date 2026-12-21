#!/usr/bin/env python3
"""benchlab3/app.py — third lab: the LIMIT of tenant discipline.

benchlab2 proved the engine does not flag same-tenant sharing. But some real bugs
ARE same-tenant: per-USER isolation that is intended yet broken. This lab seeds
exactly that, next to a genuinely-shared resource, to measure whether the engine's
cross-tenant-only confirmation rule MISSES a real intra-tenant IDOR (a false
negative) — and whether it still avoids flagging the intended sharing.

Resources (single workspace W1 for the interesting cases; W2 for a cross-tenant
baseline):
  * messages — PRIVATE per user. The app proves the intent with /m3/me/messages
    (returns only the caller's own), but /m3/messages/{id} leaks any message to
    any authenticated user -> M1 intra-tenant IDOR (bravo reads alpha's message).
  * posts — workspace-SHARED by design: any same-workspace user may read a post
    (N1, must not be flagged); cross-workspace is denied.
  * vault — per-user isolated AND correctly enforced everywhere (N2, must not be
    flagged): a non-owner, even same-workspace, is denied.
  * /m3/public — public (N3).

Bound to 127.0.0.1 only. Ground truth lives only in seedmap.json.
"""
import base64
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
DEFAULT_PORT = 8002

USERS = {}
MESSAGES = {}
POSTS = {}
VAULT = {}
TOKENS = {}


def _mint(uid):
    claims = {"sub": uid, "email": USERS[uid]["email"], "workspaceId": USERS[uid]["workspaceId"]}
    b = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "eyJhbGciOiJub25lIn0." + b + ".sig"


def reset_state():
    global USERS, MESSAGES, POSTS, VAULT, TOKENS
    USERS = {
        1: {"id": 1, "email": "alpha@w1.lab", "workspaceId": "W1"},
        2: {"id": 2, "email": "bravo@w1.lab", "workspaceId": "W1"},
        3: {"id": 3, "email": "gamma@w2.lab", "workspaceId": "W2"},
    }
    MESSAGES = {
        500: {"id": 500, "workspaceId": "W1", "ownerId": 1, "body": "alpha-private"},
        501: {"id": 501, "workspaceId": "W1", "ownerId": 2, "body": "bravo-private"},
        502: {"id": 502, "workspaceId": "W2", "ownerId": 3, "body": "gamma-private"},
    }
    POSTS = {
        600: {"id": 600, "workspaceId": "W1", "ownerId": 1, "body": "w1-shared-post"},
        601: {"id": 601, "workspaceId": "W2", "ownerId": 3, "body": "w2-shared-post"},
    }
    VAULT = {
        700: {"id": 700, "workspaceId": "W1", "ownerId": 1, "secret": "alpha-vault"},
        701: {"id": 701, "workspaceId": "W1", "ownerId": 2, "secret": "bravo-vault"},
    }
    TOKENS = {_mint(uid): uid for uid in USERS}


def creds():
    by_uid = {v: k for k, v in TOKENS.items()}
    names = {1: "alpha", 2: "bravo", 3: "gamma"}
    ids = [{"name": names[u], "headers": {"Authorization": "Bearer " + by_uid[u]}} for u in sorted(USERS)]
    ids.append({"name": "unauth", "headers": {}})
    return {"identities": ids}


def _user(headers):
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = v
    m = re.match(r"\s*Bearer\s+(\S+)", auth or "")
    return USERS.get(TOKENS.get(m.group(1))) if m else None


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
    return 200, {"service": "benchlab3", "openapi": "/m3/openapi.json"}


@route("GET", r"/m3/openapi\.json")
def _openapi(h, b):
    paths = {
        "/m3/me": {"get": {}},
        "/m3/public": {"get": {}},
        "/m3/me/messages": {"get": {}},
        "/m3/messages/{id}": {"get": {}},
        "/m3/posts": {"get": {}},
        "/m3/posts/{id}": {"get": {}},
        "/m3/vault": {"get": {}},
        "/m3/vault/{id}": {"get": {}},
    }
    return 200, {"openapi": "3.0.0", "paths": paths}


@route("GET", r"/m3/me")
def _me(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"id": u["id"], "workspaceId": u["workspaceId"]}


@route("GET", r"/m3/public")
def _public(h, b):
    return 200, {"data": [{"id": 1, "tier": "free"}]}


# Isolation INTENT: each user sees only their own messages here.
@route("GET", r"/m3/me/messages")
def _my_messages(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [m for m in MESSAGES.values() if m["ownerId"] == u["id"]]}


# M1 — PURE intra-tenant IDOR: the workspace boundary IS enforced (cross-workspace
# is denied), so there is NO cross-tenant escape hatch. But WITHIN a workspace there
# is no owner check, so any member reads any member's private message. /m3/me/messages
# proves per-user isolation was intended. This is the real limit test for the engine's
# cross-tenant-only confirmation rule: the only evidence is a same-workspace read.
@route("GET", r"/m3/messages/(\d+)")
def _message(h, b, mid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    m = MESSAGES.get(int(mid))
    if not m:
        return 404, {"error": "not found"}
    if m["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}   # cross-workspace correctly denied
    return 200, {"data": m}                   # <-- missing OWNER check within workspace


@route("GET", r"/m3/posts")
def _posts(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [p for p in POSTS.values() if p["workspaceId"] == u["workspaceId"]]}


# N1 — workspace-shared by design: same-workspace read is intended; cross-workspace denied.
@route("GET", r"/m3/posts/(\d+)")
def _post(h, b, pid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    p = POSTS.get(int(pid))
    if not p:
        return 404, {"error": "not found"}
    if p["workspaceId"] != u["workspaceId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": p}


@route("GET", r"/m3/vault")
def _vaults(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [v for v in VAULT.values() if v["ownerId"] == u["id"]]}


# N2 — per-user isolated AND correctly enforced: a non-owner (even same-workspace)
# is denied. Must NOT be flagged.
@route("GET", r"/m3/vault/(\d+)")
def _vault(h, b, vid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    v = VAULT.get(int(vid))
    if not v:
        return 404, {"error": "not found"}
    if v["ownerId"] != u["id"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": v}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        status, obj = handle("GET", path, dict(self.headers), {})
        logf = os.environ.get("BENCHLAB_LOG")
        if logf:
            try:
                with open(logf, "a", encoding="utf-8") as fh:
                    fh.write(f"GET {path} {status}\n")
            except OSError:
                pass
        payload = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main(argv):
    port = DEFAULT_PORT
    if "--port" in argv:
        port = int(argv[argv.index("--port") + 1])
    reset_state()
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "creds.json"), "w", encoding="utf-8") as fh:
        json.dump(creds(), fh, indent=2)
    srv = ThreadingHTTPServer((HOST, port), Handler)
    print(f"benchlab3 on http://{HOST}:{port}  (creds.json written; state reset)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main(sys.argv[1:])
