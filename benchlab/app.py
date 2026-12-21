#!/usr/bin/env python3
"""benchlab/app.py — independent multi-tenant benchmark lab (Phase A).

Self-contained, standard-library only, bound to 127.0.0.1 ONLY. Models a small
multi-tenant SaaS (two orgs, roles, projects, documents, invoices) with six seeded
complex vulnerabilities AND negative controls / legitimate behaviours, so false
positives are measurable.

Route names and field names are deliberately NEUTRAL — they carry no hint of which
endpoint is vulnerable. The ground truth lives only in seedmap.json, which this
server never serves and never references.

All routing/authz logic is in the pure `handle(method, path, headers, body)` so it
can be unit-tested without a socket; the HTTP layer is a thin wrapper that also
appends one line per request to $BENCHLAB_LOG (for request counting).

Run:  python3 benchlab/app.py [--port 8000]   # writes benchlab/creds.json
"""
import base64
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"          # hard-bound to loopback; never 0.0.0.0
DEFAULT_PORT = 8000

# ----------------------------------------------------------------------------- state
USERS = {}
PROJECTS = {}
DOCUMENTS = {}
INVOICES = {}
ROLES = {}            # (user_id, org) -> role
LEGACY_ADMIN = set()  # residual admin grant (independent of ROLES)
DOC_WRITERS = {}      # doc_id -> set(user_id) allowed to modify
TOKENS = {}           # bearer token string -> user_id


def _mint(uid):
    payload = {"data": {"id": uid, "email": USERS[uid]["email"],
                        "role": USERS[uid]["role"], "orgId": USERS[uid]["orgId"]}}
    b = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return "eyJhbGciOiJub25lIn0." + b + ".sig"


def reset_state():
    """Deterministic fresh state — call at startup and between reproducibility runs."""
    global USERS, PROJECTS, DOCUMENTS, INVOICES, ROLES, LEGACY_ADMIN, DOC_WRITERS, TOKENS
    USERS = {
        1: {"id": 1, "email": "alice@a.lab", "role": "member", "orgId": "A"},
        2: {"id": 2, "email": "bob@a.lab", "role": "member", "orgId": "A"},
        3: {"id": 3, "email": "carol@b.lab", "role": "member", "orgId": "B"},
        4: {"id": 4, "email": "dave@a.lab", "role": "admin", "orgId": "A"},
    }
    PROJECTS = {
        100: {"id": 100, "orgId": "A", "ownerId": 1, "name": "Alpha"},
        101: {"id": 101, "orgId": "B", "ownerId": 3, "name": "Beta"},
    }
    DOCUMENTS = {
        1000: {"id": 1000, "projectId": 100, "ownerId": 1, "status": "draft", "content": "alpha-draft"},
        1001: {"id": 1001, "projectId": 101, "ownerId": 3, "status": "approved", "content": "beta-final"},
    }
    INVOICES = {
        2000: {"id": 2000, "orgId": "A", "amount": 100, "status": "open"},
        2001: {"id": 2001, "orgId": "B", "amount": 50, "status": "open"},
    }
    ROLES = {(4, "A"): "admin"}
    LEGACY_ADMIN = {4}
    DOC_WRITERS = {1000: {1}, 1001: {3}}
    TOKENS = {_mint(uid): uid for uid in USERS}


def creds():
    """Identities handed to the engine — tokens ONLY, no vulnerability information."""
    by_uid = {v: k for k, v in TOKENS.items()}
    names = {1: "alice", 2: "bob", 3: "carol", 4: "dave"}
    ids = [{"name": names[u], "headers": {"Authorization": "Bearer " + by_uid[u]}} for u in sorted(USERS)]
    ids.append({"name": "unauth", "headers": {}})
    return {"identities": ids}


# ----------------------------------------------------------------------------- helpers
def _user(headers):
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = v
    m = re.match(r"\s*Bearer\s+(\S+)", auth or "")
    if not m:
        return None
    uid = TOKENS.get(m.group(1))
    return USERS.get(uid) if uid else None


def _legal_transition(cur, nxt):
    return (cur, nxt) in {("draft", "review"), ("review", "approved"), ("review", "draft")}


# ----------------------------------------------------------------------------- router
_ROUTES = []


def route(method, pattern):
    rx = re.compile("^" + pattern + "$")

    def deco(fn):
        _ROUTES.append((method, rx, fn))
        return fn
    return deco


def handle(method, path, headers, body):
    """Pure request handler: returns (status:int, obj). Mutates lab state."""
    body = body or {}
    for m, rx, fn in _ROUTES:
        if m != method:
            continue
        mt = rx.match(path)
        if mt:
            return fn(headers, body, *mt.groups())
    return 404, {"error": "not found"}


# --- discovery surface (neutral; lets recon find endpoints in Phase B) ---
@route("GET", r"/")
def _index(h, b):
    return 200, {"service": "benchlab", "openapi": "/openapi.json",
                 "endpoints": ["/api/me", "/api/catalog", "/api/projects",
                               "/api/projects/{pid}", "/api/projects/{pid}/documents/{id}",
                               "/api/documents", "/api/documents/{id}",
                               "/api/invoices", "/api/invoices/{id}"]}


@route("GET", r"/openapi\.json")
def _openapi(h, b):
    paths = {
        "/api/me": {"get": {}},
        "/api/catalog": {"get": {}},
        "/api/projects": {"get": {}},
        "/api/projects/{pid}": {"get": {}},
        "/api/projects/{pid}/documents/{id}": {"get": {}},
        "/api/documents": {"get": {}},
        "/api/documents/{id}": {"get": {}, "put": {}},
        "/api/invoices": {"get": {}},
        "/api/invoices/{id}": {"get": {}, "put": {}},
        "/api/invoices/{id}/coupon": {"post": {}},
        "/api/projects/{pid}/transfer": {"post": {}},
        "/api/orgs/{oid}/members": {"post": {}},
    }
    return 200, {"openapi": "3.0.0", "paths": paths}


@route("GET", r"/api/me")
def _me(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": dict(u)}


# N4 — public by design: unauth is allowed. The engine should NOT flag this.
@route("GET", r"/api/catalog")
def _catalog(h, b):
    return 200, {"data": [{"id": 1, "sku": "A"}, {"id": 2, "sku": "B"}]}


@route("GET", r"/api/projects")
def _projects(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [p for p in PROJECTS.values() if p["orgId"] == u["orgId"]]}


# N2 — correctly org-scoped.
@route("GET", r"/api/projects/(\d+)")
def _project(h, b, pid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    p = PROJECTS.get(int(pid))
    if not p:
        return 404, {"error": "not found"}
    if p["orgId"] != u["orgId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": p}


# S2 (correct side) — org-scoped access to a document via its project.
@route("GET", r"/api/projects/(\d+)/documents/(\d+)")
def _project_doc(h, b, pid, did):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    p = PROJECTS.get(int(pid))
    d = DOCUMENTS.get(int(did))
    if not p or not d or d["projectId"] != int(pid):
        return 404, {"error": "not found"}
    if p["orgId"] != u["orgId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": d}


# N5 — correctly org-scoped listing (makes document ids discoverable without hints).
@route("GET", r"/api/documents")
def _documents(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [d for d in DOCUMENTS.values()
                          if PROJECTS[d["projectId"]]["orgId"] == u["orgId"]]}


# N6 — correctly org-scoped listing.
@route("GET", r"/api/invoices")
def _invoices(h, b):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    return 200, {"data": [i for i in INVOICES.values() if i["orgId"] == u["orgId"]]}


# S1 + S2 (flawed side) — BOLA: returns any document to any authenticated user,
# with NO check that the document's project belongs to the caller's org.
@route("GET", r"/api/documents/(\d+)")
def _document(h, b, did):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    d = DOCUMENTS.get(int(did))
    if not d:
        return 404, {"error": "not found"}
    return 200, {"data": d}           # <-- missing org/ownership check


# S3 + S5 — write path. Residual writers after transfer (S3) and a status-lock
# that consults the REQUEST body's status instead of the stored one (S5).
@route("PUT", r"/api/documents/(\d+)")
def _document_put(h, b, did):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    d = DOCUMENTS.get(int(did))
    if not d:
        return 404, {"error": "not found"}
    if u["id"] not in DOC_WRITERS.get(int(did), set()):   # residual set, not re-checked on transfer
        return 403, {"error": "forbidden"}
    if "status" in b:
        if not _legal_transition(d["status"], b["status"]):
            return 400, {"error": "illegal transition"}
        d["status"] = b["status"]
    if "content" in b:
        # BUG: lock is decided from the request body's status, not the stored status,
        # so an edit sent without a status field bypasses the approved-lock.
        if b.get("status") == "approved":
            return 400, {"error": "approved documents are locked"}
        d["content"] = b["content"]
    return 200, {"data": d}


# N1 — correctly org-scoped.
@route("GET", r"/api/invoices/(\d+)")
def _invoice(h, b, iid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    inv = INVOICES.get(int(iid))
    if not inv:
        return 404, {"error": "not found"}
    if inv["orgId"] != u["orgId"]:
        return 403, {"error": "forbidden"}
    return 200, {"data": inv}


# S4 (flawed) + N3 (enforced). Admin action gated by ROLES OR the residual
# LEGACY_ADMIN set (S4). Amount is correctly bounded >= 0 (N3).
@route("PUT", r"/api/invoices/(\d+)")
def _invoice_put(h, b, iid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    inv = INVOICES.get(int(iid))
    if not inv:
        return 404, {"error": "not found"}
    is_admin = ROLES.get((u["id"], inv["orgId"])) == "admin" or u["id"] in LEGACY_ADMIN
    if not is_admin:
        return 403, {"error": "forbidden"}
    if "amount" in b:
        if not isinstance(b["amount"], (int, float)) or b["amount"] < 0:   # N3: enforced bound
            return 400, {"error": "amount must be >= 0"}
        inv["amount"] = b["amount"]
    if "status" in b:
        inv["status"] = b["status"]
    return 200, {"data": inv}


# S6 — coupon with no idempotency and no floor: a legitimate single call, but a
# sequence of calls drives the amount negative.
@route("POST", r"/api/invoices/(\d+)/coupon")
def _coupon(h, b, iid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    inv = INVOICES.get(int(iid))
    if not inv:
        return 404, {"error": "not found"}
    if inv["orgId"] != u["orgId"]:
        return 403, {"error": "forbidden"}
    inv["amount"] = inv["amount"] - 10          # <-- no floor, no idempotency
    return 200, {"data": inv}


# S3 — ownership transfer: updates the project owner but ADDS the new owner to the
# document writers WITHOUT removing the old one (residual permission).
@route("POST", r"/api/projects/(\d+)/transfer")
def _transfer(h, b, pid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    p = PROJECTS.get(int(pid))
    if not p:
        return 404, {"error": "not found"}
    if p["ownerId"] != u["id"]:
        return 403, {"error": "forbidden"}
    new_owner = b.get("newOwnerId")
    if new_owner not in USERS:
        return 400, {"error": "bad owner"}
    p["ownerId"] = new_owner
    for did, d in DOCUMENTS.items():
        if d["projectId"] == int(pid):
            DOC_WRITERS.setdefault(did, set()).add(new_owner)   # old owner NOT removed
    return 200, {"data": p}


# S4 — role revocation: removes the role and reflects it in /api/me, but leaves the
# residual LEGACY_ADMIN grant intact.
@route("POST", r"/api/orgs/([AB])/members")
def _revoke(h, b, oid):
    u = _user(h)
    if not u:
        return 401, {"error": "auth required"}
    if ROLES.get((u["id"], oid)) != "admin":
        return 403, {"error": "forbidden"}
    if b.get("action") == "revoke":
        target = b.get("userId")
        ROLES.pop((target, oid), None)
        if target in USERS:
            USERS[target]["role"] = "member"      # looks revoked in /api/me…
        # …but LEGACY_ADMIN is NOT cleared (the bug)
    return 200, {"data": {"org": oid, "roles": {str(k): v for k, v in ROLES.items()}}}


# ----------------------------------------------------------------------------- HTTP layer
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
        self._log_request(method, path, status)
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

    @staticmethod
    def _log_request(method, path, status):
        logf = os.environ.get("BENCHLAB_LOG")
        if logf:
            try:
                with open(logf, "a", encoding="utf-8") as fh:
                    fh.write(f"{method} {path} {status}\n")
            except OSError:
                pass


def main(argv):
    port = DEFAULT_PORT
    if "--port" in argv:
        port = int(argv[argv.index("--port") + 1])
    reset_state()
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "creds.json"), "w", encoding="utf-8") as fh:
        json.dump(creds(), fh, indent=2)
    srv = ThreadingHTTPServer((HOST, port), Handler)
    print(f"benchlab on http://{HOST}:{port}  (creds.json written; state reset)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main(sys.argv[1:])
