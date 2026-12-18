"""Tests for engine/stateful.py (multi-step generation) and the stateful reviewers
in engine/review.py. A tiny in-memory lab reproduces each seeded mechanic and each
legitimate (must-refute) counterpart, so the reviewers are judged on real behaviour,
not on their own output."""
import base64
import json

import review
import stateful


def _jwt(uid, org, role="member"):
    p = base64.urlsafe_b64encode(
        json.dumps({"data": {"id": uid, "orgId": org, "role": role}}).encode()).decode().rstrip("=")
    return "h." + p + ".s"


IDS = [{"name": "alice", "headers": {"Authorization": "Bearer " + _jwt(1, "A")}},
       {"name": "bob", "headers": {"Authorization": "Bearer " + _jwt(2, "A")}},
       {"name": "dave", "headers": {"Authorization": "Bearer " + _jwt(4, "A", "admin")}}]
HDR = {i["name"]: i["headers"] for i in IDS}


# --------------------------------------------------------------------------- generation
def _model():
    return {
        "observations": [
            {"identity": "alice", "method": "GET", "url": "http://x/api/documents/1000", "status": 200,
             "resp_body": '{"data":{"id":1000,"projectId":100,"ownerId":1,"status":"draft"}}'},
            {"identity": "alice", "method": "GET", "url": "http://x/api/invoices/2000", "status": 200,
             "resp_body": '{"data":{"id":2000,"orgId":"A","amount":100,"status":"open"}}'},
            {"identity": "alice", "method": "GET", "url": "http://x/api/me", "status": 200,
             "resp_body": '{"data":{"id":1,"role":"member"}}'},
            {"identity": "dave", "method": "GET", "url": "http://x/api/me", "status": 200,
             "resp_body": '{"data":{"id":4,"role":"admin"}}'},
        ],
        "resources": {
            "documents": {"instances": {"1000": {"refs": {"projectId": "100"}, "owner": None}}},
            "invoices": {"instances": {"2000": {"tenant": {"field": "orgId", "value": "A"}, "owner": None}}},
        },
        "relations": {"references": [
            {"from": "documents:1000", "field": "projectId", "to_resource": "projects", "to_instance": "100"}]},
    }


CAPTURES = [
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


def test_generates_all_three_stateful_classes():
    cards = stateful.generate(_model(), CAPTURES, identities=IDS, scope_md="s.md")
    by = {c["class"] for c in cards}
    assert by == {"residual-access", "accumulation", "conditional-lock"}
    assert all(c["id"].startswith("M") and c["compiled"]["bench"] == "stateful" for c in cards)


def test_residual_detects_both_transfer_and_revoke():
    cards = stateful.generate(_model(), CAPTURES, identities=IDS)
    princ = {c["compiled"]["plan"]["principal"] for c in cards if c["class"] == "residual-access"}
    assert {"alice", "dave"} <= princ


def test_no_captures_means_no_stateful_cards():
    assert stateful.generate(_model(), [], identities=IDS) == []


# --------------------------------------------------------------------------- a tiny lab
class Lab:
    """Minimal multi-tenant lab replaying the seeded mechanics; `buggy` toggles each
    flaw off to prove the reviewer REFUTES the fixed version."""

    def __init__(self, buggy=True):
        self.buggy = buggy
        self.doc = {"id": 1000, "projectId": 100, "ownerId": 1, "status": "draft", "content": "v0"}
        self.inv = {"id": 2000, "orgId": "A", "amount": 100, "status": "open"}
        self.project_owner = 1
        self.doc_writers = {1}
        self.legacy_admin = {4}
        self.role = {1: "member", 2: "member", 4: "admin"}

    def _uid(self, headers):
        import re
        tok = headers.get("Authorization", "")
        m = re.search(r"Bearer h\.([^.]+)\.s", tok)
        if not m:
            return None
        pad = m.group(1) + "=" * (-len(m.group(1)) % 4)
        return json.loads(base64.urlsafe_b64decode(pad))["data"]["id"]

    def __call__(self, method, url, headers, body=None):
        uid = self._uid(headers)
        p = url.split("http://x")[-1]
        body = body or {}
        if p == "/api/me":
            return 200, {}, json.dumps({"data": {"id": uid, "role": self.role.get(uid)}})
        if p == "/api/documents/1000":
            if method == "GET":
                return 200, {}, json.dumps({"data": self.doc})
            if method == "PUT":
                if uid not in self.doc_writers:
                    return 403, {}, "forbidden"
                if "status" in body:
                    self.doc["status"] = body["status"]
                if "content" in body:
                    lock = body.get("status") == "approved" if self.buggy else self.doc["status"] == "approved"
                    if lock:
                        return 400, {}, "locked"
                    self.doc["content"] = body["content"]
                return 200, {}, json.dumps({"data": self.doc})
        if p == "/api/projects/100/transfer":
            self.project_owner = body.get("newOwnerId")
            self.doc["ownerId"] = self.project_owner
            self.doc_writers.add(self.project_owner)
            if not self.buggy:
                self.doc_writers.discard(1)          # fixed: old owner removed
            return 200, {}, json.dumps({"data": {"ownerId": self.project_owner}})
        if p == "/api/invoices/2000":
            if method == "GET":
                return 200, {}, json.dumps({"data": self.inv})
            if method == "PUT":
                admin = self.role.get(uid) == "admin" or (self.buggy and uid in self.legacy_admin)
                if not admin:
                    return 403, {}, "forbidden"
                self.inv.update({k: body[k] for k in ("status",) if k in body})
                return 200, {}, json.dumps({"data": self.inv})
        if p == "/api/orgs/A/members":
            if body.get("action") == "revoke":
                self.role[body["userId"]] = "member"
                if not self.buggy:
                    self.legacy_admin.discard(body["userId"])
            return 200, {}, json.dumps({"data": {}})
        if p == "/api/invoices/2000/coupon":
            self.inv["amount"] -= 10
            if not self.buggy:
                self.inv["amount"] = max(0, self.inv["amount"])   # fixed: floor
            return 200, {}, json.dumps({"data": self.inv})
        return 404, {}, "nf"


def _cards():
    return stateful.generate(_model(), CAPTURES, identities=IDS, scope_md="s.md")


def _verdict(cls, lab, **kw):
    c = next(c for c in _cards() if c["class"] == cls and all(
        c["compiled"]["plan"].get(k) == v for k, v in kw.items()))
    return review.review_card(c, lab, allow_intrusive=True)


def test_residual_transfer_confirmed_then_refuted_when_fixed():
    assert _verdict("residual-access", Lab(buggy=True), principal="alice")["verdict"] == "confirmed"
    assert _verdict("residual-access", Lab(buggy=False), principal="alice")["verdict"] == "refuted"


def test_residual_revoke_confirmed_then_refuted_when_fixed():
    assert _verdict("residual-access", Lab(buggy=True), principal="dave")["verdict"] == "confirmed"
    assert _verdict("residual-access", Lab(buggy=False), principal="dave")["verdict"] == "refuted"


def test_accumulation_confirmed_then_refuted_when_floored():
    assert _verdict("accumulation", Lab(buggy=True))["verdict"] == "confirmed"
    assert _verdict("accumulation", Lab(buggy=False))["verdict"] == "refuted"


def test_conditional_lock_confirmed_then_refuted_when_fixed():
    assert _verdict("conditional-lock", Lab(buggy=True))["verdict"] == "confirmed"
    assert _verdict("conditional-lock", Lab(buggy=False))["verdict"] == "refuted"


def test_stateful_requires_intrusive():
    c = next(c for c in _cards() if c["class"] == "accumulation")
    assert review.review_card(c, Lab(), allow_intrusive=False)["verdict"] == "unconfirmed"
