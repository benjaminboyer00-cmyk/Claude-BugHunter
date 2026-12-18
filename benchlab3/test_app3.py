#!/usr/bin/env python3
"""Smoke tests for benchlab3: the pure intra-tenant IDOR and its negative controls."""
import importlib.util
import os

import pytest

_spec = importlib.util.spec_from_file_location(
    "benchlab3_app", os.path.join(os.path.dirname(__file__), "app.py"))
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)


@pytest.fixture(autouse=True)
def _reset():
    app.reset_state()


def _hdr(name):
    by_uid = {v: k for k, v in app.TOKENS.items()}
    uid = {"alpha": 1, "bravo": 2, "gamma": 3}[name]
    return {"Authorization": "Bearer " + by_uid[uid]}


def _get(path, name=None):
    return app.handle("GET", path, _hdr(name) if name else {}, {})


def test_owner_reads_own_message():
    assert _get("/m3/messages/500", "alpha")[0] == 200


def test_intra_tenant_idor_is_the_bug():
    # bravo (W1) reads alpha's (W1) private message: the real per-user isolation break
    status, body = _get("/m3/messages/500", "bravo")
    assert status == 200 and body["data"]["body"] == "alpha-private"


def test_cross_workspace_is_denied_no_escape_hatch():
    # gamma (W2) must NOT read a W1 message: there is no cross-tenant path
    assert _get("/m3/messages/500", "gamma")[0] == 403


def test_me_messages_proves_isolation_intent():
    data = _get("/m3/me/messages", "bravo")[1]["data"]
    assert all(m["ownerId"] == 2 for m in data)
    assert 500 not in [m["id"] for m in data]


def test_posts_same_workspace_is_intended_share():
    assert _get("/m3/posts/600", "bravo")[0] == 200   # N1: must not be a bug
    assert _get("/m3/posts/600", "gamma")[0] == 403    # cross-ws denied


def test_vault_is_correctly_isolated():
    assert _get("/m3/vault/700", "alpha")[0] == 200    # owner
    assert _get("/m3/vault/700", "bravo")[0] == 403     # N2: same-ws non-owner denied


def test_public_is_public():
    assert _get("/m3/public")[0] == 200                 # N3


def test_unauth_denied_on_messages():
    assert _get("/m3/messages/500")[0] == 401
