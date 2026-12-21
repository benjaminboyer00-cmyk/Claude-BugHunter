"""Audit fix C — redaction covers JSON field values, URL/form secret params, and
custom auth headers, in addition to JWT/email/hash."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import consolidate as c


class TestRedaction(unittest.TestCase):
    def test_json_field_values(self):
        out = c.redact_body('{"password":"hunter2","sessionToken":"a.b","csrfToken":"X","ok":1}')
        self.assertNotIn("hunter2", out); self.assertNotIn('"a.b"', out); self.assertNotIn('"X"', out)
        self.assertEqual(out.count("<redacted-secret>"), 3)
        self.assertIn('"ok":1', out)                      # benign field kept

    def test_form_and_url_params(self):
        self.assertNotIn("hunter2", c.redact_body("user=bob&password=hunter2"))
        u = c.redact_url("http://h/cb?access_token=SEKRET&code=AUTHCODE&id=7&next=/home")
        self.assertNotIn("SEKRET", u); self.assertNotIn("AUTHCODE", u)
        self.assertIn("id=7", u); self.assertIn("next=/home", u)   # benign params kept

    def test_custom_auth_headers(self):
        out = c.redact_headers({"X-Auth-Token": "t", "X-Api-Key": "k",
                                "X-Trace": "ok", "Authorization": "Bearer z"}, {})
        self.assertEqual(out["X-Auth-Token"], "<redacted>")
        self.assertEqual(out["X-Api-Key"], "<redacted>")
        self.assertEqual(out["X-Trace"], "ok")            # non-secret header untouched
        self.assertTrue(out["Authorization"].startswith("<redacted"))

    def test_code_is_param_only_not_json_field(self):
        # 'code' redacted as a query param but NOT as a JSON status field (avoid over-redaction)
        self.assertIn("<redacted-param>", c.redact_url("http://h/x?code=abc123"))
        self.assertIn('"code":"NOT_FOUND"', c.redact_body('{"code":"NOT_FOUND"}'))

    def test_jwt_email_hash_still_covered(self):
        out = c.redact_body('{"t":"eyJhbGciOiJub25lIn0.eyJ4IjoxfQ.s","e":"a@b.com",'
                            '"h":"deadbeefdeadbeefdeadbeefdeadbeef"}')
        self.assertIn("<redacted-jwt>", out); self.assertIn("<redacted-email>", out)
        self.assertIn("<redacted-hash>", out)


# ---------------------------------- audit P2 §7.5: leak-canary battery (pytest-style)
_CANARIES = ["CANARY_PASSWORD_123", "CANARY_ACCESS_TOKEN_456", "CANARY_REFRESH_789",
             "CANARY_SESSION_012", "CANARY_SECRET_345"]
_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.ABCdefGHIjklMNOpqrSTUvwxYZ0123456789a"
_EMAIL = "canary.user@example.com"
_APIKEY = "CANARY_APIKEY_PLACEHOLDER_000"


def test_canary_structured_json_all_gone():
    import json
    body = json.dumps({"password": _CANARIES[0], "access_token": _CANARIES[1],
                       "refresh_token": _CANARIES[2],
                       "nested": {"session": _CANARIES[3], "deep": {"secret": _CANARIES[4]}},
                       "list": [{"api_key": _APIKEY}],
                       "numeric_secret": {"access_token": 999999}, "benign": "keep-me"})
    out = c.redact_body(body)
    for canary in _CANARIES + [_APIKEY]:
        assert canary not in out, canary
    assert "keep-me" in out and "999999" not in out


def test_canary_jwt_email_hash_gone():
    import json
    out = c.redact_body(json.dumps({"note": "x " + _JWT + " " + _EMAIL, "sig": "a" * 40}))
    assert _JWT not in out and _EMAIL not in out and "a" * 40 not in out


def test_canary_url_and_headers_gone():
    import json
    u = c.redact_url("https://a.test/cb?code=CANARY_OAUTH&access_token=" + _CANARIES[1] + "&page=2")
    assert "CANARY_OAUTH" not in u and _CANARIES[1] not in u and "page=2" in u
    hdrs = {"Authorization": "Bearer " + _CANARIES[1], "Cookie": "sid=" + _CANARIES[3],
            "X-Api-Key": _APIKEY, "X-Request-ID": "req-123"}
    blob = json.dumps(c.redact_headers(hdrs, {"Bearer " + _CANARIES[1]: "A"}))
    for canary in (_CANARIES[1], _CANARIES[3], _APIKEY):
        assert canary not in blob, canary
    assert "req-123" in blob


# ---------------------------------- audit round 2 P2: URL path tokens, encoded names, headers
def test_url_encoded_param_name_redacted():
    out = c.redact_url("https://a.test/cb?access%5Ftoken=SECRETVAL&page=2")
    assert "SECRETVAL" not in out and "page=2" in out


def test_url_path_reset_token_redacted():
    out = c.redact_url("https://a.test/reset/AB12cd34EF56gh78 zz".split()[0])
    assert "AB12cd34EF56gh78" not in out and "reset" in out


def test_url_path_opaque_segment_redacted():
    out = c.redact_url("https://a.test/u/0123456789abcdef0123456789abcdef/profile")
    assert "0123456789abcdef0123456789abcdef" not in out and "/profile" in out


def test_url_userinfo_stripped():
    out = c.redact_url("https://user:pass@a.test/x")
    assert "user:pass@" not in out and "pass" not in out


def test_header_classification_variants_redacted():
    out = c.redact_headers({"X-Gitlab-Token": "S1", "X-Custom-Auth": "S2",
                            "Proxy-Authorization": "S3", "X-Request-ID": "keep",
                            "Traceparent": "keep2", "Accept": "application/json"}, {})
    import json as _j
    blob = _j.dumps(out)
    assert "S1" not in blob and "S2" not in blob and "S3" not in blob
    assert out["X-Request-ID"] == "keep" and out["Traceparent"] == "keep2"
    assert out["Accept"] == "application/json"
