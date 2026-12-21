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
