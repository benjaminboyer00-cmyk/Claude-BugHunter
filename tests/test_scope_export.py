"""cbh scope export: scope.md -> engagement.json (the engine bridge).

Checks the exported JSON loads back through engine/scope.py's Scope.load and that
seeds are derived from concrete in-scope hosts (bare + anchored re:^host$), while
wildcards and CIDRs are not seeded.
"""
import argparse
import io
import json
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

from cbh import cli
from scope import Scope

SCOPE_MD = """# Scope — Acme

## In scope

<!-- cbh-import:start -->
- `*.acme.com` — wildcard
- `re:^api\\.acme\\.com$` — exact host
- `re:^acme\\.com$` — exact host
- `10.0.0.0/8` — CIDR
<!-- cbh-import:end -->

## Out of scope

<!-- cbh-import:start -->
- `re:^blog\\.acme\\.com$`
<!-- cbh-import:end -->
"""


def _export(scope_md, out, seed=None, name=None):
    ns = argparse.Namespace(scope_md=str(scope_md), out=str(out) if out else None,
                            seed=seed, name=name)
    err = io.StringIO()
    with redirect_stderr(err):
        rc = cli.cmd_scope_export(ns)
    return rc, err.getvalue()


class TestScopeExport(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.md = Path(self.tmp.name) / "scope.md"
        self.md.write_text(SCOPE_MD, encoding="utf-8")
        self.out = Path(self.tmp.name) / "engagement.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip_loads_in_engine(self):
        rc, _ = _export(self.md, self.out)
        self.assertEqual(rc, 0)
        sc = Scope.load(str(self.out))        # engine must accept the exported file
        self.assertEqual(sc.name, "Acme")     # title-derived
        self.assertEqual(len(sc.in_scope), 4)
        self.assertEqual(len(sc.out_of_scope), 1)
        # gate still behaves on the loaded engagement
        self.assertTrue(sc.in_scope_host("api.acme.com"))
        self.assertFalse(sc.in_scope_host("blog.acme.com"))   # deny wins
        self.assertFalse(sc.in_scope_host("evil.com"))        # default deny

    def test_seeds_derived_from_concrete_hosts_only(self):
        _export(self.md, self.out)
        data = json.loads(self.out.read_text(encoding="utf-8"))
        # api.acme.com + acme.com from re:^host$; wildcard + CIDR are NOT seeds
        self.assertEqual(sorted(data["seeds"]),
                         ["https://acme.com", "https://api.acme.com"])

    def test_explicit_seed_overrides_derivation(self):
        _export(self.md, self.out, seed=["https://staging.acme.com/app"])
        data = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(data["seeds"], ["https://staging.acme.com/app"])

    def test_wildcard_only_scope_warns_no_seed(self):
        md = Path(self.tmp.name) / "wild.md"
        md.write_text("# Scope — Wild\n\n## In scope\n\n- `*.wild.com`\n", encoding="utf-8")
        out = Path(self.tmp.name) / "wild.json"
        rc, err = _export(md, out)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.read_text())["seeds"], [])
        self.assertIn("no concrete in-scope host", err)

    def test_name_override(self):
        _export(self.md, self.out, name="my-engagement")
        self.assertEqual(json.loads(self.out.read_text())["name"], "my-engagement")


if __name__ == "__main__":
    unittest.main()
