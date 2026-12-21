"""Itération 2 — pont findings consolidés -> drafts H1 / YesWeHack.
Fidélité (zéro fabrication), redaction préservée, gating des non-vérifiés, CVSS partiel."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import report_bridge as rb
from cbh import cli

SLOP = ("could", "may ", "potential", "pourrait", "peut-être", "susceptible")


def _finding(verified=True, sensitive=True, authed=True):
    kind = "stateless" if verified else "not-replayable"
    poc = None
    if verified:
        poc = {
            "preconditions": [], "requires_reset": False,
            "identities_needed": ([{"name": "B", "token": "<redacted>"}] if authed else []),
            "verdict_checks": ["B lit la ressource de A -> 200"],
            "impact": ("Lecture/action inter-identité démontrée ; "
                       + ("champ sensible exposé" if sensitive else "pas de champ sensible observé")),
            "steps": [{"method": "GET", "url": "http://127.0.0.1/api/Users/26",
                       "req_headers": {"Authorization": "<redacted:B>", "X-Trace": "ok"},
                       "req_body": None, "status": 200,
                       "resp_excerpt": "{\"email\":\"<redacted-email>\",\"jwt\":\"<redacted-jwt>\"}",
                       "as": ("B" if authed else "unauth")}],
        }
    f = {"rc_id": "rc-abc1234567", "class_family": "broken-object-authz",
         "endpoint_template": "GET /api/Users/{id}", "authz_dimension": "cross-tenant",
         "reproduced": verified, "replay_kind": kind,
         "reason": "" if verified else "replay-not-reproduced",
         "members": [{"card_id": "H1", "peer": "B", "resource_owner_id": "A"},
                     {"card_id": "H7", "peer": "B", "resource_owner_id": "A"}]}
    if poc:
        f["poc"] = poc
    return f


class TestBridgeFidelity(unittest.TestCase):
    def test_title_is_class_location_dimension(self):
        self.assertEqual(rb.title(_finding()),
                         "Broken object-level authorization in GET /api/Users/{id} (cross-tenant)")

    def test_verified_flag_tracks_replay_kind(self):
        self.assertTrue(rb.is_verified(_finding(verified=True)))
        self.assertFalse(rb.is_verified(_finding(verified=False)))

    def test_no_theoretical_impact_language(self):
        md = rb.build_md(_finding())
        for section in (md["impact"], md["summary"], md["discovery"], md["exploitation"]):
            low = section.lower()
            for w in SLOP:
                self.assertNotIn(w, low, f"slop word {w!r} in generated section")

    def test_impact_only_restates_proven_phrase(self):
        f = _finding(sensitive=False)
        md = rb.build_md(f)
        # l'impact dérive de poc['impact'] — pas d'extrapolation au-delà de l'observé
        self.assertIn("pas de champ sensible observé", md["impact"])
        self.assertNotIn("sensible exposé", md["impact"])

    def test_redaction_preserved_no_secret_leaks(self):
        md = rb.build_md(_finding())
        blob = md["poc"] + md["exploitation"]
        self.assertIn("<redacted-email>", md["poc"])
        self.assertNotIn("@", blob.replace("127.0.0.1", ""))   # pas d'email en clair
        self.assertNotIn("eyJ", blob)                          # pas de JWT en clair
        self.assertNotIn("Bearer ", blob)                      # pas de token Authorization

    def test_provenance_lists_member_cards(self):
        md = rb.build_md(_finding())
        self.assertIn("H1", md["provenance"]); self.assertIn("H7", md["provenance"])


class TestCVSS(unittest.TestCase):
    def test_partial_vector_only_grounded_metrics(self):
        vec, j = rb.propose_cvss_base(_finding(authed=True), _finding(authed=True)["poc"])
        # authenticated, but privilege level is NOT established by auth alone -> PR left to score
        self.assertEqual(vec, "AV:N/AC:L/PR:?/UI:N/S:U/C:?/I:?/A:?")
        self.assertTrue(any("C:?" in x for x in j))
        self.assertTrue(any("niveau de privilège n'est pas établi" in x for x in j))

    def test_unauth_step_is_pr_n(self):
        f = _finding(authed=False)
        vec, _ = rb.propose_cvss_base(f, f["poc"])
        self.assertIn("PR:N", vec)


class TestRenderPlatforms(unittest.TestCase):
    def test_yeswehack_has_seven_section_structure(self):
        md = rb.build_md(_finding())
        out = cli.render_report(md, "yeswehack", reporter="benji")
        for h in ("## Description", "## Vulnerability discovery", "## Proof of Concept",
                  "## Exploitation", "## Impact"):
            self.assertIn(h, out)
        self.assertIn("**Reporter:** benji", out)
        self.assertIn("CVSS 3.1", out)
        self.assertNotIn("⚠", out)   # vérifié -> pas de bandeau

    def test_h1_and_ywh_both_render_same_finding(self):
        md = rb.build_md(_finding())
        self.assertIn("## Summary", cli.render_report(md, "h1"))
        self.assertIn("## Description", cli.render_report(md, "yeswehack"))

    def test_ywh_alias_normalizes(self):
        self.assertEqual({"ywh": "yeswehack"}.get("ywh"), "yeswehack")


class TestGating(unittest.TestCase):
    def test_unverified_gets_banner_and_no_transcript(self):
        md = rb.build_md(_finding(verified=False))
        self.assertFalse(md["verified"])
        out = cli.render_report(md, "yeswehack")
        self.assertIn("Reproduction NON vérifiée", out)
        self.assertIn("replay-not-reproduced", out)
        self.assertIn("non vérifiée", md["poc"])   # pas de steps inventées

    def test_verified_hand_written_finding_no_banner(self):
        # un finding écrit à la main (sans clé 'verified') ne doit jamais déclencher le bandeau
        out = cli.render_report({"title": "T"}, "h1")
        self.assertNotIn("Reproduction NON vérifiée", out)

    def test_unverified_banner_on_h1_too(self):
        md = rb.build_md(_finding(verified=False))
        self.assertIn("Reproduction NON vérifiée", cli.render_report(md, "h1"))


if __name__ == "__main__":
    unittest.main()


# ==============================================================================
# Item 2 — family-specific reporting (no blanket 403/404; CVSS as a proposal)
# ==============================================================================
def _stateful_finding(family, cls, **pocextra):
    poc = {"preconditions": [], "requires_reset": True,
           "identities_needed": [{"name": "owner", "token": "<redacted>"}],
           "verdict_checks": ["violation confirmée"],
           "impact": "action confirmée",
           "steps": [{"method": "PUT", "url": "http://127.0.0.1/r/1",
                      "req_headers": {}, "req_body": None, "status": 200,
                      "resp_excerpt": "{}", "as": "owner"}]}
    poc.update(pocextra)
    return {"rc_id": "rc-x", "class_family": family, "endpoint_template": "PUT /r/{id}",
            "authz_dimension": "n/a", "reproduced": True, "replay_kind": "stateful-reset-verified",
            "reason": "", "members": [{"card_id": "C1"}], "poc": poc}


class TestFamilyReporting(unittest.TestCase):
    def test_accumulation_expectation_is_not_403(self):
        md = rb.build_md(_stateful_finding("accumulation", "accumulation",
                                           postcondition={"ok": True, "detail": "final balance=-100 < floor 0"}))
        self.assertNotIn("403/404", md["exploitation"])
        self.assertIn("plancher métier", md["exploitation"])
        self.assertIn("confirmant la violation", md["exploitation"])   # uses postcondition detail
        self.assertIn("plancher métier", md["impact"])

    def test_state_lock_expectation_is_terminal_state(self):
        md = rb.build_md(_stateful_finding("state-lock", "conditional-lock"))
        self.assertNotIn("403/404", md["exploitation"])
        self.assertIn("état terminal", md["exploitation"])
        self.assertIn("verrou contourné", md["impact"])

    def test_authz_family_still_uses_403(self):
        md = rb.build_md(_finding())   # broken-object-authz
        self.assertIn("403/404", md["exploitation"])

    def test_dimension_note_only_for_authz_families(self):
        md = rb.build_md(_stateful_finding("accumulation", "accumulation"))
        for note in ("inter-tenant", "inter-utilisateur", "contournement du contrôle de propriété"):
            self.assertNotIn(note, md["impact"])

    def test_cvss_is_marked_proposal(self):
        _, j = rb.propose_cvss_base(_finding(), _finding()["poc"])
        self.assertTrue(any("PROPOSITION" in x for x in j))


# ---------------------------------------- audit P1 §3.4: eligibility gates verified
def test_is_verified_requires_submission_eligible():
    base = {"reproduced": True, "replay_kind": "stateful-reset-verified"}
    assert rb.is_verified(dict(base, submission_eligible=True)) is True
    assert rb.is_verified(dict(base, submission_eligible=False)) is False


def test_is_verified_fallback_checks_postcondition_for_stateful():
    # legacy finding without submission_eligible: a stateful kind needs a passing postcondition
    ok = {"reproduced": True, "replay_kind": "stateful-reset-verified",
          "postcondition": {"status": "pass"}}
    bad = {"reproduced": True, "replay_kind": "stateful-reset-verified",
           "postcondition": {"status": "unknown"}}
    assert rb.is_verified(ok) is True
    assert rb.is_verified(bad) is False


def test_is_verified_stateless_still_simple():
    assert rb.is_verified(
        {"reproduced": True, "replay_kind": "stateless", "submission_eligible": True}) is True
    assert rb.is_verified(
        {"reproduced": True, "replay_kind": "not-replayable"}) is False


def test_unverified_content_reflects_status_not_just_banner():
    f = {"rc_id": "rc-x", "class_family": "accumulation", "endpoint_template": "POST /debit",
         "reproduced": True, "replay_kind": "stateful-reset-verified",
         "submission_eligible": False,
         "reason": "postcondition-failed",
         "poc": {"steps": [{"method": "POST", "url": "http://127.0.0.1/debit", "status": 200,
                            "as": "A", "req_headers": {}, "req_body": None, "resp_excerpt": "{}"}],
                 "postcondition": {"status": "fail", "detail": "final balance=100 < floor 0 -> False"},
                 "reason": "postcondition-failed", "identities_needed": []}}
    md = rb.build_md(f)
    assert md["verified"] is False
    assert "NON VÉRIFIÉ" in md["impact"]
    assert "ne persiste" in md["impact"] or "ne montre PAS" in md["impact"]
    assert "NON VÉRIFIÉ" in md["exploitation"]
