#!/usr/bin/env python3
"""
report_bridge — itération 2 : pont déterministe finding consolidé → sections de rapport
(HackerOne / YesWeHack). Pur : aucune I/O, aucun réseau, aucune API payante.

Principe directeur : ZÉRO fabrication. Chaque phrase du rapport dérive d'une preuve réelle
portée par le finding et sa PoC (transcript rejoué, `verdict_checks`, provenance). Tout ce qui
relève du jugement du hunter (CVSS final, impact métier au-delà de l'observé, remédiation
stack-specific) sort comme marqueur explicite « (à compléter — hunter) », jamais rempli d'un
texte plausible. La redaction appliquée dans la PoC (tokens/PII/JWT/hash) est conservée telle quelle.

Un rapport n'est « soumissible » que si la reproduction a été vérifiée :
replay_kind ∈ {stateless, stateful-reset-verified}. Sinon le pont produit un STUB marqué
NON VÉRIFIÉ portant la raison, jamais présenté comme soumissible.
"""

VERIFIED_KINDS = {"stateless", "stateful-reset-verified"}

# famille de cause racine (consolidate._FAMILY) -> libellé classe lisible
_VULN_LABEL = {
    "broken-object-authz": "Broken object-level authorization",
    "divergent-authz": "Divergent authorization across endpoints",
    "residual": "Residual access after privilege change",
    "state-lock": "State-lock bypass (terminal-state mutation)",
    "accumulation": "Unbounded accumulation past documented floor",
    "business": "Business-invariant violation",
}

_DIM_NOTE = {
    "cross-tenant": "franchissement de frontière inter-tenant",
    "intra-tenant": "franchissement inter-utilisateur au sein d'un même tenant",
    "owner": "contournement du contrôle de propriété",
    "n/a": "",
}

# What SHOULD have happened, per root-cause family (used in the Exploitation step's
# expected-vs-observed). Only the authz families expect a 403/404 refusal.
_EXPECTED_BY_FAMILY = {
    "broken-object-authz": "la ressource d'une autre identité aurait dû être refusée (403/404)",
    "divergent-authz": "l'accès refusé sur un endpoint équivalent aurait dû l'être ici aussi (403/404)",
    "residual": "après le changement d'autorisation, l'accès résiduel aurait dû être refusé (403)",
    "state-lock": "une ressource en état terminal ne devait plus être modifiable ; la mutation "
                  "aurait dû être refusée",
    "accumulation": "l'action répétée ne devait pas franchir le plancher métier ; la valeur "
                    "n'aurait pas dû passer sous le seuil",
    "business": "l'invariant métier déclaré aurait dû rester respecté",
}

# Impact wording per family — strictly what the replay demonstrated, no extrapolation.
_IMPACT_BY_FAMILY = {
    "broken-object-authz": "Accès à un objet détenu par une autre identité, démontré par le rejeu",
    "divergent-authz": "Autorisation incohérente entre endpoints équivalents, démontrée par le rejeu",
    "residual": "Accès résiduel conservé après le changement d'autorisation, démontré par le rejeu",
    "state-lock": "Mutation d'une ressource en état terminal (verrou contourné), démontrée par le rejeu",
    "accumulation": "Franchissement du plancher métier par répétition d'une action légitime, "
                    "démontré par le rejeu",
    "business": "Violation d'un invariant métier, démontrée par le rejeu",
}


_STATEFUL_VERIFIED = "stateful-reset-verified"


def is_verified(finding):
    """A finding is reportable as VERIFIED only when it was reproduced, its replay_kind
    is allowed, AND it is submission-eligible end-to-end (§3.4). For a stateful finding
    the postcondition must have been evaluated and PASSED. Fail-closed: a finding that
    predates eligibility tracking (no submission_eligible / no postcondition on a
    stateful kind) is NOT treated as verified — the bridge still emits a stub, but it
    carries the NON VÉRIFIÉ banner and is never presented as submissible."""
    if finding.get("replay_kind") not in VERIFIED_KINDS or not finding.get("reproduced"):
        return False
    # Explicit eligibility wins when present.
    elig = finding.get("submission_eligible")
    if elig is not None:
        return bool(elig)
    # Fallback for findings produced before submission_eligible existed:
    if finding.get("replay_kind") == _STATEFUL_VERIFIED:
        pc = _finding_postcondition(finding)
        return pc.get("status") == "pass"
    return True


def _finding_postcondition(finding):
    pc = finding.get("postcondition")
    if isinstance(pc, dict):
        return pc
    return (finding.get("poc") or {}).get("postcondition") or {}


# --------------------------------------------------------------------- title ---
def title(finding):
    label = _VULN_LABEL.get(finding.get("class_family"), finding.get("class_family") or "Finding")
    ep = finding.get("endpoint_template") or "(endpoint)"
    dim = finding.get("authz_dimension") or "n/a"
    t = f"{label} in {ep}"
    if dim and dim != "n/a":
        t += f" ({dim})"
    return t[:99]


# ------------------------------------------------------------------- curl/PoC --
def _curl(step):
    parts = [f"curl -X {step['method']} '{step['url']}'"]
    for k, v in (step.get("req_headers") or {}).items():
        parts.append(f"-H '{k}: {v}'")
    if step.get("req_body") is not None:
        parts.append(f"--data '{step['req_body']}'")
    return " ".join(parts) + f"   # -> {step['status']}"


def _poc_block(poc):
    """Raw, minimal, already-redacted curl transcript. Nothing invented."""
    if not poc or not poc.get("steps"):
        return "_(reproduction non vérifiée — aucun transcript ; voir le bandeau en tête.)_"
    lines = ["```bash"]
    for s in poc["steps"]:
        who = s.get("as")
        lines.append(f"# identité : {who}" if who else "#")
        lines.append(_curl(s))
    lines.append("```")
    # réponses observées (excerpt expurgé), pour que le triageur voie le delta sans rejouer
    seen = [s for s in poc["steps"] if s.get("resp_excerpt")]
    if seen:
        lines.append("")
        lines.append("Réponses observées (expurgées) :")
        lines.append("```")
        for s in seen:
            lines.append(f"{s['method']} {s['url']} [{s.get('as')}] -> {s['status']} : {s['resp_excerpt']}")
        lines.append("```")
    return "\n".join(lines)


# --------------------------------------------------------------- body sections --
def _description(finding):
    label = _VULN_LABEL.get(finding.get("class_family"), finding.get("class_family"))
    ep = finding.get("endpoint_template")
    dim = finding.get("authz_dimension") or "n/a"
    note = _DIM_NOTE.get(dim, "")
    s = f"{label} sur `{ep}`."
    if note:
        s += f" La reproduction démontre un {note}."
    return s


def _discovery(finding, poc):
    """Narratif factuel dérivé des cartes membres et des vérifications du verdict."""
    members = finding.get("members") or []
    n = len(members)
    bits = [f"{n} carte(s) confirmée(s) regroupée(s) sur la même cause racine "
            f"({finding.get('class_family')} / {finding.get('endpoint_template')})."]
    m0 = members[0] if members else {}
    if m0.get("peer") or m0.get("via_id"):
        bits.append(f"Le rejeu croise les identités (ressource détenue par "
                    f"{m0.get('resource_owner_id') or 'A'}, requête émise par "
                    f"{m0.get('peer') or m0.get('via_id') or 'B'}).")
    if poc and poc.get("verdict_checks"):
        bits.append("Vérifications du verdict : " + " ; ".join(str(c) for c in poc["verdict_checks"][:6]) + ".")
    return " ".join(bits)


def _exploitation(finding, poc):
    lines = []
    # préconditions en tête (règle ywh:write)
    pre = (poc or {}).get("preconditions") or finding.get("preconditions") or []
    idents = (poc or {}).get("identities_needed") or []
    pre_line = "Préconditions : "
    if idents:
        pre_line += "identités requises — " + ", ".join(
            f"{i.get('name')}{' (authentifiée)' if i.get('token') else ''}" for i in idents) + ". "
    else:
        pre_line += "aucune identité particulière. "
    if pre:
        pre_line += "Préconditions d'état : " + " ; ".join(str(p) for p in pre) + ". "
    if (poc or {}).get("requires_reset") or finding.get("requires_reset"):
        pre_line += "État initial à rétablir avant rejeu (finding stateful)."
    lines.append(pre_line.strip())
    lines.append("")
    steps = (poc or {}).get("steps") or []
    if not steps:
        lines.append("1. _(étapes indisponibles : reproduction non vérifiée — voir le bandeau.)_")
        return "\n".join(lines)
    for i, s in enumerate(steps, 1):
        lines.append(f"{i}. En tant que `{s.get('as')}` : `{s['method']} {s['url']}` "
                     f"→ observé **{s['status']}**.")
    # attendu vs observé, propre à la famille de cause racine (plus de 403/404 systématique)
    fam = finding.get("class_family")
    expected = _EXPECTED_BY_FAMILY.get(fam, "le contrôle déclaré aurait dû empêcher cette action")
    pc = (poc or {}).get("postcondition") or {}
    observed = (f"état final confirmant la violation — {pc['detail']}"
                if pc.get("ok") and pc.get("detail")
                else "l'action a abouti (voir les statuts ci-dessus)")
    lines.append(f"{len(steps)+1}. Attendu : {expected}. Observé : {observed}.")
    return "\n".join(lines)


def _unverified_note(finding, poc):
    """A plain statement of why this draft is NOT verified — so the body never claims a
    confirmed exploit. Reflects the real reason (postcondition failed/unknown, no reset,
    not reproduced)."""
    reason = (finding.get("reason") or (poc or {}).get("reason") or "").lower()
    pc = (poc or {}).get("postcondition") or finding.get("postcondition") or {}
    if "postcondition-failed" in reason or pc.get("status") == "fail":
        why = ("l'état final ne montre PAS la violation persister "
               f"({pc.get('detail', 'postcondition non satisfaite')}). "
               "L'exploitation n'est donc pas démontrée de bout en bout.")
    elif "postcondition-unknown" in reason or pc.get("status") == "unknown":
        why = ("la postcondition n'a pas pu être évaluée "
               f"({pc.get('detail', 'vérification finale indisponible')}). "
               "La persistance de la violation n'est pas prouvée.")
    elif finding.get("replay_kind") == "stateful-no-reset":
        why = ("finding stateful rejoué SANS reset vérifié : l'état initial propre et la "
               "persistance de l'effet ne sont pas garantis.")
    elif not finding.get("reproduced"):
        why = "le rejeu n'a pas reproduit le verdict L4."
    else:
        why = f"non éligible à la soumission (raison : {reason or 'non précisée'})."
    return ("> **STATUT : NON VÉRIFIÉ — brouillon, ne pas soumettre en l'état.** "
            + why + " Verdict L4 d'origine conservé pour investigation ; "
            "le contenu ci-dessous décrit une HYPOTHÈSE à confirmer, pas une preuve.")


def _impact(finding, poc):
    """Uniquement ce qui a été démontré, formulé par famille. Aucune extrapolation, aucun 'could/may'."""
    fam = finding.get("class_family")
    out = _IMPACT_BY_FAMILY.get(fam) or (poc or {}).get("impact") or "Violation confirmée par le rejeu"
    # la dimension n'a de sens que pour les familles d'autorisation
    if fam in ("broken-object-authz", "divergent-authz"):
        note = _DIM_NOTE.get(finding.get("authz_dimension") or "n/a", "")
        if note:
            out += f" ({note})"
    # détail factuel du moteur, s'il ajoute une précision observée (champ sensible exposé, etc.)
    moteur = (poc or {}).get("impact")
    if moteur and "sensible" in moteur:
        out += " ; " + moteur.split(";")[-1].strip()
    out += ("\n\n_(Impact métier chiffré — nombre d'objets/comptes réellement atteignables, "
            "sensibilité exacte de la donnée — à compléter par le hunter à partir du périmètre réel.)_")
    return out


# ------------------------------------------------------------------- CVSS base --
def propose_cvss_base(finding, poc):
    """Pose UNIQUEMENT les métriques déterministiquement fondées par les preuves.
    C/I/A laissés à scorer par le hunter (anti-overclaim ; Environnemental jamais posé)."""
    steps = (poc or {}).get("steps") or []
    as_labels = {s.get("as") for s in steps}
    idents = (poc or {}).get("identities_needed") or []
    # PR : N uniquement si une étape vulnérable agit SANS authentification (observé).
    # Si une identité authentifiée est requise, le niveau de privilège n'est PAS établi par
    # la seule présence d'une authentification -> PR laissé à scorer (?), jamais présumé L.
    if "unauth" in as_labels or not idents:
        pr, pr_j = "N", "aucune authentification nécessaire pour l'étape vulnérable (observé)"
    else:
        pr, pr_j = "?", ("authentification requise, mais le niveau de privilège n'est pas établi "
                         "par l'observation — à scorer (N si tout compte suffit, L/H selon le rôle réel)")
    vector = f"AV:N/AC:L/PR:{pr}/UI:N/S:U/C:?/I:?/A:?"
    justifs = [
        "PROPOSITION à valider — seules les métriques observées sont posées ; "
        "ne pas soumettre sans contrôler chaque métrique et compléter C/I/A.",
        "AV:N — endpoint HTTP accessible par le réseau (observé)",
        "AC:L — rejeu direct, sans condition particulière (observé)",
        f"PR:{pr} — {pr_j}",
        "UI:N — aucune interaction victime dans le rejeu (observé)",
        "S:U — pas de franchissement de périmètre de sécurité démontré",
        "C:? / I:? / A:? — à scorer par le hunter selon la donnée/action réellement exposée",
    ]
    return vector, justifs


# ----------------------------------------------------------------- assemblage --
def build_md(finding, program=None):
    """Construit le dict `md` consommé par cli.render_report (H1 et YesWeHack).
    `finding` est un finding consolidé (avec éventuellement finding['poc'])."""
    poc = finding.get("poc")
    verified = is_verified(finding)
    cvss_vec, cvss_j = propose_cvss_base(finding, poc)
    asset = (program or {}).get("asset") if program else None
    if not asset and poc and poc.get("steps"):
        asset = poc["steps"][0].get("url")
    exploitation = _exploitation(finding, poc)
    impact = _impact(finding, poc)
    # §3.5: the CONTENT of a non-verified draft must reflect the real status, not merely
    # carry a banner over text that asserts the exploit is confirmed.
    if not verified:
        note = _unverified_note(finding, poc)
        exploitation = note + "\n\n" + exploitation
        impact = note + "\n\n" + impact
    poc_block = _poc_block(poc)
    md = {
        "title": title(finding),
        "severity": "(à évaluer — voir vecteur CVSS)",
        "asset": asset or finding.get("endpoint_template") or "(à préciser)",
        "summary": _description(finding),
        "discovery": _discovery(finding, poc),
        "poc": poc_block,
        "exploitation": exploitation,
        # pour la structure H1 (summary/steps/impact), on combine exploitation + PoC
        "steps": exploitation + "\n\n" + poc_block,
        "impact": impact,
        "remediation": None,              # optionnel : jamais auto-rempli
        "cvss": cvss_vec,
        "cvss_justif": cvss_j,
        "rc_id": finding.get("rc_id"),
        "provenance": f"{len(finding.get('members') or [])} carte(s) : "
                      + ", ".join(m.get("card_id") for m in (finding.get("members") or [])),
        "verified": verified,
        "replay_kind": finding.get("replay_kind"),
        "reason": finding.get("reason") or (poc or {}).get("reason") or "",
    }
    return md


if __name__ == "__main__":  # self-test hors-ligne, sans réseau
    f = {
        "rc_id": "rc-abc1234567", "class_family": "broken-object-authz",
        "endpoint_template": "GET /api/Users/{id}", "authz_dimension": "cross-tenant",
        "reproduced": True, "replay_kind": "stateless",
        "members": [{"card_id": "H1", "peer": "B", "resource_owner_id": "A"}],
        "poc": {
            "preconditions": [], "requires_reset": False,
            "identities_needed": [{"name": "B", "token": "<redacted>"}],
            "verdict_checks": ["B lit la ressource de A -> 200"],
            "impact": "Lecture/action inter-identité démontrée ; champ sensible exposé",
            "steps": [{"method": "GET", "url": "http://127.0.0.1/api/Users/26",
                       "req_headers": {"Authorization": "<redacted:B>"}, "req_body": None,
                       "status": 200, "resp_excerpt": "{\"email\":\"<redacted-email>\"}", "as": "B"}],
        },
    }
    md = build_md(f)
    assert md["verified"] is True
    assert md["title"].startswith("Broken object-level authorization in GET /api/Users/{id}")
    assert "could" not in md["impact"].lower() and "may " not in md["impact"].lower()
    assert "<redacted-email>" in md["poc"] and "@" not in md["poc"].split("redacted-email")[0][-40:]
    assert md["cvss"].startswith("AV:N/AC:L/PR:?/UI:N/S:U/C:?")
    # non vérifié -> pas de transcript, PoC marquée
    f2 = dict(f); f2["reproduced"] = False; f2["replay_kind"] = "not-replayable"; f2.pop("poc")
    md2 = build_md(f2)
    assert md2["verified"] is False and "non vérifiée" in md2["poc"]
    print("report_bridge self-test OK:", md["title"])
