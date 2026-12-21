# Itération 2 — Résultats : pont verdicts → consolidate → rapports H1 / YesWeHack

_Pont déterministe finding consolidé → draft HackerOne / YesWeHack. Implémenté, testé, non poussé._

## Livrables (additifs)
- **`engine/report_bridge.py`** (nouveau, pur, stdlib) : `title`, `build_md`, `propose_cvss_base`,
  rendu des 7 sections YWH à partir des seules preuves. Zéro I/O, zéro réseau, zéro API payante.
- **`cbh/cli.py`** : branche **`yeswehack`** dans `render_report` (structure skill `ywh:write`) ;
  bandeau **NON VÉRIFIÉ** quand `md["verified"] is False` ; `--platform` accepte `yeswehack`/`ywh` ;
  `cbh consolidate --emit-reports {h1,yeswehack} --report-dir --reporter`.
- **`engine/test_report_bridge.py`** : 14 tests.
- **Inchangés** : moteur L1-L4, `consolidate` (sortie existante préservée), les 3 benchmarks.

## Décisions appliquées (validées avant code)
1. Point d'entrée : `cbh consolidate --emit-reports`. 2. Non rejouables → **stub marqué NON VÉRIFIÉ**
portant la raison, jamais soumissible. 3. CVSS : **vecteur partiel fondé** (AV/AC/PR/UI/S observés),
C/I/A laissés `(à scorer)`.

## Contrainte centrale tenue : zéro fabrication
- Chaque section dérive du finding + transcript + `verdict_checks`. Impact = reformulation de
  l'observé (`poc["impact"]`), jamais d'extrapolation ; test `test_no_theoretical_impact_language`
  interdit could/may/potential/pourrait/… dans toutes les sections générées.
- Jugement hunter isolé en marqueurs explicites `(à compléter — hunter)` (impact métier chiffré,
  C/I/A). Jamais de texte plausible à la place.
- Redaction PoC conservée : test vérifie absence d'email en clair, de JWT (`eyJ`), de `Bearer `.

## Gating par rejouabilité (vérifié par test + run CLI réel)

| `replay_kind` | Sortie |
|---|---|
| `stateless`, `stateful-reset-verified` | draft **soumissible** |
| `stateful-no-reset`, `dry-run`, `not-replayable` | **stub** bandeau NON VÉRIFIÉ + raison |

Un finding écrit à la main (sans clé `verified`) ne déclenche **jamais** le bandeau
(`test_verified_hand_written_finding_no_banner`) → aucune régression du `cbh report` existant.

## Démonstration CLI réelle
- **Run CLI `cbh consolidate --dry-run --emit-reports yeswehack`** (2 verdicts confirmés) : 2 cartes
  → 2 causes racines → 2 **stubs** NON VÉRIFIÉS écrits (`rc-*.yeswehack.md`), bandeau + raison présents.
- **Draft soumissible** rendu depuis un finding reproduit (reproduction live validée en itér. 1/1.1) :
  7 sections conformes, PoC = curl expurgé + réponse observée, Exploitation atomique avec préconditions
  et attendu/observé, Impact borné à l'observé + marqueur hunter, CVSS `AV:N/AC:L/PR:L/UI:N/S:U/C:?/I:?/A:?`
  justifié métrique par métrique, provenance `2 carte(s) : H1, H7`.

## Mesures
- Tests pont : **14 passed**. Suite complète : **881 passed, 166 subtests** (867 → 881, +14).
- Self-tests `report_bridge` / `consolidate` / `review` OK.
- Fidélité Impact : 100 % des phrases d'Impact tracent à `poc["impact"]`/`verdict_checks` (par construction
  + test) ; 0 formulation théorique générée.
- H1 et YWH rendus pour le même finding (deux structures correctes).

## Limites honnêtes
- `title`/`asset` retombent sur `endpoint_template` ; si une carte n'a pas d'ancre endpoint
  (ex. certaines cartes `correlate` mal formées), le libellé peut être tronqué (« GET  »). Les cartes
  réelles du moteur portent un endpoint ; à durcir si une carte sans ancre apparaît en prod.
- `_discovery`/`_exploitation` sont des gabarits factuels concis : volontairement sobres (lab-notes),
  le hunter enrichit le narratif de découverte s'il le souhaite — le pont ne l'invente pas.
- CVSS : seules les métriques réseau/interaction/privilège sont posées ; C/I/A et le score final
  restent au hunter (anti-overclaim, Environnemental jamais posé).
- Remediation/References : jamais auto-ajoutées (optionnelles selon le skill).

## Contraintes respectées
Additif · 0 API payante · 3 benchmarks intacts · aucun rapport soumissible sans reproduction vérifiée ·
redaction préservée · **aucun push**.
