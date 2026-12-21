# Itération 2 — Diagnostic + plan : pont verdicts → consolidate → rapports H1 / YesWeHack

_Rien n'est encore codé. Diagnostic des structures existantes, puis plan. En attente de validation._

## Partie 1 — Diagnostic des structures existantes

### 1.1 Ce qui existe déjà (à réutiliser, ne pas réinventer)

| Élément | Fichier / fonction | Rôle réel | Verdict |
|---|---|---|---|
| Générateur de draft | `cbh/cli.py` → `render_report(md, platform, reporter)` | Rend un draft **par plateforme** depuis un dict `md` | ✅ réutilisable |
| Plateformes supportées | `render_report` branches | `h1`/`hackerone`, `bugcrowd`, `intigriti`, `immunefi` | ⚠ **pas de `yeswehack`** |
| Parse d'un finding `.md` | `cli.parse_finding_metadata` | Lit frontmatter + sections d'un `.md` **écrit à la main** | ✅ (entrée humaine) |
| Sous-commande | `cbh report <finding.md> --platform … --reporter …` | Humain écrit le `.md`, draft sorti | ✅ |
| Discipline reporter | `--reporter` / `CBH_REPORTER` / placeholder | Jamais le login OS dans un draft public (#190) | ✅ à conserver |
| Rendu PoC consolidé | `engine/consolidate.py` → `build_poc`, `render_poc_markdown` | PoC autonome **expurgé** (steps curl, identités, reset) | ✅ source de vérité |
| Recherche H1 | `mcp/hackerone/server.py` | **Read-only** (scope, rapports divulgués) — ne génère rien | hors sujet ici |
| Skill structure YWH | `…/ywh/1.0.0/skills/write/SKILL.md` | 7 sections ordonnées + champs form | ✅ gabarit cible |

### 1.2 Le pont qui MANQUE (cœur de l'itération 2)

- `render_report` consomme un `md` **plat** (`title/severity/summary/steps/impact/remediation/asset`)
  **écrit à la main**. Rien ne convertit un **finding consolidé** (sortie itér. 1/1.1) en ce `md`.
- Un finding consolidé porte des champs riches et **prouvés** :
  `rc_id`, `class_family`, `authz_dimension`, `endpoint_template`, `explanation`, `members[]`
  (provenance), et un `poc` : `preconditions`, `identities_needed`, `steps[]` (method/url/headers/
  body/status/resp_excerpt **expurgés**), `impact` (phrase déterministe factuelle), `requires_reset`,
  `verdict_checks`, et depuis l'itér. 1.1 `replay_kind` ∈ {stateless, stateful-reset-verified,
  stateful-no-reset, dry-run, not-replayable} + `reason` + `initial_state`/`final_state`.
- **Donc** : le pont = `finding+poc → sections de rapport`, fidèle aux seules preuves, pour **H1 et YWH**.

### 1.3 Structure YWH cible (skill `ywh:write`, corps markdown)

1. Description (1-3 phrases factuelles, pas de CWE inline) · 2. Vulnerability discovery ·
3. Proof of Concept (requêtes brutes/curl expurgés, minimal) · 4. Exploitation (étapes atomiques,
préconditions en tête, attendu vs observé) · 5. Impact (**uniquement démontré**, jamais « could/may »)
· 6. Remediation *(optionnel)* · 7. References *(optionnel, souvent omis)*.
Champs form (hors corps) : Title `<classe> in <endpoint> via <dim>`, Asset, Severity/CVSS 3.1 Base only.

## Partie 2 — Contrainte centrale : zéro fabrication

Le pont est **déterministe et ne produit que ce que le moteur a prouvé** :
- **Description / Discovery / PoC / Exploitation / Impact** dérivées du transcript + `verdict_checks`.
- **Impact** = reformulation de ce qui a été observé (inter-identité, champ sensible exposé/non),
  jamais d'extrapolation (pas d'ATO si seule une lecture a été prouvée).
- Tout ce qui exige le jugement du hunter (CVSS final, impact métier au-delà de l'observé, remediation
  stack-specific) sort comme **marqueur explicite `(à compléter — jugement hunter)`**, jamais rempli
  d'un texte plausible. Respecte « propose, n'impose pas » : le hunter reste auteur et défend chaque phrase.

### 2.1 Gating par rejouabilité (qui devient un rapport)

| `replay_kind` | Rapport émis ? |
|---|---|
| `stateless`, `stateful-reset-verified` | ✅ draft **soumissible** (reproduction vérifiée) |
| `stateful-no-reset` | ⚠ draft **marqué NON vérifié** (bandeau), non soumissible tel quel |
| `dry-run`, `not-replayable` | ❌ **aucun** draft soumissible (au plus un stub marqué, ou refus) |

Aligné sur la règle workspace : *un PoC n'est valide que si un triageur sans contexte peut le rejouer*.

## Partie 3 — Plan technique (additif, 0 API payante, 3 benchmarks intacts)

### 3.1 Nouveau module `engine/report_bridge.py` (pur, sans I/O réseau)
- `report_sections(finding, poc, program=None) -> dict` : construit les 7 sections YWH **et** le `md`
  plat pour `render_report` (H1), à partir des seules preuves. Titre déterministe. Préconditions →
  tête d'Exploitation. Steps curl expurgés → PoC. `verdict_checks` → attendu/observé. `impact` moteur
  → Impact (sans extrapolation). Provenance (`members`, `rc_id`) → note de regroupement.
- `propose_cvss_base(finding, poc) -> (vector_partiel, justifs)` : ne pose **que** les métriques
  déterministiquement fondées (AV:N, UI:N, PR selon identités requises) ; C/I/A laissés `(à scorer)`.
  Jamais de score final auto (anti-overclaim, Environmental laissé vide).

### 3.2 `cbh/cli.py` (additif)
- `render_report` : **ajouter la branche `yeswehack`/`ywh`** (7 sections du skill) ; conserver h1/bugcrowd/…
- `--platform` : ajouter `yeswehack`, `ywh` aux `choices` ; alias `ywh`→`yeswehack`.
- `cbh consolidate` : option `--emit-reports {h1,yeswehack}` + `--report-dir` → pour chaque finding
  **soumissible** (gating 2.1), écrire un draft via `report_bridge` + `render_report`. Les non-soumissibles
  listés avec leur `reason`, non écrits (ou stub marqué). N'altère pas la sortie consolidate existante.

### 3.3 Tests (ajout, sans toucher aux 3 benchmarks)
- Pont : finding stateless → draft YWH 7 sections présentes, Title bien formé, PoC = steps expurgés.
- Fidélité : **aucun** « could/may/potentiellement » généré ; Impact ⊆ ce qui est dans `verdict_checks`.
- Redaction préservée : aucun token/email/JWT/hash dans le draft.
- Gating : `not-replayable`/`dry-run` → pas de draft soumissible ; `stateful-no-reset` → bandeau NON vérifié.
- H1 vs YWH : même finding, deux structures correctes ; reporter depuis `--reporter`/`CBH_REPORTER`.
- CVSS : seules les métriques fondées posées, C/I/A restent `(à scorer)`.
- Non-régression : suite complète (actuel **867 passed**) inchangée.

### 3.4 Mesures livrées
- # findings soumissibles vs retenus (par `replay_kind`), par lab + Juice Shop.
- % drafts dont chaque phrase d'Impact trace à une preuve (`verdict_checks`/transcript) = cible 100 %.
- # marqueurs `(à compléter)` par draft (transparence du jugement laissé au hunter).

## Partie 4 — Décisions à valider (avant tout code)
Voir les questions ci-dessous : point d'entrée du pont, gating des non-vérifiés, et niveau du CVSS proposé.
