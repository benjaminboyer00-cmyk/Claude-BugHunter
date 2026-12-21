# Itération 1 — Diagnostic des structures + plan technique

_Consolidation sémantique des findings + génération de preuves HTTP autonomes.
Document de conception. **Aucune implémentation lancée.** En attente de validation._

---

## Partie 1 — Diagnostic des structures existantes

### 1.1 `verdicts.json` (sortie de `cbh review`, écrite par `cmd_review` → `review.review_cards`)

Un verdict est un dict. Champs communs observés (Juice Shop + labs) :
`id, class, title, verdict, refutation_attempts, refutations_that_stuck, checks[],
reproducible, impact_demonstrated`. Selon la classe s'ajoutent :
- authz objet : `peer, third_party_owner, resource_owner_id, cross_tenant,
  intra_tenant_isolation, owner_tenant, peer_tenant` ;
- correlate : `via_id, sink`.
`checks[]` = liste de `{check, result(pass/fail/warn/na), detail}` — **lisible mais textuel**,
pas un transcript HTTP.

### 1.2 Cartes d'hypothèses (`hypotheses.json`, sortie de `cbh hypothesis`)

Champs : `id, class, title, observations, features, identities, resources, preconditions,
expected, suspect, discriminating_test, confirm_if, invalidate_if, impact, confidence,
compiled{bench, plan}, executable`. **Le `plan` compilé est l'ancrage exécutable.** Formes
relevées par classe :

| Classe | `plan` (clés) | Ancrage de la faille (sink/cible) |
|---|---|---|
| `horizontal-authz` | `targets[{url,method,owner,allowed}]` | `targets[0].url` (concret → à templatiser) |
| `missing-owner-check` | `sources, sink, owner, allowed` | `sink` (**déjà `…/{id}`**) |
| `divergent-authz` | `targets[]` (≥2 chemins) | le chemin qui accorde au non-propriétaire |
| `residual-access` | `principal, actor, capability{url,method,body}, control{url,…}, fact_sources[], governed` | `(capability.url, control.url)` |
| `conditional-lock` | `as, url, status_field, terminal, content_field, drive[]` | `(url, status_field)` |
| `accumulation` | `as, action, read, field, floor, repeats` | `(action, field)` |
| `business-invariant` | `steps[]` / cible PUT + invariants | `(url, invariant)` |

### 1.3 Mécanisme de vérification (`review.py`)

- `review_card(card, fetch, scope, allow_intrusive)` exécute le plan via une fonction `fetch`
  injectée, applique la **réfutation-d'abord**, renvoie `(verdict, checks, meta)`.
- **Rejouabilité native** : on peut **ré-appeler `review_card` avec un `fetch` enregistreur**
  pour (a) re-confirmer et (b) capturer le transcript — **sans modifier `review.py`**.
- Limite actuelle : `fetch` (dans `cbh/cli.py`, urllib l.184) **n'enregistre pas** les
  échanges ; aucun transcript requête/réponse n'est persisté (cf. audit §2).

### 1.4 Regroupement actuel = seulement dans le **scoreur** (indisponible en réel)

`report.json.per_item.cards[]` regroupe par endpoint+classe **via la vérité terrain**. Le
moteur lui-même n'a **aucun** clustering (cf. `review.py` l.22 « dedup left to human/ledger »).
Multiplicité mesurée : Juice Shop 8 cartes → 3 causes ; labs 9/9/3 cartes → 6/6/1 bugs.

---

## Partie 2 — Plan technique

### 2.1 Architecture (strictement additive)

- **Nouveau** `engine/consolidate.py` — pur, sans I/O réseau, testable.
- **Nouveau** `engine/test_consolidate.py`.
- **Nouveau** sous-commande `cbh consolidate` dans `cbh/cli.py` (ajout d'un `add_parser`, aucun
  changement des commandes existantes).
- **Inchangés** : `appmodel.py`, `invariants.py`, `hypothesis.py`, `stateful.py`, `review.py`,
  les 3 `app.py`, les 3 benchmarks. La capture de preuve réutilise `review.review_card` tel
  quel via un `fetch` enregistreur (wrapper externe).

### 2.2 Clé de cause racine (objectifs 1, 2, 4, 5)

`root_cause_key(card, verdict) -> (rc_id, explication)`.

La clé est un **tuple structuré**, jamais une simple URL :
```
rc = ( class_family , endpoint_template(s) , authz_dimension )
```
- `class_family` : `horizontal-authz` ∪ `missing-owner-check` → **`broken-object-authz`** (les
  deux prouvent le même défaut : lecture d'objet sans contrôle propriétaire sur un sink) ;
  `divergent-authz` → `divergent-authz` ; `residual-access` → `residual` ;
  `conditional-lock` → `state-lock` ; `accumulation` → `accumulation` ;
  `business-invariant` → `business`.
- `endpoint_template(s)` : le(s) endpoint(s) ancre(s) du tableau 1.2, **templatisés**
  (`templatize()` remplace tout segment numérique / UUID / hex long par `{id}`). Pour
  `residual`/`state-lock`/`accumulation`, c'est un tuple ordonné (capacité+contrôle, etc.).
- `authz_dimension` : `cross-tenant` | `intra-tenant` | `owner` (depuis `cross_tenant` /
  `intra_tenant_isolation` / `owner_tenant`), ou `n/a` pour les classes non-authz.

`rc_id` = hash court et **stable** de ce tuple (p.ex. `rc-` + sha1[:10] du tuple canonicalisé),
reproductible d'un run à l'autre.

**Garde-fous anti-fusion abusive (objectif 4) :**
- Deux cartes ne fusionnent **que** si `class_family` **ET** `endpoint_template` **ET**
  `authz_dimension` coïncident. Partager seulement l'URL (classes différentes) → **pas** de
  fusion. Partager seulement la classe (sinks différents) → **pas** de fusion.
- **Cas ambigu** (même endpoint + famille, dimension différente : p.ex. BOLA cross-tenant vs
  IDOR intra-tenant par-utilisateur sur le même `/x/{id}`) : **non fusionnés** (fix/impact
  distincts), mais reliés par un champ `related_rc_ids[]` + note. Documenté, jamais écrasé.

### 2.3 Sortie de consolidation (objectif 3 — provenance intégrale)

`consolidate(verdicts, hypotheses) -> findings[]`, chaque finding :
```json
{
  "rc_id": "rc-ab12cd34ef",
  "class_family": "broken-object-authz",
  "endpoint_template": "GET /rest/basket/{id}",
  "authz_dimension": "owner",
  "explanation": "3 cartes confirmées lisent une ressource d'objet via le même sink
                  sans contrôle propriétaire ; manifestations du même défaut.",
  "severity_hint": "...",
  "members": [
    {"card_id":"H1","class":"horizontal-authz","concrete_url":"…/basket/13","peer":"userB",
     "checks":[…],"verdict_meta":{…}},
    {"card_id":"H2", …}, {"card_id":"H4","via_id":"…", …}
  ],
  "representative": "H1",
  "related_rc_ids": []
}
```
Aucune preuve individuelle n'est perdue : `members[]` conserve `checks`, identités, URLs
concrètes et méta de verdict de **chaque** carte, avec sa provenance.

### 2.4 Preuve HTTP autonome (objectifs 6, 7, 8, 9)

`replay_and_capture(finding, hypotheses, make_fetch, allow_intrusive) -> (poc, reproduced)` :
1. prend la carte `representative` (+ plan) ;
2. construit un **`fetch` enregistreur** qui journalise chaque échange
   `method,url,headers,body → status, content-type, extrait de réponse` ;
3. ré-appelle `review.review_card(rep_card, recording_fetch, scope, allow_intrusive)` ;
4. `reproduced = (verdict == "confirmed")` → **aucun PoC émis sans reproduction** (contrainte) ;
5. le transcript capturé devient la PoC.

`poc` (dict + rendu Markdown) documente (objectif 7) :
`préconditions, identités nécessaires (noms + rôle, jetons expurgés), requêtes ordonnées,
réponses (status + extrait), impact (depuis `impact_demonstrated` + champs sensibles),
méthode de reproduction (commande `cbh` + ordre des étapes)`.

- **Expurgation (objectif 8)** : `redact()` masque `Authorization`/`Cookie`/`Set-Cookie` →
  `Bearer <redacted:userA>`, et les PII évidentes (email, hash, token) dans les corps/réponses,
  en gardant la structure. Les jetons ne sortent jamais en clair dans la PoC.
- **Remise à zéro (objectif 9)** : pour les classes stateful (`residual`, `state-lock`,
  `accumulation`), la PoC référence un `reset` (endpoint/relance du lab via `reset_state()` ;
  côté réel : note explicite « nécessite un état initial X, réappliquer avant rejeu »). Le
  champ `requires_reset: true` est porté par la PoC.

### 2.5 Surface CLI

`cbh consolidate --verdicts v.json --hypotheses h.json [--scope scope.md]
 [--replay --allow-intrusive --base URL] -o findings.json [--poc-dir poc/]`
- sans `--replay` : clustering + provenance + PoC *gabarit* (sans réponses live) ;
- avec `--replay` : rejeu live (cible locale autorisée), PoC vérifiées + `reproduced`.

### 2.6 Mesures obligatoires (émises par la commande + l'éval de test)

`consolidate` imprime un bloc `metrics` :
```
cartes_initiales            : N (confirmées en entrée)
causes_racines_consolidees  : K
regroupements_corrects      : (vs attendu, dans les tests)
fusions_abusives            : (vs attendu, dans les tests)
doublons_non_detectes       : (vs attendu, dans les tests)
pct_poc_rejouables          : reproduced / findings * 100
```
`correct / abusif / non détecté` se mesurent contre un **regroupement attendu** fourni par les
tests (dérivé des seedmaps + mapping manuel Juice Shop 8→3), pas par le moteur en prod.

### 2.7 Plan de test (`engine/test_consolidate.py`, objectif 10)

- **Doublons réels** : 8 cartes Juice Shop (fixture figée) → **3** causes ; basket H1/H2/H4
  ensemble, BasketItems H3/H5/H8 ensemble, Users H6/H7 ensemble. 0 fusion abusive.
- **Vulnérabilités indépendantes** : sinks différents (`/basket/{id}` vs `/api/Users/{id}`) →
  **jamais** fusionnés ; classes différentes sur même URL → séparés.
- **Cas ambigus** : même endpoint, dimension `cross-tenant` vs `intra-tenant` → séparés +
  `related_rc_ids` renseignés.
- **Expurgation** : aucune valeur `Authorization`/email/hash en clair dans une PoC rendue.
- **Reset** : une PoC stateful porte `requires_reset: true`.
- **% rejouables** : contre un **lab en mémoire** (comme `test_stateful`), déterministe, sans
  réseau → `reproduced` attendu = 100 % sur les cas confirmés fournis.
- **Non-régression** : `pytest engine/ tests/ benchlab/ benchlab2/ benchlab3/` reste vert ;
  les 3 benchmarks inchangés.

### 2.8 Contraintes respectées

Additif · L1–L4 et 3 benchmarks intacts · 0 API payante (tout déterministe) · rejeu seulement
en environnement autorisé (labs locaux / in-memory) · aucun PoC confirmé sans reproduction ·
aucun push.

### 2.9 Fichiers touchés

- **Créés** : `engine/consolidate.py`, `engine/test_consolidate.py`.
- **Modifié (additif)** : `cbh/cli.py` (un `add_parser("consolidate")` + `cmd_consolidate`).
- **Aucun autre fichier modifié.**

---

## Partie 3 — Questions ouvertes à trancher avant de coder

1. **Granularité du collapse authz** : fusionner `/rest/basket/{id}` et
   `/api/BasketItems/{id}` en un seul finding « BOLA panier » (plus proche d'un rapport
   humain) **ou** les garder distincts par sink (plus traçable) ? → proposé : **distincts par
   sink**, avec un champ `cluster_hint` pour suggérer un regroupement de rapport.
2. **Rendu PoC** : Markdown autonome par finding (proposé) suffit, ou aussi un `curl` littéral
   par étape ? → proposé : **les deux** (bloc `curl` expurgé + Markdown).
3. **`--replay` obligatoire ?** → proposé : optionnel, mais `pct_poc_rejouables` n'est calculé
   qu'avec `--replay` (sinon marqué `n/a`).

_En attente de ta validation (et de tes réponses à la Partie 3) avant d'implémenter._
