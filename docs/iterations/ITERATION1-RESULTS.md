# Itération 1 — Résultats

_Consolidation sémantique + PoC HTTP autonomes. Implémenté, testé, non poussé._

## Livrables (strictement additifs)
- **`engine/consolidate.py`** (nouveau) — clustering par cause racine + rejeu/capture PoC.
- **`engine/test_consolidate.py`** (nouveau) — 9 tests.
- **`cbh/cli.py`** — sous-commande `cbh consolidate` (ajout seul ; aucune commande modifiée).
- **Inchangés** : `appmodel/invariants/hypothesis/stateful/review`, les 3 `app.py`, les 3 benchmarks.

## Mesures obligatoires

| Jeu de données | Cartes initiales (confirmées) | Causes racines | Regroupements corrects | Fusions abusives | Doublons non détectés | % PoC rejouables |
|---|:--:|:--:|:--:|:--:|:--:|:--:|
| benchlab | 9 | **6** | 6 | 0 | 0 | **100 %** (lab reset) / 66,7 % (lab muté) |
| benchlab2 | 9 | **6** | 6 | 0 | 0 | **100 %** (lab reset) / 66,7 % (lab muté) |
| benchlab3 | 3 | **1** | 1 | 0 | 0 | **100 %** |
| Juice Shop | 8 | **3** | 3 | 0 | 0 | n/a (jetons expirés — clustering dry-run) |

- **Causes racines** : correspondent exactement à la vérité terrain (6/6 bugs seedés par lab,
  1 pour lab3, 3 pour Juice Shop). Chaque bug seedé = 1 finding ; aucune fusion abusive
  (aucun finding ne mélange deux bugs), aucun doublon manqué (aucun bug éclaté sur 2 findings).
- **% PoC rejouables** : 100 % quand le rejeu s'exécute sur un **état propre** (reset). Le
  66,7 % observé venait du rejeu sur un lab déjà muté par l'étape `review` du pipeline — les
  findings stateful (qui partagent l'état) exigent un reset avant rejeu. Le flag
  `requires_reset` est émis ; le câblage d'un reset automatique par rejeu est un raffinement
  (voir Limites).
- **Regroupements corrects / abusifs / manqués** : vérifiés par `consolidate.evaluate()` dans
  les tests (fixture Juice Shop 8→3 = 3 / 0 / 0) et par les scénarios doublons/indépendants/ambigus.

## Collapse Juice Shop (le point clé de l'audit)
8 cartes confirmées → **3 causes racines** : `GET /rest/basket/{id}` (4 cartes),
`GET /api/BasketItems/{id}` (2), `GET /api/Users/{id}` (2). Les cartes `correlate`
(`missing-owner-check`) fusionnent avec les `horizontal-authz` du **même sink**. Aucune fusion
sur URL/classe/ressource seule.

## Garde-fous de fusion (objectif 4) — vérifiés par tests
- Même URL, **classes/familles différentes** → **non fusionnés** (`test_same_url_different_class_not_merged`).
- Même endpoint, **dimension authz différente** (cross-tenant vs intra-tenant) → **non
  fusionnés, mais reliés** via `related_rc_ids` (`test_ambiguous_...`).
- Fusion **uniquement** si famille + endpoint ancre + dimension coïncident.

## Provenance & preuves (objectifs 3, 6, 7, 8)
- Chaque finding conserve `members[]` : toutes les cartes membres avec leurs `checks`, URL
  concrète, pair, méta de verdict — **aucune preuve perdue**.
- PoC autonome par finding : préconditions, identités nécessaires, requêtes (curl expurgé),
  réponses observées, impact, reproduction. **Émis uniquement si le rejeu reproduit** (rejeu
  obligatoire — décision opérateur).
- **Expurgation** (objectif 8) : `Authorization/Cookie`, emails, JWT, hashes masqués
  (`test_poc_redacts_secrets_and_pii`).
- **Reset** (objectif 9) : `requires_reset: true` porté par les PoC stateful
  (`test_stateful_finding_requires_reset`).

## Identifiant stable (objectif 5)
`rc_id = "rc-" + sha1(famille, endpoint templatisé, dimension)[:10]` — identique d'un run à
l'autre (`test_rc_id_is_stable`).

## Non-régression & contraintes
- Suite : **860 passed, 166 subtests** (851 + 9 nouveaux). Self-tests `review`/`consolidate` OK.
- Les 3 benchmarks inchangés (6/6, 6/6, 1/1). 0 API payante. Rejeu uniquement en labo local /
  in-memory. Aucun finding émis sans reproduction. **Aucun push.**

## Limites constatées (honnêtes, pour la suite)
1. **Reset automatique par rejeu non câblé** : `cbh consolidate --replay` rejoue sur l'état
   courant. Pour un % fiable sur findings stateful, il faut un lab propre (ou un hook de reset
   avant chaque rejeu stateful). Mesuré : 100 % avec reset, 66,7 % sans.
2. **Rejeu live obligatoire** = nécessite la cible UP et des identités valides (jetons Juice
   Shop expirent ~6 h). Sans cela, seul `--dry-run` (clustering, non vérifié) est possible.
3. **`cluster_hint`** regroupe par famille, mais ne propose pas encore de fusion inter-sinks de
   haut niveau (décision retenue : rester distinct par sink).
4. **Preuve = transcript du rejeu** : fidèle, mais ne remplace pas une capture Burp complète
   (en-têtes de réponse non intégralement conservés ; extrait de corps à 400 car.).
