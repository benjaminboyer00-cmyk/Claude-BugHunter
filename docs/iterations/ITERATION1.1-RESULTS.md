# Itération 1.1 — Résultats (rejeu stateful fiable)

_Reset automatique lab-only + vérification d'état avant/après rejeu. Implémenté, testé,
non poussé._

## Livrables (additifs)
- `engine/consolidate.py` : `is_lab_host`, `targets_all_lab`, `class LabReset`,
  `_initial_state_ok`, `_final_snapshot`, `_primary_probe` ; `replay_and_capture()` et
  `consolidate()` gagnent un paramètre `reset=None` (défaut neutre → comportement 1.0 inchangé).
- `engine/test_consolidate.py` : +7 tests 1.1 (lab stateful en mémoire).
- `cbh/cli.py` : `cbh consolidate --lab-reset-url/--lab-reset-method/--lab-reset-cmd`.
- **Inchangés** : `review/hypothesis/stateful/appmodel` et **les 3 `app.py`** (choix validé :
  hooks génériques, benchmarks intacts).

## Objectifs couverts
1. **Reset lab-only** : `LabReset` construit **uniquement** depuis une config explicite
   (`reset_fn` en test, `--lab-reset-url/-cmd` en CLI). Jamais implicite.
2. **Vérif état initial** : `_initial_state_ok` (GET lecture-seule) avant chaque PoC stateful.
3. **Reset avant chaque rejeu stateful** : dans `replay_and_capture`, famille stateful + reset
   → `reset.reset()` puis vérif initiale puis rejeu.
4. **Refus** si reset échoue (`not-replayable / reset:…`) ou si l'état initial ≠ préconditions
   (`not-replayable / precondition:…`) → finding **non émis**.
5. **Vérif état final + transcript complet** : `_final_snapshot` + `_Recorder` (toutes les
   requêtes/réponses) ; `final_state` joint à la PoC.
6. **Classes de résultat distinctes** : `stateless` · `stateful-reset-verified` ·
   `stateful-no-reset` · `dry-run` · `not-replayable` (+ `reason`), exposées dans `par_type`.
7. **Jamais de reset sur cible réelle** : `targets_all_lab()` (loopback/RFC-1918 seulement) ;
   hôte non-lab → reset **refusé, fonction jamais appelée**.
8. **Preuves préservées** : `members[]` + PoC 1.0 inchangés ; `initial_state/final_state/
   replay_kind/reason` **ajoutés**.

## Mesures (tests déterministes, lab en mémoire)

| Scénario | Résultat | `replay_kind` |
|---|---|---|
| reset réussi | émis, `pct_rejouable_stateful` **100 %** | stateful-reset-verified |
| reset échoué | **non émis** | not-replayable (`reset:reset-failed…`) |
| état initial incorrect | **non émis** | not-replayable (`precondition:…`) |
| rejeu échoué (lab corrigé) | **non émis** | not-replayable (`replay-not-reproduced`) |
| 2 PoC stateful **sans** reset | **50 %** (la 2ᵉ contaminée) | 1 reproduit, 1 not-replayable |
| 2 PoC stateful **avec** reset | **100 %** (2/2) | 2× stateful-reset-verified |
| cible non-lab | reset **jamais appelé**, non émis | not-replayable (`reset:refused-nonlab`) |

**Mesure séparée** (objectif) : `metrics` expose désormais `pct_rejouable_stateless`,
`pct_rejouable_stateful`, `stateless_total/reproduits`, `stateful_total/reproduits`, `par_type`.

La contamination mesurée en itération 1 (66,7 % sur lab muté) est donc **résolue** : avec reset
lab-only, le rejeu stateful atteint 100 % et deux PoC successives ne se contaminent plus.

## Non-régression & contraintes
- Suite : **867 passed, 166 subtests** (860 + 7). Self-tests `review/consolidate/stateful` OK.
- Comportement par défaut (sans `reset`) **identique** à l'itération 1 ; les 9 tests 1.0
  inchangés. Les 3 benchmarks intacts. 0 API payante. Reset/rejeu **lab-only**. Aucun finding
  émis sans reproduction. **Aucun push.**

## Limites honnêtes
- Le chemin **CLI live** suppose que le lab de l'opérateur expose un reset (`--lab-reset-url`
  ou `--lab-reset-cmd`). Nos trois `app.py` n'exposent **pas** d'endpoint de reset (choix :
  rester intacts) ; ils se réinitialisent par redémarrage de process. La preuve du mécanisme
  vient donc des tests en mémoire, pas d'un run CLI sur les benchmarks.
- `_initial_state_ok` pour `residual-access` est un **proxy** (lisibilité de la ressource
  gouvernée), moins strict que pour `conditional-lock`/`accumulation` (vérifs exactes).
- La détection « lab » repose sur l'hôte (loopback/privé) : un lab exposé sur une IP publique
  serait traité comme réel (reset refusé) — volontairement conservateur (objectif 7).
