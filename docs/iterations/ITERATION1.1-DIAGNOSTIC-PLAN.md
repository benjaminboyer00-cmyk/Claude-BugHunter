# Itération 1.1 — Diagnostic + plan technique (rejeu stateful fiable)

_Portée limitée : reset automatique **lab-only** + vérification d'état avant/après rejeu
stateful. **Aucun code écrit.** En attente de validation._

---

## Partie 1 — Diagnostic

### 1.1 Surfaces de reset existantes
- Les trois labs exposent `reset_state()` (fonction **module**, `benchlab*/app.py:46-47`),
  appelée **uniquement au démarrage** (`main()` → `reset_state()`). **Aucun endpoint HTTP de
  reset**, aucun hook.
- Le lab en mémoire des tests (`engine/test_stateful.py:82 class Lab`) porte l'état dans des
  attributs mutables et expose un `__call__(method,url,headers,body)` — **réutilisable** pour
  un lab stateful de test avec un `reset()`.

### 1.2 Pourquoi la contamination (mesurée : 66,7 % sans reset)
`review._conditional_lock` (review.py:506) et `_accumulation`/`_residual` **mutent l'état**
pendant le rejeu : `_conditional_lock` **pilote la ressource jusqu'à l'état terminal**
(l.531-538), `_accumulation` fait franchir un plancher, `_residual` applique un contrôle
(transfert/révocation). Rejoués une 2ᵉ fois sur un état déjà muté :
- accumulation : le plancher est déjà franchi → ne peut plus **démontrer** le franchissement ;
- residual : le fait d'autorisation a déjà changé → le re-rejeu ne le re-change pas ;
- conditional-lock : souvent survit (verrou déjà posé) — d'où **2/3** stateful qui échouaient.
Sur lab **fraîchement remis à zéro** : **6/6** reproduits (mesuré). → le reset avant rejeu est
la bonne réponse.

### 1.3 Ancrages d'état par famille stateful (pour vérifier préconditions/état final)
Depuis les plans compilés (déjà cartographiés en itération 1) :
| Famille | Champs du plan | État initial attendu | État final attendu |
|---|---|---|---|
| `state-lock` (conditional-lock) | `as, url, status_field, terminal, content_field` | `status_field != terminal` (non verrouillé) | `content_field` modifié persisté malgré verrou |
| `accumulation` | `as, action, read, field, floor` | `field >= floor` | `field < floor` (plancher franchi) |
| `residual` | `principal, actor, capability{url}, control{url}, fact_sources[]` | capacité détenue / fait non encore changé | capacité encore utilisable après contrôle |

### 1.4 Point de rejeu
`replay_and_capture()` (itération 1) ré-appelle `review.review_card`. C'est **le** point
d'insertion : on y ajoute, **pour les familles stateful seulement**, reset → vérif initiale →
rejeu → vérif finale, sans toucher `review.py`.

---

## Partie 2 — Plan technique (additif, aucun changement de comportement existant)

### 2.1 Garde-fou « lab-only » (objectifs 1, 7)
- `is_lab_host(url)` : vrai pour loopback (`127.0.0.1`, `::1`, `localhost`) et plages privées
  (`10.`, `192.168.`, `172.16–31.`). Tout autre hôte = **cible réelle**.
- `targets_all_lab(card)` : tous les hôtes du plan sont lab.
- `class LabReset` construite **uniquement** depuis une config opérateur explicite
  (`reset_fn` en test, ou `--lab-reset-url` / `--lab-reset-cmd` en CLI). Sa méthode
  `reset(card_urls)` :
  - si `not targets_all_lab` → **refuse** `("refused-nonlab")` et **n'appelle rien** ;
  - sinon exécute le reset configuré → `("ok")` ou `("reset-failed: …")`.
- **Sans config explicite** → `reset=None` → comportement d'itération 1 inchangé (aucun reset
  tenté, jamais). Objectif 7 garanti : **aucune réinitialisation automatique d'une cible
  réelle/prod**, quelles que soient les options.

### 2.2 Vérifications d'état (lecture seule) (objectifs 2, 4, 5)
- `_initial_state_ok(card, fetch, scope)` → `(ok, detail)` par famille (GET + assertion du
  tableau 1.3). Mismatch → **refus** du rejeu.
- `_final_snapshot(card, fetch, scope)` → GET final enregistré dans le transcript.
- `_capture_full` : le transcript complet (toutes requêtes/réponses du rejeu) est déjà capturé
  par `_Recorder` (itération 1) ; on y ajoute `initial_state` et `final_state`.

### 2.3 Orchestration du rejeu stateful (objectif 3)
Extension **additive** de `replay_and_capture(finding, cards, fetch, scope, allow_intrusive,
reset=None)` (nouveau paramètre `reset`, défaut `None` → compat totale) :
```
famille stateless                      -> rejeu direct ; replay_kind = "stateless"
famille stateful ET reset is None      -> rejeu direct (sale) ; replay_kind = "stateful-no-reset"
famille stateful ET reset fourni:
    ok,why = reset.reset(urls)
    si not ok        -> replay_kind = "not-replayable" (reason=why) ; NON émis   (obj.4)
    init_ok,det = _initial_state_ok(...)
    si not init_ok   -> replay_kind = "not-replayable" (precondition-mismatch) ; NON émis (obj.4)
    rejeu (transcript) ; final = _final_snapshot(...)
    reproduced ? -> "stateful-reset-verified" (émis) : "not-replayable" (non émis)
```
`replay_kind ∈ {stateless, stateful-reset-verified, stateful-no-reset, dry-run,
not-replayable}` + `reason` (objectif 6).

### 2.4 Préservation des preuves (objectif 8)
`members[]` et les PoC d'itération 1 sont **inchangés** ; `initial_state`, `final_state`,
`replay_kind`, `reason` sont **ajoutés**. Rien n'est écrasé ni supprimé.

### 2.5 Mesures séparées stateless / stateful
`consolidate()` (param `reset=None` ajouté) calcule, **en plus** des métriques existantes
(inchangées) :
- `stateless_total`, `stateless_reproduits`, `pct_rejouable_stateless`
- `stateful_total`, `stateful_reproduits`, `pct_rejouable_stateful`
- `par_type` : décompte de chaque `replay_kind`.

### 2.6 Surface CLI (additive)
`cbh consolidate … [--lab-reset-url URL [--lab-reset-method POST]] [--lab-reset-cmd "…"]`.
Reset tenté seulement si une de ces options est donnée **et** que tous les hôtes cibles sont
lab. `reset_url` via urllib POST ; `reset_cmd` via `subprocess.run`. Défaut : aucun → compat.

### 2.7 Fichiers touchés
- **Modifié (additif)** : `engine/consolidate.py` (nouvelles fonctions + param `reset`),
  `engine/test_consolidate.py` (+ tests 1.1), `cbh/cli.py` (3 options sur `consolidate`).
- **Inchangés** : `review.py`, `hypothesis.py`, `stateful.py`, `appmodel.py`, et **les trois
  `app.py`** (le reset de test passe par un `reset_fn` en mémoire ; aucun endpoint ajouté aux
  benchmarks).

### 2.8 Tests ajoutés (objectif 10)
Lab stateful **en mémoire** avec `reset()` + deux findings stateful indépendants (un
conditional-lock, un accumulation) :
1. **reset réussi** → `stateful-reset-verified`, émis.
2. **reset échoué** (`reset_fn` lève/False) → `not-replayable` (reset-failed), non émis, reset
   tenté une fois.
3. **état initial incorrect** (lab pré-muté, reset qui ne restaure pas) → `not-replayable`
   (precondition-mismatch), non émis.
4. **rejeu réussi** (cas 1).
5. **rejeu échoué** (lab « corrigé » non-buggy : reset+init OK mais non reproduit) →
   `not-replayable` (replay-not-reproduced), non émis.
6. **deux PoC stateful successives sans contamination** : A puis B **et** B puis A → 2/2
   reproduits avec reset ; **sans** reset, la 2ᵉ échoue (démontre le mécanisme).
7. **absence de reset sur cible non-lab** : hôte non-loopback + contrat reset → reset
   **refusé**, `reset_fn` **non appelée** (assert), aucune mutation déclenchée par le reset.
- Mesures : `pct_rejouable_stateless` et `pct_rejouable_stateful` séparés.
- Non-régression : `pytest engine/ tests/ benchlab/ benchlab2/ benchlab3/` reste vert ; les 9
  tests d'itération 1 inchangés ; comportement par défaut (sans `reset`) identique.

### 2.9 Contraintes respectées
Additif · aucun changement des modules existants (nouveau param à défaut neutre) · benchmarks
`app.py` intacts (reset de test en mémoire) · 0 API payante · rejeu/reset **lab-only**, jamais
sur cible réelle · aucun finding émis sans reproduction · aucun push.

---

## Partie 3 — Décision à confirmer avant de coder
1. **Reset CLI sur vrai lab local** : j'implémente `--lab-reset-url`/`--lab-reset-cmd`
   (génériques, l'opérateur fournit le mécanisme), **sans** ajouter d'endpoint aux trois
   `app.py` (ceux-ci se « resettent » par redémarrage de process). OK, ou tu préfères un
   endpoint `/__reset__` **gated par variable d'env** ajouté aux labs (plus pratique en CLI,
   mais touche les benchmarks) ?

_En attente de ta validation (et de ta réponse à la Partie 3) avant d'implémenter._
