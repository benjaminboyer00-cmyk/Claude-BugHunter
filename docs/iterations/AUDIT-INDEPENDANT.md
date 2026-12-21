# Audit indépendant — Claude-BugHunter

_Mission : vérifier objectivement les capacités réellement présentes dans le dépôt.
Aucune modification de code. Preuves tirées du code, des tests et des artefacts.
Rédigé le 2026-12-18 · branche `feat/advanced-vuln-research`._

> Méthode : chaque capacité est notée **Présente / Partielle / Absente**, avec
> fichier+fonction, preuve concrète, limite, et maturité
> (**expérimental** / **validé-labo** / **validé-réel**). L'auditeur est aussi l'auteur
> du moteur : les affirmations du rapport `RAPPORT-MOTEUR-REFLEXION.md` sont traitées comme
> des revendications à vérifier. Là où le rapport surévalue, l'audit le dit.

## État d'avancement de l'audit

- [x] 1. Rapports bruts benchlab / benchlab2 / benchlab3
- [x] 2. Preuves HTTP des findings
- [x] 3. Juice Shop : 7–8 confirmés → causes racines indépendantes ?
- [x] 4. Étanchéité scoreur ↔ moteur (vérité terrain inaccessible)
- [x] 5. Reproductibilité depuis un état propre
- [x] 6. Déduplication : doublons et limites
- [x] 7. Niveau réel d'autonomie
- [x] 8. Dépendance aux captures proxy
- [x] 9. Garde-fous (scope, deny-wins, rate limiting, intrusif, journalisation)
- [x] 10. Reporting HackerOne / YesWeHack

---

## 1. Rapports bruts benchlab / benchlab2 / benchlab3 — **Présent (avec réserve)**

- **Fichiers** : `benchlab/report.json`, `benchlab2/report.json` (présents dans le dépôt) ;
  `benchlab3/report.json` **absent du dossier lab** — le rapport lab3 n'existe que dans
  `~/bugbounty-engine/engagements/benchlab3/report.json` (le `-o` du scoreur y pointait).
- **Preuve** (lecture directe des JSON) :
  - benchlab : `seeded 6, discovered 6, reproduced 6, confirmed_with_impact 4, missed 0, false_positives 0, http_requests 290`.
  - benchlab2 : `… reproduced 6, confirmed_with_impact 4, false_positives 0, http_requests 319`.
  - benchlab3 : IDOR intra-locataire `vuln-reproduced`, `false_positives 0` (artefact dans engagements).
  - Chaque `per_item` porte `id, class, endpoint, level, cards[]` (les ids de cartes du moteur créditées).
- **Limite** : incohérence d'emplacement (lab3 non à côté des deux autres) ; les `report.json`
  versionnés dans les dossiers lab sont ignorés par git (`.gitignore`), donc ce sont des
  artefacts de run, pas des livrables figés — reproductibles mais non horodatés/signés.
- **Maturité** : **validé-labo**.

## 2. Preuves HTTP des findings — **Partielle**

- **Fichiers/fonctions** : `engine/review.py` (`checks[]` par verdict) ; `cbh/cli.py` `cmd_review`
  (écrit `verdicts.json`) ; log d'accès `requests.log` ; `emitted/*.json` (plans compilés).
- **Preuve** : un verdict confirmé contient `checks` lisibles — p.ex.
  `{"check":"owner-can-access","result":"pass","detail":"owner 'alice' -> 200"}`,
  `"peer 'userB' got the owner's exact content"`. Le `requests.log` est un journal d'accès
  `GET /path 200` (311 lignes pour benchlab). Les `emitted/Hx.json` contiennent
  `{scope_md, identities(+jetons), targets}` — un **plan rejouable par la machine**.
- **Limite — importante** : il n'existe **aucun artefact de preuve auto-portant et rejouable
  par un triageur zéro-contexte** (ligne de requête + en-têtes + corps + extrait de réponse,
  par étape). Le `requests.log` n'a ni corps ni en-têtes ; les `checks` sont des phrases
  descriptives ; le plan `emitted` est rejouable seulement via `cbh review`. Or la règle du
  workspace exige « un PoC rejouable à partir de zéro ». **Écart réel** : la chaîne
  preuve→PoC n'émet pas de transcript HTTP cURL-replayable.
- **Maturité** : **validé-labo** pour le plan exécutable ; **expérimental** pour la preuve
  destinée à un humain.

## 3. Juice Shop : 7–8 confirmés → **3 causes racines indépendantes** (le reste est multiplicité)

- **Artefact** : `engagements/juiceshop-regress/verdicts.json` (8 cartes confirmées / 9) et
  `juiceshop-lab/verdicts.json` (8/8).
- **Analyse cause racine** (mapping carte → endpoint sink) :
  | Cause racine | Endpoint vulnérable | Cartes qui la manifestent |
  |---|---|---|
  | **RC1 — IDOR panier** | `GET /rest/basket/{id}` (pas de contrôle propriétaire) | H1, H2 (direct), H4 (via Products) |
  | **RC2 — IDOR BasketItems** | `GET /api/BasketItems/{id}` | H3 (direct), H5, H8 (corrélés) |
  | **RC3 — IDOR PII `/api/Users`** | `GET /api/Users/{id}` (email + hash) | H6, H7 (corrélés) |
- **Verdict d'audit** : les **8 cartes confirmées = 3 vulnérabilités réellement indépendantes**.
  Les cartes `missing-owner-check` sont des cartes **correlate** (producteur→sink) : elles
  re-confirment le même sink via des chemins de récolte d'id différents (Products→panier,
  panier→Users…). H1 et H2 sont la **même** faille (lecture croisée symétrique). **Le rapport
  `RAPPORT-MOTEUR-REFLEXION.md` qui parle de « 7–8 cartes confirmées » surévalue
  l'indépendance** : il faut lire « 8 manifestations de 3 causes racines ».
- **Limite** : le moteur ne collapse pas ces cartes (voir §6). Le comptage honnête pour un
  rapport = 3 (basket, BasketItems, Users-PII), les deux premières souvent fusionnées en une
  (« BOLA panier/articles »).
- **Maturité** : la **détection** est **validé-réel** (Juice Shop) ; la **consolidation en
  findings** est **absente**.

## 4. Étanchéité scoreur ↔ moteur — **Présente (forte)**

- **Fichiers** : `benchlab/score.py` (importe seulement `argparse, json, re, sys`) ;
  `engine/`, `cbh/` ; les trois `app.py`.
- **Preuve** :
  - Le moteur **n'importe jamais** le scoreur : `grep "import score"` dans `engine/`+`cbh/` → **rien**.
  - Les apps **ne servent jamais** `seedmap.json` (aucune route) et ne le mentionnent qu'en
    docstring ; `seedmap.json` n'est **passé qu'à `score.py`** dans toute la chaîne.
  - Le pipeline aveugle (`seeds.py` → `cbh appmodel/invariants/hypothesis/review`) ne reçoit
    jamais la vérité terrain : `seeds.py` l.1 « Mechanical seed builder … **No lab knowledge** ».
- **Limite** : la discipline tient par convention + revue, pas par un verrou technique (rien
  n'empêche *mécaniquement* un futur appel de passer le seedmap au moteur). Un test
  d'étanchéité automatisé (« le moteur n'ouvre aucun fichier seedmap ») n'existe pas.
- **Maturité** : **validé-labo**.

## 5. Reproductibilité depuis un état propre — **Présente (vérifiée)**

- **Preuve (rejeu indépendant de cet audit)** : 2 runs frais par lab, état remis à zéro à
  chaque démarrage (`reset_state()`), signatures `(classe, verdict)` triées **identiques** :
  - benchlab : **reproductible**, 9 confirmées / 26 cartes.
  - benchlab2 : **reproductible**, 9 confirmées / 28 cartes.
  - benchlab3 : **reproductible**, 3 confirmées / 10 cartes.
- **Observation clé** : le moteur émet **9/9/3 cartes confirmées** pour **6/6/1** bugs réels —
  multiplicité ≈ 1,5× à 3×. Corrobore §3 et §6 (pas de collapse).
- **Limite** : reproductibilité établie sur des labs **déterministes mono-processus**. Une
  cible réelle (latence, pagination, états concurrents, jetons expirables — cf. Juice Shop où
  les JWT expirent ~6 h) n'offre pas cette garantie ; aucun mécanisme de re-provisioning
  automatique n'est committé (fait à la main dans l'engagement).
- **Maturité** : **validé-labo**.

## 6. Déduplication — **Partielle / quasi absente au niveau sémantique**

- **Fichiers/fonctions** : `engine/memory.py` `record_finding` (dedup sur le tuple
  `(host,url,param,vuln_class)`), `engine/state.py` (dedup de candidats) ; **commentaire
  explicite** `engine/review.py` l.22 : « *dedup against known reports is left to the
  human/ledger — reported, not faked* ».
- **Preuve** : la seule déduplication existante est un **dedup par tuple exact** (ledger /
  mémoire inter-run). Elle **ne fusionne pas** H1 (`/rest/basket/13`) et H2 (`/rest/basket/14`)
  — url différentes — ni les cartes `correlate` d'un même sink. Le regroupement visible dans
  `report.json` (`per_item.cards`) est fait par le **scoreur** (via endpoint+classe + vérité
  terrain), donc **indisponible sur cible réelle**.
- **Limite — priorité haute** : aucun **clustering par cause racine** intra-run. Conséquence
  mesurée : 8 cartes pour 3 bugs (Juice Shop), 3 cartes pour 1 bug (lab3). Sur un programme
  réel, cela produirait 1,5×–3× trop de « findings » à trier manuellement — risque de
  sur-signalement et de doublons soumis.
- **Maturité** : dedup inter-run **validé-labo** ; dedup sémantique intra-run **absente**.

## 7. Niveau réel d'autonomie — **Partielle (raisonnement autonome, entrées fournies)**

Décomposition honnête par maillon :

| Maillon | État | Preuve / Limite |
|---|---|---|
| Découverte d'endpoints | **Partielle** | `engagements/*/seeds.py` : lit `/openapi.json`, prend les GET sans param, étend avec les ids vus dans les listings. **Dépend d'une spec OpenAPI.** `engine/recon.py` existe (crawl actif) mais **n'est pas branché** dans le pipeline des labs. |
| Compréhension des identités | **Absente (fournies)** | `creds.json` est fourni par l'opérateur (jetons obtenus en se connectant). Le moteur **décode** les claims JWT (`review._claims/_tenant`) mais ne **découvre/crée** pas d'identités. |
| Exploration des workflows | **Absente sans captures** | Les séquences multi-étapes viennent d'un **journal de captures** fourni (voir §8). Le moteur ne pilote pas la machine à états seul. |
| Génération d'hypothèses | **Présente** | `engine/hypothesis.py` `generate()` + `engine/stateful.py` : dérive des hypothèses falsifiables du modèle L1 (horizontal, divergent, correlate, business, residual/accumulation/conditional-lock). Déterministe, 0 token LLM. |
| Confirmation | **Présente** | `engine/review.py` : réfutation-d'abord, rejeu réel, gating intrusif. **Validé-réel** sur Juice Shop. |
- **Verdict** : autonomie **de raisonnement** réelle et validée, **conditionnée à trois
  entrées humaines** : une spec OpenAPI (ou un recon équivalent), des creds multi-identités,
  et (pour le multi-étapes) des captures. `seeds.py` est de l'outillage d'engagement, **pas**
  une capacité du paquet `cbh`/`engine`.
- **Maturité** : raisonnement/confirmation **validé-réel** ; chaîne de découverte de bout en
  bout **expérimental**.

## 8. Dépendance aux captures proxy — **Totale pour le multi-étapes**

- **Fichiers/fonctions** : `engine/hypothesis.py` `generate(…, captures=None)` (l.113 `if
  captures:` → appelle `stateful_generate`) ; `engine/stateful.py` `generate(model, captures)`
  (l.149 `captures = captures or []` ; `_writes()` filtre les écritures).
- **Preuve** : sans captures, `_writes([])` est vide → **aucune** carte residual-access /
  accumulation / conditional-lock n'est générée. Restent seulement les classes mono-étape
  (horizontal, divergent, correlate, business-invariant tirée du modèle).
- **Situations où le moteur ne peut rien sans humain** :
  1. Toute faille **multi-étapes / stateful** (transfert-puis-accès, révocation incomplète,
     accumulation, verrou conditionnel) : nécessite des captures d'écritures légitimes.
  2. Tout **schéma de corps d'écriture** inconnu : le moteur ne devine pas les champs d'un
     POST/PUT ; il rejoue/relit ce que les captures montrent.
  3. Toute **découverte d'endpoint** hors OpenAPI/listing (voir §7).
  4. **Identités** et **franchissement d'authentification** (login, OTP, OAuth) : hors moteur.
- **Limite** : les captures sont réalistes (un chasseur a son proxy) mais c'est une dépendance
  structurelle, pas un détail. Le moteur **raisonne** sur des traces, il ne les **produit** pas.
- **Maturité** : **validé-labo** (captures synthétiques des 3 labs ; aucune validation
  multi-étapes sur cible réelle).

## 9. Garde-fous — **Mixte : forts sur scope/intrusif, faibles sur rate-limit/journalisation du pipeline**

| Garde-fou | État | Preuve | Limite |
|---|---|---|---|
| Scope **deny-wins** | **Présent** | `engine/scope.py` l.7 « Deny wins » ; self-tests l.352/357 ; nombreux `tests/test_scope_*`. | — |
| **Default-deny** | **Présent** | `engine/scope.py` l.129/337 « default deny » ; `cbh scope` desc. « deny wins, default deny ». | — |
| Gating **intrusif** | **Présent (fort)** | `engine/review.py` `_residual/_accumulation/_conditional_lock/_stateful` : `if not allow_intrusive: … "na"` ; `engine/engine.py` `--allow-intrusive` OFF par défaut. | — |
| **Rate-limiting / circuit-breaker** | **Partiel** | `engine/safety.py` `recon_rate/recon_concurrency/CircuitBreaker` (trip sur 429/5xx). | **Ne couvre que la recon active** (katana/httpx/`cbh recon`). Le client HTTP du pipeline L1–L4 (`cbh/cli.py` urllib l.184) **n'a aucun throttle ni breaker** : review peut rafaler (115–319 req en <1 s en labo ; non borné sur cible réelle au-delà du nombre de cartes). |
| **Journalisation des requêtes du moteur** | **Partiel (déléguée)** | `cbh/cli.py` intégration **Burp/proxy** (l.128–162, `--burp/--proxy`) route urllib via 127.0.0.1:8080. | **Pas de journal natif** requête/réponse côté moteur. `requests.log` est produit par le **serveur lab** (`BENCHLAB_LOG`), pas par le moteur. Sur cible réelle, traçabilité = seulement si l'opérateur active Burp. |
- **Maturité** : scope/intrusif **validé-réel** ; rate-limit pipeline & journalisation native
  **absents / expérimental**.

## 10. Reporting HackerOne / YesWeHack — **Partielle / expérimentale**

- **Fichiers/fonctions** : `cbh/cli.py` `render_report()` (l.886), `cmd_report()` (l.991),
  `cmd_triage()` (7-Question Gate) ; `cbh/scope_import.py` `PLATFORMS` (import de scope).
- **Preuve** :
  - **Import de scope** multi-plateforme, **YWH inclus** : `PLATFORMS` mappe `yeswehack/ywh →
    yeswehack`, `hackerone/h1`, `bugcrowd`, `intigriti`.
  - **Rendu de rapport** : `render_report` a des templates pour `bugcrowd`, `immunefi`,
    `intigriti`, et un `common` (= défaut, utilisé pour h1). **Aucun template YesWeHack** → YWH
    retombe sur le générique, alors que le workspace est **centré YWH**.
  - Les vecteurs CVSS sont des `(fill in)` ; le draft attend du contenu opérateur.
- **Limite — double** :
  1. **Découplage total du moteur** : `cmd_report` consomme un fichier *finding* markdown
     **écrit à la main** ; il n'existe **aucun pont** `verdicts.json → finding/draft`. Le moteur
     confirme, puis l'humain re-saisit tout.
  2. **Pas de template YWH** dans le moteur (la logique YWH vit dans les *skills* Claude
     `ywh:write`/`ywh:triage`, hors dépôt moteur).
- **Maturité** : **expérimental** (rendu statique, manuel, sans YWH natif, sans lien au pipeline).

---

# A. Audit technique — synthèse

**Ce qui est réel et solide (validé-réel ou validé-labo) :**
- Raisonnement déterministe L1→L4 (appmodel → invariants → hypothesis → review), 0 token LLM,
  851 tests. Réfutation-d'abord + gating intrusif = peu de faux positifs (0 FP sur 3 labs).
- Discipline par locataire + discriminateur d'isolation par utilisateur (IDOR intra/inter-tenant).
- Détection d'IDOR/BOLA et corrélation producteur→sink **validées sur cible réelle** (Juice Shop).
- Scope deny-wins / default-deny robuste et bien testé ; étanchéité scoreur forte ;
  benchmarks reproductibles depuis un état propre.

**Ce qui est surévalué par le rapport moteur et corrigé ici :**
- « 7–8 findings confirmés » Juice Shop = **3 causes racines** (multiplicité ×2–3).
- « découverte autonome » = autonomie **de raisonnement**, **conditionnée** à OpenAPI + creds +
  captures fournis par l'humain.
- « preuves » = checks + log d'accès + plan exécutable, **pas** de PoC HTTP auto-portant.

**Ce qui manque réellement :**
- Déduplication / clustering par cause racine (intra-run).
- PoC rejouable (transcript HTTP) et pont `verdicts → rapport`.
- Template YesWeHack natif dans le moteur.
- Rate-limiting + journalisation natifs du pipeline L1–L4 (aujourd'hui recon-only / Burp).
- Découverte d'endpoints sans OpenAPI ; génération de workflows sans captures.

# B. Lacunes classées par priorité

**P0 — bloque la qualité/soumission :**
1. **Clustering par cause racine** (§3, §6) : sans lui, sur-signalement ×2–3, doublons soumis.
2. **PoC HTTP rejouable** (§2) : transcript requête/réponse par étape, exigence de triage.

**P1 — autonomie et portée réelle :**
3. **Pont `verdicts.json → draft`** + **template YWH** (§10).
4. **Rate-limiting + journalisation natifs du pipeline** (§9) : sécurité d'usage sur cible réelle.
5. **Découverte d'endpoints sans OpenAPI** (§7) : brancher `engine/recon.py` + JS/sitemap.

**P2 — robustesse et couverture :**
6. **Validation multi-étapes sur cible réelle** (§8) ; aujourd'hui labo seulement.
7. **Test d'étanchéité automatisé** scoreur/vérité-terrain (§4) : verrou, pas convention.
8. **Génération assistée de workflows** (réduire la dépendance captures) : à cadrer prudemment.

# C. Proposition d'architecture cible

```
                        ┌───────────── DÉCOUVERTE ─────────────┐
 recon.py (crawl) ──┐   │ OpenAPI | JS/bundles | sitemap | Burp │
 creds (multi-id) ──┼──▶│  → surface d'endpoints + identités    │
 captures (proxy) ──┘   └───────────────────┬──────────────────┘
                                            ▼
           L1 appmodel ─▶ L2 invariants ─▶ L3 hypothesis (+stateful)
                                            ▼
                         L4 review (réfutation-d'abord, intrusif gated)
                                            ▼
        ┌─────────── NOUVEAU : couche de consolidation ───────────┐
        │  clustering cause-racine  →  1 finding = 1 cause         │
        │  capture de preuve (transcript HTTP rejouable par étape) │
        └───────────────────────────┬─────────────────────────────┘
                                     ▼
                 reporting : verdicts → draft (YWH/H1/BC/INT), CVSS pré-rempli
                                     ▼
            garde-fous transverses : scope deny-wins · throttle+breaker PIPELINE
                       · journalisation native req/rép · ledger dedup inter-run
```
Principes : additif, déterministe (0 API payante), chaque brique testée, le scoreur reste
hors du moteur, les écritures restent gated.

# D. Feuille de route incrémentale (après validation)

- **Itération 1 (P0, cœur qualité)** :
  - `engine/consolidate.py` : clusterise les cartes confirmées par (cause racine = sink +
    classe + propriétaire), produit 1 finding par cause ; tests sur les artefacts Juice Shop
    (8→3) et labs (9→6).
  - Capture de preuve : le reviewer persiste, par étape, `méthode+url+en-têtes+corps+statut+
    extrait réponse` → `evidence.json` ; un rendu cURL rejouable.
- **Itération 2 (P1, reporting + usage réel)** :
  - Pont `verdicts.json → finding` + **template YWH** dans `render_report` ; CVSS pré-rempli
    depuis les faits (auth requise ? impact ? scope).
  - Throttle + circuit-breaker **dans le client HTTP du pipeline** ; journal natif req/rép.
- **Itération 3 (P1/P2, découverte)** :
  - Brancher `engine/recon.py` + extraction d'endpoints JS/sitemap comme source de seeds quand
    l'OpenAPI manque ; conserver le mode OpenAPI.
- **Itération 4 (P2, robustesse)** :
  - Validation multi-étapes sur une cible réelle autorisée ; test d'étanchéité automatisé ;
    re-provisioning d'identités scripté (gestion des jetons expirables).

---

_Fin de l'audit. Aucune implémentation lancée. En attente de validation avant la suite._
