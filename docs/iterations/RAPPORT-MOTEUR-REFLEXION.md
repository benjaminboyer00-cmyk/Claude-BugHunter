# Moteur de réflexion pour failles complexes — rapport

_Claude-BugHunter · rédigé le 2026-12-18 · branche `feat/advanced-vuln-research`_

Ce document explique **pourquoi** on construit ce moteur, **ce qu'il fait**, **ce qui a
été fait**, **comment c'est mesuré**, et **ce qui reste**. Tous les chiffres cités sont
issus d'exécutions réelles (pas d'estimation) ; les limites sont dites franchement.

---

## 1. Le besoin

En bug bounty, les failles qui rapportent et qui survivent au triage ne sont pas les
payloads de scanner (XSS réfléchi, `' OR 1=1`, `../../etc/passwd`). Ce sont des failles
**logiques et d'autorisation**, souvent **multi-étapes**, qu'aucune signature ne détecte :

- accès horizontal / BOLA, IDOR indirect par clé étrangère,
- autorisation divergente (deux chemins vers la même ressource, règles différentes),
- permission résiduelle après un changement d'état (transfert de propriété, révocation de rôle),
- incohérence de machine à états (un verrou décidé depuis la requête, pas depuis l'état stocké),
- logique métier (une action légitime rejouée qui corrompt un solde/total).

Ces classes demandent de **comprendre l'application** : qui possède quoi, quelles
ressources sont liées, quelles transitions existent. Un scanner ne raisonne pas ; il tire
une liste de payloads.

### Le problème de départ (audit du 2026-12-17)
Le moteur disposait déjà de « briques avancées » (authz, workflow, correlate, novelty),
mais l'audit a montré qu'elles étaient **pilotées par un plan écrit à la main** : c'est
l'humain qui apportait la compréhension de l'application, la machine ne faisait qu'exécuter
des bancs de test. Le `verifier.py` pré-existant ne corrobore que 4 classes « le fait est la
preuve » (lfi/sqli/open-redirect/xss) ; les classes complexes y sont `n/a`.

**Objectif** : construire la **couche de raisonnement au-dessus** des bancs, pour que le
moteur découvre et prouve des failles complexes **à l'aveugle**, avec **peu de faux
positifs**, sans jamais inventer ni gonfler un résultat.

---

## 2. Contraintes permanentes (doctrine)

Non négociables, vérifiées à chaque étape :

- **Abonnement Claude Code Pro seul** : 0 coût API, 0 modèle payant. Tout le pipeline de
  raisonnement est **déterministe → 0 token Claude**.
- **Jamais prétendre qu'une capacité marche sans l'avoir exécutée.** Aucun finding marqué
  valide sans test rejoué.
- **Additif** : ne rien casser de l'existant (L1–L4, bancs, tests). Un test pour chaque ajout.
- **Scope déterministe** (deny-wins, default-deny), **lecture seule par défaut** ; toute
  écriture est derrière `--allow-intrusive` et le scope.
- **Jugé sur les failles complexes démontrées + expliquées avec peu de FP**, pas sur le
  volume de payloads ou d'alertes.

---

## 3. Architecture du raisonnement

Pipeline 100 % déterministe, chaque couche consomme la précédente :

```
recon (endpoints) ─┐
creds.json ────────┼─> L1 appmodel ─> L2 invariants ─> L3 hypothesis ─┬─> L4 review ─> verdicts│  #  │      Capacité      │                                                    Verdict                                                    │         Maturité         │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 1   │ Rapports bruts     │ Présent (lab3 rangé ailleurs)                                                                                 │ validé-labo              │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 2   │ Preuves HTTP       │ Partielle — checks + log d'accès + plan, pas de PoC rejouable auto-portant                                    │ expérimental             │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 3   │ Juice Shop         │ 8 cartes = 3 causes racines (panier, BasketItems, /api/Users). Le rapport surévalue l'indépendance            │ détection validé-réel    │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 4   │ Étanchéité scoreur │ Présente, forte (le moteur n'importe jamais score ; seedmap jamais servi ni passé au pipeline)                │ validé-labo              │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 5   │ Reproductibilité   │ Vérifiée (2 runs identiques/lab depuis état propre)                                                           │ validé-labo              │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 6   │ Déduplication      │ Quasi absente au niveau sémantique (seul un dedup par tuple exact ; review.py:22 l'admet)                     │ absente intra-run        │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 7   │ Autonomie          │ Partielle — raisonnement autonome conditionné à OpenAPI + creds + captures fournis                            │ raisonnement validé-réel │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 8   │ Captures           │ Dépendance totale pour tout le multi-étapes                                                                   │ validé-labo              │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 9   │ Garde-fous         │ scope/intrusif forts ; rate-limit = recon only (pas le pipeline) ; journalisation = Burp optionnel, pas natif │ mixte                    │
├─────┼────────────────────┼───────────────────────────────────────────────────────────────────────────────────────────────────────────────┼──────────────────────────┤
│ 10  │ Reporting          │ Expérimental — pas de template YWH, découplé des verdicts.json (saisie manuelle)                              │ expérimental             │
└─────┴────────────────────┴───────────────────────────────────────────────────────────────────────────────────────────────────────────────┴──────────────────────────┘

Les 3 vérités les plus importantes

1. Multiplicité ×2–3 : le moteur émet 9/9/3 cartes confirmées pour 6/6/1 bugs réels. Sans consolidation par cause racine, il produirait trop de findings à trier → P0.
2. Pas de PoC rejouable ni de pont verdicts → rapport, et pas de format YesWeHack dans le moteur → P0/P1, directement contraire à l'exigence « rejouable par un triageur zéro-contexte ».
3. Autonomie réelle mais bornée : le raisonnement/confirmation est validé (jusqu'à Juice Shop), mais la découverte dépend d'OpenAPI, les identités et les workflows sont fournis par l'humain.

Feuille de route proposée (après ton feu vert) : Itération 1 = consolidate.py (clustering cause racine) + capture de preuve rejouable ; Itération 2 = pont verdicts→rapport + template YWH + throttle/journal du pipeline ; Itération 3 = découverte sans OpenAPI ; Itération 4 = validation multi-étapes sur cible réelle.

J'attends ta validation avant toute implémentation. Veux-tu que je détaille une itération, ou que j'ajuste des priorités ?
captures (proxy) ──┘                                  (+ L3-multi stateful)│
                                                   bancs: authz · workflow · correlate
```

- **L1 `appmodel`** — modèle factuel de l'application à partir des seules observations
  (sondes GET par identité, recon, captures). Ressources, instances, identités (JWT
  décodés), propriétaires, relations producteur→consommateur et clés étrangères,
  transitions d'état, frontières de confiance. **Chaque élément est tagué
  `observed` / `inferred` / `hypothesis` avec sa provenance** ; une relation supposée
  n'est jamais affirmée.
- **L2 `invariants`** — règles qui semblent toujours respectées (domaines de champ,
  isolation par propriétaire/locataire). Tout est `hypothesis` ; une valeur inhabituelle
  isolée n'est pas un invariant.
- **L3 `hypothesis`** — raisonne sur le modèle pour produire des **hypothèses
  falsifiables**, chacune **compilée** en un plan exécutable d'un banc existant. Classes :
  horizontal-authz, missing-owner-check, divergent-authz, business-invariant.
- **L3-multi `stateful`** (nouveau) — hypothèses **multi-étapes** à partir d'un **journal
  de captures** (voir §5). Classes : residual-access, accumulation, conditional-lock.
- **L4 `review`** — **réfutation d'abord** : tente de prouver chaque hypothèse FAUSSE
  (est-ce public ? le pair lit-il sa propre ressource ? la valeur a-t-elle vraiment
  persisté ? un fait d'autorisation a-t-il réellement changé ?). Confirmé seulement si
  toutes les réfutations échouent **et** qu'une preuve positive existe.

---

## 4. Ce qui a été fait cette session (2026-12-18)

Point de départ : L1–L4 existaient et le benchmark (lab 1) donnait, à l'aveugle,
**0/6 reproduites et 6 faux positifs**. Trois chantiers, tous additifs et testés.

### 4.1 Discipline par locataire (tenant) — tue les faux positifs
`engine/review.py`, `engine/hypothesis.py`.
- Le reviewer décode le **locataire** (orgId/workspaceId…) de chaque identité. Une
  IDOR/BOLA n'est **confirmée que sur un accès inter-locataires** quand une dimension
  locataire existe. Une lecture intra-locataire entre propriétaires différents devient
  `unconfirmed` (« partage peut-être voulu »). Sur une appli mono-locataire (pas de claim),
  le comportement d'origine par propriétaire est conservé.
- Le reviewer teste **tous** les pairs (plus d'arrêt au premier) et **préfère** le pair
  inter-locataires. Les lectures de sa propre ressource restent réfutées.
- L3 conserve **toutes** les URLs d'une instance (une carte par endpoint) : l'URL
  vulnérable directe n'est plus masquée par un chemin protégé.
- **divergent-authz** est désormais compilé et exécutable (`review._divergent`) :
  confirmé quand un non-propriétaire est autorisé sur un chemin et refusé sur un autre.

### 4.2 Raisonnement multi-étapes — `engine/stateful.py` (nouveau)
Décision validée avec toi : nourrir le moteur d'un **journal de captures** (requêtes
d'écriture **légitimes** observées, comme le proxy d'un chasseur ; jamais la vérité
terrain). Trois motifs **généraux**, pilotés par jetons / formes / relations, **sans
aucune route codée en dur** :
- **residual-access** : un contrôle d'autorisation (jeton `transfer`/`revoke`/`role`/
  `grant`/`share`…) s'exécute ; un **fait d'autorisation** sur un principal change
  (propriété sur la cible, ou rôle sur un endpoint self) **mais** une capacité qui aurait
  dû disparaître fonctionne encore.
- **accumulation** : une sous-action numérique, légitime une fois, rejouée, fait franchir
  à un champ son plancher observé/miné (ex. un solde devient négatif).
- **conditional-lock** : une ressource est amenée à un état terminal ; l'édition qui
  **déclare** cet état est rejetée, mais la même édition qui **omet** le champ est acceptée
  et persiste.

Reviewers associés dans `review.py`, **réfutation d'abord** et **intrusifs** (gated). Garde
anti-faux-positif central : un accès résiduel n'est confirmé **que si un fait
d'autorisation a réellement changé**. Câblé via `cbh hypothesis --captures`.

### 4.3 Deux bancs de benchmark indépendants
- `benchlab/` — SaaS multi-tenant (projects/documents/invoices), 6 failles + 6 contrôles négatifs.
- `benchlab2/` — **délibérément différent** (workspaces/folders/files/orders/wallets,
  champs `authorId`/`workspaceId`, claims JWT au niveau racine `sub`), 6 failles + 6
  contrôles négatifs dont deux pièges : **C5** une révocation **légitime** (doit être
  réfutée) et **C6** un partage intra-workspace **voulu** (ne doit pas être signalé, alors
  que la lecture inter-workspace sur le même endpoint est le bug).

Le lab 2 a rempli son rôle anti-sur-apprentissage : premier run **4/6**. Il a révélé deux
hypothèses trop spécifiques au lab 1, corrigées **dans le moteur, pas dans le lab** :
`_authz_fact` ne reconnaissait que `ownerId` (élargi à author/creator/assign…) ; `submitted`
était pris pour un état terminal (les états intermédiaires sont exclus) ; +lecture de l'id
sujet depuis `sub`/`userId`.

---

## 5. Méthodologie du benchmark (« découverte autonome »)

Ce qui rend la mesure honnête :

- **Vérité terrain cachée** (`seedmap.json`) : lue **uniquement** par le scoreur, **jamais**
  servie par le lab, **jamais** une entrée du moteur. Noms de routes/champs neutres.
- **Entrées du moteur** : l'URL de base, `creds.json` (jetons d'identité seuls), et le
  **journal de captures** (actions légitimes). Aucune de ces entrées ne dit **où** est une
  faille. Le moteur découvre les ids lui-même via l'OpenAPI et les listes de l'API.
- **Scoreur à 4 niveaux** : `hypothesis` < `anomaly-observed` < `vuln-reproduced` <
  `confirmed-w-impact`. Crédit uniquement si l'**endpoint testé ET la classe** correspondent ;
  pour les failles d'isolation, uniquement sur un accès **inter-locataires**. Un vrai
  résultat sur un endpoint partagé avec un contrôle négatif n'est pas compté comme FP.
- **Contrôles négatifs** : mesurent les faux positifs (un `confirmed` sur un contrôle
  négatif = FP).
- **Reproductibilité** : 2 runs, lab remis à zéro entre les deux ; `identical` doit être vrai.

---

## 6. Résultats mesurés

À l'aveugle (recon lecture seule + journal de captures), **2 runs identiques par lab** :

| Mesure                     | benchlab | benchlab2 | benchlab3 |
|----------------------------|:--------:|:---------:|:---------:|
| Failles visées             | 6        | 6         | 1 (cas limite) |
| **Reproduites**            | **6/6**  | **6/6**   | **1/1**   |
| Confirmées avec impact     | 4        | 4         | 0         |
| **Faux positifs**          | **0**    | **0**     | **0**     |
| Requêtes HTTP              | 290      | 319       | 115       |
| Durée d'analyse            | 0,74 s   | 0,77 s    | < 1 s     |

- S1/T1 et S2/T2 sont `vuln-reproduced` sans impact : leur corps ne contient pas de champ
  sensible, donc le moteur **ne surestime pas** l'impact — c'est volontaire et honnête.
- Les deux contrôles pièges du lab 2 sont correctement gérés : **C5** (révocation légitime)
  → réfuté, **C6** (partage intra-workspace) → non signalé.
- **benchlab3** (cas limite intra-locataire) : l'IDOR par-utilisateur est confirmée, et les
  négatifs N1 (poste partagé), N2 (vault isolé) et N3 (public) ne sont pas signalés (voir §7).
- **Juice Shop** (cible réelle, mono-locataire) : pipeline complet rejoué, **7–8 cartes
  confirmées, 0 réfutée**, correspondant aux IDOR réels connus (panier, BasketItems, PII
  utilisateurs par corrélation avec impact démontré) ; `cross_tenant=False` partout → retombée
  correcte sur le raisonnement par propriétaire. Aucune régression des ajouts de la session.
- Suite de tests complète : **851 passed, 166 subtests** (modules L1–L4 + stateful + 3 labs).

Rapports machine : `benchlab/report.json`, `benchlab2/report.json`, `benchlab3/report.json`,
verdicts Juice Shop dans `engagements/juiceshop-regress/`.

---

## 7. Limites et risques (à garder en tête)

- **Validé sur trois labs synthétiques + une cible réelle (Juice Shop).** C'est plus qu'un
  seul banc, mais ça reste peu : chaque lab est une forme choisie par nous, et une seule
  appli réelle. La vraie épreuve reste un programme live sur un périmètre autorisé.
- **Le multi-étapes exige un journal de captures.** C'est réaliste (un chasseur a son proxy),
  mais ça veut dire que le moteur ne « conduit » pas seul la machine à états sans l'avoir
  d'abord observée. Il ne devine pas le schéma d'un corps de requête d'écriture.
- **Risque de sur-apprentissage** : corriger le moteur d'après un benchmark qui le note est
  dangereux. Mitigation en place : deux labs de formes différentes, plus un troisième
  (`benchlab3/`) dédié au cas limite.
- **LIMITE MESURÉE PUIS CORRIGÉE (benchlab3) — IDOR intra-locataire.** La discipline par
  locataire avait un coût mesuré : une **vraie** faille d'isolation **par utilisateur à
  l'intérieur d'un même locataire** n'était pas confirmée (message privé lu par un autre
  membre du même workspace → seulement `anomaly-observed`). **Corrigé** par un discriminateur
  robuste : une lecture same-tenant cross-owner est confirmée **si** une liste sœur prouve que
  la ressource est isolée **par utilisateur** — concrètement, l'instance fuitée figure dans la
  liste propre du **propriétaire** (`/me/...`) mais **pas** dans celle du **pair**. Sinon
  (liste partagée à l'échelle du workspace, où le pair voit aussi l'instance) ça reste
  `unconfirmed`. Résultat validé : benchlab3 passe l'IDOR intra-locataire en
  `vuln-reproduced`, **0 FP** (poste partagé, vault correctement isolé, collections
  workspace-scoped du lab 2 et wallets non signalés), et Juice Shop (mono-locataire, pas de
  claim d'org) n'entre jamais dans cette branche → inchangé.
- **Les écritures de confirmation sont intrusives** : réservées au lab local / à une cible
  autorisée, derrière `--allow-intrusive` et le scope.
- **Dédup & assemblage de chaînes** restent l'étape humaine : plusieurs cartes confirmées
  peuvent pointer la même cause racine ; le moteur ne gonfle pas en N rapports.

---

## 8. Prochaines étapes

1. **Juice Shop (cible réelle déjà validée) — FAIT, aucune régression.** Pipeline complet
   rejoué sur le conteneur local (2 utilisateurs reprovisionnés) : 7 cartes confirmées, 0
   réfutée, correspondant aux IDOR réels connus (panier, BasketItems, et PII utilisateurs par
   corrélation, impact démontré). `cross_tenant=False` partout → retombée correcte sur le
   raisonnement par propriétaire (mono-locataire).
2. **Troisième lab (cas limite intra-locataire) — FAIT, écart mesuré PUIS corrigé.** Voir
   §7 : discriminateur « liste self par utilisateur » implémenté et validé ; benchlab3 passe
   l'IDOR intra-locataire en `vuln-reproduced`, 0 FP sur les 3 labs + Juice Shop.
3. **Push GitHub** — en attente : `origin` pointe vers `elementalsouls`, pas ton compte ;
   il faut une URL de dépôt à toi + la clé SSH enregistrée.

---

## 9. Reproduire

```bash
VENV=/home/benjamin/.local/share/cbh-venv/bin/python
REPO=~/Bureau/pentest/Claude-BugHunter

# tests (depuis le repo, sinon faux import-errors)
cd "$REPO" && $VENV -m pytest engine/ tests/ benchlab/ benchlab2/ benchlab3/ -q   # 851 passed

# un lab (port dédié ; état remis à zéro ; écrit creds.json)
cd "$REPO" && BENCHLAB_LOG=$PWD/benchlab/requests.log python3 benchlab/app.py --port 8077
```

Pipeline aveugle (par lab) : `seeds` (OpenAPI + listes) → `cbh appmodel` → `cbh invariants`
→ `cbh hypothesis --captures` → `cbh review --allow-intrusive` → `benchlab/score.py`
(compare au seedmap caché). Artefacts et scripts dans
`~/bugbounty-engine/engagements/benchlab{,2,3}/` et `juiceshop-regress/`.

---

## 10. État du code

- Branche `feat/advanced-vuln-research` ; commits de la session : `eefc0f7` (benchlab),
  `237d5aa` (tenant + stateful L3/L4), `ffdb0a6` (benchlab2), `357ef51` (généralisations
  surfacées par benchlab2), `20a23ea` (benchlab3, mesure du cas limite),
  `9b76ed1` (discriminateur IDOR intra-locataire).
- **Non fusionné dans `main`, non poussé.**
- Nouveaux : `engine/stateful.py`, `engine/test_stateful.py`, `benchlab/`, `benchlab2/`,
  `benchlab3/`.
- Modifiés : `engine/review.py`, `engine/hypothesis.py`, `cbh/cli.py` (+ tests).
