# Itérations du moteur de raisonnement

Journal de conception du moteur déterministe (sans LLM) de découverte de vulnérabilités
complexes, et des rapports associés.

- `RAPPORT-MOTEUR-REFLEXION.md` — rapport global du moteur de réflexion.
- `AUDIT-INDEPENDANT.md` — audit indépendant (capacités, lacunes, architecture cible, feuille de route).
- `ITERATION1-*` — consolidation sémantique des findings + PoC HTTP autonome rejouable.
- `ITERATION1.1-*` — rejeu stateful fiable (reset lab-only, vérification d'état avant/après).
- `ITERATION2-*` — pont verdicts → consolidate → rapports HackerOne / YesWeHack.

Chaque itération suit le même format : `*-DIAGNOSTIC-PLAN.md` (diagnostic + plan validés avant code)
puis `*-RESULTS.md` (livrables, mesures, limites honnêtes).
