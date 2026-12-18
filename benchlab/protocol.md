# Benchmark protocol — Claude-BugHunter Autonomous Discovery

Reproducible benchmark that measures the engine's ability to discover **complex**
vulnerabilities with **no prior knowledge** of their location or nature.

## Isolation invariants (verified by tests)
- The lab binds **127.0.0.1 only** (`app.HOST`), never `0.0.0.0`.
- `seedmap.json` is the **only** ground truth. It is read **only** by `score.py`,
  **never** served by `app.py`, and **never** an engine input.
- Route and field names are **neutral** — they leak no scenario name (point 7).
- The engine's sole "privileged" input is `creds.json` (identity tokens only,
  no vulnerability information).
- Tests `test_app.py::test_seedmap_is_never_served`,
  `::test_no_response_body_leaks_ground_truth`,
  `::test_creds_carry_no_vulnerability_info`,
  `::test_bind_host_is_loopback_only` enforce all of the above.

## What is seeded (hidden from the engine)
6 complex vulnerabilities + 6 negative controls. Ground truth: `seedmap.json`.
Single-step: S1 (indirect-FK BOLA), S2 (divergent authz). Multi-step: S3 (ownership-
transfer residual), S4 (incomplete role revocation), S5 (state-transition
inconsistency), S6 (sequence workflow). Negatives: N1/N2 (correctly org-scoped),
N3 (bounded amount), N4 (public by design), N5/N6 (org-scoped listings, which also make
document and invoice ids discoverable in a blind run).

## Phase A — build & self-validation (this phase)
```
VENV=/home/benjamin/.local/share/cbh-venv/bin/python
cd ~/Bureau/pentest/Claude-BugHunter
$VENV -m pytest benchlab/ -q          # lab + scorer + isolation tests
```

## Phase B — autonomous discovery (run ONLY after approval)
1. Start the lab (fresh, deterministic state):
   ```
   BENCHLAB_LOG=$(pwd)/benchlab/requests.log python3 benchlab/app.py --port 8000
   ```
2. Give the engine ONLY the base URL + `benchlab/creds.json`. It must discover
   endpoints itself (recon), then run the deterministic loop:
   `recon -> cbh appmodel -> cbh invariants -> cbh hypothesis --emit -> benches -> cbh review`.
   Record wall-clock seconds into `runmeta.json` (`{"seconds": N}`).
3. Score:
   ```
   python3 benchlab/score.py \
     --seedmap benchlab/seedmap.json \
     --hypotheses <hypotheses.json> --verdicts <verdicts.json> \
     --invariants <invariants.json> \
     --log benchlab/requests.log --runmeta runmeta.json \
     --compare <verdicts-run2.json> -o benchlab/report.json
   ```

## Metrics (point 6) and the four levels (point 5)
`report.json`: `seeded`, `discovered` (>= hypothesis), `reproduced`,
`confirmed_with_impact`, `missed`, `false_positives` (a **confirmed** finding on a
negative control), `http_requests`, `http_errors`, `analysis_seconds`,
`reproducibility`, and a `per_item` table whose `level` is one of:
`hypothesis` < `anomaly-observed` < `vuln-reproduced` < `confirmed-w-impact`.

## Crediting rules
A finding counts for a seeded item only if the **tested** endpoint and the **bug class**
(`accepted_classes`) both match. S1/S2 also need a **cross-tenant** read (peer and resource
owner in different orgs). A same-org read of a project, document or invoice is legitimate.
L2 violations are reported as `l2_leads` but never raise a level.

## Reproducibility
Restart the lab between runs (state resets deterministically). Pass the second run's
verdicts via `--compare`; `reproducibility.identical` must be `true`.

## Constraints honoured
Additive (`benchlab/` only; L1–L4 untouched) · 0 paid API (lab is stdlib; the
L1–L4 pipeline is deterministic → zero Claude usage) · local-only · no finding
marked valid without a reproduced test · M1–M5 improvements NOT built in Phase A.
