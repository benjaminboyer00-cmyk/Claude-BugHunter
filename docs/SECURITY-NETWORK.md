# Network policy & scope enforcement

This document describes how the engine keeps HTTP traffic inside the authorised scope,
and — importantly — where that enforcement is **preventive** versus only **detective**.

## 1. One policy, enforced before every request

`engine/netguard.py` is the single reference for network policy. It does **not**
re-implement scope interpretation: in-scope membership (includes, excludes with
deny-wins, IDNA/IPv6 canonicalisation) is delegated to `engine/scope.py`. netguard adds
the universal pre-checks that hold whatever the caller did:

- `http`/`https` only (no `file://`, `gopher://`, …);
- no credentials embedded in the authority (`user:pass@host` refused);
- malformed URLs refused;
- **fail-closed with no `scope.md`**: a public / link-local / multicast / cloud-metadata
  host is refused; an RFC-1918 private host is refused **unless** explicitly authorised
  (`allow_private_lab`); only loopback is allowed by default for local labs; a mutating
  method with no scope may only reach loopback;
- a mutating method requires `allow_intrusive`.

Both CLI transports (`_make_authz_fetch`, `_make_workflow_fetch`) call
`netguard.authorize_request(...)` **before** `urlopen`. A refused request is journalled
as a `blocked` event and **never sent** — proven at transport level in
`tests/test_transport_netguard.py` (a status-0 return alone is not accepted as proof).
`cbh authz`, `cbh workflow`, `cbh correlate`, `cbh appmodel`, `cbh review` and
`cbh consolidate` all pass their scope to the transport. Every URL inside a plan/card
(targets, sink, url, action/read/capability/control.url, drive steps, fact_sources,
custom postconditions) flows through the same gate.

Private addresses are **not** assumed to be labs: `is_loopback`, `is_private` and
"explicitly-authorised lab" are distinct. A private host is rate-limited and, without a
scope or opt-in, refused.

## 2. Rate limiting, circuit breaker, audit journal

`cbh/cli.py:_HttpGuard` is shared by the active transports:

- per-host throttle at `CBH_HTTP_RATE` req/s (default conservative), **thread-safe**
  (workers reserve interval-spaced slots under a lock); loopback is exempt, every real
  or private host is throttled;
- per-host latching circuit breaker (`engine/safety.py`) that trips on repeated 429 /
  408 / any 5xx / no-response; 401/403 do **not** trip it;
- JSONL audit journal at `CBH_HTTP_LOG`: URLs are redacted (userinfo + sensitive query
  params), events are structured (`sent`/`blocked`, status, circuit state), the file is
  created `0600`, and with `CBH_HTTP_LOG_REQUIRED=1` the network phase refuses to run if
  the log is not writable.

## 3. The autonomous agent (§1.6) — preventive vs detective

The autonomous mode (`engine/agent.py:run_agent`) launches `claude -p` under
`--permission-mode bypassPermissions` with `Bash(curl|python3|jq|openssl|base64)` and,
when configured, the Burp MCP tools. **This process cannot gate that traffic.** A `curl`,
a raw Python socket, `openssl s_client`, or a Burp request can open a connection
directly; `HTTP(S)_PROXY` alone does not stop a tool that ignores it or connects
directly. netguard protects the engine's **own** `urllib` transports; it does **not**
sandbox the agent's shell.

Therefore:

- `run_agent` calls `network_isolation_status()` and, when egress is unconfined, prints a
  prominent warning that the mode is **NOT scope-safe** and sets `scope_safe: False` on
  its result. It never claims otherwise.
- Set `CBH_AGENT_REQUIRE_ISOLATION=1` to **refuse** unconfined runs outright.
- Real confinement is an **environment** control the operator must provide, e.g.:
  - a network namespace or container with no route except to an egress proxy;
  - a host/VM firewall that blocks direct egress and forces all traffic through a
    scope-enforcing proxy that validates the destination **at connect time** (this also
    addresses DNS-rebinding: validate and connect to the same resolved address);
  - the Burp MCP backend pointed at the same controlled egress.
  Declare it via `CBH_AGENT_NETNS=<name>`, `CBH_EGRESS_PROXY=<url>`, or
  `CBH_AGENT_ISOLATED=1` (+ optional `CBH_AGENT_ISOLATION_HOW`).
- If isolation cannot be guaranteed, keep to the offline paths (capture analysis,
  app-model mapping, consolidation of existing verdicts) and the gated `urllib`
  transports, which are preventive.

`engine/engine.py:_scope_audit()` remains a **secondary, detective** defence: it flags
out-of-scope traffic after the fact. It never replaces preventive blocking and must not
be relied on as the only control.
