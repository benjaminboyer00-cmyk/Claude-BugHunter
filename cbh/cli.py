#!/usr/bin/env python3
"""
cbh — claude-bughunter CLI.

Bridges the repo's skill content into a real runner. These subcommands compose
the engagement loop:

  cbh recon <target>           passive subdomain enum + live-host probe + URL
                               classification. Writes recon/<target>/ including
                               manifest.json (the recon→hunt handoff contract).
  cbh surface <target>         read recon/<target>/manifest.json and print the
                               ranked P1/P2/Kill attack surface. See
                               docs/recon-manifest.md.
  cbh classify <url>           pattern-match a single URL against hunt-* skill
                               descriptions; print the matched skills + ranked
                               attack candidates from docs/disclosed-reports/.
  cbh triage <finding.md>      run the triage-validation 7-Question Gate
                               against a finding file. Output: PASS / DOWNGRADE
                               / KILL with reason.
  cbh report <finding.md>      emit a report draft (H1 / Bugcrowd / Intigriti /
                               Immunefi templates) based on finding metadata.
  cbh scope import <program>   build or refresh scope.md from a program's
                               published scope (h1:/bugcrowd:/intigriti:/
                               yeswehack:<handle>, HackerOne MCP JSON, or
                               pasted program text). Ambiguous entries are
                               listed for manual review, never made rules.

Stdlib + optional `requests`. No build step. Drop on PATH:

    ln -s $(pwd)/scripts/cbh.py /usr/local/bin/cbh

Or run inline:

    scripts/cbh.py recon target.com
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
import time
import re
import shlex
import shutil
import socket
import subprocess
import sys
import textwrap
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = REPO_ROOT / "skills"
REPORTS_DIR = REPO_ROOT / "docs" / "disclosed-reports"

# Clone mode = the live repo is present (skills/ on disk). Otherwise we're
# pip-installed and fall back to the bundled cbh/data/skill_index.json.
CLONE_MODE = SKILLS_DIR.is_dir() and any(SKILLS_DIR.iterdir()) if SKILLS_DIR.exists() else False
REPO_URL = "https://github.com/benjaminboyer00-cmyk/Claude-BugHunter"

_BUNDLED_INDEX: dict | None = None


def _bundled_index() -> dict:
    """Load the packaged skill/report index (installed mode). Cached."""
    global _BUNDLED_INDEX
    if _BUNDLED_INDEX is None:
        try:
            from importlib.resources import files
            raw = (files("cbh") / "data" / "skill_index.json").read_text(encoding="utf-8")
        except Exception:
            # Last-resort: read alongside this file.
            p = Path(__file__).resolve().parent / "data" / "skill_index.json"
            raw = p.read_text(encoding="utf-8") if p.exists() else '{"skills":{},"reports":[]}'
        _BUNDLED_INDEX = json.loads(raw)
    return _BUNDLED_INDEX


# ============================================================
# Shared utilities
# ============================================================
def color(s: str, c: str) -> str:
    if not sys.stdout.isatty():
        return s
    codes = {"red": 31, "green": 32, "yellow": 33, "blue": 34, "cyan": 36, "bold": 1, "dim": 2}
    return f"\033[{codes.get(c, 0)}m{s}\033[0m"


def say(s: str = ""):
    print(s)


def section(title: str):
    say()
    say(color("=" * 70, "blue"))
    say(color(title, "bold"))
    say(color("=" * 70, "blue"))


def has_cmd(name: str) -> bool:
    return shutil.which(name) is not None


def run_cmd(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", "not found"


class _ObserveRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not getattr(req, "cbh_follow_redirects", True):
            # Active probe evidence belongs to the requested host.
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_HTTP_OPENER: urllib.request.OpenerDirector | None = None


def configure_http_proxy(proxy_url: str | None = None, insecure: bool = False) -> tuple[bool, str]:
    """Configure urllib to route through a proxy (typically Burp Suite at
    127.0.0.1:8080). Returns (configured, message) — message describes the mode.

    TLS certificate verification is disabled ONLY when `insecure=True` (an explicit
    Burp/insecure opt-in). An ambient corporate HTTPS_PROXY/HTTP_PROXY is still used,
    but keeps certificate verification ON — so a corporate proxy env var can never
    silently turn off TLS validation while reconning a production target.

    Resolution order when proxy_url is not given:
      1. CBH_BURP_PROXY env var (the tool's own Burp var → implies insecure)
      2. HTTPS_PROXY / HTTP_PROXY env vars (ambient/corporate → TLS stays verified)
    """
    global _HTTP_OPENER
    if not proxy_url:
        burp_env = os.environ.get("CBH_BURP_PROXY")
        if burp_env:
            proxy_url, insecure = burp_env, True          # Burp's CA isn't trusted → insecure
        else:
            proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if not proxy_url:
        _HTTP_OPENER = None
        return False, "direct (no proxy)"

    import ssl
    ctx = ssl.create_default_context()
    if insecure:
        # Only for an explicit Burp/insecure opt-in: Burp's CA isn't typically trusted.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        print("[warning] TLS certificate verification is DISABLED — insecure/Burp proxy mode. "
              "Use only in isolated lab environments, not on production targets.", flush=True)

    proxy_handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    https_handler = urllib.request.HTTPSHandler(context=ctx)
    _HTTP_OPENER = urllib.request.build_opener(proxy_handler, https_handler, _ObserveRedirect())
    return True, f"via proxy {proxy_url} ({'TLS verify OFF' if insecure else 'TLS verify on'})"


def detect_burp() -> str | None:
    """Return Burp proxy URL if responsive on default port, else None."""
    try:
        with urllib.request.urlopen("http://127.0.0.1:8080/", timeout=1) as r:
            # Burp's proxy returns a help page; just confirming it's listening
            if r.status == 200:
                return "http://127.0.0.1:8080"
    except Exception:
        pass
    return None


_HTTP_GET_GUARD = None


def _http_get_guard():
    """Shared guard (rate limit + circuit breaker + audit journal) for http_get, so recon
    and every other GET path share the same central throttle/journal as the transports."""
    global _HTTP_GET_GUARD
    if _HTTP_GET_GUARD is None:
        _HTTP_GET_GUARD = _HttpGuard(rate=_http_rate_default())
    return _HTTP_GET_GUARD


def http_get(url: str, timeout: int = 5, headers: dict | None = None,
             *, follow_redirects: bool = True, scope=None) -> tuple[int, dict, str]:
    """Stdlib HTTP GET returning (status_code, headers_dict, body_str). Routes
    through the configured proxy (e.g. Burp) if `configure_http_proxy()` was
    called. Set follow_redirects=False to observe the first response.
    Returns (0, {}, error_msg) on failure.

    Every GET is authorised by netguard's recon policy BEFORE being sent: non-http
    schemes, userinfo, and internal destinations (link-local/metadata/multicast) are
    refused; when `scope` is given, scope membership is enforced; a request is then
    rate-limited, circuit-broken and journalled through the shared guard. If netguard
    cannot be imported, the call is fail-closed (only loopback is allowed)."""
    ng = _load_netguard()
    guard = _http_get_guard()
    if ng is not None:
        ok, why = ng.authorize_recon(url, scope)
        if not ok:
            guard.blocked("GET", url, why)
            return 0, {}, f"refused by network policy: {why}"
        rok, rwhy, _ = ng.resolve_and_check(urllib.parse.urlparse(url).hostname or "",
                                            allow_private=(scope is not None))
        if not rok:
            guard.blocked("GET", url, rwhy)
            return 0, {}, f"refused by network policy: {rwhy}"
    elif not _is_loopback_url(url):
        return 0, {}, "refused: netguard unavailable (fail-closed)"
    if not guard.before(url):
        guard.blocked("GET", url, "circuit-open")
        return 0, {}, "refused: host circuit open"
    req = urllib.request.Request(url, headers=headers or {})
    req.cbh_follow_redirects = follow_redirects
    if _HTTP_OPENER is not None:
        open_request = _HTTP_OPENER.open
    elif follow_redirects:
        open_request = urllib.request.urlopen
    else:
        open_request = urllib.request.build_opener(_ObserveRedirect()).open
    try:
        with open_request(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", errors="replace")
            guard.after("GET", url, r.status)
            return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        try:
            with e:
                body = e.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        guard.after("GET", url, e.code)
        return e.code, dict(e.headers or {}), body
    except Exception as e:
        guard.after("GET", url, 0)
        return 0, {}, str(e)


# ============================================================
# recon — passive subdomain enum + DNS + HTTP probe
# ============================================================
def recon_subdomains_via_crtsh(target: str) -> set[str]:
    """crt.sh certificate transparency — passive, no API key needed."""
    url = f"https://crt.sh/?q=%25.{target}&output=json"
    status, _, body = http_get(url, timeout=20)
    if status != 200 or not body:
        # An outage / rate-limit (crt.sh often 503s) must NOT be mistaken for
        # "no subdomains exist" — warn loudly so a failed lookup isn't read as empty.
        why = f"HTTP {status}" if status else "unreachable / network error"
        print(f"[warning] crt.sh lookup failed ({why}) — subdomain results may be INCOMPLETE, "
              f"not necessarily empty.", file=sys.stderr, flush=True)
        return set()
    try:
        rows = json.loads(body)
    except json.JSONDecodeError:
        rows = None
    if not isinstance(rows, list):
        print("[warning] crt.sh returned an unexpected response — subdomain results may be INCOMPLETE.",
              file=sys.stderr, flush=True)
        return set()
    subs = set()
    malformed = False
    for row in rows:
        names = row.get("name_value") if isinstance(row, dict) else None
        if not isinstance(names, str):
            malformed = True
            continue
        for name in names.lower().splitlines():
            name = name.strip()
            if name and "*" not in name:
                subs.add(name)
    if malformed:
        print("[warning] crt.sh returned malformed entries — subdomain results may be INCOMPLETE.",
              file=sys.stderr, flush=True)
    return subs


def recon_subdomains_via_subfinder(target: str) -> set[str]:
    if not has_cmd("subfinder"):
        return set()
    _, out, _ = run_cmd(["subfinder", "-d", target, "-silent"], timeout=60)
    return {line.strip().lower() for line in out.splitlines() if line.strip()}


def recon_resolve(host: str) -> list[str]:
    """Resolve A records using socket.getaddrinfo (stdlib). Avoids the
    dnsx/httpx segfault issue documented on macOS arm64."""
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET)
        return sorted(set(i[4][0] for i in infos))
    except Exception:
        return []


def recon_http_probe(host: str) -> dict | None:
    """Fast HTTP probe — try https:// first, fall back to http://. Returns
    a record with code/server/title or None if unreachable."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        code, headers, body = http_get(url, timeout=4, follow_redirects=False)
        if code == 0:
            continue
        headers = {key.lower(): value for key, value in headers.items()}
        title = ""
        m = re.search(r"<title[^>]*>([^<]*)</title>", body[:8192], re.I)
        if m:
            title = m.group(1).strip()[:80]
        return {
            "url": url,
            "code": code,
            "server": headers.get("server", ""),
            "title": title,
            "powered_by": headers.get("x-powered-by", ""),
            "drupal_cache": headers.get("x-drupal-cache", ""),
        }
    return None


def configure_proxy_from_args(args: argparse.Namespace) -> None:
    """If --burp or --proxy was passed, set up the urllib opener accordingly.
    Print the mode banner so the operator knows where traffic is going."""
    proxy_url = None
    insecure = False
    if getattr(args, "proxy", None):
        proxy_url, insecure = args.proxy, True            # explicit --proxy: operator opted in
    elif getattr(args, "burp", False):
        proxy_url, insecure = (detect_burp() or "http://127.0.0.1:8080"), True
    configured, mode = configure_http_proxy(proxy_url, insecure)
    if configured:
        say(color(f"  HTTP routing: {mode}", "yellow"))
        say(color(f"  Tip: requests will appear in Burp Proxy → HTTP history.", "dim"))


def _recon_hostname(value: str) -> str | None:
    from cbh.scope_import import _idna  # IDNA 2008 for ß/ς, not the 2003 codec
    try:
        hostname = _idna(value).lower().removesuffix(".")
    except UnicodeError:
        return None
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(hostname) > 253 or not re.fullmatch(rf"{label}(?:\.{label})*", hostname):
        return None
    return hostname


def cmd_recon(args: argparse.Namespace) -> int:
    target = _recon_hostname(args.target)
    if target is None:
        print("[error] recon target must be a hostname without a scheme, port, or path",
              file=sys.stderr)
        return 1
    # Clone mode writes under the repo; installed mode writes under the CWD
    # (never into site-packages). Override with --out.
    recon_root = Path(args.out).resolve() if getattr(args, "out", None) \
        else (REPO_ROOT / "recon" if CLONE_MODE else Path.cwd() / "recon")
    out_dir = recon_root / target
    resolved = out_dir.resolve()
    safe = recon_root.resolve()
    # Real containment check — `startswith` is bypassable by a sibling that
    # shares the prefix (e.g. recon-evil vs recon), so test ancestry properly.
    if resolved != safe and safe not in resolved.parents:
        print(f"[error] invalid target: {target}", file=sys.stderr); return 1
    out_dir = resolved
    out_dir.mkdir(parents=True, exist_ok=True)

    section(f"recon — {target}")
    configure_proxy_from_args(args)

    # Step 1 — passive subdomain enumeration
    say(color("[1/4] passive subdomain enumeration", "cyan"))
    subs = set()
    subs |= recon_subdomains_via_crtsh(target)
    say(f"  crt.sh: {len(subs)} candidates")
    sf = recon_subdomains_via_subfinder(target)
    if sf:
        before = len(subs)
        subs |= sf
        say(f"  subfinder: {len(sf)} candidates (new: {len(subs) - before})")
    else:
        say(f"  subfinder: {color('not installed', 'dim')}")
    # A certificate can include SANs from unrelated domains. Treat both
    # passive sources as untrusted before resolving or probing candidates.
    candidates = {_recon_hostname(candidate) for candidate in subs}
    subs = {host for host in candidates
            if host is not None and (host == target or host.endswith("." + target))}
    subs.add(target)
    (out_dir / "subdomains.txt").write_text("\n".join(sorted(subs)) + "\n", encoding="utf-8")
    say(f"  Total unique: {color(str(len(subs)), 'bold')}")

    # Step 2 — DNS resolution
    say()
    say(color("[2/4] DNS resolution", "cyan"))
    resolved = {}
    for s in sorted(subs):
        ips = recon_resolve(s)
        if ips:
            resolved[s] = ips
    (out_dir / "resolved.txt").write_text(
        "\n".join(f"{h}|{','.join(ips)}" for h, ips in sorted(resolved.items())) + "\n",
        encoding="utf-8",
    )
    say(f"  Resolved: {color(str(len(resolved)), 'bold')} / {len(subs)}")

    # Step 3 — HTTP probe (concurrent via thread pool)
    say()
    say(color("[3/4] HTTP probe", "cyan"))
    from concurrent.futures import ThreadPoolExecutor, as_completed
    live = []
    with ThreadPoolExecutor(max_workers=_recon_concurrency_default()) as ex:
        futures = {ex.submit(recon_http_probe, h): h for h in resolved}
        for f in as_completed(futures):
            host = futures[f]
            rec = f.result()
            if rec:
                rec["host"] = host
                live.append(rec)
    live.sort(key=lambda r: r["host"])
    (out_dir / "live-hosts.json").write_text(json.dumps(live, indent=2), encoding="utf-8")
    say(f"  HTTP-live: {color(str(len(live)), 'bold')} / {len(resolved)}")

    # Step 4 — summary report
    say()
    say(color("[4/4] writing recon summary", "cyan"))
    summary_path = out_dir / "RECON_SUMMARY.md"
    write_recon_summary(target, subs, resolved, live, summary_path)
    say(f"  {summary_path}")

    # recon→hunt handoff contract — see docs/recon-manifest.md
    manifest = build_manifest(target, subs, resolved, live)
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    say(f"  {manifest_path}  {color('(recon→hunt manifest)', 'dim')}")

    section("SUMMARY")
    say(f"  Target:            {target}")
    say(f"  Subdomains:        {len(subs)}")
    say(f"  Resolved:          {len(resolved)}")
    say(f"  HTTP-live:         {len(live)}")
    say(f"  Output:            {out_dir}")
    say()
    say(f"  Next: {color('cbh classify <url>', 'bold')} for fast pattern-match, or {color('/hunt <target>', 'bold')} in Claude Code for full LLM-driven hunting")
    return 0


def write_recon_summary(target: str, subs: set[str], resolved: dict, live: list, out: Path):
    lines = [f"# Recon — {target}",
             "",
             f"_Generated by `cbh recon {target}` at {datetime.datetime.now().isoformat(timespec='seconds')}._",
             "",
             "## Attack-surface snapshot",
             "",
             f"- Subdomains discovered (passive): **{len(subs)}**",
             f"- DNS-resolved: **{len(resolved)}**",
             f"- HTTP-live: **{len(live)}**",
             "",
             "## Live hosts",
             "",
             "| Host | URL | Code | Server | Title |",
             "|---|---|---|---|---|",
            ]
    for r in sorted(live, key=lambda x: x["host"]):
        title = (r.get("title") or "").replace("|", "\\|")[:50]
        lines.append(f"| `{r['host']}` | {r['url']} | {r['code']} | {r.get('server','')} | {title} |")
    lines += [
        "",
        "## Suggested next moves",
        "",
        "- For each live host, run `cbh classify https://<host>/<path>?<params>` to surface attack candidates.",
        "- Cross-TLD pivot: check JS bundles for sister-domain references (per `web2-recon` Operator Notes).",
        "- For `mta-sts.*` / `*.github.io` hosts, fingerprint against `hunt-subdomain` takeover table.",
        "",
    ]
    out.write_text("\n".join(lines), encoding="utf-8")


# ============================================================
# recon→hunt manifest (the integration handoff contract)
# ============================================================
PRODUCER = "cbh-recon/2.1.1"

# subdomain keywords → triage priority + rationale for ranked_surface.
# Each is a whole DNS label (or a dash-joined part of one: api-v2, dev-portal),
# never a substring: "vpn" must not match acmevpn, nor "test" latest.
_P1_HINTS = ("api", "auth", "sso", "login", "account", "admin", "internal",
             "intranet", "staging", "stage", "dev", "test", "uat", "qa",
             "gateway", "gw", "vpn", "portal")
_P1_ANYWHERE = ("graphql",)
_KILL_HINTS = ("cdn", "static", "assets", "img", "images", "media", "fonts")


def _subdomain_labels(host: str, target: str | None) -> list[str]:
    """The labels a host adds in front of the recon target.

    Only these say anything about the host: the target's own labels are shared
    by every host, so a hint in them (acmevpn.test, latest.test) would rank them
    all alike. With no target, or for the target itself, drop the last two
    labels as an approximation of the registrable domain."""
    labels = host.lower().rstrip(".").split(".")
    t = (target or "").lower().rstrip(".")
    if t and host.lower().rstrip(".").endswith("." + t):
        return labels[: len(labels) - len(t.split("."))]
    return labels[:-2]


def _label_has(label: str, word: str) -> bool:
    return label == word or label.startswith(word + "-") or label.endswith("-" + word)


def _rank_host(host: str, target: str | None = None) -> tuple[str, str]:
    labels = _subdomain_labels(host, target)
    if any(_label_has(lb, w) for lb in labels for w in _P1_HINTS) \
            or any(w in lb for lb in labels for w in _P1_ANYWHERE):
        return "P1", "high-value surface (api/auth/admin/non-prod)"
    if labels and labels[0] in _KILL_HINTS:
        return "KILL", "static/CDN host — low yield"
    return "P2", "standard web surface"


def build_manifest(target: str, subs: set, resolved: dict, live: list) -> dict:
    """Assemble the recon→hunt manifest. cbh fills assets + ranked_surface; the
    offensive-osint skill's deeper probes append secrets[] and identity_fabric{}."""
    live_by_host = {r["host"]: r for r in live}
    assets = []
    for host in sorted(live_by_host):
        r = live_by_host[host]
        assets.append({
            "host": host, "ips": resolved.get(host, []), "url": r.get("url"),
            "status": r.get("code"), "server": r.get("server", ""),
            "title": r.get("title", ""), "tech": r.get("tech", []),
            "source": "crtsh+httpx",
        })
    for host in sorted(resolved):                      # DNS-only (resolved, not HTTP-live)
        if host not in live_by_host:
            assets.append({
                "host": host, "ips": resolved[host], "url": None, "status": None,
                "server": "", "title": "", "tech": [], "source": "crtsh+dns",
            })

    ranked = []
    for host in sorted(live_by_host):
        r = live_by_host[host]
        prio, why = _rank_host(host, target)
        bug_classes = sorted(classify_url(r["url"])["matches"].keys()) if r.get("url") else []
        ranked.append({"url": r.get("url"), "host": host, "bug_classes": bug_classes,
                       "priority": prio, "rationale": why})
    _order = {"P1": 0, "P2": 1, "KILL": 2}
    ranked.sort(key=lambda x: (_order.get(x["priority"], 9), x["host"]))

    return {
        "schema_version": "1.0",
        "target": target,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "producers": [PRODUCER],
        "counts": {"subdomains": len(subs), "resolved": len(resolved), "live": len(live)},
        "assets": assets,
        "ranked_surface": ranked,
        # Filled in by the offensive-osint skill's deeper probes (see docs/recon-manifest.md):
        "secrets": [],            # {pattern, severity, category, source}  ← secret_scan.py
        "identity_fabric": {},    # {idp, tenant, domains, ...}            ← identity-fabric probes
    }


# ============================================================
# classify — pattern-match URL against skill descriptions + reports
# ============================================================
SKILL_DESC_CACHE: dict[str, str] = {}


def load_skill_descriptions() -> dict[str, str]:
    """Read the `description:` frontmatter of each SKILL.md."""
    if SKILL_DESC_CACHE:
        return SKILL_DESC_CACHE
    if not CLONE_MODE:
        # Installed mode: read descriptions from the bundled index.
        SKILL_DESC_CACHE.update(_bundled_index().get("skills", {}))
        return SKILL_DESC_CACHE
    for skill_dir in SKILLS_DIR.iterdir():
        if not skill_dir.is_dir():
            continue
        sm = skill_dir / "SKILL.md"
        if not sm.exists():
            continue
        try:
            text = sm.read_text(encoding="utf-8")
        except Exception:
            continue
        m = re.search(r"^description:\s*(.+?)(?=\n[a-z_]+:|^---|\Z)",
                      text, re.M | re.S)
        if m:
            desc = m.group(1).strip().strip('"').strip("'").strip()
            SKILL_DESC_CACHE[skill_dir.name] = desc[:2000]
    return SKILL_DESC_CACHE


# A small, hand-curated trigger map. Augments the description-matcher
# with high-confidence URL-pattern → skill associations.
URL_PATTERN_TO_SKILLS = [
    (r"[?&](url|next|redirect|return|callback|target|destination|continue)=", ["hunt-ssrf"]),
    (r"[?&](id|user|userid|user_id|uid|pid|post|order|invoice|account)=\d", ["hunt-idor"]),
    (r"/(api|rest|v[0-9])/", ["hunt-api-misconfig", "hunt-idor"]),
    (r"/graphql", ["hunt-graphql"]),
    (r"/(login|signin|signup|register|forgot|reset)", ["hunt-auth-bypass", "hunt-ato"]),
    (r"/oauth/(authorize|token|callback)", ["hunt-oauth"]),
    (r"/saml/(acs|sso|metadata)", ["hunt-saml"]),
    (r"/_layouts/15/|/_vti_bin/|/_api/(web|contextinfo)", ["hunt-sharepoint"]),
    (r"/(file|upload|attachment|avatar|document|media)", ["hunt-file-upload"]),
    (r"/search\?", ["hunt-xss", "hunt-sqli"]),
    (r"[?&]q=|[?&]query=|[?&]s=", ["hunt-xss"]),
    (r"\.(php|aspx?|cgi|jsp)", ["hunt-rce", "hunt-aspnet"]),
    # "test", "dev" and "cli" are also the start of /testimonials, /devices and
    # /clients, so they count only where the path word ends ("/dev", "/tests",
    # "/cli?remoting=false"); /administrator and /debugger still match.
    (r"/(admin|management|debug|staging|internal|test(?:s|ing)?(?![a-z])|dev(?![a-z]))",
     ["hunt-auth-bypass"]),
    (r"/jenkins|jnlpJars|/cli(?=[/?#;]|$)", ["hunt-rce"]),  # CVE-2024-23897
    (r"/functionRouter|/uppercase|/lowercase", ["hunt-rce", "hunt-ssti"]),  # Spring Cloud Function
    (r"/(2fa|mfa|otp|verify)", ["hunt-mfa-bypass"]),
    (r"/(coupon|promo|cart|checkout)", ["hunt-business-logic", "hunt-race-condition"]),
    (r"/(webhook|callback/event)", ["hunt-business-logic"]),
    (r"/parse-xml|/import-xml|\.xml", ["hunt-xxe"]),
]


def classify_url(url: str) -> dict:
    """Return matched skills with rationale + pointers to disclosed-reports library."""
    skills = load_skill_descriptions()
    matches: dict[str, list[str]] = {}

    # Prefix // for schemeless input so the host lands in netloc, not path —
    # otherwise `api.php.net/x` puts the host in parsed.path and `.php` fires.
    # Anchor on a real leading scheme, not a bare "://" substring: an embedded
    # URL in the query (`api.php.net/x?next=https://e.com`) must still be prefixed.
    has_scheme = re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url)
    parsed = urllib.parse.urlparse(url if has_scheme else "//" + url)
    raw = url
    # Match path patterns against the request target (path+query), never the host:
    # `//verify.example.com` otherwise supplies a leading `/verify` and false-triggers.
    target = parsed.path + ("?" + parsed.query if parsed.query else "")

    # Pattern triggers
    for pattern, skill_names in URL_PATTERN_TO_SKILLS:
        if re.search(pattern, target, re.I):
            for s in skill_names:
                matches.setdefault(s, []).append(f"URL matches /{pattern}/")

    # Description keyword match (lighter signal)
    keywords = re.findall(r"[a-z]{4,}", raw.lower())
    for skill, desc in skills.items():
        # Look for the same keywords in the description
        if skill in matches:
            continue
        score = 0
        hits = []
        for kw in set(keywords):
            if re.search(rf"\b{re.escape(kw)}\b", desc.lower()):
                score += 1
                hits.append(kw)
                if score >= 2:
                    break
        if score >= 2:
            matches[skill] = [f"description keywords: {hits}"]

    return {
        "url": url,
        "matches": matches,
        "available_reports": ([p.name for p in REPORTS_DIR.glob("hunt-*.md")]
                              if REPORTS_DIR.exists() else _bundled_index().get("reports", [])),
    }


def cmd_classify(args: argparse.Namespace) -> int:
    result = classify_url(args.url)
    section(f"classify — {args.url}")
    if getattr(args, "burp", False) or getattr(args, "proxy", None):
        proxy_url = args.proxy if getattr(args, "proxy", None) else (detect_burp() or "http://127.0.0.1:8080")
        say(color(f"  Burp proxy ready at {proxy_url} — pipe candidate requests through it.", "yellow"))
        say()
    if not result["matches"]:
        say("  No high-confidence matches. Try:")
        say(f"    {color('cbh recon <target>', 'bold')} to map attack surface first.")
        return 1
    say()
    for skill, reasons in sorted(result["matches"].items()):
        say(color(f"  → {skill}", "green"))
        for r in reasons:
            say(f"      • {r}")
        report_name = f"{skill}.md"
        local_report = REPORTS_DIR / report_name
        if local_report.exists():
            say(f"      📖 Pattern Library: {color(str(local_report), 'cyan')}")
        elif report_name in _bundled_index().get("reports", []):
            say(f"      📖 Pattern Library: {color(f'{REPO_URL}/blob/main/docs/disclosed-reports/{report_name}', 'cyan')}")
        skill_path = SKILLS_DIR / skill / "SKILL.md"
        if skill_path.exists():
            say(f"      📋 Skill:           {color(str(skill_path), 'cyan')}")
        elif not CLONE_MODE:
            say(f"      📋 Skill:           {color(f'{REPO_URL}/blob/main/skills/{skill}/SKILL.md', 'cyan')}")
        say()
    say(color("Next moves:", "bold"))
    say(f"  1. Read the Pattern Library docs for each matched skill")
    say(f"  2. Pick the highest-confidence attack from the Pattern Library")
    say(f"  3. Apply OOB-Or-It-Didn't-Happen Gate before claiming success")
    say(f"  4. {color('cbh triage <finding.md>', 'bold')} once you have a candidate finding")
    say()
    say(color("Need richer context? In a Claude Code conversation:", "dim"))
    say(color(f"   /hunt <url>     — full hunt-dispatch routing with LLM judgment", "dim"))
    say(color(f"   /chain          — build A→B→C exploit chains", "dim"))
    return 0


# ============================================================
# triage — run the 7-Question Gate against a finding markdown
# ============================================================
# Q1 asks for a real request, so a bare method word only counts when a
# request-target (a path or URL) follows it. Plain substrings like "GET " used
# to match inside prose ("tarGET application", "inPUT validation"), letting an
# untested finding answer Q1 YES. The separator class allows the markdown a PoC
# is usually written in — backticks and bold/italic around the method or path
# (`GET /x`, **GET** /x, GET `/x`).
# ponytail: heuristic ceiling — prose like "an attacker can get /admin" still
#   reads as a request. Requiring HTTP/ or a scheme after the path would reject
#   the common bare "GET /path?x=1" PoC (see test_lowercase_request_line), so a
#   method+path match is the accepted floor; the human reads the verdict.
_REQUEST_LINE = re.compile(r"\b(?:get|post|put|patch|delete)[ \t`*_]+(?:/|https?://)")

TRIAGE_QUESTIONS = [
    ("Q1", "Can an attacker use this RIGHT NOW with a real HTTP request?",
     ["curl ", "http/1.1", _REQUEST_LINE]),
    ("Q2", "Is the impact on the program's accepted-impact list?",
     ["impact:", "severity:", "p1", "p2", "p3", "p4", "critical", "high", "medium", "low"]),
    ("Q3", "Is the asset in scope?",
     ["scope", "in-scope", "in scope", "target:", "asset:"]),
    ("Q4", "Does it work without privileged access an attacker can't get?",
     ["attacker", "unauthenticated", "user-role", "low-priv", "any user", "session"]),
    ("Q5", "Is this not already known or documented behavior?",
     ["disclosed-reports", "h1 hacktivity", "not duplicate", "novel", "first reported", "previously unknown", "previously"]),
    ("Q6", "Can impact be proved beyond 'technically possible'?",
     ["leaked", "exfiltrated", "rce", "data:", "credential", "session-id", "cookie:",
      "admin email", "production", "oob callback", "interactsh"]),
    ("Q7", "Is this not on the never-submit list?",
     ["self-xss", "rate-limit only", "click-jacking", "clickjacking",
      "csrf on logout", "missing security headers"]),
]

# Q3 disqualifiers: scope/asset wording is not affirmative evidence when the
# finding itself disavows the asset. Two kinds of disavowal:
#   - STRONG phrases ("out of scope", "excluded from scope") are unambiguous on
#     any line, including prose ("this asset is out of scope").
#   - WEAK words ("unknown", "unclear", "maybe") only disavow when they sit on a
#     scope/asset/target line — otherwise "Impact: unclear scope of exposure" or
#     "previously unknown" would wrongly kill an in-scope finding.
# Hyphens are normalized to spaces first, so "out-of-scope" matches "out of scope".
_Q3_STRONG = ("out of scope", "not in scope", "outside scope", "excluded from scope")
_Q3_WEAK = ("not verified", "unverified", "unknown", "possibly", "maybe", "unclear")
_Q3_SCOPE_KEYS = ("scope", "asset", "target", "affected asset", "in scope", "out of scope")


def _signal_hit(signal, text: str) -> bool:
    """One triage signal: a compiled pattern searches, a string matches as whole words.

    As plain substrings, "low" was found in "follow" and "rce" in "source", so
    ordinary prose answered Q2 and Q6. A plural still counts ("credentials"), and
    "-" or "_" ends a word ("in-scope", "session_id")."""
    if isinstance(signal, re.Pattern):
        return signal.search(text) is not None
    sig = signal.lower()
    end = r"s?(?![a-z0-9])" if sig[-1].isalnum() else ""
    return re.search(r"(?<![a-z0-9])" + re.escape(sig) + end, text) is not None


_Q3_NEGATORS = ("not", "never", "no")


def _strong_disavowal(norm: str) -> bool:
    # A STRONG phrase disavows the asset unless it is itself negated:
    # "not out of scope" means in scope. Phrases that already begin with a
    # negator ("not in scope") are disavowals in their own right.
    for phrase in _Q3_STRONG:
        for m in re.finditer(r"\b" + re.escape(phrase) + r"\b", norm):
            if phrase.startswith(_Q3_NEGATORS):
                return True
            prev_words = re.findall(r"[a-z']+", norm[: m.start()])
            prev = prev_words[-1] if prev_words else ""
            if prev in _Q3_NEGATORS or prev.endswith("n't"):
                continue
            return True
    return False


def _weak_disavowal(value: str) -> bool:
    # A WEAK word disavows scope only as a standalone assessment of the asset,
    # not when it is glued into a hostname or identifier
    # ("Asset: unknown-service.example.com" is a real target, not "unknown").
    for w in _Q3_WEAK:
        if re.search(r"(?<![\w.-])" + re.escape(w) + r"(?![\w-])(?!\.\w)", value):
            return True
    return False


def _q3_scope_negated(text: str) -> bool:
    for ln in text.splitlines():
        norm = ln.replace("-", " ").lower()
        if _strong_disavowal(norm):
            return True
        key = norm.split(":", 1)[0].strip("*`•# ").strip()
        if key in _Q3_SCOPE_KEYS and ":" in ln and _weak_disavowal(ln.split(":", 1)[1].lower()):
            return True
    return False


def cmd_triage(args: argparse.Namespace) -> int:
    finding_path = Path(args.finding)
    if not finding_path.exists():
        say(color(f"  finding not found: {finding_path}", "red"))
        return 2
    text = finding_path.read_text(encoding="utf-8").lower()

    section(f"triage — {finding_path.name}")
    say(color("Running 7-Question Gate (triage-validation skill)", "cyan"))
    say()

    answers = []
    for qid, question, signals in TRIAGE_QUESTIONS:
        # Q7 is INVERTED: presence of a "never-submit" signal = answer is "NO" (kill)
        hit = any(_signal_hit(s, text) for s in signals)
        if qid == "Q3" and hit and _q3_scope_negated(text):
            hit = False  # scope words present, but the finding disavows the scope
        if qid == "Q7":
            answer = "NO — finding matches never-submit category" if hit else "YES"
            ok = not hit
        else:
            answer = "YES — evidence found" if hit else "NO — no supporting evidence in finding"
            ok = hit
        answers.append((qid, question, answer, ok))
        marker = color("✓", "green") if ok else color("✗", "red")
        say(f"  {marker} {color(qid, 'bold')}: {question}")
        say(f"      → {answer}")
        say()

    fail_qs = [q[0] for q in answers if not q[3]]
    say(color("=" * 70, "blue"))
    if not fail_qs:
        say(color("VERDICT: PASS — all 7 questions answered with evidence.", "green"))
        say(color("Eligible for report drafting via `cbh report <finding.md>`.", "dim"))
        return 0
    if len(fail_qs) == 1 and fail_qs[0] in ("Q2", "Q5"):
        say(color(f"VERDICT: DOWNGRADE — failed {fail_qs[0]} (severity / duplication concerns).", "yellow"))
        say(color("Continue but tone down the severity claim.", "dim"))
        return 1
    say(color(f"VERDICT: KILL — failed {','.join(fail_qs)}.", "red"))
    say(color("Per triage-validation discipline: do not draft the report.", "dim"))
    say(color("Address the failing question(s) or move on.", "dim"))
    return 2


# ============================================================
# report — emit a report draft based on finding metadata
# ============================================================
def _mask_report_fences(body: str) -> str:
    """Hide fenced code from heading matching while retaining source offsets."""
    masked = []
    opener = None
    for line in body.splitlines(keepends=True):
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})([^\n]*)", line)
        if opener is not None:
            masked.append(re.sub(r"[^\n]", " ", line))
            if fence:
                marker, rest = fence.groups()
                if marker.startswith(opener) and not rest.strip():
                    opener = None
            continue
        if fence:
            marker, rest = fence.groups()
            if marker.startswith("~") or "`" not in rest:
                opener = marker
                masked.append(re.sub(r"[^\n]", " ", line))
                continue
        masked.append(line)
    return "".join(masked)


def parse_finding_metadata(text: str) -> dict:
    """Best-effort parse of YAML-ish frontmatter + section content."""
    md = {"title": "", "severity": "Medium", "asset": "", "endpoint": "",
          "summary": "", "steps": "", "impact": "", "remediation": ""}
    # A UTF-8 BOM would push `---` off the start, and Windows CRLF line endings
    # (same platform) break the `^---\n` anchor — normalize both (#200).
    text = text.lstrip("﻿").replace("\r\n", "\n")
    # YAML frontmatter
    m = re.match(r"^---\n(.*?)\n---\n(.*)", text, re.S)
    body = text
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                md[k.strip().lower()] = v.strip().strip('"').strip("'")
        body = m.group(2)
    # Match headings outside fenced code, then copy the original section text.
    headings_only = _mask_report_fences(body)
    sections = {
        "summary": ("summary", "description"),
        "steps": ("steps", "reproduction", "reproduce", "proof of concept", "proof", "poc"),
        "impact": ("impact",),
        "remediation": ("remediation", "fix", "mitigation", "recommendation", "recommendations"),
    }
    for key, headings in sections.items():
        # keyword may be followed by more words or punctuation on the heading
        # line ("## Steps to reproduce", "## Impact:", "## Proof-of-Concept");
        # it must not be followed by a word character, so it does not match
        # mid-word ("## Stepsister"). It may also follow one qualifier:
        # the report-writing skill's templates use "## Recommended Fix", and
        # this command's own drafts use "## Suggested remediation".
        pattern = (r"^##[ \t]*(?:(?:suggested|recommended|proposed)[ \t]+)?(?:" + "|".join(headings)
                   + r")(?!\w)[^\n]*\n(.*?)(?=^#{1,2}(?!#)|\Z)")
        match = re.search(pattern, headings_only, re.I | re.M | re.S)
        if match and not md.get(key):
            start, end = match.span(1)
            md[key] = body[start:end].strip()
    # First line as title if missing
    if not md["title"]:
        for line in headings_only.splitlines():
            line = line.strip()
            if line.startswith("# "):
                md["title"] = line[2:].strip()
                break
    return md


def render_report(md: dict, platform: str, reporter: str = None) -> str:
    """Render a report draft using the report-writing + bugcrowd-reporting style.
    Built with plain string concatenation to avoid textwrap.dedent issues with
    multi-line interpolated content."""
    title = md.get("title") or "Untitled finding"
    severity = md.get("severity") or "Medium"
    summary = md.get("summary") or "(fill in)"
    steps = md.get("steps") or "(fill in — curl commands per step)"
    impact = md.get("impact") or "(fill in — concrete dollar / PII / state impact)"
    remediation = md.get("remediation") or "(fill in)"
    asset = md.get("asset") or md.get("endpoint") or "(fill in)"
    # Never leak the OS login name into a public draft (#190): take the handle
    # from --reporter / CBH_REPORTER, else a placeholder the operator fills in.
    handle = reporter or os.environ.get("CBH_REPORTER")
    user = handle or "(your handle)"
    today = datetime.date.today().isoformat()
    # Reproduction gate (itération 2): a finding whose live replay was NOT verified
    # (md["verified"] is explicitly False) gets a NON-submittable banner carrying the
    # reason. md with no "verified" key (hand-written findings) gets no banner.
    banner = ""
    if md.get("verified") is False:
        why = md.get("reason") or md.get("replay_kind") or "reproduction non vérifiée"
        banner = ("> ⚠ **Reproduction NON vérifiée automatiquement** "
                  f"(raison : {why}). Brouillon non soumissible en l'état : rejouer et vérifier "
                  "manuellement avant toute soumission.\n\n")

    if platform == "bugcrowd":
        return f"""# {title}

**Bug type (VRT):** _to be filled in — pick the closest match from VRT 1.x and include the manual override paragraph below if defaults underrate impact._
**Severity:** {severity}
**Asset:** {asset}
**Date:** {today}

## Severity request

The closest VRT category for this finding is _<VRT-path>_, which Bugcrowd defaults to **<default-severity>**. **I am requesting evaluation at {severity}** for the following reasons:

1. _<concrete impact reason>_
2. _<exploit complexity reason>_
3. _<chained-finding cross-reference if applicable>_

## Summary
{summary}

## Steps to reproduce
{steps}

## Impact
{impact}

## Suggested remediation
{remediation}

## Researcher account
- Bugcrowd handle: {handle or '_<your-handle>_'}
- Test account email: _<your-alias>@bugcrowdninja.com_
"""

    if platform == "immunefi":
        slug = re.sub(r"[^a-z0-9]+", "_", title.lower())
        return f"""# {title}

**Severity:** {severity}
**Chain ID / Contract:** {asset}
**Reporter:** {user}
**Date:** {today}

## Summary
{summary}

## Vulnerability Details
{impact}

## Steps to reproduce (Foundry PoC required)
```bash
forge test --match-test test_{slug} -vvv
```
{steps}

## Proof of Concept
_Attach the Foundry test file producing the exploit._

## Suggested remediation
{remediation}
"""

    common = f"""# {title}

**Severity:** {severity}
**Asset:** {asset}
**Reporter:** {user}
**Date:** {today}

## Summary
{summary}

## Steps to reproduce
{steps}

## Impact
{impact}

## Suggested remediation
{remediation}
"""

    if platform == "yeswehack":
        # Structure imposée par le skill ywh:write (7 sections ordonnées). Le corps
        # ne contient que des preuves ; CWE/CVSS vont dans les champs du formulaire.
        discovery = md.get("discovery") or "(fill in — testing narrative)"
        poc = md.get("poc") or "(fill in — raw request/response or curl)"
        exploitation = md.get("exploitation") or steps
        cvss = md.get("cvss") or "AV:N/AC:L/PR:N/UI:N/S:U/C:?/I:?/A:? (fill in)"
        cvss_j = md.get("cvss_justif") or []
        prov = md.get("provenance")
        body = banner + f"""# {title}

**Affected asset:** {asset}
**Severity / CVSS 3.1 (Base only):** `{cvss}`
**Reporter:** {user}
**Date:** {today}

## Description
{summary}

## Vulnerability discovery
{discovery}

## Proof of Concept (PoC)
{poc}

## Exploitation
{exploitation}

## Impact
{impact}
"""
        rem = md.get("remediation")
        if rem:
            body += f"\n## Remediation\n{rem}\n"
        if cvss_j:
            body += "\n---\n**CVSS — justification par métrique (à valider) :**\n" \
                    + "".join(f"- {j}\n" for j in cvss_j)
        if prov:
            body += f"\n_Provenance (regroupement cause racine) : {prov}._\n"
        return body

    if platform == "intigriti":
        return banner + common + "\n## CVSS 3.1 vector\n`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (fill in)\n"

    # Default: H1
    return banner + common


def cmd_report(args: argparse.Namespace) -> int:
    finding_path = Path(args.finding)
    if not finding_path.exists():
        say(color(f"  finding not found: {finding_path}", "red"))
        return 2
    md = parse_finding_metadata(finding_path.read_text(encoding="utf-8"))
    platform = {"hackerone": "h1", "ywh": "yeswehack"}.get(args.platform, args.platform)
    draft = render_report(md, platform, reporter=getattr(args, "reporter", None))
    if args.out:
        out_path = Path(args.out).resolve()
        cwd = Path.cwd().resolve()
        # Ancestry check, not str.startswith (which a `<cwd>-evil` sibling bypasses).
        if cwd not in out_path.parents:
            print("[error] --out path must be within cwd", file=sys.stderr); return 1
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(draft, encoding="utf-8")
        section(f"report — {args.platform}")
        say(f"  Draft written: {color(str(out_path), 'bold')}")
        say()
        say(color("Next:", "bold"))
        say("  • Review the draft — every (fill in) needs operator content")
        say("  • Apply evidence-hygiene before attaching screenshots")
        say(f"  • Submit on {args.platform}")
    else:
        print(draft)
    return 0


# ============================================================
# correlate — match observed blind-XSS OOB callbacks to planted canaries
# ============================================================
def _load_memory():
    """engine/memory.py is a flat script (clone-mode only). Returns the module or None."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "memory.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import memory as memory_mod  # noqa: PLC0415 (lazy, clone-mode-only import)
    return memory_mod


# ============================================================
# surface — consume a recon manifest, print the ranked surface
# ============================================================
def _load_diff_engine():
    """engine/diff.py is a flat script (not packaged with cbh) — only available in
    clone mode. Returns the imported module, or None if unavailable."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "diff.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import diff as diff_engine  # noqa: PLC0415 (lazy, clone-mode-only import)
    return diff_engine


def _load_scope_engine():
    """engine/scope.py is a flat script (clone-mode only). Returns the module or None."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "scope.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import scope as scope_engine  # noqa: PLC0415 (lazy, clone-mode-only import)
    return scope_engine


def _recon_concurrency_default() -> int:
    """Pool size for the recon HTTP probe — single source of truth is
    engine/safety.py (clone mode); falls back to the same env-clamped constant
    so `cbh recon` stays throttle-able via CBH_RECON_CONCURRENCY everywhere."""
    engine_dir = REPO_ROOT / "engine"
    if (engine_dir / "safety.py").is_file():
        if str(engine_dir) not in sys.path:
            sys.path.insert(0, str(engine_dir))
        try:
            from safety import recon_concurrency  # noqa: PLC0415
            return recon_concurrency()
        except Exception:
            pass
    try:
        return max(1, min(200, int(os.environ.get("CBH_RECON_CONCURRENCY", "10"))))
    except (ValueError, TypeError):
        return 10


def _literal_host_from_rule(rule: str) -> str | None:
    """Recover a single seedable hostname from a scope rule, else None.
    Handles the two exact-host forms `cbh scope import` writes: a bare host and an
    anchored `re:^host$` regex. Wildcards (`*.x`) and CIDRs (`a/24`) are not single
    seeds, so they return None."""
    r = rule.strip()
    if r.startswith("re:"):
        r = r[3:].lstrip("^").rstrip("$").replace("\\.", ".").replace("\\-", "-")
    if "*" in r or "/" in r:
        return None
    return r if re.fullmatch(r"[A-Za-z0-9.\-]+", r) else None


def cmd_scope_export(args: argparse.Namespace) -> int:
    """Convert a scope.md into the engagement JSON that engine/engine.py expects."""
    scope_engine = _load_scope_engine()
    if scope_engine is None:
        print("[error] cbh scope export needs a full repo clone (engine/scope.py not found)",
              file=sys.stderr)
        return 1
    try:
        sc = scope_engine._scope_from_md(args.scope_md)
    except FileNotFoundError:
        print(f"[error] scope.md not found: {args.scope_md}", file=sys.stderr)
        return 1
    name = args.name
    if not name:  # prefer the scope.md title ("# Scope — GitLab") over a path-shaped sc.name
        try:
            for line in Path(args.scope_md).read_text(encoding="utf-8").splitlines():
                if line.startswith("# "):
                    name = line[2:].strip().removeprefix("Scope").lstrip(" —-:").strip() or None
                    break
        except OSError:
            name = None
    seeds = list(args.seed or [])
    derived = not seeds
    if derived:
        seen = set()
        for rule in sc.in_scope:
            host = _literal_host_from_rule(rule)
            if host and host not in seen:
                seen.add(host)
                seeds.append(f"https://{host}")
    engagement = {
        "name": name or "engagement",
        "in_scope": sc.in_scope,
        "out_of_scope": sc.out_of_scope,
        "seeds": seeds,
    }
    text = json.dumps(engagement, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"[scope] wrote {args.out} — {len(engagement['in_scope'])} in-scope, "
              f"{len(engagement['out_of_scope'])} out-of-scope, "
              f"{len(seeds)} seed(s){' (derived)' if derived else ''}", file=sys.stderr)
        if not seeds:
            print("[scope] WARNING: no concrete in-scope host to seed (only wildcards/CIDRs) — "
                  "pass --seed URL before running the engine", file=sys.stderr)
    else:
        print(text)
    return 0


def _load_authz_engine():
    """engine/authz.py + engine/scope.py (clone mode only). Returns (authz, scope) modules or (None, None)."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "authz.py").is_file():
        return None, None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import authz as authz_engine  # noqa: PLC0415
    try:
        import scope as scope_engine  # noqa: PLC0415
    except ImportError:
        scope_engine = None
    return authz_engine, scope_engine


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow 3xx: a redirect to /login must grade as the 3xx it is, not as
    the 200 of the login page (which would read as 'access granted')."""
    def redirect_request(self, *a, **k):
        return None


def _make_authz_fetch(scope=None, allow_intrusive=False, timeout=8, max_body=200000,
                      guard=None, allow_private_lab=False):
    """Build a deterministic fetch(method, url, headers) for authz, using urllib.
    Every request is authorised by netguard BEFORE being sent (scheme/userinfo/scope/
    method, fail-closed with no scope). Does not follow redirects. Reads at most
    max_body bytes. Per-host throttled + circuit-broken + journalled via a shared _HttpGuard."""
    opener = urllib.request.build_opener(_NoRedirect())
    guard = guard or _HttpGuard(rate=_http_rate_default())
    ng = _load_netguard()

    def fetch(method, url, headers):
        m = (method or "GET").upper()
        if ng is None:
            return 0, {}, ""   # fail-closed: no network policy module -> no request
        ok, why = ng.authorize_request(url, m, scope, allow_intrusive=allow_intrusive,
                                       allow_private_lab=allow_private_lab)
        if not ok:
            guard.blocked(m, url, why)
            return 0, {}, ""   # refused by network policy — never sent
        rok, rwhy, _ = ng.resolve_and_check(urllib.parse.urlparse(url).hostname or "",
                                            allow_private=allow_private_lab)
        if not rok:
            guard.blocked(m, url, rwhy)
            return 0, {}, ""   # host name resolves to an internal address (rebinding)
        if not guard.before(url):
            guard.blocked(m, url, "circuit-open")
            return 0, {}, ""   # host circuit open (repeated 0/429/5xx)
        req = urllib.request.Request(url, method=m, headers=dict(headers or {}))
        try:
            with opener.open(req, timeout=timeout) as r:
                result = (r.status, dict(r.headers), r.read(max_body).decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            try:
                body = e.read(max_body).decode("utf-8", "replace")
            except Exception:
                body = ""
            result = (e.code, dict(getattr(e, "headers", {}) or {}), body)
        except Exception:
            result = (0, {}, "")
        guard.after(m, url, result[0])
        return result
    return fetch


_AUTHZ_SAFE = frozenset({"GET", "HEAD", "OPTIONS"})


def _is_lab_host_url(url):
    """True only for loopback / RFC-1918 private hosts (an explicitly-local lab)."""
    import ipaddress  # noqa: PLC0415
    host = urllib.parse.urlparse(url).hostname or ""
    if host in ("localhost", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


_LOG_SECRET_PARAMS = frozenset({
    "token", "access_token", "refresh_token", "id_token", "code", "session", "session_id",
    "sid", "api_key", "apikey", "key", "secret", "client_secret", "password", "passwd",
    "pwd", "auth", "authorization", "jwt", "otp", "mfa", "sig", "signature", "state",
})


def _redact_url_for_log(url):
    """Redact a URL before it is written to the HTTP journal (audit P1 §6): strip any
    userinfo, and replace the value of a sensitive query parameter with <redacted>.
    Keeps the host/path/benign params for analysis. Over-redacts rather than leak."""
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable-url>"
    netloc = p.hostname or ""
    if p.port:
        netloc += f":{p.port}"                         # userinfo dropped
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    out = [(k, "<redacted>" if k.lower() in _LOG_SECRET_PARAMS else v) for k, v in pairs]
    query = urllib.parse.urlencode(out, safe="<>")   # keep the <redacted> marker readable
    return urllib.parse.urlunsplit((p.scheme, netloc, p.path, query, ""))  # fragment dropped


def _load_netguard():
    """engine/netguard.py — central network policy (clone mode). Returns module or None."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "netguard.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    try:
        import netguard as ng  # noqa: PLC0415
        return ng
    except ImportError:
        return None


def _is_loopback_url(url):
    """True only for loopback (localhost / 127.0.0.0-8 / ::1). Unlike a lab classifier,
    an RFC-1918 private address is NOT loopback (it must be rate-limited by default)."""
    ng = _load_netguard()
    if ng is not None:
        return ng.classify_host(url).get("loopback", False)
    host = urllib.parse.urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        import ipaddress  # noqa: PLC0415
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _http_rate_default():
    """Per-host requests/sec cap for the active transports (authz/workflow/review/
    consolidate). Conservative by design — set CBH_HTTP_RATE BELOW the tested
    program's published limit. Reuses engine/safety.py's env parser when present."""
    engine_dir = REPO_ROOT / "engine"
    if (engine_dir / "safety.py").is_file():
        if str(engine_dir) not in sys.path:
            sys.path.insert(0, str(engine_dir))
        try:
            from safety import _env_int  # noqa: PLC0415
            return _env_int("CBH_HTTP_RATE", 5, 1, 100)
        except Exception:
            pass
    try:
        return max(1, min(100, int(os.environ.get("CBH_HTTP_RATE", "5"))))
    except (ValueError, TypeError):
        return 5


def _new_circuit_breaker(threshold=5):
    """A per-host CircuitBreaker from engine/safety.py (single source of truth), or None."""
    engine_dir = REPO_ROOT / "engine"
    if (engine_dir / "safety.py").is_file():
        if str(engine_dir) not in sys.path:
            sys.path.insert(0, str(engine_dir))
        try:
            from safety import CircuitBreaker  # noqa: PLC0415
            return CircuitBreaker(threshold=threshold)
        except Exception:
            return None
    return None


class _HttpGuard:
    """Centralized per-host throttle + circuit breaker + request journal, shared by the
    authz / workflow / review / consolidate transports. Lab hosts (loopback/RFC-1918) are
    NOT throttled so local benchmarks stay fast; every real host is capped at
    CBH_HTTP_RATE requests/second (default conservative). Set CBH_HTTP_LOG to a path to
    journal every request as JSONL. The breaker trips a host after repeated 0/429/5xx."""

    def __init__(self, rate=None, log_path=None, breaker_threshold=5):
        import threading  # noqa: PLC0415
        self.min_interval = (1.0 / float(rate)) if rate else 0.0
        self.log_path = log_path if log_path is not None else os.environ.get("CBH_HTTP_LOG")
        self.threshold = breaker_threshold
        self._last = {}          # host -> last RESERVED send monotonic ts
        self._breakers = {}      # host -> CircuitBreaker
        self._lock = threading.Lock()   # serialises slot reservation + breaker state
        self._seq = 0            # per-request id for the journal
        self._log_required = os.environ.get("CBH_HTTP_LOG_REQUIRED", "").lower() in ("1", "true", "yes")
        self._log_broken = False
        if self.log_path:
            self._setup_log()

    def _setup_log(self):
        """Create the journal with restrictive perms (0600) and verify it is writable
        before any request. If CBH_HTTP_LOG_REQUIRED is set and it is not, refuse to run
        the network phase rather than silently dropping audit events (§6.3)."""
        required = self._log_required
        try:
            fd = os.open(self.log_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            os.close(fd)
            try:
                os.chmod(self.log_path, 0o600)
            except OSError:
                pass
        except OSError as e:
            msg = f"[http-guard] cannot write audit log {self.log_path!r}: {e}"
            if required:
                raise RuntimeError(msg + " (CBH_HTTP_LOG_REQUIRED is set)")
            print(msg + " — journalling disabled", file=sys.stderr)
            self.log_path = None

    def _journal(self, event):
        if not self.log_path:
            return
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
        except OSError as e:
            # §6.3 fail-closed: if a mandatory audit log becomes unwritable at runtime,
            # latch a broken flag so before() refuses every subsequent request. A
            # best-effort log merely drops the event.
            if self._log_required and not self._log_broken:
                self._log_broken = True
                print(f"[http-guard] MANDATORY audit log {self.log_path!r} became "
                      f"unwritable ({e}); refusing further network requests.", file=sys.stderr)

    @staticmethod
    def _host(url):
        return urllib.parse.urlparse(url).hostname or ""

    def before(self, url):
        """Return False to refuse the send (host circuit open); else throttle and allow.
        Thread-safe: concurrent workers reserve distinct, interval-spaced slots for the
        same host under a lock, so no combination of threads can exceed CBH_HTTP_RATE.
        Different hosts stay independent, and the actual sleep happens outside the lock."""
        if self._log_required and self._log_broken:
            return False   # fail-closed: mandatory audit log is unavailable
        host = self._host(url)
        with self._lock:
            cb = self._breakers.get(host)
            if cb is not None and getattr(cb, "tripped", False):
                return False
        if self.min_interval and not _is_loopback_url(url):
            with self._lock:
                now = time.monotonic()
                start = max(now, self._last.get(host, 0.0) + self.min_interval)
                self._last[host] = start           # reserve this slot atomically
            wait = start - time.monotonic()
            if wait > 0:
                time.sleep(wait)                    # sleep outside the lock
        return True

    def _next_id(self):
        with self._lock:
            self._seq += 1
            return self._seq

    def blocked(self, method, url, reason):
        """Journal a request that the network policy refused (never reached the host).
        Proves a blocked attempt without the request ever touching the target."""
        self._journal({"ts": round(time.time(), 3), "id": self._next_id(), "method": method,
                       "host": self._host(url), "url": _redact_url_for_log(url),
                       "result": "blocked", "status": None, "reason": reason})

    def after(self, method, url, status):
        host = self._host(url)
        with self._lock:
            cb = self._breakers.get(host)
            if cb is None:
                cb = _new_circuit_breaker(self.threshold)
                if cb is not None:
                    self._breakers[host] = cb
            if cb is not None:
                cb.record(status)
            tripped = bool(cb and getattr(cb, "tripped", False))
        self._journal({"ts": round(time.time(), 3), "id": self._next_id(), "method": method,
                       "host": host, "url": _redact_url_for_log(url), "result": "sent",
                       "status": status, "circuit_open": tripped})


def cmd_authz(args: argparse.Namespace) -> int:
    """Differential authorization test from a plan JSON (identities + targets)."""
    authz_engine, scope_mod = _load_authz_engine()
    if authz_engine is None:
        print("[error] cbh authz needs a full repo clone (engine/authz.py not found)", file=sys.stderr)
        return 1
    try:
        plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read plan {args.plan!r}: {e}", file=sys.stderr)
        return 1
    identities = plan.get("identities") or []
    targets = plan.get("targets") or []
    if not identities or not targets:
        print("[error] plan needs non-empty 'identities' and 'targets'", file=sys.stderr)
        return 1

    scope_obj = None
    scope_md = args.scope or plan.get("scope_md")
    if scope_md and scope_mod is not None:
        try:
            scope_obj = scope_mod._scope_from_md(scope_md)
        except FileNotFoundError:
            print(f"[error] scope.md not found: {scope_md}", file=sys.stderr)
            return 1
    elif not scope_md:
        print("[authz] WARNING: no scope.md given — targets are NOT scope-gated. "
              "Pass --scope for a real engagement.", file=sys.stderr)

    fetch = _make_authz_fetch(scope=scope_obj, allow_intrusive=args.allow_intrusive)
    matrix = authz_engine.probe_matrix(identities, targets, fetch, scope=scope_obj)
    rep = authz_engine.report(matrix)

    section("authz — differential authorization")
    say(f"identities: {', '.join(i['name'] for i in identities)}")
    say(f"targets: {rep['summary']['targets']} probed, {rep['summary']['skipped']} skipped (out of scope)")
    say()
    # access matrix
    names = [i["name"] for i in identities]
    say(color("Access matrix (status · granted=✓)", "cyan"))
    header = "  " + "resource".ljust(46) + "".join(n[:10].ljust(12) for n in names)
    say(color(header, "dim"))
    for row in matrix:
        res = row["target"]["url"]
        if row.get("skipped"):
            say("  " + res[:44].ljust(46) + color("SKIPPED (out of scope)", "yellow"))
            continue
        cells = ""
        for n in names:
            c = row["captures"].get(n, {})
            mark = "✓" if c.get("granted") else " "
            cells += f"{c.get('status','?')}{mark}".ljust(12)
        say("  " + res[:44].ljust(46) + cells)
    say()
    anomalies = rep["anomalies"]
    if not anomalies:
        say(color("No authorization anomalies (observed access matches the allow-lists).", "green"))
    else:
        say(color(f"⚠ {len(anomalies)} authorization anomaly(ies):", "bold"))
        for a in anomalies:
            col = "red" if a["severity"] == "high" else "yellow"
            say(color(f"  [{a['severity'].upper()}] {a['type']}", col)
                + f" — {a['method']} {a['target']}")
            say(color(f"      {a['evidence']}  (allowed: {a['allowed'] or 'none'})", "dim"))
    if args.out:
        Path(args.out).write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        say(f"\n[authz] report written: {args.out}")
    return 0


def _load_workflow_engine():
    """engine/workflow.py (+ scope.py) — clone mode only. Returns (workflow, scope) or (None, None)."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "workflow.py").is_file():
        return None, None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import workflow as workflow_engine  # noqa: PLC0415
    try:
        import scope as scope_engine  # noqa: PLC0415
    except ImportError:
        scope_engine = None
    return workflow_engine, scope_engine


def _make_workflow_fetch(scope=None, allow_intrusive=False, timeout=8, max_body=200000,
                         guard=None, allow_private_lab=False):
    """fetch(method, url, headers, body) for the workflow engine: JSON body. Every request
    is authorised by netguard BEFORE being sent (scheme/userinfo/scope/method, fail-closed
    with no scope — an intrusive write is allowed only to loopback). No redirects,
    per-host throttled + circuit-broken + journalled via a shared _HttpGuard."""
    opener = urllib.request.build_opener(_NoRedirect())
    guard = guard or _HttpGuard(rate=_http_rate_default())
    ng = _load_netguard()

    def fetch(method, url, headers, body):
        m = (method or "GET").upper()
        if ng is None:
            return 0, {}, ""   # fail-closed: no network policy module -> no request
        ok, why = ng.authorize_request(url, m, scope, allow_intrusive=allow_intrusive,
                                       allow_private_lab=allow_private_lab)
        if not ok:
            guard.blocked(m, url, why)
            return 0, {}, ""   # refused by network policy — never sent
        rok, rwhy, _ = ng.resolve_and_check(urllib.parse.urlparse(url).hostname or "",
                                            allow_private=allow_private_lab)
        if not rok:
            guard.blocked(m, url, rwhy)
            return 0, {}, ""   # host name resolves to an internal address (rebinding)
        if not guard.before(url):
            guard.blocked(m, url, "circuit-open")
            return 0, {}, ""   # host circuit open (repeated 0/429/5xx)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, method=m, headers=hdrs)
        try:
            with opener.open(req, timeout=timeout) as r:
                result = (r.status, dict(r.headers), r.read(max_body).decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            try:
                b = e.read(max_body).decode("utf-8", "replace")
            except Exception:
                b = ""
            result = (e.code, dict(getattr(e, "headers", {}) or {}), b)
        except Exception:
            result = (0, {}, "")
        guard.after(m, url, result[0])
        return result
    return fetch


def cmd_workflow(args: argparse.Namespace) -> int:
    """Business-logic / state-machine test from a workflow plan JSON."""
    wf_engine, scope_mod = _load_workflow_engine()
    if wf_engine is None:
        print("[error] cbh workflow needs a full repo clone (engine/workflow.py not found)", file=sys.stderr)
        return 1
    try:
        plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read plan {args.plan!r}: {e}", file=sys.stderr)
        return 1
    steps = plan.get("steps") or []
    if not steps:
        print("[error] plan needs a non-empty 'steps' list", file=sys.stderr)
        return 1

    scope_obj = None
    scope_md = args.scope or plan.get("scope_md")
    if scope_md and scope_mod is not None:
        try:
            scope_obj = scope_mod._scope_from_md(scope_md)
        except FileNotFoundError:
            print(f"[error] scope.md not found: {scope_md}", file=sys.stderr)
            return 1
    elif not scope_md:
        print("[workflow] WARNING: no scope.md given — steps are NOT scope-gated.", file=sys.stderr)

    mutating = any((s.get("method") or "GET").upper() not in _AUTHZ_SAFE for s in steps)
    if mutating and not args.allow_intrusive:
        print("[workflow] NOTE: steps use mutating methods but --allow-intrusive is off; "
              "they will be refused. Pass --allow-intrusive on an authorized lab/scope.", file=sys.stderr)

    fetch = _make_workflow_fetch(scope=scope_obj, allow_intrusive=args.allow_intrusive)
    rep = wf_engine.analyze(steps, fetch, ctx=plan.get("context"))

    section("workflow — business-logic / state checks")
    say(color("Happy path", "cyan"))
    for t in rep["happy"]:
        mark = color("ok", "green") if t["ok"] else color(str(t["status"]), "yellow")
        say(f"  {t['name']:<16} {t['status']}  [{mark}]"
            + (f"  extracted: {list(t['extracted'])}" if t["extracted"] else ""))
    say()
    say(f"hypotheses tested: {rep['summary']['hypotheses']}")
    anomalies = rep["anomalies"]
    if not anomalies:
        say(color("No business-logic anomalies (declared controls/preconditions are enforced).", "green"))
    else:
        say(color(f"⚠ {len(anomalies)} business-logic anomaly(ies):", "bold"))
        for a in anomalies:
            col = "red" if a["severity"] == "high" else "yellow"
            say(color(f"  [{a['severity'].upper()}] {a['type']} — step '{a['step']}'", col))
            say(color(f"      {a['evidence']}", "dim"))
            say(color(f"      hypothesis: {a['hypothesis']}", "dim"))
    if args.out:
        Path(args.out).write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        say(f"\n[workflow] report written: {args.out}")
    return 0


def _load_correlate_engine():
    """engine/correlate.py (+ scope.py) — clone mode only. Returns (correlate, scope) or (None, None)."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "correlate.py").is_file():
        return None, None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import correlate as correlate_engine  # noqa: PLC0415
    try:
        import scope as scope_engine  # noqa: PLC0415
    except ImportError:
        scope_engine = None
    return correlate_engine, scope_engine


def cmd_correlate(args: argparse.Namespace) -> int:
    """Cross-endpoint correlation: harvest ids from producer endpoints, feed a sink."""
    corr, scope_mod = _load_correlate_engine()
    if corr is None:
        print("[error] cbh correlate needs a full repo clone (engine/correlate.py not found)", file=sys.stderr)
        return 1
    try:
        plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read plan {args.plan!r}: {e}", file=sys.stderr)
        return 1
    identities = plan.get("identities") or []
    sink = plan.get("sink")
    sources = plan.get("sources") or []
    if not identities or not sink or not sources:
        print("[error] plan needs 'identities', 'sources' (producers) and 'sink' (template with {id})",
              file=sys.stderr)
        return 1

    scope_obj = None
    scope_md = args.scope or plan.get("scope_md")
    if scope_md and scope_mod is not None:
        try:
            scope_obj = scope_mod._scope_from_md(scope_md)
        except FileNotFoundError:
            print(f"[error] scope.md not found: {scope_md}", file=sys.stderr)
            return 1
    elif not scope_md:
        print("[correlate] WARNING: no scope.md given — endpoints are NOT scope-gated.", file=sys.stderr)

    fetch = _make_authz_fetch(scope=scope_obj, allow_intrusive=args.allow_intrusive)
    by_name = {i["name"]: i for i in identities}

    section("correlate — cross-endpoint correlation")
    say(color("Producers (harvest ids)", "cyan"))
    bodies = []
    for s in sources:
        url = s["url"]
        idy = by_name.get(s.get("as"))
        headers = (idy or {}).get("headers", {})
        if scope_obj is not None and not scope_obj.in_scope_host(url):
            say("  " + color(f"SKIP (out of scope): {url}", "yellow"))
            continue
        status, _h, body = fetch((s.get("method") or "GET").upper(), url, headers)
        bodies.append(body)
        say(f"  {url}  as {s.get('as','-')} -> {status} ({len(body)}B)")

    rep = corr.correlate(bodies, sink, identities, fetch, scope=scope_obj,
                         owner=plan.get("owner"), allowed=plan.get("allowed"),
                         method=plan.get("method", "GET"))
    say()
    say(f"harvested ids: {rep['summary']['harvested_ids']} → sink targets: {rep['summary']['sink_targets']}  ({sink})")
    anomalies = rep["anomalies"]
    if not anomalies:
        say(color("No cross-endpoint anomalies (harvested ids are not accessible across identities).", "green"))
    else:
        say(color(f"⚠ {len(anomalies)} cross-endpoint anomaly(ies):", "bold"))
        for a in anomalies:
            col = "red" if a["severity"] == "high" else "yellow"
            say(color(f"  [{a['severity'].upper()}] {a['type']}", col) + f" — {a['method']} {a['target']}")
            say(color(f"      {a['evidence']}  (chained: {a['chained_from']})", "dim"))
    if args.out:
        Path(args.out).write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        say(f"\n[correlate] report written: {args.out}")
    return 0


def _load_appmodel_engine():
    """engine/appmodel.py (+ scope.py) — clone mode only. Returns (appmodel, scope) or (None, None)."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "appmodel.py").is_file():
        return None, None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import appmodel as appmodel_engine  # noqa: PLC0415
    try:
        import scope as scope_engine  # noqa: PLC0415
    except ImportError:
        scope_engine = None
    return appmodel_engine, scope_engine


_CONF_COLOR = {"observed": "green", "inferred": "cyan", "hypothesis": "yellow"}


def _render_appmodel(model, am):
    """Human view of the model, with every element tagged by confidence tier."""
    def tag(c):
        return color(f"[{c}]", _CONF_COLOR.get(c, "reset"))

    say(color("Identities (observed from supplied credentials)", "bold"))
    if not model["identities"]:
        say("  (none — no JWT-bearing identity supplied)")
    for name, idy in model["identities"].items():
        say(f"  {name}: user_id={idy.get('user_id')} email={idy.get('email')} "
            f"role={idy.get('role')}  {tag(idy['confidence'])}")

    say(color("\nResources", "bold"))
    for rname, r in sorted(model["resources"].items()):
        say(f"  {rname}  methods={r['methods']}  instances={len(r['instances'])}"
            + (f"  owner_field={r['owner_field']}" if r.get("owner_field") else ""))
        for inst, ins in list(r["instances"].items())[:6]:
            owner = ins.get("owner") or {}
            own = ""
            if owner.get("identity"):
                own = f" owner={owner['identity']} {tag(owner['confidence'])}"
            elif owner.get("value"):
                own = f" {owner.get('field')}={owner['value']} {tag(owner.get('confidence', am.OBSERVED))}"
            refs = (" refs=" + ",".join(f"{k}={v}" for k, v in ins["refs"].items())) if ins.get("refs") else ""
            say(f"    #{inst} seen_by={list(ins['seen_by'])}{own}{refs}")

    say(color("\nTrust boundaries (HYPOTHESES to test — not asserted)", "bold"))
    for b in model["trust_boundaries"]:
        say(f"  {tag(b['confidence'])} {b['type']} on '{b['resource']}' via {b['field']}: {b['statement']}")
    if not model["trust_boundaries"]:
        say("  (none inferred yet)")

    say(color("\nRelations", "bold"))
    for e in model["relations"]["produces"][:12]:
        say(f"  produces {tag(e['confidence'])}: [{e['from']}] --id {e['via_id']}--> [{e['to']}]")
    for e in model["relations"]["references"][:12]:
        say(f"  ref {tag(e['confidence'])}: {e['from']} --{e['field']}--> {e['to_resource']}:{e['to_instance']}")
    for lc in model["relations"]["lifecycle"]:
        say(f"  lifecycle {tag(lc['confidence'])}: {lc['resource']} = {lc['ops']}")

    if model["state_transitions"]:
        say(color("\nState transitions (observed)", "bold"))
        for t in model["state_transitions"][:12]:
            say(f"  {tag(t['confidence'])} {t['resource']}:{t['instance']} {t['field']}: {t['from']!r} -> {t['to']!r}")

    if model["sensitive_fields"]:
        say(color("\nSensitive fields (observed)", "bold"))
        say("  " + ", ".join(sorted(model["sensitive_fields"])))

    say(color("\nUnexplored (queue for the hypothesis engine)", "bold"))
    for u in model["unexplored"][:20]:
        where = u.get("endpoint") or u.get("resource") or ""
        say(color(f"  - {u['what']}: {where}  ({u['why']})", "dim"))
    if len(model["unexplored"]) > 20:
        say(color(f"  … +{len(model['unexplored']) - 20} more", "dim"))


def cmd_appmodel(args: argparse.Namespace) -> int:
    """Build and display a progressive, evidence-based model of the application."""
    am, scope_mod = _load_appmodel_engine()
    if am is None:
        print("[error] cbh appmodel needs a full repo clone (engine/appmodel.py not found)", file=sys.stderr)
        return 1
    try:
        plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read plan {args.plan!r}: {e}", file=sys.stderr)
        return 1
    identities = plan.get("identities") or []
    seeds = plan.get("seeds") or []
    if not identities and not plan.get("capture"):
        print("[error] plan needs 'identities' (with headers) and 'seeds' (urls to probe), "
              "or a 'capture' file of observations", file=sys.stderr)
        return 1

    scope_obj = None
    scope_md = args.scope or plan.get("scope_md")
    if scope_md and scope_mod is not None:
        try:
            scope_obj = scope_mod._scope_from_md(scope_md)
        except FileNotFoundError:
            print(f"[error] scope.md not found: {scope_md}", file=sys.stderr)
            return 1
    elif not scope_md:
        print("[appmodel] WARNING: no scope.md — probes are NOT scope-gated.", file=sys.stderr)

    observations = []
    # 1) pre-captured observations (optional)
    if plan.get("capture"):
        try:
            cap = json.loads(Path(plan["capture"]).read_text(encoding="utf-8"))
            observations.extend(cap if isinstance(cap, list) else cap.get("observations", []))
        except (OSError, ValueError) as e:
            print(f"[error] cannot read capture {plan['capture']!r}: {e}", file=sys.stderr)
            return 1
    # 2) recon-discovered endpoints (existence only)
    if plan.get("recon_urls"):
        observations.extend(am.recon_observations(plan["recon_urls"]))
    # 3) live read-only probing per identity
    if seeds:
        fetch = _make_authz_fetch(scope=scope_obj, allow_intrusive=False)
        observations.extend(am.observe(identities, seeds, fetch, scope=scope_obj))

    model = am.build_model(observations, identities=identities)

    section("appmodel — evidence-based application model")
    say(color(f"observations: {len(model['observations'])}  "
              f"(probe={sum(1 for o in model['observations'] if o.get('source')=='probe')}, "
              f"recon={sum(1 for o in model['observations'] if o.get('source')=='recon')}, "
              f"capture={sum(1 for o in model['observations'] if o.get('source')=='capture')})", "dim"))
    say()
    _render_appmodel(model, am)

    if args.out:
        serializable = {k: v for k, v in model.items() if not k.startswith("_")}
        Path(args.out).write_text(json.dumps(serializable, indent=2, ensure_ascii=False, default=list) + "\n",
                                  encoding="utf-8")
        say(f"\n[appmodel] model written: {args.out}")
    return 0


def _load_review_engine():
    """engine/review.py (+ scope) — clone mode only. Returns (review, scope) or (None, None)."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "review.py").is_file():
        return None, None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import review as review_engine  # noqa: PLC0415
    try:
        import scope as scope_engine  # noqa: PLC0415
    except ImportError:
        scope_engine = None
    return review_engine, scope_engine


_VERDICT_COLOR = {"confirmed": "red", "refuted": "green", "unconfirmed": "yellow"}
_CHECK_MARK = {"pass": "✓", "fail": "✗", "warn": "~", "na": "·"}


def cmd_review(args: argparse.Namespace) -> int:
    """Adversarially review hypothesis cards: try to refute each; promote only survivors."""
    rev, scope_mod = _load_review_engine()
    if rev is None:
        print("[error] cbh review needs a full repo clone (engine/review.py not found)", file=sys.stderr)
        return 1
    try:
        data = json.loads(Path(args.cards).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read cards {args.cards!r}: {e}", file=sys.stderr)
        return 1
    cards = data if isinstance(data, list) else data.get("cards") or data.get("hypotheses") or []
    if not cards:
        print("[error] no hypothesis cards in input (expected a list from `cbh hypothesis -o`)", file=sys.stderr)
        return 1

    scope_obj = None
    scope_md = args.scope or next((c.get("compiled", {}).get("plan", {}).get("scope_md")
                                   for c in cards if c.get("compiled")), None)
    if scope_md and scope_mod is not None:
        try:
            scope_obj = scope_mod._scope_from_md(scope_md)
        except FileNotFoundError:
            print(f"[error] scope.md not found: {scope_md}", file=sys.stderr)
            return 1
    elif not scope_md:
        print("[review] WARNING: no scope.md — probes are NOT scope-gated.", file=sys.stderr)

    fetch = _make_workflow_fetch(scope=scope_obj, allow_intrusive=args.allow_intrusive)
    verdicts = rev.review_cards(cards, fetch, scope=scope_obj, allow_intrusive=args.allow_intrusive)

    section("review — adversarial verification (refute-first; confirm only survivors)")
    for v in verdicts:
        col = _VERDICT_COLOR.get(v["verdict"], "reset")
        say(color(f"[{v['id']}] {v['verdict'].upper()}", col) + f" {v.get('class','')} — {v.get('title','')}")
        for c in v.get("checks", []):
            say(color(f"    {_CHECK_MARK.get(c['result'], '?')} {c['check']}: {c['detail']}", "dim"))
        if v.get("legitimate_explanation"):
            say(color(f"    → refuted: {v['legitimate_explanation']}", "green"))
        if v["verdict"] == "confirmed":
            extra = []
            if v.get("via_id"):
                extra.append(f"via id {v['via_id']}")
            if "impact_demonstrated" in v:
                extra.append("impact shown" if v["impact_demonstrated"] else "impact not proven")
            say(color(f"    → CONFIRMED ({', '.join(extra)})", "red"))

    n = {"confirmed": 0, "refuted": 0, "unconfirmed": 0}
    for v in verdicts:
        n[v["verdict"]] = n.get(v["verdict"], 0) + 1
    say(color(f"\n{n['confirmed']} confirmed · {n['refuted']} refuted · {n['unconfirmed']} unconfirmed "
              f"(of {len(verdicts)})", "bold"))
    if n["confirmed"] == 0:
        say(color("No hypothesis survived adversarial review as a confirmed vulnerability.", "green"))

    if args.out:
        Path(args.out).write_text(json.dumps(verdicts, indent=2, ensure_ascii=False, default=list) + "\n",
                                  encoding="utf-8")
        say(f"[review] verdicts written: {args.out}")
    return 0


def _load_consolidate_engine():
    """engine/consolidate.py (+ review) — clone mode only. Returns the module or None."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "consolidate.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import consolidate as consolidate_engine  # noqa: PLC0415
    return consolidate_engine


def cmd_consolidate(args: argparse.Namespace) -> int:
    """Group confirmed verdicts by root cause and emit a reproduced, redacted HTTP PoC
    per finding. Live replay is MANDATORY: a finding is emitted only if it reproduces."""
    con = _load_consolidate_engine()
    _rev, scope_mod = _load_review_engine()
    if con is None or _rev is None:
        print("[error] cbh consolidate needs a full repo clone (engine/ not found)", file=sys.stderr)
        return 1
    try:
        verdicts = json.loads(Path(args.verdicts).read_text(encoding="utf-8"))
        hyp_data = json.loads(Path(args.hypotheses).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read inputs: {e}", file=sys.stderr)
        return 1
    hypotheses = hyp_data if isinstance(hyp_data, list) else hyp_data.get("hypotheses") or hyp_data.get("cards") or []

    scope_obj = None
    scope_md = args.scope or next((c.get("compiled", {}).get("plan", {}).get("scope_md")
                                   for c in hypotheses if c.get("compiled")), None)
    if scope_md and scope_mod is not None:
        try:
            scope_obj = scope_mod._scope_from_md(scope_md)
        except FileNotFoundError:
            print(f"[error] scope.md not found: {scope_md}", file=sys.stderr); return 1

    require_replay = not args.dry_run
    reset = None
    if args.lab_reset_url or args.lab_reset_cmd:
        reset = con.LabReset(reset_url=args.lab_reset_url, reset_method=args.lab_reset_method,
                             reset_cmd=args.lab_reset_cmd,
                             allow_private=getattr(args, "lab_reset_allow_private", False))
    fetch = _make_workflow_fetch(scope=scope_obj, allow_intrusive=args.allow_intrusive) if require_replay else None
    emitted, findings, metrics = con.consolidate(
        verdicts, hypotheses, fetch, scope=scope_obj,
        allow_intrusive=args.allow_intrusive, require_replay=require_replay, reset=reset)

    section("consolidate — root-cause findings" + ("" if require_replay else " (DRY-RUN, non vérifié)"))
    for f in findings:
        mark = "✓reproduced" if f.get("reproduced") else ("—dry" if not require_replay else "✗not-reproduced")
        say(color(f"[{f['rc_id']}] {f['endpoint_template']}  "
                  f"({len(f['members'])} carte(s), {mark})", "bold"))
        say(color(f"    {f['explanation']}", "dim"))
    say()
    say(color("metrics", "bold"))
    for k, v in metrics.items():
        say(f"  {k:<28}: {v}")

    if args.out:
        Path(args.out).write_text(json.dumps(emitted if require_replay else findings,
                                              indent=2, ensure_ascii=False, default=list) + "\n",
                                  encoding="utf-8")
        say(f"[consolidate] findings written: {args.out}")
    if args.poc_dir and require_replay:
        pdir = Path(args.poc_dir); pdir.mkdir(parents=True, exist_ok=True)
        for f in emitted:
            (pdir / f"{f['rc_id']}.md").write_text(f.get("poc_markdown", ""), encoding="utf-8")
        say(f"[consolidate] {len(emitted)} PoC écrites dans {pdir}/")

    # --- itération 2: pont findings -> drafts H1 / YesWeHack ---
    if args.emit_reports:
        try:
            import report_bridge as rb  # noqa: PLC0415  (engine/ already on sys.path)
        except ImportError:
            print("[error] report_bridge introuvable (clone repo incomplet)", file=sys.stderr)
            return 1
        platform = {"hackerone": "h1", "ywh": "yeswehack"}.get(args.emit_reports, args.emit_reports)
        rdir = Path(args.report_dir or "reports"); rdir.mkdir(parents=True, exist_ok=True)
        reporter = getattr(args, "reporter", None)
        n_sub = n_stub = 0
        section(f"consolidate — drafts {platform}")
        for f in findings:
            md = rb.build_md(f)
            draft = render_report(md, platform, reporter=reporter)
            (rdir / f"{f['rc_id']}.{platform}.md").write_text(draft, encoding="utf-8")
            if md["verified"]:
                n_sub += 1
                say(color(f"  ✓ {f['rc_id']} — soumissible ({f.get('replay_kind')})", "green"))
            else:
                n_stub += 1
                say(color(f"  ⚠ {f['rc_id']} — STUB NON VÉRIFIÉ ({f.get('replay_kind')}: "
                          f"{md['reason']})", "yellow"))
        say(f"[consolidate] {n_sub} draft(s) soumissible(s), {n_stub} stub(s) non vérifié(s) "
            f"dans {rdir}/ (plateforme {platform})")
    return 0


def _load_hypothesis_engine():
    """engine/hypothesis.py — clone mode only. Returns the module or None."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "hypothesis.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import hypothesis as hypothesis_engine  # noqa: PLC0415
    return hypothesis_engine


_BENCH_CMD = {"authz": "cbh authz", "workflow": "cbh workflow --allow-intrusive",
              "correlate": "cbh correlate", "verifier": "(verifier)"}


def cmd_hypothesis(args: argparse.Namespace) -> int:
    """Generate model-driven vulnerability hypotheses and compile them to benches."""
    hyp = _load_hypothesis_engine()
    if hyp is None:
        print("[error] cbh hypothesis needs a full repo clone (engine/hypothesis.py not found)", file=sys.stderr)
        return 1
    try:
        model = json.loads(Path(args.model).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read model {args.model!r}: {e}", file=sys.stderr)
        return 1
    identities = None
    if args.identities:
        try:
            d = json.loads(Path(args.identities).read_text(encoding="utf-8"))
            identities = d if isinstance(d, list) else d.get("identities")
        except (OSError, ValueError) as e:
            print(f"[error] cannot read --identities {args.identities!r}: {e}", file=sys.stderr)
            return 1
    invariants = None
    if args.invariants:
        try:
            invariants = json.loads(Path(args.invariants).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(f"[error] cannot read --invariants {args.invariants!r}: {e}", file=sys.stderr)
            return 1
    captures = None
    if getattr(args, "captures", None):
        try:
            c = json.loads(Path(args.captures).read_text(encoding="utf-8"))
            captures = c if isinstance(c, list) else c.get("captures")
        except (OSError, ValueError) as e:
            print(f"[error] cannot read --captures {args.captures!r}: {e}", file=sys.stderr)
            return 1

    cards = hyp.generate(model, invariants=invariants, identities=identities,
                         scope_md=args.scope, captures=captures)

    section("hypothesis — model-driven, falsifiable, compiled to benches")
    if not cards:
        say(color("No hypotheses generated (model lacks owned instances / relations to reason over).", "yellow"))
    for c in cards:
        col = {"high": "red", "medium": "yellow", "low": "dim"}.get(c["confidence"], "reset")
        run = ""
        if c["compiled"]:
            run = f"  → {_BENCH_CMD.get(c['compiled']['bench'], c['compiled']['bench'])}"
        run += "" if c["executable"] else color("  [not executable: no creds]", "dim")
        say(color(f"[{c['id']}] {c['confidence'].upper()} {c['class']}", col) + f"  {c['title']}{run}")
        say(color(f"    expected:  {c['expected']}", "dim"))
        say(color(f"    suspect:   {c['suspect']}", "dim"))
        say(color(f"    test:      {c['discriminating_test']}", "dim"))
        say(color(f"    confirm_if:{c['confirm_if']}", "dim"))
        say(color(f"    impact:    {c['impact']}", "dim"))

    ex = sum(1 for c in cards if c["executable"])
    say(color(f"\n{len(cards)} hypothesis(es); {ex} executable; "
              f"by class: { {k: sum(1 for c in cards if c['class']==k) for k in sorted({c['class'] for c in cards})} }",
              "dim"))

    if args.out:
        Path(args.out).write_text(json.dumps(cards, indent=2, ensure_ascii=False, default=list) + "\n",
                                  encoding="utf-8")
        say(f"[hypothesis] cards written: {args.out}")
    if args.emit:
        d = Path(args.emit)
        d.mkdir(parents=True, exist_ok=True)
        n = 0
        for c in cards:
            if not c["compiled"]:
                continue
            fp = d / f"{c['id']}-{c['compiled']['bench']}.json"
            fp.write_text(json.dumps(c["compiled"]["plan"], indent=2, ensure_ascii=False) + "\n",
                          encoding="utf-8")
            n += 1
        say(f"[hypothesis] {n} runnable plan(s) emitted to {args.emit}/ "
            f"(run each with the matching cbh command)")
    return 0


def _load_invariants_engine():
    """engine/invariants.py — clone mode only. Returns the module or None."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "invariants.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import invariants as invariants_engine  # noqa: PLC0415
    return invariants_engine


def cmd_invariants(args: argparse.Namespace) -> int:
    """Mine candidate invariants from an app model and flag observed inconsistencies."""
    inv = _load_invariants_engine()
    if inv is None:
        print("[error] cbh invariants needs a full repo clone (engine/invariants.py not found)", file=sys.stderr)
        return 1
    try:
        model = json.loads(Path(args.model).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read model {args.model!r}: {e}", file=sys.stderr)
        return 1
    extra = []
    if args.check:
        try:
            c = json.loads(Path(args.check).read_text(encoding="utf-8"))
            extra = c if isinstance(c, list) else c.get("observations", [])
        except (OSError, ValueError) as e:
            print(f"[error] cannot read --check {args.check!r}: {e}", file=sys.stderr)
            return 1

    rep = inv.analyze(model, extra_observations=extra)

    section("invariants — candidate rules & observed inconsistencies (all HYPOTHESES)")
    say(color("  " + rep["summary"]["note"], "yellow"))
    say()
    say(color("Candidate invariants (mined — seem always respected so far)", "bold"))
    if not rep["candidates"]:
        say("  (none mined — not enough supporting observations)")
    for c in rep["candidates"]:
        extra_s = f"  support={c['support']}" if c.get("support") else ""
        say(color(f"  [hypothesis] {c['kind']}: {c['statement']}{extra_s}", "cyan"))

    say(color("\nObserved inconsistencies (leads — NOT confirmed vulnerabilities)", "bold"))
    if not rep["violations"]:
        say(color("  (none — candidate invariants hold across all observations)", "green"))
    for v in rep["violations"]:
        head = v.get("evidence") or v.get("of")
        say(color(f"  [hypothesis] {v['kind']}: {head}", "red"))
        say(color(f"      {v['note']}", "dim"))

    bk = rep["summary"]["by_kind"]
    say(color(f"\n{rep['summary']['field_candidates']} field + "
              f"{rep['summary']['isolation_candidates']} isolation candidate(s); "
              f"{rep['summary']['violations']} inconsistency(ies) {bk or ''}", "dim"))
    if args.out:
        Path(args.out).write_text(json.dumps(rep, indent=2, ensure_ascii=False, default=list) + "\n",
                                  encoding="utf-8")
        say(f"[invariants] report written: {args.out}")
    return 0


def _load_novelty_engine():
    """engine/novelty.py — clone mode only. Returns the module or None."""
    engine_dir = REPO_ROOT / "engine"
    if not (engine_dir / "novelty.py").is_file():
        return None
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    import novelty as novelty_engine  # noqa: PLC0415
    return novelty_engine


def cmd_novelty(args: argparse.Namespace) -> int:
    """Rank findings by novelty: deprioritize known payloads, prioritize logic/access/state."""
    nov = _load_novelty_engine()
    if nov is None:
        print("[error] cbh novelty needs a full repo clone (engine/novelty.py not found)", file=sys.stderr)
        return 1
    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[error] cannot read {args.input!r}: {e}", file=sys.stderr)
        return 1
    findings = nov._coerce(data)
    if not findings:
        print("[novelty] no findings/anomalies in input (expected a list, or a report with "
              "'anomalies'/'findings')", file=sys.stderr)
        return 1
    ranked = nov.rank(findings)

    section("novelty — prioritize logic/access/state, deprioritize known payloads")
    say(color("  score  verdict       known        finding", "dim"))
    for f in ranked:
        n = f["novelty"]
        label = str(f.get("type") or f.get("vuln_class") or "?")
        where = f.get("target") or f.get("step") or ""
        col = {"prioritize": "red", "review": "yellow", "deprioritize": "dim"}.get(n["verdict"], "reset")
        say(color(f"  {n['score']:>4}   {n['verdict']:<12}  {str(n['known_payload'] or '-'):<11}  "
                  f"{label} {where}", col))
    say()
    pr = sum(1 for f in ranked if f["novelty"]["verdict"] == "prioritize")
    de = sum(1 for f in ranked if f["novelty"]["verdict"] == "deprioritize")
    say(f"{pr} to prioritize · {de} deprioritized as known-payload/low-novelty · {len(ranked)} total")
    if args.out:
        Path(args.out).write_text(json.dumps(ranked, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        say(f"[novelty] ranked report written: {args.out}")
    return 0


def _resolve_recon_manifest(target: str, explicit_manifest: str | None) -> tuple[Path | None, str | None]:
    """Resolve recon/<target>/manifest.json, kept inside the recon/ tree.

    A user-supplied target feeds a path join, so a traversal value (../../x, an
    absolute path, an embedded slash) could otherwise read or write outside
    recon/. Validate the target as a hostname first (fail-closed), then confirm
    the resolved path really sits under recon/. Returns (path, None) or (None, error)."""
    if explicit_manifest:
        return Path(explicit_manifest), None
    safe_target = _recon_hostname(target)
    if safe_target is None:
        return None, f"invalid target: {target}"
    for base in (REPO_ROOT / "recon", Path.cwd() / "recon"):
        safe_base = base.resolve()
        cand = (safe_base / safe_target / "manifest.json").resolve()
        if safe_base in cand.parents and cand.exists():
            return cand, None
    return None, f"no recon manifest for {target}. Run:  cbh recon {target}"


def cmd_diff(args: argparse.Namespace) -> int:
    diffmod = _load_diff_engine()
    if diffmod is None:
        print("[error] cbh diff needs a full repo clone (engine/diff.py not found); "
              "the pip-installed cbh package doesn't bundle it", file=sys.stderr)
        return 1

    target = args.target
    mpath, err = _resolve_recon_manifest(target, getattr(args, "manifest", None))
    if err:
        print(f"[error] {err}", file=sys.stderr)
        return 1
    if not mpath or not mpath.exists():
        print(f"[error] no recon manifest for {target}. Run:  cbh recon {target}", file=sys.stderr)
        return 1
    try:
        current = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[error] could not parse {mpath}: {e}", file=sys.stderr)
        return 1
    if not isinstance(current, dict):
        print(f"[error] invalid recon manifest at {mpath}: expected a JSON object", file=sys.stderr)
        return 1

    snapshots_dir = mpath.parent / ".snapshots"
    snapshots_dir.mkdir(parents=True, exist_ok=True)

    baseline = None
    baseline_path = diffmod.latest_snapshot(snapshots_dir)
    if baseline_path is not None:
        try:
            loaded_baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"[warn] could not parse snapshot {baseline_path}: {e} — treating as first run",
                  file=sys.stderr)
        else:
            if isinstance(loaded_baseline, dict):
                baseline = loaded_baseline
            else:
                print(f"[warn] invalid snapshot {baseline_path}: expected a JSON object — "
                      "treating as first run", file=sys.stderr)

    diff = diffmod.diff_manifests(baseline, current)
    report = diffmod.format_diff_report(diff)

    section(f"diff — {diff.get('target', target)}")
    say(report)

    report_path = mpath.parent / "REGRESSION.md"
    report_path.write_text(report, encoding="utf-8")
    say(f"  {report_path}")

    if not getattr(args, "no_save", False):
        new_snapshot = snapshots_dir / diffmod.snapshot_filename()
        new_snapshot.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        say(f"  {new_snapshot}  {color('(new baseline)', 'dim')}")

    if diffmod.has_signal(diff) and not diff.get("first_run"):
        say()
        say(f"  Next: {color('/surface ' + target, 'bold')} to re-rank, "
            f"or hunt the new assets/surface listed above first")
    return 0


def cmd_surface(args: argparse.Namespace) -> int:
    target = args.target
    mpath, err = _resolve_recon_manifest(target, getattr(args, "manifest", None))
    if err:
        print(f"[error] {err}", file=sys.stderr)
        return 1
    if not mpath or not mpath.exists():
        print(f"[error] no recon manifest for {target}. Run:  cbh recon {target}", file=sys.stderr)
        return 1
    try:
        m = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[error] could not parse {mpath}: {e}", file=sys.stderr)
        return 1

    if not isinstance(m, dict):
        print(f"[error] invalid recon manifest at {mpath}: expected a JSON object", file=sys.stderr)
        return 1
    if not isinstance(m.get("counts", {}), dict) or not isinstance(m.get("ranked_surface", []), list):
        print(f"[error] invalid recon manifest at {mpath}: invalid counts or ranked_surface", file=sys.stderr)
        return 1
    if any(not isinstance(row, dict) for row in m.get("ranked_surface", [])):
        print(f"[error] invalid recon manifest at {mpath}: ranked_surface entries must be objects", file=sys.stderr)
        return 1

    section(f"surface — {m.get('target', target)}")
    c = m.get("counts", {})
    say(f"  {c.get('live', '?')} live / {c.get('resolved', '?')} resolved / "
        f"{c.get('subdomains', '?')} subdomains   ·   {mpath}")
    ranked = m.get("ranked_surface", [])
    colors = {"P1": "green", "P2": "yellow", "KILL": "dim"}
    for prio, label in (("P1", "Priority 1 — start here"),
                        ("P2", "Priority 2 — after P1"),
                        ("KILL", "Kill list — skip")):
        items = [r for r in ranked if r.get("priority") == prio]
        if not items:
            continue
        say()
        say(color(label, "bold"))
        for r in items:
            classes = ", ".join(r.get("bug_classes", [])) or color("no class match", "dim")
            say(f"  {color(r.get('url') or r.get('host'), colors.get(prio, 'cyan'))}")
            say(f"      {classes}   ·   {r.get('rationale', '')}")
    secrets = m.get("secrets", [])
    idf = m.get("identity_fabric", {})
    if secrets:
        say()
        say(color(f"  ⚠ {len(secrets)} secret(s) flagged in manifest", "red"))
    if idf:
        say(color(f"  identity fabric: {', '.join(idf.keys())}", "cyan"))
    say()
    say(f"  Next: {color('/hunt ' + target, 'bold')} in Claude Code, "
        f"or {color('cbh classify <url>', 'bold')} for a single URL")
    return 0


# ============================================================
# scope import — program scope -> scope.md
# ============================================================
def cmd_scope_import(args: argparse.Namespace) -> int:
    from cbh import scope_import as si

    def warn(msg: str):
        print(f"[scope] {msg}", file=sys.stderr)

    sources = [x for x in (args.ref, args.json, args.text) if x]
    if len(sources) != 1:
        print("[error] give exactly one source: a program reference (h1:<handle>, "
              "bugcrowd:<handle>, intigriti:<handle>, yeswehack:<handle> or a program URL), "
              "--json FILE, or --text FILE ('-' for stdin)", file=sys.stderr)
        return 2
    try:
        if args.ref:
            platform, handle = si.parse_ref(args.ref)
            if args.data:
                data = json.loads(Path(args.data).read_text(encoding="utf-8"))
                where = args.data
            else:
                data, where = si.load_platform(platform, refresh=args.refresh, log=warn)
            rec = si.find_program(platform, data, handle)
            program = si.program_from_record(platform, rec)
            program.source = "bounty-targets-data"
            if program.platform == "hackerone" and rec.get("submission_state") not in (None, "open"):
                warn(f"program submission state is {rec.get('submission_state')!r}")
            warn(f"{program.platform}/{program.handle} from {where}")
        elif args.json:
            program = si.program_from_json(
                json.loads(Path(args.json).read_text(encoding="utf-8")),
                allow_partial=getattr(args, "allow_partial", False))
            program.source = "HackerOne MCP / JSON"
        else:
            raw = sys.stdin.read() if args.text == "-" else Path(args.text).read_text(encoding="utf-8")
            program = si.program_from_text(raw, name=args.name or "program")
            program.source = "pasted program text"
    except (ValueError, LookupError, RuntimeError, OSError) as e:
        print(f"[error] {e}", file=sys.stderr)
        return 1

    s = program.summary()
    if args.out:
        out = Path(args.out).expanduser()
        if out.exists():
            text = si.merge(out.read_text(encoding="utf-8"), program)
            action = "updated"
        else:
            out.parent.mkdir(parents=True, exist_ok=True)
            text = si.render(program, title=args.name)
            action = "wrote"
        out.write_text(text, encoding="utf-8")
        warn(f"{action} {out}")
    else:
        sys.stdout.write(si.render(program, title=args.name))
    warn(f"{s['in_rules']} in-scope rule(s), {s['out_rules']} out-of-scope rule(s), "
         f"{s['review']} entr{'y' if s['review'] == 1 else 'ies'} to review by hand, "
         f"{s['other']} non-host asset(s)"
         + (f", {s['covered']} path-limited asset(s) already covered" if s["covered"] else ""))
    if s["review"]:
        warn("entries under '## Needs manual review' are NOT rules until you move them")
    if s["in_rules"] == 0:
        warn("no in-scope host rules: default deny will reject every target")
    if getattr(program, "partial", False):
        warn("PARTIAL scope import (--allow-partial): the export was truncated, so missing "
             "out-of-scope rules may leave excluded hosts testable — re-import a complete "
             "export before running the engine")
    return 0


# ============================================================
# Main dispatcher
# ============================================================
def main() -> int:
    # Windows/non-UTF-8 consoles default stdout to the code page (cp1252), which
    # crashes on the check/cross/arrow/em-dash glyphs the CLI prints. Force UTF-8
    # (matches engine/engine.py:main).
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(
        prog="cbh",
        description=("claude-bughunter CLI — terminal-native deterministic runner.\n"
                     "SECONDARY interface; slash commands (/hunt, /recon, /triage, /report) "
                     "in Claude Code are PRIMARY. Use cbh for CI/CD, scripted runs, "
                     "deterministic verification, or when not in a Claude Code session."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              cbh recon hackerone.com
              cbh recon target.com --burp                  # route via Burp proxy
              cbh classify "https://api.target.com/v1/users/42?next=https://evil.com"
              cbh triage findings/idor-2026-05-15.md
              cbh report findings/idor-2026-05-15.md --platform bugcrowd --out draft.md
              cbh scope import h1:acme -o ~/Targets/acme/scope.md

            For LLM-driven hunting with full skill context, use the slash commands
            inside Claude Code: /hunt /recon /triage /report /validate /chain /autopilot
            See docs/cbh-cli.md for the "when to use which" matrix.
            """),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def _add_proxy_args(p):
        p.add_argument("--burp", action="store_true",
                       help="Route HTTP through Burp Suite proxy (auto-detects 127.0.0.1:8080)")
        p.add_argument("--proxy", help="Explicit proxy URL (overrides --burp)")

    p_recon = sub.add_parser("recon", help="passive recon + live-host probe + summary")
    p_recon.add_argument("target", help="root domain, e.g. hackerone.com")
    p_recon.add_argument("--out", help="output directory for recon/<target>/ "
                         "(default: repo recon/ in a clone, ./recon/ when installed)")
    _add_proxy_args(p_recon)
    p_recon.set_defaults(func=cmd_recon)

    p_surface = sub.add_parser("surface", help="rank a target's attack surface from its recon manifest")
    p_surface.add_argument("target", help="target whose recon/<target>/manifest.json to read")
    p_surface.add_argument("--manifest", help="explicit path to a manifest.json")
    p_surface.set_defaults(func=cmd_surface)

    p_diff = sub.add_parser("diff", help="regression diff: what's new since the last recon snapshot")
    p_diff.add_argument("target", help="target whose recon/<target>/manifest.json to compare")
    p_diff.add_argument("--manifest", help="explicit path to the current manifest.json")
    p_diff.add_argument("--no-save", action="store_true",
                        help="diff against the last snapshot but don't save a new one "
                             "(dry run — e.g. re-checking without advancing the baseline)")
    p_diff.set_defaults(func=cmd_diff)

    p_class = sub.add_parser("classify", help="pattern-match URL to hunt-* skills")
    p_class.add_argument("url", help="single URL to classify")
    _add_proxy_args(p_class)
    p_class.set_defaults(func=cmd_classify)

    p_triage = sub.add_parser("triage", help="run 7-Question Gate on a finding")
    p_triage.add_argument("finding", help="path to finding markdown file")
    p_triage.set_defaults(func=cmd_triage)

    p_report = sub.add_parser("report", help="emit a report draft")
    p_report.add_argument("finding", help="path to finding markdown file")
    p_report.add_argument("--platform", default="h1",
                          choices=["h1", "hackerone", "bugcrowd", "intigriti", "immunefi",
                                   "yeswehack", "ywh"],
                          help="target platform ('hackerone' aliases 'h1', 'ywh' aliases 'yeswehack')")
    p_report.add_argument("--reporter", default=None,
                          help="your platform handle for the Reporter line "
                               "(or set CBH_REPORTER); omitted -> placeholder")
    p_report.add_argument("--out", help="write draft to this path (else print to stdout)")
    p_report.set_defaults(func=cmd_report)

    p_scope = sub.add_parser("scope", help="program scope tools (import a program's scope into scope.md)")
    scope_sub = p_scope.add_subparsers(dest="scope_command", required=True)
    p_import = scope_sub.add_parser(
        "import", help="build or refresh scope.md from a program's published scope",
        description=("Build or refresh an engagement scope.md from a bug bounty program's scope. "
                     "Public HackerOne / Bugcrowd / Intigriti / YesWeHack programs come from "
                     "bounty-targets-data (no API key). Only unambiguous hosts, wildcards, IPs "
                     "and CIDRs become rules; everything else is listed for manual review."))
    p_import.add_argument("ref", nargs="?",
                          help="h1:<handle>, bugcrowd:<handle>, intigriti:<handle>, "
                               "yeswehack:<handle>, or a program URL")
    p_import.add_argument("--json", metavar="FILE",
                          help="HackerOne MCP get_program_scope / get_my_program output "
                               "(private programs), or one bounty-targets-data record")
    p_import.add_argument("--text", metavar="FILE",
                          help="program-page text with In scope / Out of scope lists ('-' = stdin)")
    p_import.add_argument("-o", "--out", metavar="SCOPE_MD",
                          help="scope.md to write; an existing file is refreshed in place, "
                               "keeping hand-written rules (default: print to stdout)")
    p_import.add_argument("--name", help="title for a new scope.md / name for --text input")
    p_import.add_argument("--data", metavar="FILE",
                          help="use a local bounty-targets-data dump instead of downloading it")
    p_import.add_argument("--refresh", action="store_true",
                          help="re-download the dump even if the cached copy is fresh (<6h)")
    p_import.add_argument("--allow-partial", action="store_true",
                          help="import a truncated HackerOne export anyway (dangerous: missing "
                               "out-of-scope rules can leave excluded hosts testable)")
    p_import.set_defaults(func=cmd_scope_import)

    p_export = scope_sub.add_parser(
        "export", help="convert a scope.md into engagement.json for engine/engine.py",
        description=("Convert an engagement scope.md (from `cbh scope import`) into the "
                     "engagement JSON (name/in_scope/out_of_scope/seeds) that "
                     "`engine/engine.py --scope` expects. Seeds are derived from concrete "
                     "in-scope hosts (wildcards/CIDRs can't be a single seed) unless you "
                     "pass --seed. This is the scope.md -> engine bridge."))
    p_export.add_argument("scope_md", help="path to the scope.md to convert")
    p_export.add_argument("-o", "--out", metavar="ENGAGEMENT_JSON",
                          help="engagement.json to write (default: print to stdout)")
    p_export.add_argument("--name", help="engagement name (default: scope.md title)")
    p_export.add_argument("--seed", action="append", metavar="URL",
                          help="explicit seed URL (repeatable); overrides derived seeds")
    p_export.set_defaults(func=cmd_scope_export)

    p_authz = sub.add_parser(
        "authz", help="differential authorization test (multi-identity) + authz graph",
        description=("Replay each target under several identities (unauth, userA, userB, "
                     "admin…) and flag access granted to an identity not on the target's "
                     "allow-list: missing-authentication, horizontal-idor (peer gets the "
                     "owner's exact resource), broken-authorization (vertical/BFLA). "
                     "Deterministic, read-only by default (mutating methods need "
                     "--allow-intrusive). Finds access-control LOGIC flaws, not payloads."))
    p_authz.add_argument("plan", help="plan JSON: {identities:[{name,headers}], "
                                      "targets:[{url,method?,owner?,allowed?}], scope_md?}")
    p_authz.add_argument("--scope", help="scope.md to gate targets (overrides plan.scope_md)")
    p_authz.add_argument("-o", "--out", help="write the full JSON report (graph + anomalies)")
    p_authz.add_argument("--allow-intrusive", action="store_true",
                         help="permit mutating methods (PUT/POST/PATCH/DELETE) — off by default")
    p_authz.set_defaults(func=cmd_authz)

    p_wf = sub.add_parser(
        "workflow", help="business-logic / state-machine test (step preconditions + invariants)",
        description=("Run an ordered workflow (plan JSON), then probe each step's declared "
                     "business controls (invariants, e.g. quantity>=1) and preconditions "
                     "(required prior-state). Reports controls the server fails to enforce, "
                     "with a testable hypothesis each. Deterministic, no LLM. Mutating steps "
                     "need --allow-intrusive (use only on an authorized lab/scope)."))
    p_wf.add_argument("plan", help="plan JSON: {context?:{..}, steps:[{name,method,url,body?,"
                                   "headers?,extract?,invariants?,requires?}], scope_md?}")
    p_wf.add_argument("--scope", help="scope.md to gate steps (overrides plan.scope_md)")
    p_wf.add_argument("-o", "--out", help="write the full JSON report")
    p_wf.add_argument("--allow-intrusive", action="store_true",
                      help="permit mutating methods (POST/PUT/PATCH/DELETE) — off by default")
    p_wf.set_defaults(func=cmd_workflow)

    p_corr = sub.add_parser(
        "correlate", help="cross-endpoint correlation: harvest ids from producers, test a sink",
        description=("Fetch producer endpoints (as a chosen identity), harvest id-like values "
                     "from their responses, substitute them into a sink template ('{id}'), and "
                     "run the authz differential over the sink. Finds IDOR/BOLA that are "
                     "invisible when the sink is fuzzed alone (you wouldn't know a valid foreign "
                     "id). Deterministic, read-only by default."))
    p_corr.add_argument("plan", help="plan JSON: {identities:[{name,headers}], "
                                     "sources:[{url,as,method?}], sink:'.../{id}', owner?, allowed?, scope_md?}")
    p_corr.add_argument("--scope", help="scope.md to gate endpoints (overrides plan.scope_md)")
    p_corr.add_argument("-o", "--out", help="write the full JSON report")
    p_corr.add_argument("--allow-intrusive", action="store_true",
                        help="permit mutating methods — off by default")
    p_corr.set_defaults(func=cmd_correlate)

    p_nov = sub.add_parser(
        "novelty", help="rank findings: deprioritize known payloads, prioritize logic/access/state",
        description=("Score and rank findings (a JSON list, or an authz/workflow/correlate "
                     "report with 'anomalies'). A textbook payload (SQLi quote-break, <script>, "
                     "../../etc/passwd, {{7*7}}, ${jndi:…}) is deprioritized as likely "
                     "duplicate/known; logic / access-control / state / chained findings with "
                     "demonstrated impact are prioritized. Deterministic, no LLM."))
    p_nov.add_argument("input", help="findings JSON (list) or a cbh authz/workflow/correlate report")
    p_nov.add_argument("-o", "--out", help="write the ranked JSON")
    p_nov.set_defaults(func=cmd_novelty)

    p_am = sub.add_parser(
        "appmodel", help="build an evidence-based model of the application (resources, identities, relations)",
        description=("Probe seed endpoints read-only as each supplied identity, then build a "
                     "progressive model of the application: resources, identities (from JWTs), "
                     "owners, producer->consumer and foreign-key relations, state transitions, "
                     "trust-boundary HYPOTHESES, and what is still unexplored. Every element is "
                     "tagged observed / inferred / hypothesis with provenance. Read-only, no LLM."))
    p_am.add_argument("plan", help="plan JSON: {identities:[{name,headers}], seeds:[url...], "
                                   "recon_urls?:[...], capture?:path, scope_md?}")
    p_am.add_argument("--scope", help="scope.md to gate probes (overrides plan.scope_md)")
    p_am.add_argument("-o", "--out", help="write the full model JSON (consumed by later layers)")
    p_am.set_defaults(func=cmd_appmodel)

    p_inv = sub.add_parser(
        "invariants", help="mine candidate invariants from an app model, flag observed inconsistencies",
        description=("Consume an appmodel JSON and mine rules that seem always respected "
                     "(field domains, enums, per-owner / tenant isolation), then flag records "
                     "and accesses that break them. Resolves transitive ownership first. "
                     "Everything emitted is a HYPOTHESIS — never a confirmed vulnerability; a "
                     "single unusual value is not an invariant. Deterministic, no LLM."))
    p_inv.add_argument("model", help="appmodel JSON (from `cbh appmodel -o`)")
    p_inv.add_argument("--check", help="extra observations JSON to test candidates against (finds violations in new data)")
    p_inv.add_argument("-o", "--out", help="write the full JSON report")
    p_inv.set_defaults(func=cmd_invariants)

    p_hyp = sub.add_parser(
        "hypothesis", help="generate model-driven vulnerability hypotheses, compiled to benches",
        description=("Reason over an appmodel (+ optional invariants) to produce falsifiable "
                     "hypotheses — horizontal authz, missing owner checks, divergent authz, "
                     "business-invariant gaps — each with preconditions, a discriminating test, "
                     "confirm/invalidate criteria, impact, and a COMPILED plan for an existing "
                     "bench (authz/workflow/correlate). Not a payload list. Deterministic, no LLM."))
    p_hyp.add_argument("model", help="appmodel JSON (from `cbh appmodel -o`)")
    p_hyp.add_argument("--identities", help="JSON with identities+headers (e.g. the appmodel/authz plan) "
                                            "so compiled plans are runnable")
    p_hyp.add_argument("--invariants", help="invariants JSON (from `cbh invariants -o`) to inform business hypotheses")
    p_hyp.add_argument("--captures", help="JSON list of observed write exchanges (a proxy log of legitimate "
                                          "actions) to unlock multi-step / stateful hypotheses")
    p_hyp.add_argument("--scope", help="scope.md to embed in compiled plans")
    p_hyp.add_argument("-o", "--out", help="write the hypothesis cards JSON")
    p_hyp.add_argument("--emit", help="directory to write each compiled plan as a runnable JSON")
    p_hyp.set_defaults(func=cmd_hypothesis)

    p_rev = sub.add_parser(
        "review", help="adversarially review hypothesis cards — refute first, confirm only survivors",
        description=("Take hypothesis cards (from `cbh hypothesis -o`) and actively try to PROVE "
                     "EACH FALSE: is the owner's access real, is it simply public, does a peer "
                     "truly get the owner's content, is the impact demonstrated, is it reproducible, "
                     "did the out-of-range write actually persist (not clamped)? A finding is "
                     "confirmed only if every refutation fails. Read-only unless --allow-intrusive "
                     "(needed to confirm a business-invariant write). Deterministic, no LLM."))
    p_rev.add_argument("cards", help="hypothesis cards JSON (from `cbh hypothesis -o`)")
    p_rev.add_argument("--scope", help="scope.md to gate probes (else taken from the cards)")
    p_rev.add_argument("-o", "--out", help="write the verdicts JSON")
    p_rev.add_argument("--allow-intrusive", action="store_true",
                       help="permit the mutating probe required to confirm a business invariant")
    p_rev.set_defaults(func=cmd_review)

    p_con = sub.add_parser(
        "consolidate", help="group confirmed verdicts by root cause + emit a reproduced HTTP PoC",
        description=("Read verdicts.json + hypotheses.json, cluster CONFIRMED cards by root "
                     "cause (family + endpoint anchor + authz dimension — never on URL/class/"
                     "resource alone), preserve every member's evidence, and emit one finding "
                     "per cause. Live replay is MANDATORY (a finding is emitted only if its "
                     "representative reproduces); the captured transcript becomes a redacted, "
                     "replayable PoC. Deterministic, no LLM."))
    p_con.add_argument("--verdicts", required=True, help="verdicts JSON (from `cbh review -o`)")
    p_con.add_argument("--hypotheses", required=True, help="hypothesis cards JSON (from `cbh hypothesis -o`)")
    p_con.add_argument("--scope", help="scope.md to gate replay probes (else taken from the cards)")
    p_con.add_argument("-o", "--out", help="write the consolidated findings JSON")
    p_con.add_argument("--poc-dir", help="directory to write one Markdown PoC per finding")
    p_con.add_argument("--allow-intrusive", action="store_true",
                       help="permit the mutating replay needed to reproduce stateful findings")
    p_con.add_argument("--dry-run", action="store_true",
                       help="cluster only, no live replay (findings marked unverified; pct n/a)")
    p_con.add_argument("--lab-reset-url",
                       help="LAB-ONLY: URL to call to reset state before each stateful replay "
                            "(refused unless every target host is loopback/private)")
    p_con.add_argument("--lab-reset-method", default="POST", help="HTTP method for --lab-reset-url")
    p_con.add_argument("--lab-reset-cmd",
                       help="LAB-ONLY: shell command to reset state before each stateful replay "
                            "(refused unless every target host is loopback/private)")
    p_con.add_argument("--lab-reset-allow-private", action="store_true",
                       help="allow a reset URL on an RFC-1918 private lab address "
                            "(default: loopback only; public is always refused)")
    p_con.add_argument("--emit-reports", choices=["h1", "hackerone", "yeswehack", "ywh"],
                       help="also emit a report draft per finding (reproduced -> submissible, "
                            "else a NON-VERIFIED stub carrying the reason)")
    p_con.add_argument("--report-dir", help="directory for --emit-reports drafts (default: reports/)")
    p_con.add_argument("--reporter", default=None,
                       help="your platform handle for the Reporter line (or set CBH_REPORTER)")
    p_con.set_defaults(func=cmd_consolidate)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
