#!/usr/bin/env python3
"""
agent.py — the engine's LLM dispatch. Only recon/hunt/validate are model-driven;
the orchestrator, scope, and state are deterministic code.

Engine = headless `claude -p`: skills auto-activate, Burp MCP is the hands. Agents
are asked to end with a fenced ```json``` block which we parse into structured data.
"""
import json
import os
import re
import subprocess
import time

ENGINE = os.path.dirname(os.path.abspath(__file__))
MCP_CONFIG = os.path.join(ENGINE, "burp-mcp.json")
BURP_TOOLS = [
    "mcp__burp__send_http1_request", "mcp__burp__send_http2_request",
    "mcp__burp__get_collaborator_interactions", "mcp__burp__generate_collaborator_payload",
]
SHELL_TOOLS = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)", "Bash(openssl:*)", "Bash(base64:*)"]


def network_isolation_status():
    """Honest assessment of whether the autonomous agent's network egress is actually
    confined (audit §1.6). The agent runs curl / python3 / openssl / Burp MCP under
    bypassPermissions; NONE of that is sandboxed by this process. Real confinement needs
    an environment control — a network namespace, a container, a firewall that blocks
    direct egress, or an egress proxy that enforces scope at connect time. We can only
    DETECT that the operator declared one; we cannot create it here. Returns
    (isolated: bool, how: str)."""
    proxy = os.environ.get("CBH_EGRESS_PROXY") or os.environ.get("HTTPS_PROXY") \
        or os.environ.get("https_proxy")
    if os.environ.get("CBH_AGENT_ISOLATED", "").lower() in ("1", "true", "yes"):
        return True, os.environ.get("CBH_AGENT_ISOLATION_HOW", "operator-asserted")
    if os.environ.get("CBH_AGENT_NETNS"):
        return True, f"netns:{os.environ['CBH_AGENT_NETNS']}"
    if proxy:
        # a proxy alone is NOT sufficient (a tool can ignore it / connect directly); the
        # operator must also block direct egress. Treated as isolated only when they say so.
        return False, f"egress-proxy-set-but-unenforced:{proxy}"
    return False, "none"


def run_agent(task, skills_on=False, model="claude-sonnet-4-6", max_turns=40, timeout=600):
    # skills OFF by default: the eval showed they add ~0 capability but cost ~12-15k tokens/agent.
    has_burp = os.path.exists(MCP_CONFIG)
    config = MCP_CONFIG if has_burp else '{"mcpServers":{}}'
    allowed_tools = SHELL_TOOLS + (BURP_TOOLS if has_burp else [])

    # §1.6: the agent can emit network traffic via its shell tools and Burp MCP that this
    # process cannot gate. Make the protection status explicit; never present the mode as
    # scope-safe when egress is unconfined. Refuse outright if the operator demands it.
    isolated, how = network_isolation_status()
    # §1.6 / audit round 2 P0: isolation is MANDATORY for an active autonomous run. The
    # agent's curl/python3/openssl/Burp MCP cannot be gated by this process, so without a
    # confined environment we REFUSE to launch by default. An operator on an isolated lab
    # can opt out explicitly with CBH_AGENT_ALLOW_UNCONFINED=1 (the run is then marked
    # NOT scope-safe). CBH_AGENT_REQUIRE_ISOLATION is kept as an alias that forces refusal.
    allow_unconfined = os.environ.get("CBH_AGENT_ALLOW_UNCONFINED", "").lower() in ("1", "true", "yes")
    force_require = os.environ.get("CBH_AGENT_REQUIRE_ISOLATION", "").lower() in ("1", "true", "yes")
    if not isolated and (force_require or not allow_unconfined):
        return {"result": "", "error": f"network-isolation-unavailable:{how}; "
                "refusing unconfined autonomous run (set CBH_AGENT_ALLOW_UNCONFINED=1 for "
                "an isolated lab, or provide CBH_AGENT_NETNS / CBH_EGRESS_PROXY / "
                "CBH_AGENT_ISOLATED)", "scope_safe": False, "duration_s": 0.0}
    if not isolated:
        print("[agent] WARNING: autonomous agent network egress is NOT confined "
              f"(isolation={how}) and CBH_AGENT_ALLOW_UNCONFINED is set. curl/python3/"
              "openssl/Burp MCP can reach ANY host — this run is NOT scope-safe. Scope is "
              "enforced only as a post-hoc audit here, not prevented.",
              file=__import__("sys").stderr)

    env = dict(os.environ)
    proxy = os.environ.get("CBH_EGRESS_PROXY")
    if proxy:   # best-effort: route the agent's tools through the declared egress proxy
        env.setdefault("HTTPS_PROXY", proxy)
        env.setdefault("HTTP_PROXY", proxy)

    cmd = ["claude", "-p", task,
           "--mcp-config", config, "--strict-mcp-config",
           "--permission-mode", "bypassPermissions",
           "--allowedTools", " ".join(allowed_tools),
           "--max-turns", str(max_turns), "--model", model,
           "--output-format", "json"]
    if not skills_on:
        cmd.append("--disable-slash-commands")
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"result": "", "error": "timeout", "duration_s": round(time.time() - t0, 1)}
    except (FileNotFoundError, OSError) as e:
        # e.g. the `claude` CLI isn't installed / not on PATH — return a structured
        # error instead of raising, so a single missing binary can't crash the phase.
        return {"result": "", "error": f"exec:{e}", "duration_s": round(time.time() - t0, 1)}
    try:
        d = json.loads(p.stdout)
    except ValueError:
        # No JSON on stdout: the CLI failed before it ran the task (bad option,
        # unknown model, not logged in) and said why on stderr. Report that,
        # not the JSON parser's "Expecting value: line 1 column 1".
        why = _last_line(p.stderr) or _last_line(p.stdout)
        error = f"exit:{p.returncode}" if p.returncode else "parse:no JSON on stdout"
        return {"result": (p.stdout or "")[:300], "error": f"{error}: {why}" if why else error,
                "duration_s": round(time.time() - t0, 1)}
    try:
        res = d.get("result") or ""
        # usage-limit / API errors come back as a short result with no real work.
        # An answer that carries a verdict is real work, even when it names a usage
        # or session limit (a coupon usage-limit bypass is a finding, not a limit).
        limited = "usage limit" in res.lower() or "session limit" in res.lower()
        if limited and (d.get("is_error") or p.returncode or extract_json(res) is None):
            return {"result": res, "error": "rate-limited", "duration_s": round(time.time() - t0, 1)}
        error = None
        if d.get("is_error"):
            error = d.get("subtype") or "agent-error"
        elif p.returncode:
            error = f"exit:{p.returncode}"
        return {"result": res, "cost_usd": d.get("total_cost_usd"),
                "num_turns": d.get("num_turns"), "error": error,
                "scope_safe": isolated,
                "duration_s": round(time.time() - t0, 1)}
    except Exception as e:
        return {"result": p.stdout[:300], "error": f"parse:{e}", "duration_s": round(time.time() - t0, 1)}


def _last_line(text, limit=200):
    """The last non-blank line of a CLI stream, trimmed for a log line."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return lines[-1][:limit] if lines else ""


# What a JSON container looks like right after its opening bracket. A bracket
# not followed by one of these is prose (e.g. "payload {x"), not a container.
_OPENS_JSON = re.compile(r'\{\s*["}]|\[\s*(?:[\]\[{"0-9-]|true|false|null|NaN|Infinity)')


def extract_json(text):
    """Pull the last valid JSON array/object out of an agent reply."""
    if not text:
        return None
    blocks = re.findall(r"```(?:json\s*|\s*)(.*?)```", text, re.S)
    for block in reversed(blocks):
        try:
            value = json.loads(block.strip())
        except json.JSONDecodeError:
            continue
        if isinstance(value, (dict, list)):
            return value
    # No fence: scan every top-level JSON value and keep the last. A greedy
    # {.*} span breaks on any earlier brace (e.g. a curl payload in the prose).
    dec = json.JSONDecoder()
    last = None
    i = 0
    n = len(text)
    while i < n:
        if text[i] in "[{":
            if not _OPENS_JSON.match(text, i):
                # Skip a stray bracket in the prose. Treating it as a garbled
                # container would jump to the next close bracket, which can be
                # the verdict's own "}", and lose the verdict.
                i += 1
                continue
            try:
                value, end = dec.raw_decode(text, i)
            except (ValueError, RecursionError):
                # A top-level bracket that won't parse is either a garbled example
                # in the prose or a truncated container. If it has a matching close
                # bracket, skip past it and keep scanning — a valid verdict after it
                # must not be lost. If it has no close bracket it is genuinely
                # truncated, so stop rather than descend and mistake an inner
                # fragment for the verdict. (ValueError covers JSONDecodeError;
                # RecursionError comes from deeply nested input in the C scanner.)
                close = "}" if text[i] == "{" else "]"
                end = text.find(close, i + 1)
                if end == -1:
                    break
                i = end + 1
                continue
            if isinstance(value, (dict, list)):
                last = value
            i = end
        else:
            i += 1
    return last


if __name__ == "__main__":
    # offline self-test of the JSON extractor (no agent call)
    assert extract_json('blah ```json\n[{"a":1}]\n``` end') == [{"a": 1}]
    assert extract_json('text {"x": "y"} more') == {"x": "y"}
    assert extract_json("no json here") is None
    assert extract_json('first {"a":1} then ```json\n{"b":2}\n```') == {"b": 2}  # prefers fenced/last
    # §1.6: default environment is NOT isolated and must not be reported scope-safe
    for _k in ("CBH_AGENT_ISOLATED", "CBH_AGENT_NETNS", "CBH_EGRESS_PROXY",
               "HTTPS_PROXY", "https_proxy"):
        os.environ.pop(_k, None)
    assert network_isolation_status() == (False, "none")
    os.environ["CBH_AGENT_ISOLATED"] = "1"
    assert network_isolation_status()[0] is True
    os.environ.pop("CBH_AGENT_ISOLATED")
    print("agent.py extractor self-test: PASS")
