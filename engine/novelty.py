#!/usr/bin/env python3
"""novelty.py — novelty / priority scorer (P5).

Additive, deterministic, no LLM. Implements the mission rule: a KNOWN PAYLOAD is
not a discovery. Score and rank candidate findings so that logic / access-control
/ state / combination findings with demonstrated impact rise, and textbook-payload
findings (SQLi quote-break, <script> XSS, ../../etc/passwd, {{7*7}}, ${jndi:…})
are deprioritized as likely duplicates / known behaviour.

It consumes the anomalies emitted by authz.py / workflow.py / correlate.py directly
(they carry type / severity / evidence / same_as_owner / chained_from), and any
finding dict with {type|vuln_class, severity, evidence}.
"""
import re

# Classes the mission wants to PRIORITIZE: logic, access-control, state, chaining.
# Matched as substrings of the finding 'type' (authz/workflow/correlate emit these).
_NOVEL_TYPES = (
    "missing-authentication", "horizontal-idor", "broken-authorization",
    "missing-business-control", "missing-precondition", "cross-endpoint",
    "idor", "bola", "bfla", "business-logic", "race", "state", "auth-bypass",
)

# Textbook payload signatures — their presence in the evidence means "known payload".
_KNOWN_PAYLOAD_RES = [
    ("sqli-quote", re.compile(r"('|%27)\s*(or|and)\s+\d+\s*=\s*\d+|union\s+select|sleep\(\d+\)", re.I)),
    ("sqli-comment", re.compile(r"--\s|#\s*$|/\*.*\*/", re.I)),
    ("xss", re.compile(r"<script|onerror\s*=|<img[^>]+src|javascript:|alert\(", re.I)),
    ("path-traversal", re.compile(r"\.\./\.\.|/etc/passwd|\.\.%2f", re.I)),
    ("ssti", re.compile(r"\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}|\$\{\s*\d+\s*[*+]", re.I)),
    ("log4shell", re.compile(r"\$\{jndi:", re.I)),
    ("cmd-injection", re.compile(r";\s*(cat|id|whoami|sleep)\b|\|\s*(cat|id|whoami)\b|`.*`", re.I)),
]


def is_known_payload(text):
    """Return the signature name if the text carries a textbook payload, else None."""
    t = text or ""
    for name, rx in _KNOWN_PAYLOAD_RES:
        if rx.search(t):
            return name
    return None


def _finding_type(finding):
    return str(finding.get("type") or finding.get("vuln_class") or "").lower()


def score(finding):
    """Deterministic novelty/priority score for one finding. Returns a dict with
    the numeric score, the contributing factors, whether it looks like a known
    payload, and a verdict."""
    ftype = _finding_type(finding)
    sev = str(finding.get("severity") or "").lower()
    # Evidence text to scan for payloads: join the obvious string fields.
    blob = " ".join(str(finding.get(k, "")) for k in
                    ("evidence", "hypothesis", "violation", "note", "proof", "payload", "request"))
    factors = []
    s = 0

    # Novel class (logic / access-control / state / chaining)
    if any(nt in ftype for nt in _NOVEL_TYPES):
        s += 3
        factors.append("+3 novel-class (logic/access/state)")

    # Demonstrated impact
    if finding.get("same_as_owner") is True:
        s += 2
        factors.append("+2 demonstrated (owner-identical response)")
    elif str(finding.get("status") or "")[:1] == "2":
        s += 1
        factors.append("+1 reached handler (2xx)")

    # Combination / chaining (behaviour not visible in isolation)
    if finding.get("chained_from") or "cross-endpoint" in ftype or finding.get("steps"):
        s += 1
        factors.append("+1 combination/chained")

    # Severity
    s += {"high": 2, "medium": 1}.get(sev, 0)
    if sev in ("high", "medium"):
        factors.append(f"+{ {'high':2,'medium':1}[sev] } severity={sev}")

    # Known-payload penalty — the mission's core rule.
    known = is_known_payload(blob)
    if known:
        s -= 4
        factors.append(f"-4 known-payload[{known}]")

    if known and s <= 1:
        verdict = "deprioritize"
        reason = f"known payload ({known}); likely duplicate / known behaviour"
    elif s >= 5:
        verdict = "prioritize"
        reason = "novel class with demonstrated impact"
    else:
        verdict = "review"
        reason = "mixed signal — verify impact and duplication"

    return {"score": s, "factors": factors, "known_payload": known,
            "verdict": verdict, "reason": reason}


def rank(findings):
    """Score every finding and return them sorted best-first (highest score)."""
    scored = []
    for f in findings:
        sc = score(f)
        scored.append({**f, "novelty": sc})
    scored.sort(key=lambda x: x["novelty"]["score"], reverse=True)
    return scored


def _coerce(obj):
    """Accept a raw list, or a report dict with 'anomalies'/'findings'."""
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        return obj.get("anomalies") or obj.get("findings") or []
    return []


if __name__ == "__main__":  # offline self-test
    logic = {"type": "cross-endpoint/horizontal-idor", "severity": "high",
             "same_as_owner": True, "status": 200, "chained_from": "x",
             "evidence": "userB -> 200, body identical to owner"}
    sqli = {"type": "sqli", "severity": "high",
            "evidence": "email=' OR 1=1-- -> 200 admin token"}
    r = rank([sqli, logic])
    assert r[0]["type"].startswith("cross-endpoint"), r
    assert r[0]["novelty"]["verdict"] == "prioritize"
    assert r[1]["novelty"]["known_payload"] == "sqli-quote"
    assert r[1]["novelty"]["verdict"] == "deprioritize"
    print("novelty.py self-test: PASS —",
          [(x["type"], x["novelty"]["score"], x["novelty"]["verdict"]) for x in r])
