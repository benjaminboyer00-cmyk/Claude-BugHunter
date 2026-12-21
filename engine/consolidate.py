#!/usr/bin/env python3
"""consolidate.py — semantic consolidation of confirmed findings + autonomous HTTP PoC.

Itération 1. Additive: reads the OUTPUT of the L1-L4 pipeline (verdicts.json +
hypotheses.json) and never changes it. Two independent capabilities:

  1. cluster()  — pure, no I/O. Groups confirmed cards by ROOT CAUSE, never merging
     two findings merely because they share a URL, a class or a resource. A root
     cause is a tuple (class_family, endpoint anchor, authz dimension); only cards
     whose three components all coincide are merged. Same endpoint but a different
     authorization dimension (e.g. cross-tenant BOLA vs intra-tenant per-user IDOR)
     is NOT merged — it is kept separate and linked via related_rc_ids. Every member
     card keeps its own evidence and provenance.

  2. consolidate() — cluster + MANDATORY live replay (operator decision: a
     consolidated finding is emitted only if its representative card REPRODUCES).
     Replay re-runs review.review_card through a recording fetch, so the captured
     request/response transcript becomes an autonomous, redacted, replayable PoC.

No LLM, no paid API, no network except the operator-supplied fetch.
"""
import hashlib
import re
import urllib.request
from urllib.parse import urlparse


def _load_netguard():
    """Sibling engine/netguard.py (central network policy). None in a partial clone."""
    try:
        import netguard  # noqa: PLC0415
        return netguard
    except ImportError:
        return None

try:
    import review
except ImportError:  # packaged
    from engine import review


# ---------------------------------------------------------------- templating ---
_NUM = re.compile(r"^\d+$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEXLONG = re.compile(r"^[0-9a-fA-F]{12,}$")


def templatize(url):
    """Normalise a URL to a stable endpoint template: numeric / UUID / long-hex path
    segments become `{id}`. Host and scheme are dropped so the template is stable
    across identities and runs. `GET /rest/basket/13` -> `/rest/basket/{id}`."""
    if not url:
        return ""
    path = urlparse(url).path if "://" in url else url.split("?")[0]
    segs = path.split("/")
    out = ["{id}" if (_NUM.match(s) or _UUID.match(s) or _HEXLONG.match(s)) else s for s in segs]
    return "/".join(out) or "/"


# ---------------------------------------------------------------- families ----
_FAMILY = {
    "horizontal-authz": "broken-object-authz",
    "missing-owner-check": "broken-object-authz",
    "divergent-authz": "divergent-authz",
    "residual-access": "residual",
    "conditional-lock": "state-lock",
    "accumulation": "accumulation",
    "business-invariant": "business",
}
_AUTHZ_FAMILIES = {"broken-object-authz", "divergent-authz"}


def class_family(cls):
    return _FAMILY.get(cls, cls or "unknown")


def authz_dimension(verdict):
    """The authorization dimension of a confirmed authz finding — what boundary was
    crossed. cross-tenant > intra-tenant (per-user) > owner. 'n/a' for non-authz."""
    if verdict.get("cross_tenant"):
        return "cross-tenant"
    if verdict.get("intra_tenant_isolation"):
        return "intra-tenant"
    return "owner"


# ---------------------------------------------------------------- anchors -----
def _plan(card):
    return (card.get("compiled") or {}).get("plan") or {}


def _mt(d, default_method="GET"):
    """(method, template) from a {method,url} step dict."""
    if not isinstance(d, dict):
        return (default_method, templatize(d))
    return (str(d.get("method", default_method)).upper(), templatize(d.get("url")))


def endpoint_anchor(card):
    """Hashable anchor identifying the broken control, plus a human endpoint label.
    Reads the compiled plan per class (never guesses from the URL alone)."""
    cls = card.get("class")
    pl = _plan(card)
    fam = class_family(cls)
    if cls == "missing-owner-check":                       # correlate: sink is templated
        tpl = templatize(pl.get("sink"))
        return (("sink", "GET", tpl), f"GET {tpl}")
    if cls == "horizontal-authz":
        tgts = pl.get("targets") or [{}]
        m, tpl = _mt(tgts[0])
        return (("sink", m, tpl), f"{m} {tpl}")
    if cls == "divergent-authz":
        paths = tuple(sorted({templatize(t.get("url")) for t in (pl.get("targets") or [])}))
        return (("divergent", paths), " vs ".join(paths))
    if cls == "residual-access":
        cap, ctrl = _mt(pl.get("capability")), _mt(pl.get("control"))
        return (("residual", cap, ctrl),
                f"{cap[0]} {cap[1]} (résiduel après {ctrl[0]} {ctrl[1]})")
    if cls == "conditional-lock":
        tpl, sf = templatize(pl.get("url")), pl.get("status_field")
        return (("state-lock", tpl, sf), f"PUT {tpl} (champ état '{sf}')")
    if cls == "accumulation":
        act = pl.get("action")
        m, tpl = _mt(act) if isinstance(act, dict) else ("POST", templatize(act))
        fld = pl.get("field")
        return (("accumulation", m, tpl, fld), f"{m} {tpl} (champ '{fld}')")
    if cls == "business-invariant":
        steps = pl.get("steps") or [{}]
        m, tpl = _mt(steps[0])
        return (("business", m, tpl), f"{m} {tpl}")
    return ((fam, templatize((pl.get("targets") or [{}])[0].get("url") if pl.get("targets") else "")),
            fam)


def root_cause_key(card, verdict):
    """(rc_id, rc_tuple, dimension). Stable across runs: rc_id is a short hash of the
    canonical tuple (family, endpoint anchor, authz dimension)."""
    fam = class_family(card.get("class"))
    anchor, _label = endpoint_anchor(card)
    dim = authz_dimension(verdict) if fam in _AUTHZ_FAMILIES else "n/a"
    rc_tuple = (fam, anchor, dim)
    rc_id = "rc-" + hashlib.sha1(repr(rc_tuple).encode()).hexdigest()[:10]
    return rc_id, rc_tuple, dim


# ---------------------------------------------------------------- clustering --
_STATEFUL_FAMILIES = {"residual", "state-lock", "accumulation"}


def _concrete_url(card):
    pl = _plan(card)
    for t in (pl.get("targets") or []):
        if t.get("url"):
            return t["url"]
    for k in ("sink", "url"):
        if pl.get(k):
            return pl[k]
    cap = pl.get("capability")
    if isinstance(cap, dict):
        return cap.get("url")
    return None


def cluster(verdicts, hypotheses):
    """Group CONFIRMED verdicts by root cause. Pure: no I/O, no replay. Returns a list
    of finding dicts, each preserving every member card's evidence and provenance."""
    cards = {c.get("id"): c for c in hypotheses}
    groups = {}          # rc_id -> finding
    order = []
    for v in verdicts:
        if v.get("verdict") != "confirmed":
            continue
        card = cards.get(v.get("id"))
        if not card:
            continue
        rc_id, rc_tuple, dim = root_cause_key(card, v)
        fam = class_family(card.get("class"))
        anchor, label = endpoint_anchor(card)
        member = {
            "card_id": v.get("id"),
            "class": card.get("class"),
            "concrete_url": _concrete_url(card),
            "peer": v.get("peer"),
            "via_id": v.get("via_id"),
            "resource_owner_id": v.get("resource_owner_id"),
            "checks": v.get("checks", []),
            "impact_demonstrated": v.get("impact_demonstrated"),
            "cross_tenant": v.get("cross_tenant"),
            "intra_tenant_isolation": v.get("intra_tenant_isolation"),
        }
        if rc_id not in groups:
            groups[rc_id] = {
                "rc_id": rc_id,
                "class_family": fam,
                "endpoint_template": label,
                "authz_dimension": dim,
                "anchor": list(anchor) if isinstance(anchor, tuple) else anchor,
                "members": [],
                "representative": v.get("id"),
                "related_rc_ids": [],
                "cluster_hint": fam,
                "reproduced": None,
            }
            order.append(rc_id)
        groups[rc_id]["members"].append(member)

    findings = [groups[r] for r in order]
    # related_rc_ids: same family+anchor, different dimension (ambiguous / sibling bug)
    for a in findings:
        for b in findings:
            if a is b:
                continue
            if a["class_family"] == b["class_family"] and a["anchor"] == b["anchor"] \
                    and a["authz_dimension"] != b["authz_dimension"]:
                a["related_rc_ids"].append(b["rc_id"])
    for f in findings:
        f["explanation"] = (
            f"{len(f['members'])} carte(s) confirmée(s) manifestant la même cause racine : "
            f"{f['class_family']} sur {f['endpoint_template']}"
            + (f" (dimension {f['authz_dimension']})" if f["authz_dimension"] != "n/a" else "")
            + ". Fusionnées car même famille + même endpoint ancre + même dimension ; "
            "aucune fusion sur URL/classe/ressource seule."
            + (f" Reliée à {f['related_rc_ids']} (même endpoint, dimension différente)."
               if f["related_rc_ids"] else "")
        )
        f["requires_reset"] = f["class_family"] in _STATEFUL_FAMILIES
    return findings


# ---------------------------------------------------------------- redaction ---
_SECRET_HDRS = {"authorization", "proxy-authorization", "cookie", "set-cookie",
                "x-api-key", "x-api-secret", "x-auth-token", "x-authorization",
                "x-access-token", "x-session-token", "x-csrf-token", "x-xsrf-token",
                "x-amz-security-token", "authentication"}
# field / parameter names whose VALUE is a secret, wherever it appears (JSON, form, URL query)
_SECRET_FIELDS = (r"password|passwd|pwd|secret|client_secret|access[_-]?token|refresh[_-]?token|"
                  r"id[_-]?token|session[_-]?token|sessiontoken|sessionid|session|csrf[_-]?token|"
                  r"csrftoken|csrf|xsrf|api[_-]?key|apikey|apisecret|private[_-]?key|otp|mfa|"
                  r"signature|authorization|auth|token")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")
_HASHY = re.compile(r"\b[0-9a-fA-F]{32,}\b")
# "field": "value"  (JSON string value for a sensitive field)
_JSON_SECRET = re.compile(r'("(?:' + _SECRET_FIELDS + r')"\s*:\s*")([^"]*)(")', re.I)
# field=value  (URL query or form-encoded). 'code' (OAuth authorization code) is treated as
# secret ONLY as a query/form param, not as a JSON field (where it is usually a benign status).
_PARAM_SECRET = re.compile(r'(?i)(\b(?:' + _SECRET_FIELDS + r'|code)=)([^&\s"\'<>]+)')


# a path SEGMENT that is a reset/invite/verify token (keyword then an opaque segment),
# or an opaque high-entropy segment on its own (long base64url/hex) — tokens live in paths too.
_PATH_TOKEN_KEYWORD = re.compile(
    r"(?i)/(reset|invite|verify|confirm|activate|token|magic|unlock|signup|oob)(/|=)([A-Za-z0-9._\-]{8,})")
_PATH_OPAQUE_SEG = re.compile(r"/([A-Za-z0-9_\-]{24,})(?=/|$)")


def redact_url(url):
    """Mask secrets in a URL while keeping its structure: sensitive query parameters
    (decoded names, so URL-encoded names like access%5Ftoken are caught too), credentials
    in the authority, JWTs, and token-bearing path segments (reset/invite/verify/… links
    and long opaque segments). Keeps benign params and the path shape for analysis."""
    if not url:
        return url
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode  # noqa: PLC0415
    try:
        p = urlsplit(url)
    except ValueError:
        return _PARAM_SECRET.sub(r"\1<redacted-param>", url)
    netloc = p.hostname or ""                    # built from hostname -> userinfo dropped
    if p.port:
        netloc = f"{netloc}:{p.port}"
    # query: redact by DECODED parameter name (handles percent-encoded names)
    pairs = parse_qsl(p.query, keep_blank_values=True)
    red_q = [(k, "<redacted-param>" if (_norm_field(k) in _SECRET_FIELD_NAMES
                                        or _norm_field(k) == "code") else v) for k, v in pairs]
    query = urlencode(red_q, safe="<>/")   # keep '/' in values readable for analysis
    # path: redact token-bearing segments
    path = _PATH_TOKEN_KEYWORD.sub(r"/\1\2<redacted-token>", p.path or "")
    path = _PATH_OPAQUE_SEG.sub("/<redacted-token>", path)
    path = _JWT.sub("<redacted-jwt>", path)
    out = urlunsplit((p.scheme, netloc, path, query, ""))   # fragment dropped
    return out


def _id_label(headers, id_by_auth):
    for k, val in (headers or {}).items():
        if k.lower() == "authorization":
            return id_by_auth.get(val, "id")
    return "unauth"


# header names that are safe to keep verbatim even though they match a sensitive substring
_SAFE_HDRS = frozenset({"x-request-id", "x-correlation-id", "x-trace-id", "x-traceid",
                        "x-amzn-trace-id", "traceparent", "x-b3-traceid"})
# substrings that mark a header value as a credential/secret
_SECRET_HDR_HINTS = ("authorization", "authentication", "auth", "token", "secret", "apikey",
                     "api-key", "cookie", "session", "csrf", "xsrf", "credential", "bearer")


def _is_secret_header(name):
    low = (name or "").lower()
    if low in _SAFE_HDRS:
        return False
    if low in _SECRET_HDRS:
        return True
    norm = re.sub(r"[^a-z0-9]", "", low)
    return any(h.replace("-", "") in norm for h in _SECRET_HDR_HINTS)


def redact_headers(headers, id_by_auth):
    """Redact credential-bearing headers by CLASSIFICATION (any name hinting at auth/
    token/secret/key/cookie/session/csrf), not a fixed list; benign trace/correlation
    headers are kept. Authorization keeps an identity placeholder for replay (§7.1)."""
    out = {}
    for k, v in (headers or {}).items():
        if _is_secret_header(k):
            out[k] = f"<redacted:{_id_label(headers, id_by_auth)}>" if k.lower() == "authorization" \
                else "<redacted>"
        else:
            out[k] = v
    return out


# canonical sensitive field names (separators removed) for the structured JSON pass —
# matched on the WHOLE normalised key so a benign field that merely contains one of these
# words (author, token_count, encode, ...) is NOT redacted (§7.2).
_SECRET_FIELD_NAMES = frozenset({
    "password", "passwd", "pwd", "secret", "clientsecret", "accesstoken", "refreshtoken",
    "idtoken", "sessiontoken", "sessionid", "session", "csrftoken", "csrf", "xsrf",
    "apikey", "apisecret", "privatekey", "otp", "mfa", "signature", "authorization",
    "auth", "token", "xauthtoken", "xaccesstoken", "bearer", "cookie", "setcookie",
})


def _norm_field(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _redact_struct(obj):
    """Recursively redact the VALUE of any sensitive field in parsed JSON, whatever its
    type (string, number, bool, object, array). Field names are normalised first."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out[k] = "<redacted-secret>" if _norm_field(k) in _SECRET_FIELD_NAMES \
                else _redact_struct(v)
        return out
    if isinstance(obj, list):
        return [_redact_struct(x) for x in obj]
    return obj


def redact_body(text):
    if text is None:
        return None
    s = text if isinstance(text, str) else str(text)
    # structured pass first: handles sensitive values of any type (numbers/bools/nested)
    parsed = _try_json(s)
    if isinstance(parsed, (dict, list)):
        import json as _json  # noqa: PLC0415
        try:
            s = _json.dumps(_redact_struct(parsed), separators=(",", ":"))  # compact
        except (TypeError, ValueError):
            pass
    # value-level regex pass: non-JSON bodies, and patterns inside benign string leaves
    s = _JSON_SECRET.sub(r"\1<redacted-secret>\3", s)   # sensitive JSON field values
    s = _PARAM_SECRET.sub(r"\1<redacted-param>", s)      # query/form secret params
    s = _JWT.sub("<redacted-jwt>", s)
    s = _EMAIL.sub("<redacted-email>", s)
    s = _HASHY.sub("<redacted-hash>", s)
    return s


# ---------------------------------------------------------------- replay/PoC --
# ---------------------------------------------------------------- lab reset ---
import ipaddress  # noqa: E402

GRANT = {200, 201, 202, 204}


def is_lab_host(url):
    """True only for loopback / RFC-1918 private hosts — an explicitly-local lab. Any
    other host is treated as a REAL target and never auto-reset (objective 7)."""
    host = (urlparse(url).hostname or "") if "://" in (url or "") else ""
    if host in ("localhost", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def _all_plan_urls(card):
    pl = _plan(card)
    urls = []
    for t in (pl.get("targets") or []):
        if t.get("url"):
            urls.append(t["url"])
    for k in ("sink", "url"):
        if pl.get(k):
            urls.append(pl[k])
    for sub in ("capability", "control", "action", "read"):
        v = pl.get(sub)
        if isinstance(v, dict) and v.get("url"):
            urls.append(v["url"])
    for step in (pl.get("drive") or []):
        if step.get("url"):
            urls.append(step["url"])
    urls += [u for u in (pl.get("fact_sources") or []) if u]
    return urls


def targets_all_lab(card):
    urls = _all_plan_urls(card)
    return bool(urls) and all(is_lab_host(u) for u in urls)


class _NoRedirectReset(urllib.request.HTTPRedirectHandler):
    """A reset must never follow a 3xx: a redirect could bounce the request off-lab."""
    def redirect_request(self, *a, **k):
        return None


def _reset_url_structurally_ok(url):
    """Scheme (http/https), no userinfo, parseable host and port. Reuses netguard when
    present so there is one structural validator; falls back to an inline check in a
    partial clone. Returns (ok, reason)."""
    if not url:
        return False, "empty"
    try:
        ng = _load_netguard()
    except Exception:
        ng = None
    if ng is not None:
        ok, why = ng.validate_url(url)
        if not ok:
            return False, why
    else:
        p = urlparse(url)
        if (p.scheme or "").lower() not in ("http", "https"):
            return False, "scheme-not-http"
        if p.username is not None or p.password is not None or "@" in (p.netloc or ""):
            return False, "userinfo-in-authority"
        if not p.hostname:
            return False, "no-host"
    try:
        urlparse(url).port  # invalid port raises ValueError
    except ValueError:
        return False, "invalid-port"
    return True, "ok"


def _reset_url_allowed(url, allow_private):
    """A reset URL must be loopback by default; an RFC-1918 private lab address is
    allowed only with an explicit opt-in. A public/link-local/multicast address, a
    non-http scheme, embedded credentials or an invalid port are always refused — a
    private IP is not proof of a lab (it may be a corporate/prod network). This
    authorisation is DISTINCT from target-access authorisation (netguard)."""
    ok, _why = _reset_url_structurally_ok(url)
    if not ok:
        return False
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False   # a public DNS name is never an auto-reset endpoint
    if ip.is_loopback:
        return True
    if ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return False
    return bool(allow_private and ip.is_private)


class LabReset:
    """Explicit, operator-configured reset — the ONLY way a reset is ever performed.
    Built from a callable (tests), an HTTP URL, or a shell command. `reset(card)` is a
    no-op refusal unless every target URL is a lab host (objective 1 & 7). An HTTP reset
    additionally requires reset_url to be loopback (or a private lab with allow_private),
    and never follows redirects."""

    def __init__(self, reset_fn=None, reset_url=None, reset_method="POST", reset_cmd=None,
                 allow_private=False):
        self.reset_fn = reset_fn
        self.reset_url = reset_url
        self.reset_method = reset_method
        self.reset_cmd = reset_cmd
        self.allow_private = allow_private

    def reset(self, card):
        if not targets_all_lab(card):
            return False, "refused-nonlab"          # never touch a real target
        try:
            if self.reset_fn is not None:
                self.reset_fn()
            elif self.reset_url is not None:
                if not _reset_url_allowed(self.reset_url, self.allow_private):
                    return False, "reset-url-nonlab"   # reset endpoint itself must be local
                import urllib.error  # noqa: PLC0415
                opener = urllib.request.build_opener(_NoRedirectReset())
                req = urllib.request.Request(self.reset_url, method=self.reset_method,
                                             data=b"" if self.reset_method != "GET" else None)
                try:
                    opener.open(req, timeout=8).read()
                except urllib.error.HTTPError as e:
                    if e.code in (301, 302, 303, 307, 308):
                        return False, "reset-url-redirect-refused"
                    return False, f"reset-failed:HTTP{e.code}"
            elif self.reset_cmd is not None:
                import subprocess  # noqa: PLC0415
                r = subprocess.run(self.reset_cmd, shell=True, capture_output=True, timeout=30)
                if r.returncode != 0:
                    return False, f"reset-cmd-failed(rc={r.returncode})"
            else:
                return False, "no-reset-configured"
        except Exception as e:  # reset failed -> refuse the replay (objective 4)
            return False, f"reset-failed:{type(e).__name__}"
        return True, "ok"


# --------------------------------------------- stateful state verification ----
def _primary_probe(card):
    """(url, identity_name) to GET for the starting / final state of a stateful finding."""
    pl = _plan(card)
    cls = card.get("class")
    if cls == "conditional-lock":
        return pl.get("url"), pl.get("as")
    if cls == "accumulation":
        rd = pl.get("read")
        url = rd.get("url") if isinstance(rd, dict) else rd
        return url, pl.get("as")
    if cls == "residual-access":
        fs = pl.get("fact_sources") or []
        cap = pl.get("capability") or {}
        return (fs[0] if fs else cap.get("url")), (pl.get("principal") or pl.get("actor"))
    return None, None


def _scalar(body, field):
    from review import _direct_scalars, _primary, _parse_json  # reuse engine parsing
    return _direct_scalars(_primary(_parse_json(body) or {})).get(field)


def _try_json(body):
    """Parse a JSON body; None when it is not valid/usable JSON."""
    from review import _parse_json  # noqa: PLC0415
    try:
        return _parse_json(body)
    except Exception:
        return None


def _field_present(parsed, field):
    """True when `field` actually exists on the primary object (distinct from present
    with a null value, which must not be confused with absent)."""
    from review import _direct_scalars, _primary  # noqa: PLC0415
    if not field:
        return False
    try:
        return field in _direct_scalars(_primary(parsed or {}))
    except Exception:
        return False


def _red(x):
    """Redact a scalar before it goes into postcondition evidence."""
    return redact_body(str(x)) if isinstance(x, str) else x


def _initial_state_ok(card, fetch, scope):
    """Read-only check that the starting state matches the finding's preconditions."""
    url, who = _primary_probe(card)
    if not url:
        return True, "no primary resource to verify"
    hdr = next((i.get("headers", {}) for i in _plan(card).get("identities", [])
                if i.get("name") == who), {})
    status, _h, body = fetch("GET", url, hdr, None)
    if status not in GRANT:
        return False, f"initial read {url} -> {status} (precondition unmet)"
    pl, cls = _plan(card), card.get("class")
    if cls == "conditional-lock":
        cur = _scalar(body, pl.get("status_field"))
        if str(cur) == str(pl.get("terminal")):
            return False, f"already in terminal state {cur!r} (expected un-locked)"
        return True, f"{pl.get('status_field')}={cur!r} (not terminal)"
    if cls == "accumulation":
        val = _scalar(body, pl.get("field"))
        floor = pl.get("floor", 0)
        if not (isinstance(val, (int, float)) and not isinstance(val, bool) and val >= floor):
            return False, f"{pl.get('field')}={val!r} not >= floor {floor!r}"
        return True, f"{pl.get('field')}={val!r} >= floor {floor!r}"
    return True, "resource readable"


def _final_snapshot(card, fetch, scope):
    url, who = _primary_probe(card)
    if not url:
        return None
    hdr = next((i.get("headers", {}) for i in _plan(card).get("identities", [])
                if i.get("name") == who), {})
    status, _h, body = fetch("GET", url, hdr, None)
    return {"url": url, "status": status, "excerpt": redact_body((body or "")[:400])}


_READ_OK = frozenset(range(200, 300))          # a postcondition read must succeed
_NUMERIC_OPS = frozenset({"<", "<=", ">", ">="})
_ALL_OPS = frozenset({"<", "<=", ">", ">=", "==", "!="})


def _is_number(x):
    """A real number — bool excluded (bool is an int subtype in Python)."""
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _cmp(val, op, ref):
    """Strict comparison. Returns True/False, or None when the comparison cannot be
    executed (unknown operator, incompatible types). Never silently falls back to ==."""
    import operator  # noqa: PLC0415
    if op not in _ALL_OPS:
        return None
    if op in _NUMERIC_OPS and not (_is_number(val) and _is_number(ref)):
        return None
    if op in ("==", "!=") and _is_number(ref) and not _is_number(val):
        return None
    ops = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
           "==": operator.eq, "!=": operator.ne}
    try:
        return bool(ops[op](val, ref))
    except TypeError:
        return None


def _pc(status, ok, detail, evidence):
    """Build a 3-state postcondition result. status: pass | fail | unknown."""
    st = "unknown" if ok is None else ("pass" if ok else "fail")
    return {"status": st, "ok": ok, "detail": detail, "evidence": evidence}


def _capability_url(pl):
    cap = pl.get("capability")
    return cap.get("url") if isinstance(cap, dict) else None


def _checks_by_name(verdict):
    return {c.get("check"): c.get("result") for c in (verdict or {}).get("checks") or []}


def _postcondition_ok(card, fetch, scope, verdict=None):
    """After a stateful replay, verify the final state ACTUALLY exhibits the expected
    post-exploit violation — not merely capture it. A card may declare
    plan['postcondition'] = {field, op (<,<=,>,>=,==,!=), value}; otherwise a per-family
    default is used. `verdict` is the L4 result, whose proven facts are reused (§4.3) for
    residual-access and conditional-lock rather than issuing fresh writes. Returns a
    3-state dict {status: pass|fail|unknown, ok, detail, evidence}. A read that does not
    succeed, an absent field, an incompatible type, a malformed declaration, or missing
    L4 evidence yields `unknown` — never a silent pass. `unknown` and `fail` both block
    submission eligibility (§3)."""
    url, who = _primary_probe(card)
    pl, cls = _plan(card), card.get("class")

    # residual-access: proven ONLY when the control actually CHANGED an authorization
    # fact AND the capability still succeeded afterwards. Reuse the L4 verdict's facts
    # (control-applied / authz-fact-changed / capability-revoked) instead of re-writing.
    # Absence of a proven authorization change is never residual access (§4.3).
    if cls == "residual-access":
        checks = _checks_by_name(verdict)
        ev = {"family": "residual-access",
              "capability": redact_url(_capability_url(pl) or url or ""),
              "identity": who, "control_applied": checks.get("control-applied"),
              "authz_fact_changed": checks.get("authz-fact-changed"),
              "changed_facts": (verdict or {}).get("changed_facts")}
        if checks.get("control-applied") != "pass" or checks.get("authz-fact-changed") != "pass":
            return _pc(None, None, "no authorization change proven by L4 — residual access "
                       "not established (control-applied/authz-fact-changed not both pass)", ev)
        still = checks.get("capability-revoked") == "fail"   # 'fail' == NOT revoked == still works
        ev["capability_still_accessible"] = still
        return _pc(None, still,
                   ("control changed authorization yet the capability still succeeded (residual)"
                    if still else "capability was correctly revoked after the control change"), ev)

    if not url:
        return _pc(None, None, "no primary resource to verify", {})
    hdr = next((i.get("headers", {}) for i in pl.get("identities", [])
                if i.get("name") == who), {})
    status, _h, body = fetch("GET", url, hdr, None)
    ev = {"method": "GET", "url": redact_url(url), "identity": who, "http_status": status}

    # for value-reading families the read itself must succeed to be evaluable
    if status not in _READ_OK:
        return _pc(None, None, f"verification read did not succeed (HTTP {status})", ev)
    parsed = _try_json(body)
    if parsed is None:
        return _pc(None, None, "verification response is not valid JSON", ev)

    decl = pl.get("postcondition")
    if decl is not None:
        if not (isinstance(decl, dict) and isinstance(decl.get("field"), str)
                and decl.get("op") in _ALL_OPS and "value" in decl):
            return _pc(None, None, "declared postcondition is malformed "
                       "(need {field:str, op in <,<=,>,>=,==,!=, value})", ev)
        field, op, ref = decl["field"], decl["op"], decl["value"]
        if not _field_present(parsed, field):
            ev["field"] = field
            return _pc(None, None, f"field {field!r} absent from verification response", ev)
        val = _scalar(body, field)
        ok = _cmp(val, op, ref)
        ev.update({"field": field, "observed": _red(val), "op": op, "expected": _red(ref),
                   "comparison": ok})
        if ok is None:
            return _pc(None, None, f"{field}={val!r} {op} {ref!r} not comparable", ev)
        return _pc(status, ok, f"{field}={val!r} {op} {ref!r} -> {ok}", ev)

    if cls == "accumulation":
        field, floor = pl.get("field"), pl.get("floor", 0)
        if not _field_present(parsed, field):
            return _pc(None, None, f"business field {field!r} absent", ev)
        val = _scalar(body, field)
        if not (_is_number(val) and _is_number(floor)):
            return _pc(None, None, f"accumulation field {field!r}={val!r} not numeric", ev)
        ok = val < floor
        ev.update({"field": field, "observed": _red(val), "op": "<", "expected": _red(floor),
                   "comparison": ok})
        return _pc(status, ok, f"final {field}={val!r} < floor {floor!r} -> {ok}", ev)
    if cls == "conditional-lock":
        # Prove BOTH: the terminal state is still present AND the unauthorized
        # modification made during the bypass actually PERSISTED (§4.3). The value the
        # bypass wrote comes from the L4 verdict; terminal-still-present alone is not proof.
        sfield = pl.get("status_field")
        if not _field_present(parsed, sfield):
            return _pc(None, None, f"status field {sfield!r} absent (terminal state lost?)", ev)
        cur = _scalar(body, sfield)
        terminal_ok = str(cur) == str(pl.get("terminal"))
        wfield = (verdict or {}).get("written_field") or pl.get("content_field")
        wval = (verdict or {}).get("written_value")
        ev.update({"status_field": sfield, "terminal_observed": _red(cur),
                   "terminal_expected": _red(pl.get("terminal")), "terminal_ok": terminal_ok,
                   "written_field": wfield})
        if wval is None or not wfield:
            return _pc(None, None, "no L4-recorded written value — cannot prove the "
                       "unauthorized modification persisted (terminal state alone is insufficient)", ev)
        if not _field_present(parsed, wfield):
            return _pc(None, None, f"content field {wfield!r} absent — modification not verifiable", ev)
        cur_w = _scalar(body, wfield)
        mod_persisted = str(cur_w) == str(wval)
        ok = terminal_ok and mod_persisted
        ev.update({"written_value_expected": _red(wval), "written_value_observed": _red(cur_w),
                   "modification_persisted": mod_persisted, "comparison": ok})
        return _pc(status, ok, f"terminal {sfield}={cur!r}=={pl.get('terminal')!r}:{terminal_ok}; "
                   f"{wfield} persisted as written:{mod_persisted}", ev)
    return _pc(None, None, "no postcondition defined for this family", ev)


class _Recorder:
    """Wraps a fetch(method,url,headers,body)->(status,headers,body) and logs every
    exchange so a confirmed card's replay yields a replayable transcript."""

    def __init__(self, base):
        self.base = base
        self.log = []

    def __call__(self, method, url, headers, body=None):
        status, rheaders, rbody = self.base(method, url, headers, body)
        self.log.append({
            "method": method, "url": url, "req_headers": dict(headers or {}),
            "req_body": body, "status": status,
            "resp_excerpt": (rbody or "")[:400] if isinstance(rbody, str) else str(rbody)[:400],
        })
        return status, rheaders, rbody


def _id_by_auth(card):
    out = {}
    for ident in _plan(card).get("identities", []):
        auth = (ident.get("headers") or {}).get("Authorization")
        if auth:
            out[auth] = ident.get("name", "id")
    return out


def build_poc(finding, card, log, verdict):
    """Assemble a redacted replay TRANSCRIPT (not a self-contained script): credentials
    are shown as identity placeholders and must be re-injected to replay."""
    id_by_auth = _id_by_auth(card)
    idents = [{"name": i.get("name"),
               "token": "<redacted>" if (i.get("headers") or {}).get("Authorization") else None}
              for i in _plan(card).get("identities", [])]
    steps = []
    for ex in log:
        steps.append({
            "method": ex["method"], "url": redact_url(ex["url"]),
            "req_headers": redact_headers(ex["req_headers"], id_by_auth),
            "req_body": redact_body(ex["req_body"]) if ex["req_body"] is not None else None,
            "status": ex["status"],
            "resp_excerpt": redact_body(ex["resp_excerpt"]),
            "as": _id_label(ex["req_headers"], id_by_auth),
        })
    # "sensitive data exposed" is claimed ONLY when the response actually carried
    # something we had to redact (email/token/secret/hash) — observed, not inferred from
    # the generic impact_demonstrated flag (a demonstrated action is not, by itself, a
    # data exposure).
    sensitive_observed = any("<redacted" in (s.get("resp_excerpt") or "") for s in steps)
    if verdict.get("impact_demonstrated"):
        impact = "Lecture/action inter-identité démontrée"
        impact += (" ; donnée sensible observée dans la réponse (expurgée dans cette transcription)"
                   if sensitive_observed else
                   " ; aucune donnée sensible observée dans la réponse (effet démontré, exposition non établie)")
    else:
        impact = "Effet démontré par le rejeu ; aucune exposition de donnée sensible établie"
    return {
        "rc_id": finding["rc_id"],
        "endpoint": finding["endpoint_template"],
        "preconditions": card.get("preconditions", []),
        "identities_needed": idents,
        "steps": steps,
        "impact": impact,
        "reproduction": f"cbh consolidate --replay (carte représentative {finding['representative']})",
        "requires_reset": finding.get("requires_reset", False),
        "verdict_checks": verdict.get("checks", []),
    }


def _curl(step):
    parts = [f"curl -X {step['method']} '{step['url']}'"]
    for k, v in step["req_headers"].items():
        parts.append(f"-H '{k}: {v}'")
    if step.get("req_body") is not None:
        parts.append(f"--data '{step['req_body']}'")
    return " ".join(parts) + f"   # -> {step['status']}"


def render_poc_markdown(finding, poc):
    L = [f"## {finding['rc_id']} — {finding['endpoint_template']}", ""]
    L.append(f"**Cause racine** : {finding['class_family']}"
             + (f" / dimension {finding['authz_dimension']}" if finding["authz_dimension"] != "n/a" else ""))
    L.append("")
    L.append(finding["explanation"])
    L.append("")
    if poc["requires_reset"]:
        L.append("> ⚠ **État initial requis** : réappliquer l'état de départ (relancer le lab / "
                 "`reset_state()`, ou rétablir l'état documenté) avant de rejouer.")
        L.append("")
    if poc["identities_needed"]:
        L.append("### Identités nécessaires")
        for i in poc["identities_needed"]:
            L.append(f"- `{i['name']}` (jeton {i['token'] or 'aucun'})")
        L.append("")
    if poc["preconditions"]:
        L.append("### Préconditions")
        for p in poc["preconditions"]:
            L.append(f"- {p}")
        L.append("")
    L.append("### Requêtes (rejouables, secrets expurgés)")
    L.append("```bash")
    for s in poc["steps"]:
        L.append(f"# en tant que {s['as']}")
        L.append(_curl(s))
    L.append("```")
    L.append("")
    L.append("### Réponses observées")
    for s in poc["steps"]:
        L.append(f"- `{s['method']} {s['url']}` → **{s['status']}** : `{(s['resp_excerpt'] or '')[:160]}`")
    L.append("")
    pc = poc.get("postcondition")
    if isinstance(pc, dict) and pc.get("status"):
        mark = {"pass": "✓ vérifiée", "fail": "✗ NON vérifiée (la violation ne persiste pas)",
                "unknown": "⚠ non évaluable"}.get(pc["status"], pc["status"])
        L.append(f"### Postcondition finale ({mark})")
        L.append(pc.get("detail", ""))
        L.append("")
    L.append(f"### Impact\n{poc['impact']}")
    L.append("")
    L.append("### Reproduction")
    L.append(poc["reproduction"])
    return "\n".join(L)


def replay_and_capture(finding, cards_by_id, fetch, scope=None, allow_intrusive=False,
                        reset=None):
    """Re-run the representative card through a recording fetch. Returns (poc, reproduced).

    Additive stateful orchestration (objectives 1-7): for a stateful finding with a
    configured LabReset, reset the lab, verify the initial state matches the
    preconditions, replay, then verify the final state — refusing the replay if the
    reset fails or the initial state is wrong. Stateless findings and the no-reset path
    keep itération-1 behaviour exactly. Original evidence/provenance is preserved
    (objective 8); replay_kind/reason/initial_state/final_state are ADDED."""
    card = cards_by_id.get(finding["representative"])
    if not card:
        return None, False
    stateful = finding.get("class_family") in _STATEFUL_FAMILIES
    init_state = None

    if stateful and reset is not None:
        ok, why = reset.reset(card)
        if not ok:
            poc = _skeleton_poc(finding, card, "not-replayable", f"reset:{why}")
            return poc, False
        init_ok, detail = _initial_state_ok(card, fetch, scope)
        init_state = {"ok": init_ok, "detail": detail}
        if not init_ok:
            poc = _skeleton_poc(finding, card, "not-replayable", f"precondition:{detail}")
            poc["initial_state"] = init_state
            return poc, False

    rec = _Recorder(fetch)
    verdict = review.review_card(card, rec, scope=scope, allow_intrusive=allow_intrusive)
    reproduced = verdict.get("verdict") == "confirmed"
    poc = build_poc(finding, card, rec.log, verdict)
    poc["l4_verdict"] = verdict.get("verdict")   # the original L4 decision, never rewritten
    poc["reproduced"] = reproduced

    if not stateful:
        kind = "stateless" if reproduced else "not-replayable"
    elif reset is None:
        kind = "stateful-no-reset"
    else:
        kind = "stateful-reset-verified" if reproduced else "not-replayable"
    poc["replay_kind"] = kind
    poc["reason"] = "" if reproduced or kind == "stateful-no-reset" else "replay-not-reproduced"
    if init_state is not None:
        poc["initial_state"] = init_state
    if stateful and reset is not None:
        poc["final_state"] = _final_snapshot(card, fetch, scope)
        if reproduced:
            pc = _postcondition_ok(card, rec, scope, verdict)
            poc["postcondition"] = pc           # {status, ok, detail, evidence}
            if pc["status"] == "fail":           # final state does NOT show it persisting
                poc["reason"] = (poc["reason"] + "; " if poc["reason"] else "") + "postcondition-failed"
            elif pc["status"] == "unknown":      # could not be evaluated -> not submissible
                poc["reason"] = (poc["reason"] + "; " if poc["reason"] else "") + "postcondition-unknown"
    poc["submission_eligible"] = _submission_eligible(poc)
    return poc, reproduced


def _submission_eligible(poc):
    """End-to-end validation gate, SEPARATE from the L4 verdict and from `reproduced`
    (§3). A finding is submissible only when it was reproduced AND:
      * stateless: replay_kind == stateless; or
      * stateful: reset succeeded + initial state verified (replay_kind ==
        stateful-reset-verified) AND the postcondition was evaluated and PASSED.
    A stateful finding with no reset, a failed postcondition, or an unknown
    postcondition is NEVER automatically submissible (fail-closed)."""
    if not poc or not poc.get("reproduced"):
        return False
    kind = poc.get("replay_kind")
    if kind == "stateless":
        return True
    if kind == "stateful-reset-verified":
        return (poc.get("postcondition") or {}).get("status") == "pass"
    return False


def _skeleton_poc(finding, card, kind, reason):
    """A refused/held-back PoC (no transcript): reset or precondition blocked the replay."""
    return {"rc_id": finding["rc_id"], "endpoint": finding["endpoint_template"],
            "steps": [], "reproduced": False, "replay_kind": kind, "reason": reason,
            "requires_reset": finding.get("requires_reset", False)}


# ---------------------------------------------------------------- top-level ---
def consolidate(verdicts, hypotheses, fetch, scope=None, allow_intrusive=False,
                require_replay=True, reset=None):
    """Cluster confirmed cards, then (mandatory) replay each representative. A finding
    is EMITTED only if its PoC reproduces. `reset` (a LabReset) enables verified stateful
    replay (itération 1.1). Returns (emitted, all_findings, metrics)."""
    cards_by_id = {c.get("id"): c for c in hypotheses}
    findings = cluster(verdicts, hypotheses)
    n_confirmed = sum(1 for v in verdicts if v.get("verdict") == "confirmed")
    emitted = []
    for f in findings:
        if not require_replay:
            f["replay_kind"] = "dry-run"
            f["submission_eligible"] = False   # dry-run is a planning mode, never verified
            emitted.append(f)
            continue
        poc, reproduced = replay_and_capture(f, cards_by_id, fetch, scope, allow_intrusive, reset)
        f["reproduced"] = reproduced
        f["l4_verdict"] = (poc or {}).get("l4_verdict")
        f["replay_kind"] = (poc or {}).get("replay_kind")
        f["reason"] = (poc or {}).get("reason", "")
        f["postcondition_status"] = ((poc or {}).get("postcondition") or {}).get("status")
        f["submission_eligible"] = bool((poc or {}).get("submission_eligible"))
        if reproduced:
            f["poc"] = poc
            f["poc_markdown"] = render_poc_markdown(f, poc)
        # EMIT only findings validated end-to-end (§3) — never on `reproduced` alone.
        if f["submission_eligible"]:
            emitted.append(f)

    # --- separate stateless / stateful replay rates (objective: mesure séparée) ---
    def _rate(kinds_total, kinds_ok):
        tot = sum(1 for f in findings if (f.get("class_family") in _STATEFUL_FAMILIES) == kinds_total)
        ok = sum(1 for f in findings if (f.get("class_family") in _STATEFUL_FAMILIES) == kinds_total
                 and f.get("reproduced"))
        return tot, ok
    sl_tot, sl_ok = _rate(False, True)
    sf_tot, sf_ok = _rate(True, True)
    par_type = {}
    for f in findings:
        k = f.get("replay_kind") or "n/a"
        par_type[k] = par_type.get(k, 0) + 1

    # --- §3.3: verdict / reproduction / postcondition / eligibility are distinct ---
    reproduits = sum(1 for f in findings if f.get("reproduced"))
    non_reproduits = len(findings) - reproduits if require_replay else 0
    pc_failed = sum(1 for f in findings if f.get("postcondition_status") == "fail")
    pc_unknown = sum(1 for f in findings if f.get("postcondition_status") == "unknown")
    pc_pass = sum(1 for f in findings if f.get("postcondition_status") == "pass")
    pc_evaluated = pc_pass + pc_failed    # stateful findings whose postcondition ran
    non_soumissibles = len(findings) - len(emitted) if require_replay else 0

    metrics = {
        "cartes_initiales": n_confirmed,
        "causes_racines_consolidees": len(findings),
        "findings_emis": len(emitted),               # submission-eligible only
        "findings_reproduits": reproduits,           # L4 reproduced (not necessarily submissible)
        "findings_non_reproduits": non_reproduits,   # genuinely NOT reproduced (not a PC failure)
        "findings_postcondition_failed": pc_failed,
        "findings_postcondition_unknown": pc_unknown,
        "findings_non_soumissibles": non_soumissibles,
        "pct_poc_rejouables": (round(100.0 * reproduits / len(findings), 1)
                               if require_replay and findings else ("n/a" if not require_replay else 100.0)),
        "pct_soumissibles": (round(100.0 * len(emitted) / len(findings), 1)
                             if require_replay and findings else "n/a"),
        "pct_validation_postconditions_stateful": (round(100.0 * pc_pass / pc_evaluated, 1)
                                                   if pc_evaluated else "n/a"),
        # --- itération 1.1: rates split by statefulness ---
        "stateless_total": sl_tot, "stateless_reproduits": sl_ok,
        "pct_rejouable_stateless": (round(100.0 * sl_ok / sl_tot, 1) if sl_tot else "n/a"),
        "stateful_total": sf_tot, "stateful_reproduits": sf_ok,
        "pct_rejouable_stateful": (round(100.0 * sf_ok / sf_tot, 1) if sf_tot else "n/a"),
        "par_type": par_type,
    }
    return emitted, findings, metrics


def evaluate(findings, expected_groups):
    """Score clustering against a ground-truth grouping (tests only, never prod).
    `expected_groups` is a list of sets of card_ids that SHOULD be one finding.
    Returns correct / abusive-merge / missed-duplicate counts."""
    got = [{m["card_id"] for m in f["members"]} for f in findings]
    expected = [set(g) for g in expected_groups]
    correct = sum(1 for g in got if g in expected)
    abusive = 0          # a produced group that mixes cards from >1 expected group
    for g in got:
        hits = [e for e in expected if g & e]
        if len(hits) > 1:
            abusive += 1
    missed = 0           # two cards that should be together but landed in different groups
    for e in expected:
        placements = [i for i, g in enumerate(got) if g & e]
        if len(placements) > 1:
            missed += 1
    return {"regroupements_corrects": correct, "fusions_abusives": abusive,
            "doublons_non_detectes": missed}


if __name__ == "__main__":  # offline self-test, no network
    assert templatize("http://h/rest/basket/13") == "/rest/basket/13".replace("13", "{id}")
    assert templatize("http://h/api/Users/26?x=1") == "/api/Users/{id}"
    # two basket cards + a correlate on the same sink -> ONE root cause
    hyp = [
        {"id": "H1", "class": "horizontal-authz",
         "compiled": {"bench": "authz", "plan": {"identities": [],
            "targets": [{"url": "http://h/rest/basket/13", "method": "GET", "owner": "a"}]}}},
        {"id": "H2", "class": "horizontal-authz",
         "compiled": {"bench": "authz", "plan": {"identities": [],
            "targets": [{"url": "http://h/rest/basket/14", "method": "GET", "owner": "a"}]}}},
        {"id": "H7", "class": "missing-owner-check",
         "compiled": {"bench": "correlate", "plan": {"identities": [],
            "sink": "http://h/api/Users/{id}", "owner": "a"}}},
    ]
    verd = [{"id": "H1", "verdict": "confirmed", "checks": []},
            {"id": "H2", "verdict": "confirmed", "checks": []},
            {"id": "H7", "verdict": "confirmed", "checks": []}]
    f = cluster(verd, hyp)
    assert len(f) == 2, [x["endpoint_template"] for x in f]           # basket{13,14} merged; Users separate
    basket = next(x for x in f if "basket" in x["endpoint_template"])
    assert {m["card_id"] for m in basket["members"]} == {"H1", "H2"}
    print("consolidate self-test OK:", [(x["endpoint_template"], len(x["members"])) for x in f])
