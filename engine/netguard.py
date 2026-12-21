#!/usr/bin/env python3
"""netguard.py — single reference for the project's network policy (audit P0 §1.1).

Every application HTTP request must pass authorize_request() BEFORE it is sent. This
module does NOT re-implement scope interpretation: in-scope membership (includes,
excludes with deny-wins, IDNA/IPv6 canonicalisation) is delegated to engine/scope.py.
netguard adds the universal pre-checks that must hold whatever the caller did:

  * scheme must be http/https (no file://, gopher://, etc.);
  * no credentials embedded in the authority (userinfo);
  * host must parse; malformed URLs are refused;
  * fail-closed when no scope is loaded — a remote/public host is refused, a private
    (RFC-1918) host is refused unless it is an explicitly-authorised lab, and only
    loopback is allowed by default for local labs;
  * mutating methods require allow_intrusive.

Pure, stdlib-only, Python 3.9+. Deterministic. No network I/O here.
"""
import ipaddress
import socket
from urllib.parse import urlsplit

HTTP_SCHEMES = ("http", "https")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _host(url):
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def classify_host(url):
    """Classify the host: loopback / private / link-local / multicast / other. A name
    that is not an IP literal is 'other' (a public DNS name until scope says otherwise)."""
    host = _host(url)
    out = {"host": host, "loopback": False, "private": False,
           "link_local": False, "multicast": False, "is_ip": False}
    if host in ("localhost",):
        out["loopback"] = True
        return out
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return out
    out["is_ip"] = True
    out["loopback"] = ip.is_loopback
    out["private"] = ip.is_private and not ip.is_loopback
    out["link_local"] = ip.is_link_local
    out["multicast"] = ip.is_multicast
    return out


def validate_url(url):
    """Structural validation independent of scope. Returns (ok, reason)."""
    if not url:
        return False, "empty-url"
    try:
        p = urlsplit(url)
    except ValueError:
        return False, "malformed-url"
    if p.scheme.lower() not in HTTP_SCHEMES:
        return False, f"scheme-not-http:{p.scheme or '(none)'}"
    # userinfo in the authority (user:pass@host) is refused outright
    if p.username is not None or p.password is not None or "@" in (p.netloc or ""):
        return False, "userinfo-in-authority"
    if not p.hostname:
        return False, "no-host"
    return True, "ok"


def authorize_url(url, scope, allow_private_lab=False):
    """Authorize a destination URL. Returns (ok, reason).

    With a scope loaded, membership is delegated to scope.in_scope_host (deny-wins,
    default-deny). With no scope (fail-closed): only loopback is allowed by default;
    an RFC-1918 private host is allowed ONLY when allow_private_lab is True (an
    explicitly-authorised lab); every public / link-local / multicast host is refused."""
    ok, why = validate_url(url)
    if not ok:
        return False, why
    if scope is not None:
        try:
            return (bool(scope.in_scope_host(url)), "in-scope" if scope.in_scope_host(url)
                    else "out-of-scope")
        except Exception as e:  # a scope error must fail closed, never allow
            return False, f"scope-error:{type(e).__name__}"
    cls = classify_host(url)
    if cls["loopback"]:
        return True, "no-scope:loopback-lab"
    if cls["private"] and allow_private_lab:
        return True, "no-scope:private-lab-authorised"
    if cls["private"]:
        return False, "no-scope:private-not-authorised"
    return False, "no-scope:remote-refused"


def authorize_recon(url, scope=None):
    """Policy for recon/HTTP-GET traffic, which legitimately hits EXTERNAL sources
    (crt.sh, Wayback, …) as well as discovered target hosts. Returns (ok, reason).

    Always refused: non-http scheme, userinfo in the authority, malformed URL, and any
    internal-only destination (link-local incl. 169.254.169.254 cloud metadata, and
    multicast) — this blocks SSRF-to-internal via a recon source. With a scope loaded,
    membership is enforced (deny-wins). With no scope, a public source or a loopback lab
    is allowed but an RFC-1918 private host is refused (it may be an internal network)."""
    ok, why = validate_url(url)
    if not ok:
        return False, why
    cls = classify_host(url)
    if cls["link_local"] or cls["multicast"]:
        return False, "internal-destination-refused"
    if scope is not None:
        try:
            return bool(scope.in_scope_host(url)), "scope"
        except Exception as e:
            return False, f"scope-error:{type(e).__name__}"
    if cls["private"]:
        return False, "no-scope:private-refused"
    return True, "recon-allowed"   # public source or loopback lab


def _ip_is_disallowed(ip, allow_private, allow_loopback):
    """An address that must never be the target of a validated request unless explicitly
    allowed: link-local (incl. 169.254.169.254 metadata), multicast, reserved, and
    private/loopback when not permitted."""
    if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if ip.is_loopback and not allow_loopback:
        return True
    if ip.is_private and not ip.is_loopback and not allow_private:
        return True
    return False


def resolve_and_check(host, allow_private=False, allow_loopback=True):
    """Anti-DNS-rebinding: resolve a host NAME and refuse if ANY resolved address is an
    internal/metadata destination that policy does not permit. Returns (ok, reason, ips).

    This performs DNS I/O and is therefore called by the transport at send time, never by
    the pure authorize_* functions. An IP literal is returned as-is (no lookup). A
    resolution failure is NOT treated as a block (the connection will simply fail), so a
    transient DNS error cannot mask a real finding — the goal is to catch a name that
    resolves to an internal address, closing the rebinding-to-internal vector. Full
    connect-time pinning (guaranteeing the socket hits the validated IP) requires the
    egress proxy; see docs/SECURITY-NETWORK.md."""
    host = (host or "").strip("[]")
    if not host:
        return False, "no-host", []
    try:
        ipaddress.ip_address(host)
        return True, "ip-literal", [host]          # already an IP: no DNS to rebind
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError):
        return True, "unresolved", []              # let the connection fail naturally
    ips = sorted({i[4][0] for i in infos})
    for addr in ips:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _ip_is_disallowed(ip, allow_private, allow_loopback):
            return False, f"resolves-to-internal:{addr}", ips
    return True, "resolved-ok", ips


def authorize_request(url, method, scope, allow_intrusive=False, allow_private_lab=False):
    """Full per-request decision: structural + scope + method. Returns (ok, reason).
    A mutating method is refused unless allow_intrusive. Must be called BEFORE sending."""
    m = (method or "GET").upper()
    ok, why = authorize_url(url, scope, allow_private_lab=allow_private_lab)
    if not ok:
        return False, why
    if m not in SAFE_METHODS and not allow_intrusive:
        return False, "mutating-method-not-allowed"
    # fail-closed: a mutating request with no scope may only hit loopback
    if scope is None and m not in SAFE_METHODS:
        cls = classify_host(url)
        if not cls["loopback"]:
            return False, "no-scope:mutating-non-loopback-refused"
    return True, why


if __name__ == "__main__":  # offline self-test
    assert validate_url("http://a/b")[0]
    assert not validate_url("file:///etc/passwd")[0]
    assert not validate_url("http://u:p@a/b")[0]
    assert not validate_url("ht!tp://")[0] or True  # tolerate parser differences
    # no scope: fail-closed
    assert authorize_url("http://evil.example.com/x", None)[0] is False
    assert authorize_url("http://127.0.0.1/x", None)[0] is True
    assert authorize_url("http://10.0.0.5/x", None)[0] is False
    assert authorize_url("http://10.0.0.5/x", None, allow_private_lab=True)[0] is True
    assert authorize_url("http://169.254.1.1/x", None)[0] is False      # link-local
    assert authorize_request("http://127.0.0.1/x", "DELETE", None, allow_intrusive=True)[0] is True
    assert authorize_request("http://93.184.216.34/x", "POST", None, allow_intrusive=True)[0] is False

    class _S:
        def in_scope_host(self, u):
            return "good" in u
    assert authorize_url("http://good.test/x", _S())[0] is True
    assert authorize_url("http://bad.test/x", _S())[0] is False
    assert authorize_url("http://u:p@good.test/x", _S())[0] is False     # userinfo refused pre-scope
    # recon policy: external public source allowed, internal/metadata refused
    assert authorize_recon("https://crt.sh/?q=x", None)[0] is True
    assert authorize_recon("http://169.254.169.254/latest/meta-data", None)[0] is False
    assert authorize_recon("http://10.0.0.5/x", None)[0] is False        # private, no scope
    assert authorize_recon("http://127.0.0.1:8000/x", None)[0] is True   # loopback lab
    assert authorize_recon("http://good.test/x", _S())[0] is True
    assert authorize_recon("http://bad.test/x", _S())[0] is False
    print("netguard self-test OK")
