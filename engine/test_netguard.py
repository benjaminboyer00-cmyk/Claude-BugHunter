"""Tests for engine/netguard.py — central network policy (audit P0 §1).

Covers the spec's URL-authorisation matrix. Agent/Burp network-isolation cases
(spec §1 items 14-16) are environment-level and cannot be proven in pure Python;
they are handled by gating, documented in docs/iterations and SECURITY-NETWORK.md."""
import netguard


class _Scope:
    """Minimal scope stub: in_scope_host mimics scope.py (deny-wins on excludes)."""
    def __init__(self, includes, excludes=()):
        self.includes = includes
        self.excludes = excludes

    def in_scope_host(self, url):
        host = netguard._host(url)
        if any(x in host for x in self.excludes):
            return False
        return any(i in host for i in self.includes)


def test_authorized_url_with_scope():
    s = _Scope(["good.test"])
    assert netguard.authorize_url("http://good.test/x", s)[0] is True


def test_excluded_url_denied_even_if_included():
    s = _Scope(["test"], excludes=["admin.test"])
    assert netguard.authorize_url("http://admin.test/x", s)[0] is False


def test_out_of_scope_denied():
    s = _Scope(["good.test"])
    assert netguard.authorize_url("http://other.test/x", s)[0] is False


def test_no_scope_public_denied():
    assert netguard.authorize_url("http://93.184.216.34/x", None)[0] is False
    assert netguard.authorize_url("http://evil.example.com/x", None)[0] is False


def test_no_scope_loopback_allowed():
    assert netguard.authorize_url("http://127.0.0.1:8000/x", None)[0] is True
    assert netguard.authorize_url("http://localhost/x", None)[0] is True


def test_no_scope_private_denied_without_optin():
    assert netguard.authorize_url("http://10.1.2.3/x", None)[0] is False
    assert netguard.authorize_url("http://192.168.1.5/x", None)[0] is False


def test_no_scope_private_allowed_with_optin():
    assert netguard.authorize_url("http://10.1.2.3/x", None, allow_private_lab=True)[0] is True


def test_userinfo_in_authority_denied():
    # refused regardless of scope — even an in-scope host with embedded creds
    s = _Scope(["good.test"])
    assert netguard.authorize_url("http://user:pass@good.test/x", s)[0] is False
    assert netguard.validate_url("http://user:pass@good.test/x")[1] == "userinfo-in-authority"


def test_non_http_scheme_denied():
    for u in ("file:///etc/passwd", "gopher://a/b", "ftp://a/b", "javascript:alert(1)"):
        assert netguard.validate_url(u)[0] is False


def test_ipv6_loopback_allowed_public_denied():
    assert netguard.authorize_url("http://[::1]:8000/x", None)[0] is True
    assert netguard.authorize_url("http://[2606:2800:220:1:248:1893:25c8:1946]/x", None)[0] is False


def test_link_local_and_multicast_denied_no_scope():
    assert netguard.authorize_url("http://169.254.169.254/latest/meta-data", None)[0] is False  # cloud metadata
    assert netguard.authorize_url("http://[fe80::1]/x", None)[0] is False
    assert netguard.authorize_url("http://224.0.0.1/x", None)[0] is False


def test_mutating_method_no_scope_non_loopback_denied():
    assert netguard.authorize_request("http://10.1.2.3/x", "DELETE", None,
                                      allow_intrusive=True, allow_private_lab=True)[0] is False


def test_mutating_method_loopback_allowed_with_intrusive():
    assert netguard.authorize_request("http://127.0.0.1/x", "POST", None, allow_intrusive=True)[0] is True
    # without allow_intrusive, a mutation is refused everywhere
    assert netguard.authorize_request("http://127.0.0.1/x", "POST", None, allow_intrusive=False)[0] is False


def test_malformed_url_denied():
    assert netguard.authorize_url("", None)[0] is False
    assert netguard.authorize_url("http://", None)[0] is False
    assert netguard.authorize_url("not a url", None)[0] is False


def test_classify_host():
    assert netguard.classify_host("http://127.0.0.1/")["loopback"] is True
    assert netguard.classify_host("http://10.0.0.1/")["private"] is True
    assert netguard.classify_host("http://10.0.0.1/")["loopback"] is False
    assert netguard.classify_host("http://169.254.1.1/")["link_local"] is True
    assert netguard.classify_host("http://example.com/")["is_ip"] is False


# ------------------------------------------- audit round 2 P0: recon policy + rebinding
def test_recon_allows_public_source_blocks_internal():
    assert netguard.authorize_recon("https://crt.sh/?q=x", None)[0] is True
    assert netguard.authorize_recon("http://169.254.169.254/latest/meta-data", None)[0] is False
    assert netguard.authorize_recon("http://10.0.0.5/x", None)[0] is False      # private, no scope
    assert netguard.authorize_recon("http://[ff02::1]/x", None)[0] is False     # multicast
    assert netguard.authorize_recon("ftp://a/b", None)[0] is False


def test_recon_enforces_scope_when_present():
    s = _Scope(["good.test"])
    assert netguard.authorize_recon("http://good.test/x", s)[0] is True
    assert netguard.authorize_recon("http://bad.test/x", s)[0] is False


def test_resolve_and_check_ip_literal_passthrough():
    ok, why, ips = netguard.resolve_and_check("93.184.216.34")
    assert ok is True and why == "ip-literal" and ips == ["93.184.216.34"]


def test_resolve_and_check_blocks_rebinding_to_metadata(monkeypatch):
    # a hostname that resolves to the cloud-metadata address must be refused
    monkeypatch.setattr(netguard.socket, "getaddrinfo",
                        lambda h, p: [(2, 1, 6, "", ("169.254.169.254", 0))])
    ok, why, ips = netguard.resolve_and_check("rebind.evil.test")
    assert ok is False and why.startswith("resolves-to-internal")


def test_resolve_and_check_blocks_rebinding_to_private_without_optin(monkeypatch):
    monkeypatch.setattr(netguard.socket, "getaddrinfo",
                        lambda h, p: [(2, 1, 6, "", ("10.1.2.3", 0))])
    assert netguard.resolve_and_check("internal.evil.test", allow_private=False)[0] is False
    assert netguard.resolve_and_check("internal.evil.test", allow_private=True)[0] is True


def test_resolve_and_check_unresolved_is_not_a_block(monkeypatch):
    import socket as _s
    def _boom(h, p):
        raise _s.gaierror("nxdomain")
    monkeypatch.setattr(netguard.socket, "getaddrinfo", _boom)
    assert netguard.resolve_and_check("does-not-exist.test")[0] is True   # connection will fail naturally
