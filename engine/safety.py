#!/usr/bin/env python3
"""safety.py — code-enforced operational safety knobs for recon/hunt.

Two concerns the engine advertised but did not back with code until now:

  1. Rate / concurrency limits for the ACTIVE tools (katana, PD httpx, the
     cbh-recon probe pool). Env-overridable with program-safe defaults, so an
     operator can tighten them to a program's published rate limit without
     editing code:  CBH_RECON_RATE (req/s), CBH_RECON_CONCURRENCY (threads).

  2. A circuit breaker that stops hammering a host after N consecutive
     discouraging responses (429 / 5xx / no-response). 401/403 are NORMAL on a
     secured endpoint, so they never trip it — otherwise an auth-gated API would
     trip the breaker on its first secured route.

Pure, no I/O, no third-party deps — safe to import anywhere and unit-tested.
"""
import os

# Program-safe defaults. 100 req/s (the old hard-coded katana value) is rude to
# most bug-bounty targets; 25 is brisk but defensible. Operators tighten via env.
_DEFAULT_RATE = 25
_DEFAULT_CONCURRENCY = 10


def _env_int(name, default, lo, hi):
    """Read a positive int from the environment, clamped to [lo, hi]; fall back
    to `default` on anything unparseable so a bad env value can never crash recon."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        v = int(str(raw).strip())
    except (ValueError, TypeError):
        return default
    return max(lo, min(hi, v))


def recon_rate():
    """Requests/second cap handed to katana (-rl) and PD httpx (-rl)."""
    return _env_int("CBH_RECON_RATE", _DEFAULT_RATE, 1, 1000)


def recon_concurrency():
    """Concurrent workers for katana (-c), PD httpx (-t) and the cbh-recon pool."""
    return _env_int("CBH_RECON_CONCURRENCY", _DEFAULT_CONCURRENCY, 1, 200)


class CircuitBreaker:
    """Trip after `threshold` CONSECUTIVE discouraging responses from one host.

    A discouraging response is a rate-limit (429), a request timeout (408), ANY
    server error (all of 500-599, overload or otherwise) or no response at all
    (0 == timeout/connection error). Any other code — including 401/403, which
    are the correct answer from a secured endpoint — resets the streak.
    Deterministic: feed it codes with record().
    """

    # Explicit discrete discouraging codes; 5xx is covered by range in _discouraging().
    TRIP_CODES = frozenset({0, 408, 429, 500, 501, 502, 503, 504})

    @classmethod
    def _discouraging(cls, code):
        """True for a code that should advance the trip streak: 0, 408, 429, or any 5xx."""
        try:
            c = int(code)
        except (TypeError, ValueError):
            return True   # unparseable == no usable response
        return c in (0, 408, 429) or (500 <= c <= 599)

    def __init__(self, threshold=5):
        if threshold < 1:
            raise ValueError("circuit-breaker threshold must be >= 1")
        self.threshold = threshold
        self._streak = 0
        self.tripped = False

    def record(self, code):
        """Record one response code. Returns True once the breaker is tripped;
        it stays tripped (latching) so callers can check the return or .tripped."""
        if self.tripped:
            return True
        if self._discouraging(code):
            self._streak += 1
            if self._streak >= self.threshold:
                self.tripped = True
        else:
            self._streak = 0
        return self.tripped

    @property
    def streak(self):
        return self._streak


if __name__ == "__main__":  # offline self-test, no I/O
    assert recon_rate() == _DEFAULT_RATE
    os.environ["CBH_RECON_RATE"] = "3"
    assert recon_rate() == 3
    os.environ["CBH_RECON_RATE"] = "99999"
    assert recon_rate() == 1000  # clamped
    os.environ["CBH_RECON_RATE"] = "garbage"
    assert recon_rate() == _DEFAULT_RATE  # fail-safe
    del os.environ["CBH_RECON_RATE"]

    cb = CircuitBreaker(threshold=3)
    assert cb.record(200) is False
    assert cb.record(429) is False and cb.streak == 1
    assert cb.record(403) is False and cb.streak == 0  # 403 resets (secured, normal)
    assert cb.record(0) is False
    assert cb.record(503) is False
    assert cb.record(429) is True and cb.tripped  # 3 consecutive trip codes
    assert cb.record(200) is True                 # latches
    print("safety.py self-test: PASS")
