"""Tests for engine/safety.py — rate/concurrency knobs and the circuit breaker."""
import importlib

import safety


def _reload_clean(monkeypatch, **env):
    for k in ("CBH_RECON_RATE", "CBH_RECON_CONCURRENCY"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    importlib.reload(safety)
    return safety


def test_rate_default(monkeypatch):
    s = _reload_clean(monkeypatch)
    assert s.recon_rate() == s._DEFAULT_RATE
    assert s.recon_concurrency() == s._DEFAULT_CONCURRENCY


def test_rate_env_override(monkeypatch):
    s = _reload_clean(monkeypatch, CBH_RECON_RATE="7", CBH_RECON_CONCURRENCY="4")
    assert s.recon_rate() == 7
    assert s.recon_concurrency() == 4


def test_rate_clamped_high(monkeypatch):
    s = _reload_clean(monkeypatch, CBH_RECON_RATE="100000", CBH_RECON_CONCURRENCY="9999")
    assert s.recon_rate() == 1000
    assert s.recon_concurrency() == 200


def test_rate_clamped_low(monkeypatch):
    s = _reload_clean(monkeypatch, CBH_RECON_RATE="0", CBH_RECON_CONCURRENCY="-5")
    assert s.recon_rate() == 1
    assert s.recon_concurrency() == 1


def test_rate_garbage_is_failsafe(monkeypatch):
    s = _reload_clean(monkeypatch, CBH_RECON_RATE="fast", CBH_RECON_CONCURRENCY="")
    assert s.recon_rate() == s._DEFAULT_RATE
    assert s.recon_concurrency() == s._DEFAULT_CONCURRENCY


def test_breaker_trips_on_consecutive():
    cb = safety.CircuitBreaker(threshold=3)
    assert cb.record(429) is False
    assert cb.record(503) is False
    assert cb.record(0) is True
    assert cb.tripped is True


def test_breaker_resets_on_good_code():
    cb = safety.CircuitBreaker(threshold=3)
    cb.record(429)
    cb.record(429)
    assert cb.record(200) is False
    assert cb.streak == 0
    assert cb.tripped is False


def test_breaker_ignores_401_403():
    """A secured endpoint answering 401/403 must never trip the breaker."""
    cb = safety.CircuitBreaker(threshold=2)
    for _ in range(10):
        assert cb.record(403) is False
        assert cb.record(401) is False
    assert cb.tripped is False


def test_breaker_latches():
    cb = safety.CircuitBreaker(threshold=1)
    assert cb.record(429) is True
    assert cb.record(200) is True  # stays tripped


def test_breaker_bad_threshold():
    import pytest
    with pytest.raises(ValueError):
        safety.CircuitBreaker(threshold=0)


def test_breaker_trips_on_all_5xx():
    for code in (500, 501, 505, 530, 599):
        cb = safety.CircuitBreaker(threshold=2)
        assert cb.record(code) is False
        assert cb.record(code) is True, code


def test_breaker_trips_on_408_timeout():
    cb = safety.CircuitBreaker(threshold=2)
    assert cb.record(408) is False
    assert cb.record(408) is True


def test_breaker_ignores_auth_codes():
    cb = safety.CircuitBreaker(threshold=2)
    for _ in range(5):
        assert cb.record(401) is False
        assert cb.record(403) is False


def test_breaker_unparseable_code_counts_as_no_response():
    cb = safety.CircuitBreaker(threshold=1)
    assert cb.record(None) is True
