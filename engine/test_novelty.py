"""Tests for engine/novelty.py — known-payload deprioritization + ranking."""
import novelty


def test_known_payload_signatures():
    assert novelty.is_known_payload("email=' OR 1=1--") == "sqli-quote"
    assert novelty.is_known_payload("<script>alert(1)</script>") == "xss"
    assert novelty.is_known_payload("file=../../etc/passwd") == "path-traversal"
    assert novelty.is_known_payload("name={{7*7}}") == "ssti"
    assert novelty.is_known_payload("x=${jndi:ldap://a}") == "log4shell"


def test_clean_logic_evidence_is_not_known_payload():
    assert novelty.is_known_payload("userB -> 200, body identical to owner 'userA'") is None


def test_logic_finding_prioritized():
    f = {"type": "horizontal-idor", "severity": "high", "same_as_owner": True,
         "status": 200, "evidence": "userB -> 200 identical to owner"}
    sc = novelty.score(f)
    assert sc["verdict"] == "prioritize"
    assert sc["known_payload"] is None
    assert sc["score"] >= 5


def test_known_payload_deprioritized():
    f = {"type": "sqli", "severity": "high", "evidence": "' OR 1=1-- -> dump"}
    sc = novelty.score(f)
    assert sc["known_payload"] == "sqli-quote"
    assert sc["verdict"] == "deprioritize"
    assert sc["score"] < 1


def test_business_control_is_novel():
    f = {"type": "missing-business-control", "severity": "high", "status": 200,
         "evidence": "PUT quantity=-100 -> 200 accepted"}
    sc = novelty.score(f)
    # negative integer in evidence must NOT be mistaken for a payload
    assert sc["known_payload"] is None
    assert sc["verdict"] == "prioritize"


def test_rank_orders_logic_above_payload():
    sqli = {"type": "sqli", "severity": "high", "evidence": "' OR 1=1--"}
    idor = {"type": "cross-endpoint/horizontal-idor", "severity": "high",
            "same_as_owner": True, "status": 200, "chained_from": "x",
            "evidence": "userB identical to owner"}
    ranked = novelty.rank([sqli, idor])
    assert ranked[0]["type"].startswith("cross-endpoint")
    assert ranked[-1]["type"] == "sqli"


def test_coerce_accepts_report_and_list():
    assert novelty._coerce({"anomalies": [{"type": "idor"}]}) == [{"type": "idor"}]
    assert novelty._coerce([{"type": "idor"}]) == [{"type": "idor"}]
    assert novelty._coerce({"findings": [{"type": "x"}]}) == [{"type": "x"}]
    assert novelty._coerce("nope") == []
