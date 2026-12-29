import pytest

from callshield.scam_engine import (
    CATEGORIES,
    IncidentStore,
    analyze_scam_signals,
    check_caller_pattern,
    trigger_family_alert,
)

CATEGORY_CASES = {
    "government_impersonation": "A man said he was from the IRS and that there is a warrant for my arrest.",
    "bank_spoofing": "Someone from my bank's fraud department said there was a suspicious charge and my account will be frozen.",
    "payment_coercion": "They told me to buy Google Play gift cards or pay with bitcoin at a bitcoin ATM.",
    "otp_theft": "They asked me to read them the verification code from the text message.",
    "remote_access": "They asked me to install AnyDesk so they could control my computer.",
    "urgency_secrecy": "They said I must pay immediately and told me do not tell anyone.",
    "family_emergency": "My grandson said he was in jail and a lawyer asked for bail money.",
    "tech_support": "Microsoft tech support said my computer has a virus and mentioned a refund.",
}


def test_eight_fraud_categories_defined():
    assert len(CATEGORIES) == 8
    assert {c.key for c in CATEGORIES} == set(CATEGORY_CASES)


@pytest.mark.parametrize("key,text", sorted(CATEGORY_CASES.items()))
def test_each_category_is_detected_with_evidence(key, text):
    result = analyze_scam_signals([text])
    assert key in result["category_keys"], result
    cat = next(c for c in result["categories"] if c["key"] == key)
    assert cat["evidence"], "matched categories must carry evidence phrases"
    assert result["red_flags"]


def test_bank_otp_scenario_is_high():
    r = analyze_scam_signals([
        "I just got a call from someone saying they're from my bank's fraud department.",
        "They said there was a suspicious charge and asked me to read them the six digit code they just texted me.",
    ])
    assert r["risk_level"] in ("HIGH", "CRITICAL")
    assert {"bank_spoofing", "otp_theft"} <= set(r["category_keys"])


def test_irs_gift_card_scenario_is_high():
    r = analyze_scam_signals([
        "A man said he was from the IRS and I owe back taxes.",
        "He said police will arrest me today unless I buy Google Play gift cards and read the numbers.",
    ])
    assert r["risk_score"] >= 50
    assert {"government_impersonation", "payment_coercion"} <= set(r["category_keys"])


def test_grandparent_scenario_is_critical():
    r = analyze_scam_signals([
        "My grandson called crying and said he was in jail after a car accident.",
        "A lawyer got on the phone and told me not to tell his parents and to wire bail money right away.",
    ])
    assert r["risk_level"] == "CRITICAL"
    assert "family_emergency" in r["category_keys"]


def test_remote_access_scenario_is_high():
    r = analyze_scam_signals(["Microsoft tech support called and said my computer has a virus.",
                              "They want me to install AnyDesk so they can fix it."])
    assert r["risk_level"] in ("HIGH", "CRITICAL")
    assert "remote_access" in r["category_keys"]


def test_benign_pharmacy_call_is_low():
    r = analyze_scam_signals([
        "The pharmacy called to remind me my blood pressure prescription is ready for pickup tomorrow.",
        "They asked if I want it delivered, and said I can call them back at the number on my prescription bottle.",
    ])
    assert r["risk_level"] == "LOW"
    assert r["risk_score"] < 25
    assert r["benign_signals"]


def test_empty_and_smalltalk_are_low():
    assert analyze_scam_signals([])["risk_score"] == 0
    assert analyze_scam_signals(["Hello, can you hear me?"])["risk_level"] == "LOW"


def test_score_bounds_and_guidance():
    r = analyze_scam_signals(["IRS police arrest warrant gift cards bitcoin wire verification code AnyDesk right away don't tell anyone grandson bail"])
    assert 0 <= r["risk_score"] <= 100
    assert r["risk_level"] == "CRITICAL"
    assert "Hang up" in r["guidance"]


def test_risk_progression_is_monotonic_for_escalating_story():
    turns = ["Someone called me this afternoon.",
             "They said they were from my bank's fraud department.",
             "They asked me to read them the verification code they texted."]
    scores = [analyze_scam_signals(turns[: i + 1])["risk_score"] for i in range(len(turns))]
    assert scores == sorted(scores)
    assert scores[-1] > scores[0]


def test_caller_pattern_irs_mismatch():
    r = check_caller_pattern("202-555-0143", "the IRS")
    assert r["claimed_org"] == "IRS"
    assert r["mismatch"] is True
    assert r["verdict"] == "SUSPICIOUS"


def test_caller_pattern_anonymous_and_clean():
    assert check_caller_pattern("anonymous", None)["flags"]
    assert check_caller_pattern("+1 415 555 0142", None)["verdict"] == "NO_MISMATCH_DETECTED"


def test_family_alert_dry_run_without_credentials():
    alert = trigger_family_alert("CA123", 88, "Warning signs: payment coercion.")
    assert alert["mode"] == "dry-run"
    assert alert["status"] == "simulated"
    assert "88/100" in alert["body"]


def test_incident_store_roundtrip(tmp_path):
    s = IncidentStore(tmp_path / "x.db")
    s.start_call("CA1", "VX1", "+1415", "+1800", "inbound", "twilio")
    s.add_transcript("CA1", "caller", "hello")
    s.add_risk("CA1", 1, 60, "HIGH", ["otp_theft"])
    s.add_interruption("CA1", "hello there", 300, 2, 10, 0.05, "hello there")
    s.add_tool_call("CA1", "analyze_scam_signals", {"turns": 1}, {"risk_score": 60}, 0.2)
    s.add_alert("CA1", {"mode": "dry-run", "status": "simulated", "to": None, "body": "b"}, "dtmf-1")
    s.end_call("CA1", "completed", "summary", {"risk_score": 60})
    call = s.get_call("CA1")
    assert call["status"] == "completed" and call["peak_risk"] == 60
    assert len(call["transcripts"]) == 1 and len(call["interruptions"]) == 1
    assert call["tool_calls"][0]["result"] == {"risk_score": 60}
    assert call["alerts"][0]["trigger"] == "dtmf-1"
    assert s.list_calls()[0]["call_sid"] == "CA1"
    assert s.stats()["calls"] == 1
    s.close()
