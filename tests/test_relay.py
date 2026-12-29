import json
import time
import xml.etree.ElementTree as ET

from fastapi.testclient import TestClient

from callshield import app as appmod

WELCOME = "CallShield here. Tell me what the caller or message is asking you to do, and you can interrupt me anytime."


def client():
    return TestClient(appmod.app)


def recv_until_last(ws, timeout_msgs=500):
    msgs = []
    for _ in range(timeout_msgs):
        m = ws.receive_json()
        msgs.append(m)
        if m.get("last") is True or m.get("type") == "end":
            break
    return msgs


def setup(ws, sid):
    ws.send_json({"type": "setup", "sessionId": "VX" + sid, "callSid": sid, "from": "+14155550142",
                  "to": "+18005550199", "direction": "inbound", "customParameters": {}})


# ------------------------------------------------------------------ TwiML
def test_twiml_voice_returns_conversationrelay():
    r = client().post("/twiml/voice", data={"CallSid": "CA1", "From": "+14155550142"}, headers={"host": "demo.ngrok-free.app"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/xml")
    root = ET.fromstring(r.text)
    cr = root.find("./Connect/ConversationRelay")
    assert cr is not None
    assert cr.get("url") == "wss://demo.ngrok-free.app/ws/relay"
    assert cr.get("welcomeGreeting") == WELCOME
    assert cr.get("dtmfDetection") == "true"
    assert cr.get("interruptible") == "true"


def test_twiml_optional_voice_provider(monkeypatch):
    monkeypatch.setenv("TWILIO_VOICE_PROVIDER", "Google")
    monkeypatch.setenv("TWILIO_TTS_VOICE", "en-US-Chirp3-HD-Aoede")
    r = client().get("/twiml/voice", headers={"host": "example.com"})
    cr = ET.fromstring(r.text).find("./Connect/ConversationRelay")
    assert cr.get("ttsProvider") == "Google"
    assert cr.get("voice") == "en-US-Chirp3-HD-Aoede"


# ------------------------------------------------------------------ ConversationRelay flow
def test_setup_prompt_streams_tokens_with_last_flag():
    with client().websocket_connect("/ws/relay") as ws:
        setup(ws, "SIMFLOW1")
        ws.send_json({"type": "prompt", "voicePrompt": "My bank's fraud department called about a suspicious charge.", "lang": "en-US", "last": True})
        msgs = recv_until_last(ws)
    assert len(msgs) > 3, "reply should be streamed as multiple tokens"
    assert all(m["type"] == "text" for m in msgs)
    assert all(m["last"] is False for m in msgs[:-1])
    assert msgs[-1]["last"] is True
    assert "".join(m["token"] for m in msgs).strip()


def test_partial_prompt_is_ignored_until_last():
    with client().websocket_connect("/ws/relay") as ws:
        setup(ws, "SIMPARTIAL")
        ws.send_json({"type": "prompt", "voicePrompt": "Someone called", "last": False})
        ws.send_json({"type": "dtmf", "digit": "2"})
        msgs = recv_until_last(ws)
    assert "safe way to end the call" in "".join(m["token"] for m in msgs)


def test_interrupt_cancels_inflight_stream_and_logs_point():
    c = client()
    with c.websocket_connect("/ws/relay") as ws:
        setup(ws, "SIMBARGE")
        ws.send_json({"type": "prompt", "voicePrompt": "The IRS called and said police will arrest me unless I buy gift cards.", "last": True})
        received = [ws.receive_json() for _ in range(5)]
        assert all(not m["last"] for m in received)
        heard = "".join(m["token"] for m in received).strip()
        t0 = time.perf_counter()
        ws.send_json({"type": "interrupt", "utteranceUntilInterrupt": heard, "durationUntilInterruptMs": 420})
        # Give the server a moment; no further tokens of the cancelled reply may arrive.
        time.sleep(0.4)
        ws.send_json({"type": "prompt", "voicePrompt": "Sorry to interrupt, should I buy the gift cards?", "last": True})
        msgs = recv_until_last(ws)
        elapsed = time.perf_counter() - t0
    assert msgs[-1]["last"] is True
    call = c.get("/api/calls/SIMBARGE").json()
    assert len(call["interruptions"]) == 1
    intr = call["interruptions"][0]
    assert intr["utterance_until_interrupt"] == heard
    assert intr["duration_until_interrupt_ms"] == 420
    assert intr["tokens_sent"] == 5
    assert intr["tokens_cancelled"] > 0
    assert intr["cancel_latency_ms"] < 100
    assert elapsed < 10
    interrupted = [t for t in call["transcripts"] if t["interrupted"]]
    assert interrupted and interrupted[0]["text"] == heard


def test_dtmf_1_family_alert_and_2_hangup_script_and_persistence():
    c = client()
    with c.websocket_connect("/ws/relay") as ws:
        setup(ws, "SIMDTMF")
        ws.send_json({"type": "prompt", "voicePrompt": "My grandson called crying and said he was in jail after a car accident. A lawyer told me not to tell his parents and to wire bail money right away.", "last": True})
        first = recv_until_last(ws)
        assert first[-1]["last"] is True
        ws.send_json({"type": "dtmf", "digit": "1"})
        one = recv_until_last(ws)
        assert "family alert" in "".join(m["token"] for m in one).lower()
        ws.send_json({"type": "dtmf", "digit": "2"})
        two = recv_until_last(ws)
        assert "safe way to end the call" in "".join(m["token"] for m in two)
        ws.send_json({"type": "error", "description": "test error message"})
        ws.send_json({"type": "dtmf", "digit": "9"})
        nine = []
        for _ in range(500):
            m = ws.receive_json()
            nine.append(m)
            if m.get("type") == "end":
                break
    assert nine[-1]["type"] == "end"
    assert json.loads(nine[-1]["handoffData"])["callSid"] == "SIMDTMF"
    assert "saved your CallShield report" in "".join(m.get("token", "") for m in nine)

    call = c.get("/api/calls/SIMDTMF").json()
    assert call["status"] == "ended-by-caller"
    assert call["from_number"] == "+14155550142"
    assert call["peak_risk"] >= 75
    assert call["report"]["risk_level"] == "CRITICAL"
    triggers = [a["trigger"] for a in call["alerts"]]
    assert "dtmf-1" in triggers and "auto-critical" in triggers
    assert all(a["mode"] == "dry-run" for a in call["alerts"])
    tools = {t["tool"] for t in call["tool_calls"]}
    assert {"analyze_scam_signals", "trigger_family_alert"} <= tools
    roles = [t["role"] for t in call["transcripts"]]
    assert "caller" in roles and "agent" in roles and roles.count("dtmf") == 3
    assert call["risk_progression"]


def test_benign_call_stays_low_over_relay():
    c = client()
    with c.websocket_connect("/ws/relay") as ws:
        setup(ws, "SIMBENIGN")
        for text in ["The pharmacy called to remind me my prescription is ready for pickup tomorrow.",
                     "They said I can call them back at the number on my prescription bottle."]:
            ws.send_json({"type": "prompt", "voicePrompt": text, "last": True})
            recv_until_last(ws)
    call = c.get("/api/calls/SIMBENIGN").json()
    assert call["status"] == "completed"
    assert call["peak_risk"] < 25


def test_unknown_message_types_do_not_break_session():
    with client().websocket_connect("/ws/relay") as ws:
        setup(ws, "SIMUNKNOWN")
        ws.send_text("not json")
        ws.send_json({"type": "info", "name": "configUpdated", "value": {}})
        ws.send_json({"type": "dtmf", "digit": "5"})
        msgs = recv_until_last(ws)
    assert "didn't recognise that key" in "".join(m["token"] for m in msgs)


# ------------------------------------------------------------------ dashboard + API
def test_dashboard_and_health_endpoints():
    c = client()
    r = c.get("/")
    assert r.status_code == 200 and "CallShield" in r.text and "ConversationRelay Test Phone" in r.text
    assert c.get("/static/app.js").status_code == 200
    h = c.get("/api/health").json()
    assert h["status"] == "ok"
    assert h["orchestrator"]["provider"] == "local"
    assert h["family_sms"] == "dry-run"
    calls = c.get("/api/calls").json()
    assert "calls" in calls and "stats" in calls
    assert c.get("/api/calls/DOES-NOT-EXIST").status_code == 404
    scenarios = c.get("/api/scenarios").json()["scenarios"]
    assert len(scenarios) >= 4


def test_dashboard_websocket_receives_live_events():
    c = client()
    with c.websocket_connect("/ws/dashboard") as dash:
        hello = dash.receive_json()
        assert hello["type"] == "hello"
        with c.websocket_connect("/ws/relay") as ws:
            setup(ws, "SIMDASH")
            ws.send_json({"type": "prompt", "voicePrompt": "Someone asked me to install TeamViewer and share my screen.", "last": True})
            recv_until_last(ws)
            ws.send_json({"type": "dtmf", "digit": "1"})
            recv_until_last(ws)
        kinds = set()
        for _ in range(400):
            e = dash.receive_json()
            kinds.add(e["type"])
            if e["type"] == "call_ended":
                break
    assert {"call_started", "caller_turn", "agent_token", "risk", "tool", "alert", "dtmf", "call_ended"} <= kinds
