# CallShield — Real-Time Scam-Check & Family-Verify Voice AI Hotline

CallShield is a phone hotline for the moments that matter: someone just called your parent claiming to be the bank, the IRS, or a grandchild in jail, and they want to know *right now* whether it is a scam. They dial CallShield, describe what the caller asked them to do, and a calm voice agent scores the story for scam signals in real time, explains the red flags, and can text a trusted family member to check in.

Built for the **Twilio Voice AI Hackathon**, Track 1 (The Voice AI Agent), on **Twilio ConversationRelay**.

Everything runs with **zero API keys**: a deterministic local conversation engine, dry-run family SMS alerts, and a browser-based ConversationRelay test phone are built in. Add keys to switch on a cloud LLM or live Twilio SMS.

## Features

- **Real Twilio ConversationRelay protocol.** `POST /twiml/voice` returns `<Connect><ConversationRelay>` TwiML. `WS /ws/relay` handles `setup`, `prompt` (including partial `last: false`), `interrupt`, `dtmf` and `error` messages and streams `{"type":"text","token":...,"last":...}` tokens word by word.
- **True barge-in.** When the caller interrupts, the in-flight token stream task is cancelled immediately. CallShield logs what the caller heard (`utteranceUntilInterrupt`), how far into playback it happened (`durationUntilInterruptMs`), how many tokens were spoken vs. cancelled, and the cancellation latency (typically well under 1 ms).
- **DTMF shortcuts.** `1` sends a family SMS alert, `2` reads a safe hang-up script, `9` ends the session (ConversationRelay `end` message) and saves the incident report.
- **Multi-factor scam engine.** Scores 0–100 across 8 fraud categories: government/IRS/police impersonation, bank/fraud-department spoofing, payment coercion (gift cards, crypto/Bitcoin ATM, wire, Zelle), OTP/2FA code theft, remote-access coercion (AnyDesk/TeamViewer), artificial urgency/secrecy, grandparent/family-emergency scams, and fake tech-support/refund scams. Returns matched evidence phrases, a risk level (`LOW`, `ELEVATED`, `HIGH`, `CRITICAL`) and calm spoken guidance.
- **Caller-pattern heuristics.** `check_caller_pattern` flags spoofing mismatches, e.g. a number that is not a published IRS line, or an agency that never demands payment by phone.
- **Family verification.** `trigger_family_alert` sends SMS through the Twilio Programmable Messaging REST API when credentials are configured, and logs a simulated alert in dry-run mode otherwise. A CRITICAL score triggers an automatic family alert.
- **Pluggable orchestrator.** OpenAI, Anthropic or Google Gemini via streaming HTTP, with automatic fallback to the local engine.
- **Incident store.** SQLite (`data/callshield.db`) persists calls, transcripts, risk progression, interruptions, tool calls and alerts.
- **Live dashboard + test phone.** Risk gauge, streaming transcript with first-token latency and barge-in markers, tool-call and SMS feed, recent calls, and an interactive ConversationRelay phone with mic input (Web Speech API), speech synthesis, one-click scam scenarios, a barge-in button and a DTMF keypad.

## Architecture

```mermaid
flowchart LR
    Phone["Caller phone<br/>(PSTN)"] -->|dials hotline| Twilio["Twilio Voice"]
    Twilio -->|"POST /twiml/voice"| TwiML["TwiML<br/>&lt;Connect&gt;&lt;ConversationRelay&gt;"]
    TwiML -->|"wss://host/ws/relay<br/>setup / prompt / interrupt / dtmf"| Relay["ConversationRelay<br/>WebSocket server"]
    Relay -->|"text tokens (streamed)"| Twilio
    Relay --> Engine["Scam Engine<br/>analyze_scam_signals<br/>check_caller_pattern"]
    Relay --> LLM["AI Orchestrator<br/>OpenAI / Anthropic / Gemini<br/>or local zero-key engine"]
    Engine --> LLM
    Relay -->|"trigger_family_alert"| SMS["Twilio Programmable<br/>Messaging (family SMS)"]
    Relay --> DB[("SQLite<br/>IncidentStore")]
    Relay -->|"live events"| DashWS["WS /ws/dashboard"]
    DashWS --> Dash["Live Dashboard"]
    Sim["Browser ConversationRelay<br/>Test Phone"] -->|"same JSON frames"| Relay
    Dash --- Sim
```

## Quick start

Requires Python 3.10+.

```bash
cd twilio-voice-ai
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # optional; the app works with no keys

uvicorn callshield.app:app --host 0.0.0.0 --port 8000
```

Open http://localhost:8000 and use the **ConversationRelay Test Phone**:

1. Click **Call**, or pick a scenario such as *Fake Bank Fraud + OTP Request*.
2. Type or speak (🎙 Mic) what the suspicious caller asked you to do.
3. Click **✋ Barge-In** while CallShield is talking to send a ConversationRelay `interrupt`.
4. Use the keypad: **1** family alert, **2** hang-up script, **9** end and save report.

## Run the tests

```bash
pytest -q
```

The suite covers TwiML output, scam scoring for all 8 categories plus benign calls, the full ConversationRelay flow (`setup` → `prompt` → streamed tokens → mid-stream `interrupt` cancellation → DTMF `1`/`2`/`9` → incident persistence), and the dashboard endpoints and live dashboard events.

## Connect a real Twilio phone number

1. Create or upgrade a Twilio account. ConversationRelay is not available on trial accounts; hackathon participants can request the Twilio promo code described in the official rules.
2. Expose the local server over HTTPS/WSS, for example with ngrok:

   ```bash
   ngrok http 8000
   ```

3. In the Twilio Console, open **Phone Numbers → Manage → Active numbers → your number → Voice configuration**. Set **A call comes in** to **Webhook**, `https://<your-ngrok-domain>/twiml/voice`, method **HTTP POST**.
4. Call the number. Twilio fetches the TwiML, plays the welcome greeting, and opens `wss://<your-ngrok-domain>/ws/relay`.

The TwiML sets `reportInputDuringAgentSpeech="any"` in addition to `dtmfDetection="true"` and `interruptible="true"`, so Twilio forwards caller speech and key presses to the app while the agent is speaking and barge-in can be handled.

### Deployment

Any host that supports WebSockets works (Render, Railway, Fly.io, a VM behind Caddy/nginx). Example:

```bash
uvicorn callshield.app:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers
```

Make sure the proxy forwards WebSocket upgrades and `X-Forwarded-Host`, or set `PUBLIC_HOST` to your public domain.

### Live family SMS

Set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` and `FAMILY_ALERT_TO_NUMBER`. Without them, alerts are simulated and shown on the dashboard as dry-run.

### Cloud LLM

Set one of `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` (optionally `LLM_PROVIDER` and `LLM_MODEL`). If the provider fails, CallShield falls back to the local engine mid-call.

## API

| Endpoint | Purpose |
| --- | --- |
| `POST /twiml/voice` | TwiML for incoming calls |
| `WS /ws/relay` | Twilio ConversationRelay WebSocket |
| `GET /` | Live dashboard + test phone |
| `WS /ws/dashboard` | Real-time dashboard events |
| `GET /api/health` | Status, orchestrator, SMS mode, stats |
| `GET /api/calls`, `GET /api/calls/{call_sid}` | Incident history and full incident detail |
| `GET /api/scenarios` | Demo scenarios used by the test phone |

## Project layout

```
callshield/
  app.py           FastAPI app, TwiML, ConversationRelay session, dashboard hub
  llm.py           Pluggable orchestrator + local conversation engine
  scam_engine.py   Scam scoring, caller-pattern checks, family SMS, SQLite store
  static/          Dashboard and browser ConversationRelay simulator
tests/             Unit and WebSocket integration tests
screenshots/       Dashboard captures
```

## Safety note

CallShield gives guidance, not guarantees. It always recommends hanging up and calling back on an official number you already trust.

## License

[MIT](LICENSE)
