"""CallShield FastAPI server: TwiML webhook, ConversationRelay WebSocket, dashboard."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any
from xml.sax.saxutils import quoteattr

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__
from .llm import HANGUP_SCRIPT, Orchestrator, split_tokens
from .scam_engine import (
    IncidentStore,
    analyze_scam_signals,
    check_caller_pattern,
    detect_claimed_org,
    extract_phone_numbers,
    trigger_family_alert,
    twilio_messaging_configured,
)

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("callshield")

STATIC_DIR = Path(__file__).resolve().parent / "static"
WELCOME = ("CallShield here. Tell me what the caller or message is asking you to do, "
           "and you can interrupt me anytime.")

app = FastAPI(title="CallShield", version=__version__)
store = IncidentStore()
orchestrator = Orchestrator()


def token_delay() -> float:
    return max(0.0, float(os.getenv("CALLSHIELD_TOKEN_DELAY_MS", "55")) / 1000.0)


# --------------------------------------------------------------------------- #
# Dashboard fan-out
# --------------------------------------------------------------------------- #
class DashboardHub:
    def __init__(self) -> None:
        self.clients: set[WebSocket] = set()
        self.sessions: dict[str, "RelaySession"] = {}

    async def broadcast(self, event: dict[str, Any]) -> None:
        event.setdefault("ts", time.time())
        dead = []
        for ws in list(self.clients):
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)


hub = DashboardHub()


# --------------------------------------------------------------------------- #
# TwiML
# --------------------------------------------------------------------------- #
def public_host(request: Request) -> str:
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    override = os.getenv("PUBLIC_HOST")
    return override or host


def build_twiml(host: str) -> str:
    attrs = {
        "url": f"wss://{host}/ws/relay",
        "welcomeGreeting": WELCOME,
        "dtmfDetection": "true",
        "interruptible": "true",
        # Default is "none": without this, Twilio would not forward caller speech/DTMF
        # to the app while the agent is talking, so barge-in could not be handled.
        "reportInputDuringAgentSpeech": "any",
    }
    if os.getenv("TWILIO_VOICE_PROVIDER"):
        attrs["ttsProvider"] = os.environ["TWILIO_VOICE_PROVIDER"]
    if os.getenv("TWILIO_TTS_VOICE"):
        attrs["voice"] = os.environ["TWILIO_TTS_VOICE"]
    rendered = " ".join(f"{k}={quoteattr(v)}" for k, v in attrs.items())
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f"<Response><Connect><ConversationRelay {rendered} /></Connect></Response>")


@app.api_route("/twiml/voice", methods=["GET", "POST"])
async def twiml_voice(request: Request) -> Response:
    return Response(content=build_twiml(public_host(request)), media_type="application/xml")


@app.post("/twiml/status")
async def twiml_status(request: Request) -> Response:
    return Response(content='<?xml version="1.0" encoding="UTF-8"?><Response/>', media_type="application/xml")


# --------------------------------------------------------------------------- #
# ConversationRelay session
# --------------------------------------------------------------------------- #
class RelaySession:
    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self.call_sid = "CA" + uuid.uuid4().hex
        self.session_id: str | None = None
        self.from_number: str | None = None
        self.to_number: str | None = None
        self.source = "twilio"
        self.started = False
        self.ended = False
        self.history: list[dict[str, str]] = []
        self.caller_turns: list[str] = []
        self.analysis: dict[str, Any] = analyze_scam_signals([])
        self.caller_check: dict[str, Any] | None = None
        self.claimed_org: str | None = None
        self.suspicious_number: str | None = None
        self.alerts: list[dict[str, Any]] = []
        self.interruptions: list[dict[str, Any]] = []
        self.turn_index = 0
        self.peak_risk = 0
        self.reply_task: asyncio.Task | None = None
        self.stream_state: dict[str, Any] | None = None
        self.send_lock = asyncio.Lock()
        self.pending_interrupt: dict[str, Any] | None = None
        self.auto_alert_sent = False

    # ---- helpers ---------------------------------------------------------- #
    async def send(self, msg: dict[str, Any]) -> None:
        async with self.send_lock:
            await self.ws.send_json(msg)

    async def dash(self, kind: str, **data: Any) -> None:
        await hub.broadcast({"type": kind, "call_sid": self.call_sid, **data})

    def snapshot(self) -> dict[str, Any]:
        return {
            "call_sid": self.call_sid, "from": self.from_number, "to": self.to_number, "source": self.source,
            "risk_score": self.analysis["risk_score"], "risk_level": self.analysis["risk_level"],
            "red_flags": self.analysis["red_flags"], "turns": self.turn_index,
        }

    def summary_text(self) -> str:
        cats = [c["name"] for c in self.analysis.get("categories", [])]
        if cats:
            return "Warning signs: " + "; ".join(cats) + "."
        return "No strong scam signals detected."

    async def run_tool(self, name: str, args: dict[str, Any], fn, *fn_args) -> Any:
        t0 = time.perf_counter()
        result = await asyncio.to_thread(fn, *fn_args) if fn is trigger_family_alert else fn(*fn_args)
        dur = (time.perf_counter() - t0) * 1000
        store.add_tool_call(self.call_sid, name, args, result, round(dur, 2))
        preview = result
        if name == "analyze_scam_signals":
            preview = {"risk_score": result["risk_score"], "risk_level": result["risk_level"], "red_flags": result["red_flags"]}
        await self.dash("tool", tool=name, args=args, result=preview, duration_ms=round(dur, 2))
        return result

    # ---- streaming with barge-in cancellation ----------------------------- #
    def start_reply(self, text_stream, kind: str = "reply", fixed_text: str | None = None) -> None:
        self.reply_task = asyncio.create_task(self._stream(text_stream, kind, fixed_text))

    async def _stream(self, chunks, kind: str, fixed_text: str | None) -> None:
        state = {"sent": [], "cancelled": 0, "kind": kind, "done": False, "started": time.perf_counter(),
                 "first_token_ms": None, "prompt_t0": self.prompt_t0}
        self.stream_state = state
        delay = token_delay()
        buffer = ""
        pending: list[str] = []
        total_tokens = 0
        try:
            async for chunk in chunks:
                buffer += chunk
                toks = split_tokens(buffer)
                # hold back the last piece until we know whether whitespace follows
                if buffer and not buffer[-1].isspace():
                    buffer = toks.pop() if toks else ""
                else:
                    buffer = ""
                pending.extend(toks)
                while pending:
                    tok = pending.pop(0)
                    await self.send({"type": "text", "token": tok, "last": False})
                    state["sent"].append(tok)
                    if state["first_token_ms"] is None and state["prompt_t0"]:
                        state["first_token_ms"] = (time.perf_counter() - state["prompt_t0"]) * 1000
                        await self.dash("latency", first_token_ms=round(state["first_token_ms"], 1))
                    await self.dash("agent_token", token=tok)
                    if delay:
                        await asyncio.sleep(delay)
            if buffer:
                pending.append(buffer)
            while pending:
                tok = pending.pop(0)
                last = not pending
                await self.send({"type": "text", "token": tok, "last": last})
                state["sent"].append(tok)
                if state["first_token_ms"] is None and state["prompt_t0"]:
                    state["first_token_ms"] = (time.perf_counter() - state["prompt_t0"]) * 1000
                    await self.dash("latency", first_token_ms=round(state["first_token_ms"], 1))
                await self.dash("agent_token", token=tok)
                if not last and delay:
                    await asyncio.sleep(delay)
            if not state["sent"]:
                await self.send({"type": "text", "token": "", "last": True})
            state["done"] = True
            spoken = "".join(state["sent"]).strip()
            self.history.append({"role": "assistant", "content": spoken})
            store.add_transcript(self.call_sid, "agent", spoken, round(state["first_token_ms"], 1) if state["first_token_ms"] else None)
            await self.dash("agent_done", text=spoken, reply_kind=kind,
                            first_token_ms=round(state["first_token_ms"], 1) if state["first_token_ms"] else None)
        except asyncio.CancelledError:
            t_cancel = time.perf_counter()
            spoken = "".join(state["sent"]).strip()
            info = self.pending_interrupt or {}
            heard = info.get("utteranceUntilInterrupt")
            if heard:
                spoken_heard = heard
            else:
                spoken_heard = spoken
            remaining_text = buffer + "".join(pending)
            # count tokens that were generated but never sent, plus unknown remainder
            cancelled = len(split_tokens(remaining_text))
            state["cancelled"] = cancelled
            latency = (t_cancel - info.get("t_recv", t_cancel)) * 1000
            rec = {
                "utterance_until_interrupt": heard,
                "duration_until_interrupt_ms": info.get("durationUntilInterruptMs"),
                "tokens_sent": len(state["sent"]),
                "tokens_cancelled": cancelled,
                "cancel_latency_ms": round(latency, 3),
                "spoken_text": spoken_heard,
                "generated_prefix": spoken,
            }
            self.interruptions.append(rec)
            store.add_interruption(self.call_sid, heard, info.get("durationUntilInterruptMs"), len(state["sent"]),
                                   cancelled, round(latency, 3), spoken_heard)
            if spoken_heard or spoken:
                self.history.append({"role": "assistant", "content": (spoken_heard or spoken) + " [interrupted by caller]"})
                store.add_transcript(self.call_sid, "agent", spoken_heard or spoken,
                                     round(state["first_token_ms"], 1) if state["first_token_ms"] else None, interrupted=True)
            log.info("barge-in on %s: caller heard %r after %s ms; sent %d tokens, cancelled %d queued tokens; "
                     "stream cancelled in %.3f ms", self.call_sid, heard, info.get("durationUntilInterruptMs"),
                     len(state["sent"]), cancelled, latency)
            await self.dash("interrupt", **rec)
            raise
        finally:
            if self.stream_state is state:
                self.stream_state = None

    async def cancel_reply(self, interrupt_info: dict[str, Any] | None) -> bool:
        task = self.reply_task
        if task is None or task.done():
            return False
        self.pending_interrupt = interrupt_info
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            log.warning("reply task error during cancel: %s", exc)
        return True

    def is_speaking(self) -> bool:
        return self.reply_task is not None and not self.reply_task.done()

    # ---- protocol handlers ------------------------------------------------ #
    prompt_t0: float | None = None

    async def on_setup(self, msg: dict[str, Any]) -> None:
        self.session_id = msg.get("sessionId")
        self.call_sid = msg.get("callSid") or self.call_sid
        self.from_number = msg.get("from")
        self.to_number = msg.get("to")
        custom = msg.get("customParameters") or {}
        self.source = custom.get("source") or ("simulator" if str(self.call_sid).startswith("SIM") else "twilio")
        self.started = True
        hub.sessions[self.call_sid] = self
        store.start_call(self.call_sid, self.session_id, self.from_number, self.to_number, msg.get("direction"), self.source)
        log.info("setup call=%s from=%s to=%s source=%s", self.call_sid, self.from_number, self.to_number, self.source)
        await self.dash("call_started", session=self.snapshot(), welcome=WELCOME)

    async def on_prompt(self, msg: dict[str, Any]) -> None:
        if msg.get("last") is False:
            await self.dash("caller_partial", text=msg.get("voicePrompt", ""))
            return
        text = (msg.get("voicePrompt") or "").strip()
        if not text:
            return
        self.prompt_t0 = time.perf_counter()
        interrupted_ctx = None
        if self.is_speaking():
            interrupted_ctx = {"utteranceUntilInterrupt": None, "t_recv": self.prompt_t0}
            await self.cancel_reply(interrupted_ctx)
        self.turn_index += 1
        self.caller_turns.append(text)
        self.history.append({"role": "user", "content": text})
        store.add_transcript(self.call_sid, "caller", text)
        await self.dash("caller_turn", text=text, turn=self.turn_index)

        self.analysis = await self.run_tool("analyze_scam_signals", {"turns": len(self.caller_turns)},
                                            analyze_scam_signals, list(self.caller_turns))
        org = detect_claimed_org(" ".join(self.caller_turns))
        if org:
            self.claimed_org = org
        nums = extract_phone_numbers(text)
        if nums:
            self.suspicious_number = nums[0]
        if self.claimed_org or self.suspicious_number:
            self.caller_check = await self.run_tool(
                "check_caller_pattern", {"phone_number": self.suspicious_number, "claimed_org": self.claimed_org},
                check_caller_pattern, self.suspicious_number, self.claimed_org)
        score = self.analysis["risk_score"]
        self.peak_risk = max(self.peak_risk, score)
        store.add_risk(self.call_sid, self.turn_index, score, self.analysis["risk_level"], self.analysis["category_keys"])
        await self.dash("risk", analysis=self.analysis, caller_check=self.caller_check, turn=self.turn_index)

        context: dict[str, Any] = {"caller_check": self.caller_check}
        if interrupted_ctx is not None or (self.interruptions and self.history[-2:-1] and "[interrupted" in self.history[-2].get("content", "")):
            context["interrupted"] = True

        # Proactive family verification: auto-alert once when risk becomes CRITICAL.
        if score >= 75 and not self.auto_alert_sent and os.getenv("CALLSHIELD_AUTO_ALERT", "true").lower() == "true":
            self.auto_alert_sent = True
            await self.send_family_alert("auto-critical")

        if LocalIntent.wants_alert(text):
            alert = await self.send_family_alert("voice-request")
            context["alert_reply"] = self.alert_confirmation(alert)

        self.start_reply(orchestrator.stream_reply(list(self.history), self.analysis, context))

    async def on_interrupt(self, msg: dict[str, Any]) -> None:
        info = {
            "utteranceUntilInterrupt": msg.get("utteranceUntilInterrupt"),
            "durationUntilInterruptMs": msg.get("durationUntilInterruptMs"),
            "t_recv": time.perf_counter(),
        }
        cancelled = await self.cancel_reply(info)
        if not cancelled:
            log.info("interrupt on %s while idle (utteranceUntilInterrupt=%r)", self.call_sid, info["utteranceUntilInterrupt"])
            await self.dash("interrupt_idle", utterance_until_interrupt=info["utteranceUntilInterrupt"])

    async def send_family_alert(self, trigger: str) -> dict[str, Any]:
        alert = await self.run_tool(
            "trigger_family_alert",
            {"risk_score": self.analysis["risk_score"], "trigger": trigger},
            trigger_family_alert, self.call_sid, self.analysis["risk_score"], self.summary_text(), None)
        alert["trigger"] = trigger
        self.alerts.append(alert)
        store.add_alert(self.call_sid, alert, trigger)
        await self.dash("alert", alert=alert)
        return alert

    @staticmethod
    def alert_confirmation(alert: dict[str, Any]) -> str:
        if alert.get("mode") == "live" and alert.get("status") != "failed":
            return "Done. I've sent a text alert to your family contact so they can check in with you."
        if alert.get("mode") == "live":
            return "I tried to text your family contact, but the message didn't go through. Please call them directly."
        return "Done. I've queued a family alert so someone you trust can check in with you. In this demo the text message is simulated."

    async def speak_fixed(self, text: str, kind: str) -> None:
        async def gen():
            yield text
        if self.is_speaking():
            await self.cancel_reply({"utteranceUntilInterrupt": None, "t_recv": time.perf_counter()})
        self.prompt_t0 = time.perf_counter()
        self.start_reply(gen(), kind=kind, fixed_text=text)

    async def on_dtmf(self, msg: dict[str, Any]) -> None:
        digit = str(msg.get("digit", ""))
        store.add_transcript(self.call_sid, "dtmf", digit)
        await self.dash("dtmf", digit=digit)
        if digit == "1":
            alert = await self.send_family_alert("dtmf-1")
            await self.speak_fixed(self.alert_confirmation(alert) + " You can keep talking to me, or press 9 when you're done.", "dtmf-1")
        elif digit == "2":
            await self.speak_fixed(HANGUP_SCRIPT, "dtmf-2")
        elif digit == "9":
            report = self.build_report("ended-by-caller")
            farewell = (f"I've saved your CallShield report. Your final scam risk score is {report['risk_score']} out of 100, "
                        f"{report['risk_level'].lower()}. Goodbye, and stay safe.")
            await self.speak_fixed(farewell, "dtmf-9")
            if self.reply_task:
                try:
                    await self.reply_task
                except asyncio.CancelledError:
                    pass
            await self.send({"type": "end", "handoffData": json.dumps({"reasonCode": "report-saved", "callSid": self.call_sid,
                                                                        "riskScore": report["risk_score"]})})
            await self.finish("ended-by-caller")
        else:
            await self.speak_fixed("Sorry, I didn't recognise that key. Press 1 to alert a family member, 2 for a safe hang-up script, or 9 to finish and save your report.", "dtmf-other")

    async def on_error(self, msg: dict[str, Any]) -> None:
        log.warning("ConversationRelay error on %s: %s", self.call_sid, msg.get("description"))
        await self.dash("relay_error", description=msg.get("description"))

    def build_report(self, status: str) -> dict[str, Any]:
        return {
            "call_sid": self.call_sid,
            "status": status,
            "risk_score": self.analysis["risk_score"],
            "risk_level": self.analysis["risk_level"],
            "peak_risk": self.peak_risk,
            "categories": [c["name"] for c in self.analysis.get("categories", [])],
            "red_flags": self.analysis["red_flags"],
            "caller_check": self.caller_check,
            "turns": self.turn_index,
            "interruptions": len(self.interruptions),
            "alerts": len(self.alerts),
            "summary": self.summary_text(),
        }

    async def finish(self, status: str) -> None:
        if self.ended or not self.started:
            self.ended = True
            return
        self.ended = True
        if self.is_speaking():
            await self.cancel_reply(None)
        report = self.build_report(status)
        store.end_call(self.call_sid, status, report["summary"], report)
        hub.sessions.pop(self.call_sid, None)
        await self.dash("call_ended", report=report)


class LocalIntent:
    @staticmethod
    def wants_alert(text: str) -> bool:
        import re
        return bool(re.search(r"\b(alert|text|notify) (my )?(family|son|daughter|wife|husband|kids?|children)\b|\bfamily alert\b", text, re.I))


@app.websocket("/ws/relay")
async def ws_relay(ws: WebSocket) -> None:
    await ws.accept()
    session = RelaySession(ws)
    try:
        while True:
            raw = await ws.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                log.warning("non-JSON relay message ignored")
                continue
            mtype = msg.get("type")
            if mtype == "setup":
                await session.on_setup(msg)
            elif mtype == "prompt":
                await session.on_prompt(msg)
            elif mtype == "interrupt":
                await session.on_interrupt(msg)
            elif mtype == "dtmf":
                await session.on_dtmf(msg)
            elif mtype == "error":
                await session.on_error(msg)
            elif mtype == "info":
                log.info("relay info: %s", msg.get("name"))
            else:
                log.info("unknown relay message type: %s", mtype)
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        log.exception("relay error: %s", exc)
    finally:
        if session.is_speaking():
            try:
                await session.cancel_reply(None)
            except Exception:
                pass
        await session.finish("completed" if not session.ended else "ended-by-caller")


# --------------------------------------------------------------------------- #
# Dashboard + API
# --------------------------------------------------------------------------- #
@app.websocket("/ws/dashboard")
async def ws_dashboard(ws: WebSocket) -> None:
    await ws.accept()
    hub.clients.add(ws)
    try:
        await ws.send_json({"type": "hello", "active": [s.snapshot() for s in hub.sessions.values()],
                            "stats": store.stats(), "orchestrator": orchestrator.describe()})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        hub.clients.discard(ws)


@app.get("/api/health")
async def health() -> JSONResponse:
    return JSONResponse({
        "status": "ok",
        "service": "CallShield",
        "version": __version__,
        "orchestrator": orchestrator.describe(),
        "family_sms": "live" if twilio_messaging_configured() else "dry-run",
        "active_calls": len(hub.sessions),
        "stats": store.stats(),
    })


@app.get("/api/calls")
async def api_calls(limit: int = 50) -> JSONResponse:
    return JSONResponse({"calls": store.list_calls(limit), "stats": store.stats()})


@app.get("/api/calls/{call_sid}")
async def api_call(call_sid: str) -> JSONResponse:
    call = store.get_call(call_sid)
    if not call:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse(call)


@app.get("/api/scenarios")
async def api_scenarios() -> JSONResponse:
    return JSONResponse({"scenarios": json.loads((STATIC_DIR / "scenarios.json").read_text())})


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
