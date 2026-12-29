"""Real-time scam signal analysis, caller-pattern heuristics, family alerts and incident storage.

Everything in this module is deterministic and uses only the Python standard library,
so the hotline, the tests and the browser simulator all work with zero API keys.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

log = logging.getLogger("callshield.scam")

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_DB = DATA_DIR / "callshield.db"


# --------------------------------------------------------------------------- #
# Scam signal catalogue: 8 concrete fraud categories
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Signal:
    pattern: str
    weight: int
    label: str


@dataclass(frozen=True)
class Category:
    key: str
    name: str
    cap: int
    signals: tuple[Signal, ...]


CATEGORIES: tuple[Category, ...] = (
    Category("government_impersonation", "Government / IRS / police impersonation", 30, (
        Signal(r"\b(irs|internal revenue( service)?)\b", 16, "claims to be the IRS"),
        Signal(r"\bsocial security( administration| office)?\b|\bssa\b", 16, "claims to be Social Security"),
        Signal(r"\b(police|sheriff'?s?( office| department)?|law enforcement|federal agents?|fbi|dea|marshals?|homeland security)\b", 12, "claims to be police or federal agents"),
        Signal(r"\b(arrest(ed)?|warrant|jail|prison|legal action|lawsuit|deport(ed|ation)?)\b", 10, "threatens arrest or legal action"),
        Signal(r"\b(medicare|customs|immigration|tax (office|department|authority)|hmrc)\b", 8, "claims to be a government agency"),
    )),
    Category("bank_spoofing", "Bank / fraud-department spoofing", 28, (
        Signal(r"\bfraud (department|dept|team|division|prevention)\b", 16, "claims to be the bank's fraud department"),
        Signal(r"\b(from|with|at) (my|your|the) bank\b|\bbank (called|calling|representative|rep)\b|\b(chase|wells fargo|bank of america|citibank|capital one)\b", 8, "claims to be from the bank"),
        Signal(r"\b(suspicious|unauthori[sz]ed|fraudulent) (charge|charges|activity|transaction|transactions|purchase|purchases)\b", 8, "claims suspicious account activity"),
        Signal(r"\b(secure|protect|safe) (my|your) (account|money|funds)\b|\bmove (my|your) money\b|\bsafe account\b", 12, "asks to move money to a 'safe' account"),
        Signal(r"\b(account|card) (will be|has been|is being) (frozen|locked|suspended|closed|compromised)\b", 8, "threatens to freeze the account"),
    )),
    Category("payment_coercion", "Payment coercion (gift cards, crypto, wire, Zelle)", 34, (
        Signal(r"\bgift ?cards?\b|\b(google play|apple|itunes|steam|amazon|target) cards?\b", 22, "asks for gift cards"),
        Signal(r"\b(bitcoin|crypto(currency)?|btc|bitcoin atm|crypto atm)\b", 22, "asks for cryptocurrency / Bitcoin ATM"),
        Signal(r"\b(wire( transfer)?|western union|moneygram|money gram)\b", 18, "asks for a wire transfer"),
        Signal(r"\b(zelle|cash ?app|venmo)\b", 14, "asks for a peer-to-peer payment"),
        Signal(r"\b(prepaid|reload|vanilla|green dot) cards?\b|\bsend cash\b|\bcourier\b|\bpick up (the )?cash\b", 16, "asks for prepaid cards or cash pickup"),
        Signal(r"\b(pay|payment|fine|fee|bail|settle) (right now|immediately|today|now)\b", 8, "demands immediate payment"),
    )),
    Category("otp_theft", "One-time code / 2FA theft", 32, (
        Signal(r"\b(verification|security|one[- ]time|login|authentication|confirmation|access) (code|pin)\b", 20, "asks for a verification code"),
        Signal(r"\b(six|6|four|4)[- ]digit code\b|\bcode (they|he|she) (just )?(sent|texted)\b|\bcode (from|in) (the|my|your) (text|sms|message)\b", 18, "asks for a code sent by text"),
        Signal(r"\b(read|give|tell|share|send|provide) (me |them |him |her |us )?(the |that |your )?(code|pin|password)\b", 16, "asks you to read out a code"),
        Signal(r"\b(2fa|two[- ]factor|otp)\b", 14, "asks for a 2FA / OTP code"),
        Signal(r"\b(password|pin number|online banking login|card number|cvv)\b", 10, "asks for passwords or card details"),
    )),
    Category("remote_access", "Remote-access tool coercion", 30, (
        Signal(r"\b(anydesk|any desk|teamviewer|team viewer|logmein|screenconnect|splashtop|quick ?assist|remote desktop)\b", 24, "asks to install remote-access software"),
        Signal(r"\b(remote(ly)? (access|control)|control (my|your) (computer|screen|phone)|share (my|your) screen)\b", 16, "asks for remote control of the device"),
        Signal(r"\b(download|install) (an? |the )?(app|software|program)\b", 8, "asks to download software"),
    )),
    Category("urgency_secrecy", "Artificial urgency / secrecy", 22, (
        Signal(r"\b(right now|immediately|right away|urgent(ly)?|within (the )?(hour|\d+ minutes)|today only|last chance|final notice)\b", 8, "creates artificial urgency"),
        Signal(r"\b(don'?t|do not|never) (tell|call|contact|talk to) (anyone|anybody|my family|your family|my parents|the bank|the police)\b", 12, "demands secrecy"),
        Signal(r"\b(keep (this|it) (secret|confidential|between us)|confidential (investigation|matter)|stay on the (line|phone)|don'?t hang up)\b", 10, "insists on secrecy or staying on the line"),
    )),
    Category("family_emergency", "Grandparent / family-emergency scam", 30, (
        Signal(r"\b(grandson|granddaughter|grandkid|grandchild|nephew|niece)\b", 12, "claims to be a grandchild or relative"),
        Signal(r"\b(car accident|accident|in (jail|trouble)|hospital|arrested|kidnapp?ed|mugged)\b", 10, "claims a family emergency"),
        Signal(r"\b(bail|bondsman|bail money)\b", 16, "asks for bail money"),
        Signal(r"\b(lawyer|attorney|public defender)\b", 6, "a 'lawyer' is involved"),
        Signal(r"\b(it'?s me|guess who)\b", 6, "avoids saying their name"),
        Signal(r"\b(don'?t|do not) tell (mom|dad|my parents|his parents|anyone)\b", 10, "asks the family not to be told"),
    )),
    Category("tech_support", "Fake tech-support / refund scam", 28, (
        Signal(r"\b(microsoft|windows support|apple support|geek squad|norton|mcafee|amazon support|tech support)\b", 12, "claims to be tech support"),
        Signal(r"\b(virus|viruses|hacked|malware|infected|spyware)\b", 10, "claims the device is infected or hacked"),
        Signal(r"\brefund\b", 12, "mentions a refund"),
        Signal(r"\b(subscription|membership) (renewal|charge|expired|fee)\b|\bauto[- ]renew(al)?\b", 8, "claims a subscription renewal"),
        Signal(r"\b(pop[- ]?up|warning message|error message)\b", 6, "started from a computer pop-up"),
        Signal(r"\boverpaid|over[- ]refund|too much money|send (it |the money )?back\b", 12, "claims an accidental overpayment"),
    )),
)

CATEGORY_NAMES = {c.key: c.name for c in CATEGORIES}

# Phrases that indicate a legitimate, routine call. They only reduce risk when no
# high-severity payment / code / remote-access signal is present.
BENIGN_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\b(pharmacy|prescription|refill|medication)\b", "pharmacy / prescription"),
    (r"\b(appointment|reminder|check[- ]?up|dentist|doctor'?s office|clinic)\b", "appointment reminder"),
    (r"\b(ready for pickup|pick ?up|delivery|delivered|package)\b", "pickup / delivery"),
    (r"\b(number on (my|the) (prescription|bottle|card|statement)|call (them|the office) back|official (number|website|app))\b", "verifiable official contact"),
    (r"\b(no payment|didn'?t ask for (money|payment|anything)|nothing urgent)\b", "no payment requested"),
)

HIGH_SEVERITY = {"payment_coercion", "otp_theft", "remote_access"}

RISK_LEVELS = ((75, "CRITICAL"), (50, "HIGH"), (25, "ELEVATED"), (0, "LOW"))


def risk_level(score: int) -> str:
    for threshold, level in RISK_LEVELS:
        if score >= threshold:
            return level
    return "LOW"


GUIDANCE = {
    "LOW": "Nothing here sounds like a scam so far, but it is always safe to hang up and call the organisation back on a number you already trust, like the one on your card or statement.",
    "ELEVATED": "Some details are worth checking. Please don't share personal information yet. Hang up and call back using the official number from your card, bill, or the organisation's website.",
    "HIGH": "This has several warning signs of a scam. Please don't send money, buy gift cards, or share any codes. Hang up, and if you like, press 1 and I'll alert a family member.",
    "CRITICAL": "This is very likely a scam. Please stop. Don't pay, don't share any verification codes, and don't install anything. Hang up now. Real agencies and banks never demand payment this way. Press 1 to alert a family member, or press 2 for a safe hang-up script.",
}


def _norm(text: str) -> str:
    text = (text or "").lower().replace("\u2019", "'").replace("\u2018", "'")
    return re.sub(r"\s+", " ", text)


def _turns_to_texts(transcript_turns: Iterable[Any]) -> list[str]:
    texts: list[str] = []
    for t in transcript_turns or []:
        if isinstance(t, str):
            texts.append(t)
        elif isinstance(t, dict):
            if t.get("role", "caller") in ("caller", "user"):
                texts.append(str(t.get("text", "")))
        else:
            texts.append(str(t))
    return texts


def analyze_scam_signals(transcript_turns: Iterable[Any]) -> dict[str, Any]:
    """Score the caller-side transcript for scam signals.

    Returns risk_score (0-100), risk_level, matched categories with evidence
    phrases, flat red_flags, benign_signals and calm spoken guidance.
    """
    texts = _turns_to_texts(transcript_turns)
    full = _norm(" . ".join(texts))
    matched: list[dict[str, Any]] = []
    raw_total = 0
    for cat in CATEGORIES:
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        cat_score = 0
        for sig in cat.signals:
            m = re.search(sig.pattern, full)
            if not m:
                continue
            phrase = m.group(0).strip(" .")
            if phrase in seen:
                continue
            seen.add(phrase)
            hits.append({"phrase": phrase, "label": sig.label, "weight": sig.weight})
            cat_score += sig.weight
        if hits:
            cat_score = min(cat_score, cat.cap)
            raw_total += cat_score
            matched.append({
                "key": cat.key,
                "name": cat.name,
                "score": cat_score,
                "evidence": [h["phrase"] for h in hits],
                "labels": sorted({h["label"] for h in hits}),
            })

    keys = {m["key"] for m in matched}
    synergies: list[str] = []
    bonus = 0
    impersonation = keys & {"government_impersonation", "bank_spoofing", "tech_support", "family_emergency"}
    if impersonation and "payment_coercion" in keys:
        bonus += 12
        synergies.append("impersonation combined with a payment demand")
    if "otp_theft" in keys and keys & {"bank_spoofing", "tech_support", "government_impersonation"}:
        bonus += 10
        synergies.append("impersonation combined with a request for a verification code")
    if "remote_access" in keys and keys & {"tech_support", "bank_spoofing"}:
        bonus += 8
        synergies.append("impersonation combined with remote-access request")
    if "urgency_secrecy" in keys and (keys & HIGH_SEVERITY or impersonation):
        bonus += 6
        synergies.append("pressure or secrecy combined with other red flags")

    benign = [label for pat, label in BENIGN_PATTERNS if re.search(pat, full)]
    score = raw_total + bonus
    if benign and not (keys & HIGH_SEVERITY):
        score = int(round(score * 0.4))
    if len(keys) == 1 and raw_total <= 12:
        score = min(score, 20)
    # A named impersonation (e.g. "my bank's fraud department") deserves an ELEVATED heads-up.
    if keys & {"bank_spoofing", "government_impersonation"} and not benign:
        score = max(score, 28)
    score = max(0, min(100, int(round(score))))
    level = risk_level(score)
    red_flags: list[str] = []
    for m in sorted(matched, key=lambda x: -x["score"]):
        for label in m["labels"]:
            if label not in red_flags:
                red_flags.append(label)
    return {
        "risk_score": score,
        "risk_level": level,
        "categories": matched,
        "category_keys": sorted(keys),
        "red_flags": red_flags,
        "synergies": synergies,
        "benign_signals": benign,
        "guidance": GUIDANCE[level],
        "turns_analyzed": len(texts),
    }


# --------------------------------------------------------------------------- #
# Caller pattern / spoofing heuristics
# --------------------------------------------------------------------------- #
ORG_ALIASES: dict[str, tuple[str, ...]] = {
    "IRS": ("irs", "internal revenue"),
    "Social Security Administration": ("social security", "ssa"),
    "Police / law enforcement": ("police", "sheriff", "fbi", "law enforcement", "marshal", "dea"),
    "Bank fraud department": ("bank", "fraud department", "fraud dept", "chase", "wells fargo", "capital one"),
    "Tech support": ("microsoft", "apple support", "geek squad", "norton", "tech support", "amazon"),
    "Medicare": ("medicare",),
    "Utility company": ("utility", "electric company", "power company", "gas company"),
}

# Published general-information lines. Caller ID can be spoofed, so a match is
# never treated as proof that a call is genuine.
OFFICIAL_NUMBERS: dict[str, tuple[str, ...]] = {
    "IRS": ("8008291040",),
    "Social Security Administration": ("8007721213",),
    "Medicare": ("8006334227",),
}

NEVER_DEMANDS = {
    "IRS": "The IRS never demands immediate payment over the phone and never asks for gift cards, wire transfers or crypto.",
    "Social Security Administration": "Social Security never threatens arrest and never asks for payment by gift card or crypto.",
    "Police / law enforcement": "Police don't call to demand payment or bail over the phone.",
    "Bank fraud department": "Your bank will never ask you to read out a one-time code or move money to a 'safe' account.",
    "Tech support": "Microsoft, Apple and other tech companies don't cold-call about viruses or refunds.",
    "Medicare": "Medicare never calls to ask for payment or your Medicare number.",
    "Utility company": "Utilities send written notices before disconnection and don't demand prepaid cards.",
}

NO_OUTBOUND_DEMAND_ORGS = {"IRS", "Social Security Administration", "Police / law enforcement", "Medicare"}


def normalize_org(claimed_org: str | None) -> str | None:
    if not claimed_org:
        return None
    c = _norm(claimed_org)
    for org, aliases in ORG_ALIASES.items():
        if any(re.search(r"\b" + re.escape(a) + r"\b", c) for a in aliases):
            return org
    return claimed_org.strip() or None


def detect_claimed_org(text: str) -> str | None:
    t = _norm(text)
    for org, aliases in ORG_ALIASES.items():
        for a in aliases:
            if re.search(r"\b" + re.escape(a) + r"\b", t):
                return org
    return None


def _digits(phone: str | None) -> str:
    d = re.sub(r"\D", "", phone or "")
    if len(d) == 11 and d.startswith("1"):
        d = d[1:]
    return d


def check_caller_pattern(phone_number: str | None, claimed_org: str | None) -> dict[str, Any]:
    """Heuristic spoofing / mismatch check for a phone number and a claimed organisation."""
    org = normalize_org(claimed_org)
    raw = (phone_number or "").strip()
    d = _digits(raw)
    flags: list[str] = []
    notes: list[str] = []
    mismatch = False

    if raw and raw.lower() in {"anonymous", "unknown", "restricted", "private", "unavailable"}:
        flags.append("caller ID is blocked or anonymous")
    elif raw and len(d) != 10:
        flags.append("caller ID is not a valid North American number (possible spoofing or international origin)")
    elif d:
        if d[:3] in {"900", "976"}:
            flags.append("premium-rate area code")
        if len(set(d)) <= 2:
            flags.append("caller ID looks fabricated")

    if org in OFFICIAL_NUMBERS and d:
        if d in OFFICIAL_NUMBERS[org]:
            notes.append(f"number matches a published {org} line, but caller ID can still be spoofed")
        else:
            mismatch = True
            flags.append(f"number does not match any published {org} contact line")
    if org in NEVER_DEMANDS:
        notes.append(NEVER_DEMANDS[org])
        if org in NO_OUTBOUND_DEMAND_ORGS:
            mismatch = True
            flags.append(f"{org} does not demand payment or codes by phone")

    if mismatch or len(flags) >= 2:
        verdict = "SUSPICIOUS"
    elif flags:
        verdict = "UNVERIFIED"
    else:
        verdict = "NO_MISMATCH_DETECTED"
    return {
        "phone_number": raw or None,
        "claimed_org": org,
        "verdict": verdict,
        "mismatch": mismatch,
        "flags": flags,
        "notes": notes,
    }


PHONE_RE = re.compile(r"(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}")


def extract_phone_numbers(text: str) -> list[str]:
    return [m.group(0).strip() for m in PHONE_RE.finditer(text or "")]


# --------------------------------------------------------------------------- #
# Family SMS alert (Twilio Programmable Messaging, dry-run when unconfigured)
# --------------------------------------------------------------------------- #
def mask_phone(phone: str | None) -> str | None:
    if not phone:
        return phone
    d = re.sub(r"\D", "", phone)
    return ("***-***-" + d[-4:]) if len(d) >= 4 else "***"


def twilio_messaging_configured() -> bool:
    return all(os.getenv(k) for k in ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM_NUMBER"))


def build_alert_body(risk_score: int, summary: str) -> str:
    summary = (summary or "").strip()
    if len(summary) > 220:
        summary = summary[:217] + "..."
    return (f"CallShield alert: your family member is on a call that scored {risk_score}/100 scam risk. "
            f"{summary} Please call them now to check in.")


def trigger_family_alert(call_sid: str, risk_score: int, summary: str, contact_phone: str | None = None) -> dict[str, Any]:
    """Send (or simulate) a family SMS alert via Twilio Programmable Messaging.

    Live mode requires TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER and a
    destination (contact_phone or FAMILY_ALERT_TO_NUMBER). Otherwise a dry-run alert
    is logged and returned.
    """
    to = contact_phone or os.getenv("FAMILY_ALERT_TO_NUMBER")
    body = build_alert_body(risk_score, summary)
    result: dict[str, Any] = {
        "call_sid": call_sid,
        "risk_score": risk_score,
        "to": mask_phone(to),
        "body": body,
        "created_at": time.time(),
    }
    if twilio_messaging_configured() and to:
        sid = os.environ["TWILIO_ACCOUNT_SID"]
        token = os.environ["TWILIO_AUTH_TOKEN"]
        url = f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(sid)}/Messages.json"
        data = urllib.parse.urlencode({"To": to, "From": os.environ["TWILIO_FROM_NUMBER"], "Body": body}).encode()
        req = urllib.request.Request(url, data=data, method="POST")
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{sid}:{token}".encode()).decode())
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                payload = json.loads(resp.read().decode() or "{}")
            result.update(mode="live", status=payload.get("status", "queued"), message_sid=payload.get("sid"))
        except urllib.error.HTTPError as exc:
            log.warning("Twilio SMS failed with HTTP %s", exc.code)
            result.update(mode="live", status="failed", error=f"HTTP {exc.code}")
        except Exception as exc:  # network errors
            log.warning("Twilio SMS error: %s", type(exc).__name__)
            result.update(mode="live", status="failed", error=type(exc).__name__)
    else:
        reason = "Twilio credentials not configured" if not twilio_messaging_configured() else "no family contact number configured"
        result.update(mode="dry-run", status="simulated", reason=reason)
        log.info("[dry-run family alert] call=%s to=%s body=%s", call_sid, result["to"], body)
    return result


# --------------------------------------------------------------------------- #
# Incident store (SQLite)
# --------------------------------------------------------------------------- #
SCHEMA = """
CREATE TABLE IF NOT EXISTS calls (
    call_sid TEXT PRIMARY KEY,
    session_id TEXT,
    from_number TEXT,
    to_number TEXT,
    direction TEXT,
    source TEXT,
    started_at REAL,
    ended_at REAL,
    status TEXT,
    final_risk INTEGER DEFAULT 0,
    final_level TEXT DEFAULT 'LOW',
    peak_risk INTEGER DEFAULT 0,
    summary TEXT,
    report_json TEXT
);
CREATE TABLE IF NOT EXISTS transcripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_sid TEXT, ts REAL, role TEXT, text TEXT, latency_ms REAL, interrupted INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS risk_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_sid TEXT, ts REAL, turn_index INTEGER, risk_score INTEGER, risk_level TEXT, categories_json TEXT
);
CREATE TABLE IF NOT EXISTS interruptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_sid TEXT, ts REAL, utterance_until_interrupt TEXT, duration_until_interrupt_ms INTEGER,
    tokens_sent INTEGER, tokens_cancelled INTEGER, cancel_latency_ms REAL, spoken_text TEXT
);
CREATE TABLE IF NOT EXISTS tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_sid TEXT, ts REAL, tool TEXT, args_json TEXT, result_json TEXT, duration_ms REAL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_sid TEXT, ts REAL, mode TEXT, status TEXT, to_masked TEXT, body TEXT, trigger TEXT, message_sid TEXT
);
"""


class IncidentStore:
    """Thread-safe SQLite persistence for calls, transcripts, risk, interruptions, tools and alerts."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path or os.getenv("CALLSHIELD_DB") or DEFAULT_DB)
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def _exec(self, sql: str, params: tuple = ()) -> None:
        with self._lock:
            self._conn.execute(sql, params)
            self._conn.commit()

    def _rows(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def start_call(self, call_sid: str, session_id: str | None, from_number: str | None,
                   to_number: str | None, direction: str | None = "inbound", source: str = "twilio") -> None:
        self._exec(
            "INSERT OR REPLACE INTO calls (call_sid, session_id, from_number, to_number, direction, source, started_at, status)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (call_sid, session_id, from_number, to_number, direction, source, time.time(), "in-progress"),
        )

    def add_transcript(self, call_sid: str, role: str, text: str, latency_ms: float | None = None,
                       interrupted: bool = False) -> None:
        self._exec("INSERT INTO transcripts (call_sid, ts, role, text, latency_ms, interrupted) VALUES (?,?,?,?,?,?)",
                   (call_sid, time.time(), role, text, latency_ms, int(interrupted)))

    def add_risk(self, call_sid: str, turn_index: int, score: int, level: str, categories: list[str]) -> None:
        self._exec("INSERT INTO risk_events (call_sid, ts, turn_index, risk_score, risk_level, categories_json) VALUES (?,?,?,?,?,?)",
                   (call_sid, time.time(), turn_index, score, level, json.dumps(categories)))
        self._exec("UPDATE calls SET peak_risk = MAX(COALESCE(peak_risk,0), ?), final_risk = ?, final_level = ? WHERE call_sid = ?",
                   (score, score, level, call_sid))

    def add_interruption(self, call_sid: str, utterance: str | None, duration_ms: int | None, tokens_sent: int,
                         tokens_cancelled: int, cancel_latency_ms: float, spoken_text: str) -> None:
        self._exec("INSERT INTO interruptions (call_sid, ts, utterance_until_interrupt, duration_until_interrupt_ms,"
                   " tokens_sent, tokens_cancelled, cancel_latency_ms, spoken_text) VALUES (?,?,?,?,?,?,?,?)",
                   (call_sid, time.time(), utterance, duration_ms, tokens_sent, tokens_cancelled, cancel_latency_ms, spoken_text))

    def add_tool_call(self, call_sid: str, tool: str, args: Any, result: Any, duration_ms: float) -> None:
        self._exec("INSERT INTO tool_calls (call_sid, ts, tool, args_json, result_json, duration_ms) VALUES (?,?,?,?,?,?)",
                   (call_sid, time.time(), tool, json.dumps(args, default=str), json.dumps(result, default=str), duration_ms))

    def add_alert(self, call_sid: str, alert: dict[str, Any], trigger: str) -> None:
        self._exec("INSERT INTO alerts (call_sid, ts, mode, status, to_masked, body, trigger, message_sid) VALUES (?,?,?,?,?,?,?,?)",
                   (call_sid, time.time(), alert.get("mode"), alert.get("status"), alert.get("to"), alert.get("body"),
                    trigger, alert.get("message_sid")))

    def end_call(self, call_sid: str, status: str, summary: str, report: dict[str, Any]) -> None:
        self._exec("UPDATE calls SET ended_at = ?, status = ?, summary = ?, report_json = ? WHERE call_sid = ?",
                   (time.time(), status, summary, json.dumps(report, default=str), call_sid))

    def list_calls(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._rows("SELECT call_sid, session_id, from_number, to_number, source, started_at, ended_at, status,"
                          " final_risk, final_level, peak_risk, summary FROM calls ORDER BY started_at DESC LIMIT ?", (limit,))

    def get_call(self, call_sid: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT * FROM calls WHERE call_sid = ?", (call_sid,))
        if not rows:
            return None
        call = rows[0]
        raw = call.pop("report_json", None)
        if raw:
            call["report"] = json.loads(raw)
        call["transcripts"] = self._rows("SELECT ts, role, text, latency_ms, interrupted FROM transcripts WHERE call_sid = ? ORDER BY id", (call_sid,))
        call["risk_progression"] = self._rows("SELECT ts, turn_index, risk_score, risk_level, categories_json FROM risk_events WHERE call_sid = ? ORDER BY id", (call_sid,))
        for r in call["risk_progression"]:
            r["categories"] = json.loads(r.pop("categories_json") or "[]")
        call["interruptions"] = self._rows("SELECT ts, utterance_until_interrupt, duration_until_interrupt_ms, tokens_sent, tokens_cancelled,"
                                           " cancel_latency_ms, spoken_text FROM interruptions WHERE call_sid = ? ORDER BY id", (call_sid,))
        call["tool_calls"] = self._rows("SELECT ts, tool, args_json, result_json, duration_ms FROM tool_calls WHERE call_sid = ? ORDER BY id", (call_sid,))
        for t in call["tool_calls"]:
            t["args"] = json.loads(t.pop("args_json") or "null")
            t["result"] = json.loads(t.pop("result_json") or "null")
        call["alerts"] = self._rows("SELECT ts, mode, status, to_masked, body, trigger, message_sid FROM alerts WHERE call_sid = ? ORDER BY id", (call_sid,))
        return call

    def recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        return self._rows("SELECT call_sid, ts, mode, status, to_masked, body, trigger FROM alerts ORDER BY id DESC LIMIT ?", (limit,))

    def stats(self) -> dict[str, Any]:
        calls = self._rows("SELECT COUNT(*) AS n, SUM(CASE WHEN peak_risk >= 50 THEN 1 ELSE 0 END) AS risky FROM calls")[0]
        alerts = self._rows("SELECT COUNT(*) AS n FROM alerts")[0]
        intr = self._rows("SELECT COUNT(*) AS n, AVG(cancel_latency_ms) AS avg_ms FROM interruptions")[0]
        lat = self._rows("SELECT AVG(latency_ms) AS avg_ms FROM transcripts WHERE role = 'agent' AND latency_ms IS NOT NULL")[0]
        return {
            "calls": calls["n"] or 0,
            "high_risk_calls": calls["risky"] or 0,
            "alerts": alerts["n"] or 0,
            "interruptions": intr["n"] or 0,
            "avg_interrupt_cancel_ms": round(intr["avg_ms"], 2) if intr["avg_ms"] is not None else None,
            "avg_first_token_latency_ms": round(lat["avg_ms"], 1) if lat["avg_ms"] is not None else None,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
