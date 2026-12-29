"""Pluggable AI orchestrator for CallShield.

Providers (selected automatically from environment, or forced with LLM_PROVIDER):
  * openai     - OPENAI_API_KEY     (Chat Completions, streaming SSE)
  * anthropic  - ANTHROPIC_API_KEY  (Messages API, streaming SSE)
  * gemini     - GEMINI_API_KEY     (streamGenerateContent, SSE)
  * local      - zero-cost deterministic conversational engine (default fallback)

Every provider yields text chunks asynchronously so the ConversationRelay server can
stream tokens to Twilio as they are produced and cancel generation on barge-in.
If a cloud provider errors, the orchestrator falls back to the local engine.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any, AsyncIterator

import httpx

log = logging.getLogger("callshield.llm")

SYSTEM_PROMPT = (
    "You are CallShield, a calm, warm phone hotline that helps people check whether a call, text or "
    "message they received is a scam. You are speaking on a live phone call, so reply in plain spoken "
    "English, no lists, no markdown, no emojis, at most three short sentences. Never ask the caller to "
    "read out passwords or verification codes. Use the scam analysis provided in the context: state the "
    "risk plainly, mention the most important red flags, and give one clear safe action (hang up and call "
    "back on an official number). Remind them they can press 1 to alert a family member, press 2 for a "
    "safe hang-up script, or press 9 to end and save a report. If the caller interrupted you, acknowledge "
    "briefly and answer what they just said."
)


def split_tokens(text: str) -> list[str]:
    """Split text into word tokens that keep their trailing whitespace (Twilio: don't trim tokens)."""
    return re.findall(r"\S+\s*", text)


# --------------------------------------------------------------------------- #
# Local conversational engine
# --------------------------------------------------------------------------- #
class LocalEngine:
    name = "local"

    GREET_WORDS = re.compile(r"^(hi|hello|hey|good (morning|afternoon|evening))\b", re.I)
    THANKS = re.compile(r"\b(thank you|thanks|thank)\b", re.I)
    ALERT_REQ = re.compile(r"\b(alert|text|notify|call) (my )?(family|son|daughter|wife|husband|kids?|children)\b|\bfamily alert\b", re.I)
    HANGUP_Q = re.compile(r"\b(how (do|should) i hang up|what (do|should) i say|hang[- ]up script)\b", re.I)

    def reply(self, history: list[dict[str, str]], analysis: dict[str, Any], context: dict[str, Any]) -> str:
        user_turns = [h["content"] for h in history if h["role"] == "user"]
        last = user_turns[-1] if user_turns else ""
        level = analysis.get("risk_level", "LOW")
        score = analysis.get("risk_score", 0)
        flags = analysis.get("red_flags", [])
        cats = [c["name"] for c in analysis.get("categories", [])]

        if context.get("interrupted") and len(last.split()) <= 3 and not flags:
            return "Sure, go ahead. I'm listening."
        if self.ALERT_REQ.search(last):
            return context.get("alert_reply") or "Okay, I'll let your family member know. Please stay on the line."
        if self.HANGUP_Q.search(last):
            return HANGUP_SCRIPT
        if self.THANKS.search(last) and len(last.split()) <= 6:
            return "You're welcome. Stay safe, and remember you can call CallShield any time something feels off."
        if not user_turns or (self.GREET_WORDS.search(last) and len(last.split()) <= 4):
            return ("Hi, I'm glad you called. Tell me what the caller or message said, "
                    "and especially whether they asked you to pay, share a code, or install anything.")

        if level == "LOW":
            if analysis.get("benign_signals"):
                return ("That sounds like a routine call, and I don't see scam warning signs. "
                        "If you ever feel unsure, hang up and call back using the number on your prescription, card, or statement.")
            if len(user_turns) <= 1 and score < 25:
                return ("Thanks for telling me. Did they ask you to pay for anything, share a verification code, "
                        "or install an app like AnyDesk or TeamViewer?")
            return ("So far I don't hear strong scam signals, but it's always safe to verify. " + analysis.get("guidance", ""))

        top = flags[:3]
        flag_text = _join(top)
        cat_text = cats[0].lower() if cats else "scam"
        opener = {
            "ELEVATED": "I'd be careful here.",
            "HIGH": "I'm concerned. This looks like a scam.",
            "CRITICAL": "Please stop. This is very likely a scam.",
        }[level]
        parts = [opener]
        if flag_text:
            parts.append(f"The caller {flag_text}, which is a classic {cat_text} pattern." if not flag_text.startswith(("claims", "asks", "threatens", "creates", "demands", "insists", "mentions", "started"))
                         else f"Red flags: the caller {flag_text}.")
        caller_check = context.get("caller_check") or {}
        if caller_check.get("notes") and level in ("HIGH", "CRITICAL"):
            parts.append(caller_check["notes"][0])
        else:
            parts.append(analysis.get("guidance", ""))
        if context.get("interrupted"):
            parts.insert(0, "Of course, let me answer that.")
        return " ".join(parts)


def _join(items: list[str]) -> str:
    items = list(items)
    if len(items) <= 1:
        return items[0] if items else ""
    return ", ".join(items[:-1]) + " and " + items[-1]


HANGUP_SCRIPT = (
    "Here's a safe way to end the call. Say: I'm not going to continue this conversation. "
    "If this is real, I'll call back using the official number. Then hang up, and don't call back any number they gave you."
)


# --------------------------------------------------------------------------- #
# Cloud providers
# --------------------------------------------------------------------------- #
def _context_message(analysis: dict[str, Any], context: dict[str, Any]) -> str:
    slim = {k: analysis.get(k) for k in ("risk_score", "risk_level", "red_flags", "synergies", "benign_signals", "guidance")}
    slim["categories"] = [c["name"] for c in analysis.get("categories", [])]
    if context.get("caller_check"):
        slim["caller_check"] = context["caller_check"]
    if context.get("interrupted"):
        slim["caller_interrupted_previous_reply_after"] = context.get("utterance_until_interrupt")
    return "Scam analysis context (JSON): " + json.dumps(slim)


async def _sse_lines(resp: httpx.Response) -> AsyncIterator[str]:
    async for line in resp.aiter_lines():
        if line.startswith("data:"):
            yield line[5:].strip()


class CloudProvider:
    def __init__(self, name: str, api_key: str, model: str):
        self.name = name
        self.api_key = api_key
        self.model = model

    async def stream(self, history: list[dict[str, str]], analysis: dict[str, Any], context: dict[str, Any]) -> AsyncIterator[str]:
        msgs = [{"role": "user", "content": _context_message(analysis, context)}] + history
        timeout = httpx.Timeout(20.0, connect=8.0)
        async with httpx.AsyncClient(timeout=timeout) as client:
            if self.name == "openai":
                body = {"model": self.model, "stream": True, "temperature": 0.4,
                        "messages": [{"role": "system", "content": SYSTEM_PROMPT}] + msgs}
                headers = {"Authorization": f"Bearer {self.api_key}"}
                async with client.stream("POST", "https://api.openai.com/v1/chat/completions", json=body, headers=headers) as resp:
                    resp.raise_for_status()
                    async for data in _sse_lines(resp):
                        if data == "[DONE]":
                            break
                        delta = json.loads(data)["choices"][0].get("delta", {}).get("content")
                        if delta:
                            yield delta
            elif self.name == "anthropic":
                body = {"model": self.model, "stream": True, "max_tokens": 220, "system": SYSTEM_PROMPT, "messages": msgs}
                headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
                async with client.stream("POST", "https://api.anthropic.com/v1/messages", json=body, headers=headers) as resp:
                    resp.raise_for_status()
                    async for data in _sse_lines(resp):
                        evt = json.loads(data)
                        if evt.get("type") == "content_block_delta":
                            text = evt.get("delta", {}).get("text")
                            if text:
                                yield text
            elif self.name == "gemini":
                contents = [{"role": "user" if m["role"] == "user" else "model", "parts": [{"text": m["content"]}]} for m in msgs]
                body = {"systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]}, "contents": contents,
                        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 220}}
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:streamGenerateContent?alt=sse"
                async with client.stream("POST", url, json=body, headers={"x-goog-api-key": self.api_key}) as resp:
                    resp.raise_for_status()
                    async for data in _sse_lines(resp):
                        for cand in json.loads(data).get("candidates", []):
                            for part in cand.get("content", {}).get("parts", []):
                                if part.get("text"):
                                    yield part["text"]


DEFAULT_MODELS = {"openai": "gpt-4o-mini", "anthropic": "claude-3-5-haiku-latest", "gemini": "gemini-2.0-flash"}
KEY_ENV = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY"}


def select_provider() -> str:
    forced = (os.getenv("LLM_PROVIDER") or "auto").lower()
    if forced in ("local", "openai", "anthropic", "gemini"):
        if forced == "local" or os.getenv(KEY_ENV[forced]):
            return forced
        return "local"
    for name in ("openai", "anthropic", "gemini"):
        if os.getenv(KEY_ENV[name]):
            return name
    return "local"


class Orchestrator:
    """Chooses a provider and streams reply chunks; falls back to the local engine on error."""

    def __init__(self) -> None:
        self.local = LocalEngine()
        self.provider = select_provider()
        self.cloud: CloudProvider | None = None
        if self.provider != "local":
            model = os.getenv("LLM_MODEL") or DEFAULT_MODELS[self.provider]
            self.cloud = CloudProvider(self.provider, os.environ[KEY_ENV[self.provider]], model)
        self.last_used = self.provider

    def describe(self) -> dict[str, Any]:
        return {"provider": self.provider, "model": self.cloud.model if self.cloud else "callshield-local-rules-v1",
                "fallback": "local"}

    async def stream_reply(self, history: list[dict[str, str]], analysis: dict[str, Any],
                           context: dict[str, Any] | None = None) -> AsyncIterator[str]:
        context = context or {}
        if self.cloud is not None:
            emitted = False
            try:
                async for chunk in self.cloud.stream(history, analysis, context):
                    emitted = True
                    yield chunk
                if emitted:
                    self.last_used = self.cloud.name
                    return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("%s provider failed (%s); using local engine", self.cloud.name, type(exc).__name__)
                if emitted:
                    return
        self.last_used = "local"
        # The relay server splits this into word tokens and paces them out.
        yield self.local.reply(history, analysis, context)
