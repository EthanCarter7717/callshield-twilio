/* CallShield dashboard + browser ConversationRelay call simulator. */
(() => {
  const $ = (id) => document.getElementById(id);
  const wsProto = location.protocol === "https:" ? "wss" : "ws";

  // ---------------------------------------------------------------- state
  const state = {
    relay: null, callSid: null, inCall: false, speaking: false, agentText: "",
    agentBubble: null, spokenByAgent: "", speakStart: 0, bargeCount: 0, cancelledTokens: 0,
    frames: 0, scenarioRunning: false, timer: null, callStart: 0, recognition: null, alerts: 0,
    focusSid: null, riskHistory: [],
  };

  // ---------------------------------------------------------------- dashboard socket
  let dash = null;
  function connectDashboard() {
    dash = new WebSocket(`${wsProto}://${location.host}/ws/dashboard`);
    dash.onopen = () => { $("dash-state").textContent = "live"; document.querySelector("#chip-relay .dot").classList.add("on"); };
    dash.onclose = () => { $("dash-state").textContent = "offline"; document.querySelector("#chip-relay .dot").classList.remove("on"); setTimeout(connectDashboard, 1500); };
    dash.onmessage = (ev) => onDash(JSON.parse(ev.data));
  }

  function fmtTime(ts) { return new Date((ts || Date.now() / 1000) * 1000).toLocaleTimeString(); }

  function onDash(e) {
    if (e.type === "hello") {
      $("llm-name").textContent = e.orchestrator.provider + (e.orchestrator.provider === "local" ? " (zero-key fallback)" : "");
      updateStats(e.stats);
      return;
    }
    // Follow the most recent call; the simulator's own call takes focus when it starts.
    if (e.type === "call_started") {
      state.focusSid = e.call_sid;
      resetCallView(e);
      refreshCalls();
      return;
    }
    if (e.call_sid && state.focusSid && e.call_sid !== state.focusSid) return;
    switch (e.type) {
      case "caller_turn": addTurn("caller", e.text, `Caller · turn ${e.turn}`); break;
      case "agent_token": appendAgentToken(e.token); break;
      case "agent_done": finishAgentBubble(e); break;
      case "latency": $("m-first").textContent = `${e.first_token_ms} ms`; break;
      case "interrupt": onInterruptDash(e); break;
      case "risk": renderRisk(e.analysis, e.caller_check); refreshCalls(); break;
      case "tool": addTool(e); break;
      case "alert": addAlert(e.alert); refreshCalls(); break;
      case "dtmf": addTurn("dtmf", ` keypad digit "${e.digit}" pressed`, ""); break;
      case "call_ended": onCallEnded(e.report); refreshCalls(); break;
    }
  }

  function resetCallView(e) {
    $("transcript").innerHTML = "";
    state.riskHistory = [];
    renderSpark();
    state.bargeCount = 0; state.cancelledTokens = 0;
    $("m-barge").textContent = "0"; $("m-cancelled").textContent = "0"; $("m-cancel").textContent = "—"; $("m-first").textContent = "—";
    const s = e.session;
    $("call-meta").textContent = `${s.call_sid} · from ${s.from || "?"} · ${s.source}`;
    addTurn("agent", e.welcome, "CallShield · welcomeGreeting (played by Twilio)");
    renderRisk({ risk_score: 0, risk_level: "LOW", red_flags: [], categories: [], benign_signals: [] }, null);
  }

  function addTurn(role, text, who) {
    const t = document.createElement("div");
    t.className = `turn ${role}`;
    if (who) { const w = document.createElement("div"); w.className = "who"; w.textContent = who; t.appendChild(w); }
    const b = document.createElement("div"); b.className = "bubble"; b.textContent = text; t.appendChild(b);
    $("transcript").appendChild(t);
    scrollTranscript();
    return b;
  }

  function appendAgentToken(tok) {
    if (!state.agentBubble) {
      state.agentBubble = addTurn("agent", "", "CallShield");
      state.agentBubble.classList.add("streaming");
      state.agentBubble.parentElement.dataset.t0 = performance.now();
    }
    state.agentBubble.textContent += tok;
    scrollTranscript();
  }

  function finishAgentBubble(e) {
    if (state.agentBubble) {
      state.agentBubble.classList.remove("streaming");
      const who = state.agentBubble.parentElement.querySelector(".who");
      if (who && e.first_token_ms != null) who.textContent = `CallShield · first token ${e.first_token_ms} ms`;
    }
    state.agentBubble = null;
  }

  function onInterruptDash(e) {
    if (state.agentBubble) {
      if (e.utterance_until_interrupt) state.agentBubble.textContent = e.utterance_until_interrupt;
      state.agentBubble.classList.remove("streaming");
      state.agentBubble = null;
    }
    const m = document.createElement("div");
    m.className = "barge";
    const heard = e.utterance_until_interrupt ? ` after "${e.utterance_until_interrupt}"` : "";
    const dur = e.duration_until_interrupt_ms != null ? ` · ${e.duration_until_interrupt_ms} ms into playback` : "";
    m.textContent = `✋ Barge-in${heard}${dur} · ${e.tokens_sent} tokens spoken, ${e.tokens_cancelled} queued tokens cancelled · cancelled in ${e.cancel_latency_ms} ms`;
    $("transcript").appendChild(m);
    scrollTranscript();
    state.bargeCount += 1;
    state.cancelledTokens += e.tokens_cancelled || 0;
    $("m-barge").textContent = state.bargeCount;
    $("m-cancelled").textContent = state.cancelledTokens;
    $("m-cancel").textContent = `${e.cancel_latency_ms} ms`;
  }

  function onCallEnded(r) {
    const m = document.createElement("div");
    m.className = "barge";
    m.textContent = `Call ended (${r.status}) · final risk ${r.risk_score}/100 ${r.risk_level} · ${r.interruptions} barge-ins · ${r.alerts} alerts · report saved`;
    $("transcript").appendChild(m);
    scrollTranscript();
  }

  function scrollTranscript() { const t = $("transcript"); t.scrollTop = t.scrollHeight; }

  const LEVEL_COLORS = { LOW: "#34d399", ELEVATED: "#fbbf24", HIGH: "#fb923c", CRITICAL: "#f43f5e" };

  function renderRisk(a, check) {
    const score = a.risk_score || 0;
    $("risk-score").textContent = score;
    const badge = $("risk-badge");
    badge.textContent = a.risk_level; badge.className = "badge " + a.risk_level.toLowerCase();
    const len = 283;
    $("gauge-fg").style.strokeDashoffset = String(len - (len * score) / 100);
    const flags = $("flags"); flags.innerHTML = "";
    (a.red_flags || []).forEach((f) => { const s = document.createElement("span"); s.className = "flag"; s.textContent = f; flags.appendChild(s); });
    (a.benign_signals || []).forEach((f) => { const s = document.createElement("span"); s.className = "flag benign"; s.textContent = "✓ " + f; flags.appendChild(s); });
    if (!flags.children.length) flags.innerHTML = '<span class="muted small">No red flags detected.</span>';
    const cats = $("cats"); cats.innerHTML = "";
    (a.categories || []).slice().sort((x, y) => y.score - x.score).forEach((c) => {
      const d = document.createElement("div"); d.className = "cat";
      d.innerHTML = `<span>${c.name}</span><em>"${c.evidence.join('", "')}"</em>`;
      cats.appendChild(d);
    });
    const cc = $("caller-check"); cc.innerHTML = "";
    if (check) {
      cc.innerHTML = `Caller-pattern check: <b>${check.verdict}</b>${check.claimed_org ? " · claimed " + check.claimed_org : ""}${check.flags.length ? " · " + check.flags.join("; ") : ""}`;
    }
    if (a.turns_analyzed) { state.riskHistory.push({ score, level: a.risk_level }); renderSpark(); }
  }

  function renderSpark() {
    const s = $("spark"); s.innerHTML = "";
    state.riskHistory.forEach((r, i) => {
      const b = document.createElement("div"); b.className = "bar";
      b.style.height = `${Math.max(6, r.score)}%`; b.style.background = LEVEL_COLORS[r.level];
      b.title = `Turn ${i + 1}: ${r.score} ${r.level}`;
      b.innerHTML = `<span>${r.score}</span>`;
      s.appendChild(b);
    });
  }

  function addTool(e) {
    clearFeedEmpty();
    const d = document.createElement("div"); d.className = "feed-item";
    let summary = "";
    if (e.tool === "analyze_scam_signals") summary = `risk ${e.result.risk_score}/100 ${e.result.risk_level}`;
    else if (e.tool === "check_caller_pattern") summary = `${e.result.verdict}${e.result.claimed_org ? " · " + e.result.claimed_org : ""}`;
    else if (e.tool === "trigger_family_alert") summary = `${e.result.mode} · ${e.result.status}`;
    d.innerHTML = `<div class="t"><span>${fmtTime(e.ts)}</span><span>${e.duration_ms} ms</span></div><span class="tool">${e.tool}</span> → ${summary}`;
    $("feed").prepend(d);
  }

  function clearFeedEmpty() { const e = $("feed").querySelector(".empty"); if (e) e.remove(); }

  function addAlert(a) {
    clearFeedEmpty();
    state.alerts += 1;
    $("alert-count").textContent = `${state.alerts} alert${state.alerts === 1 ? "" : "s"}`;
    const d = document.createElement("div"); d.className = "feed-item alert flash";
    d.innerHTML = `<div class="t"><span>${fmtTime(a.created_at)}</span><span>trigger: ${a.trigger}</span></div>📱 <b>Family SMS ${a.status}</b> (${a.mode})${a.to ? " → " + a.to : ""}<br><span class="muted">${a.body}</span>`;
    $("feed").prepend(d);
  }

  function updateStats(s) {
    if (!s) return;
    $("stat-calls").textContent = s.calls;
    $("stat-risky").textContent = s.high_risk_calls;
    $("stat-cancel").textContent = s.avg_interrupt_cancel_ms != null ? `${s.avg_interrupt_cancel_ms} ms` : "—";
  }

  async function refreshCalls() {
    try {
      const r = await fetch("/api/calls?limit=8").then((x) => x.json());
      updateStats(r.stats);
      const box = $("recent"); box.innerHTML = "";
      r.calls.forEach((c) => {
        const d = document.createElement("div"); d.className = "row";
        const lvl = c.final_level || "LOW";
        d.innerHTML = `<code>${c.call_sid.slice(0, 14)}</code><span>${c.source || ""}</span><span class="badge ${lvl.toLowerCase()}">${c.peak_risk || 0} ${lvl}</span>`;
        box.appendChild(d);
      });
    } catch (_) {}
  }

  async function loadHealth() {
    try {
      const h = await fetch("/api/health").then((x) => x.json());
      $("llm-name").textContent = h.orchestrator.provider + (h.orchestrator.provider === "local" ? " (zero-key fallback)" : "");
      $("sms-mode").textContent = h.family_sms;
      updateStats(h.stats);
    } catch (_) {}
  }

  // ---------------------------------------------------------------- simulator (ConversationRelay client)
  function logFrame(dir, obj) {
    state.frames += 1;
    const pre = $("frame-log");
    const line = `${dir === "out" ? "→" : "←"} ${JSON.stringify(obj)}\n`;
    pre.textContent += line.length > 220 ? line.slice(0, 220) + "…\n" : line;
    pre.scrollTop = pre.scrollHeight;
    $("frame-count").textContent = `(${state.frames})`;
  }

  function sendFrame(obj) {
    if (!state.relay || state.relay.readyState !== WebSocket.OPEN) return false;
    state.relay.send(JSON.stringify(obj));
    logFrame("out", obj);
    return true;
  }

  function caption(text, cls) {
    const d = document.createElement("div"); d.className = "cap " + cls; d.textContent = text;
    $("phone-captions").appendChild(d);
    $("phone-captions").scrollTop = $("phone-captions").scrollHeight;
    return d;
  }

  function setPhoneState(s, cls) { const p = $("phone-state"); p.textContent = s; p.className = "pill" + (cls ? " " + cls : ""); }

  function startCall(opts = {}) {
    return new Promise((resolve) => {
      if (state.inCall) { resolve(); return; }
      $("phone-captions").innerHTML = "";
      $("frame-log").textContent = ""; state.frames = 0;
      const ws = new WebSocket(`${wsProto}://${location.host}/ws/relay`);
      state.relay = ws;
      ws.onopen = () => {
        state.inCall = true;
        state.callSid = "SIM" + Math.random().toString(16).slice(2, 12).toUpperCase();
        sendFrame({
          type: "setup", sessionId: "VX" + Math.random().toString(16).slice(2, 12), accountSid: "ACSIMULATOR",
          callSid: state.callSid, from: opts.from || "+14155550100", to: "+18005550199", direction: "inbound",
          callStatus: "RINGING", customParameters: { source: "browser-simulator" },
        });
        caption("CallShield here. Tell me what the caller or message is asking you to do, and you can interrupt me anytime.", "bot");
        setPhoneState("connected", "live");
        $("btn-call").disabled = true; $("btn-hang").disabled = false;
        state.callStart = Date.now();
        state.timer = setInterval(() => {
          const s = Math.floor((Date.now() - state.callStart) / 1000);
          $("call-timer").textContent = `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
        }, 500);
        resolve();
      };
      let agentCap = null;
      ws.onmessage = (ev) => {
        const m = JSON.parse(ev.data);
        logFrame("in", m);
        if (m.type === "text") {
          if (!state.speaking) {
            state.speaking = true; state.agentText = ""; state.speakStart = Date.now();
            agentCap = caption("", "bot");
            setPhoneState("agent speaking", "speaking");
            $("btn-barge").disabled = false;
          }
          state.agentText += m.token;
          if (agentCap) agentCap.textContent = state.agentText;
          $("phone-captions").scrollTop = $("phone-captions").scrollHeight;
          if (m.last) {
            state.speaking = false;
            $("btn-barge").disabled = true;
            setPhoneState("connected", "live");
            speakAloud(state.agentText);
            document.dispatchEvent(new CustomEvent("agent-last"));
          }
        } else if (m.type === "end") {
          caption("Session ended by CallShield.", "sys");
          hangup(false);
        }
      };
      ws.onclose = () => { if (state.inCall) hangup(false); };
    });
  }

  function speakAloud(text) {
    if (!$("tts-toggle").checked || !window.speechSynthesis || !text) return;
    try { const u = new SpeechSynthesisUtterance(text); u.rate = 1.05; window.speechSynthesis.speak(u); } catch (_) {}
  }

  function hangup(closeSocket = true) {
    if (closeSocket && state.relay && state.relay.readyState === WebSocket.OPEN) state.relay.close();
    state.inCall = false; state.speaking = false; state.scenarioRunning = false;
    clearInterval(state.timer);
    setPhoneState("idle");
    $("btn-call").disabled = false; $("btn-hang").disabled = true; $("btn-barge").disabled = true;
    if (window.speechSynthesis) window.speechSynthesis.cancel();
    document.querySelectorAll(".scenario").forEach((b) => b.classList.remove("running"));
    refreshCalls();
  }

  function sayPrompt(text) {
    if (!state.inCall || !text.trim()) return;
    // If the agent is talking and the caller speaks, Twilio stops playback and sends "interrupt".
    if (state.speaking) bargeIn();
    caption(text, "me");
    sendFrame({ type: "prompt", voicePrompt: text, lang: "en-US", last: true });
  }

  function bargeIn() {
    if (!state.speaking) return;
    const words = state.agentText.trim().split(/\s+/);
    const cut = Math.max(1, Math.ceil(words.length * 0.45));
    const heard = words.slice(0, cut).join(" ");
    sendFrame({ type: "interrupt", utteranceUntilInterrupt: heard, durationUntilInterruptMs: Date.now() - state.speakStart });
    state.speaking = false;
    $("btn-barge").disabled = true;
    if (window.speechSynthesis) window.speechSynthesis.cancel();
    const caps = $("phone-captions").querySelectorAll(".cap.bot");
    if (caps.length) { caps[caps.length - 1].textContent = heard + " …"; caps[caps.length - 1].classList.add("cut"); }
    setPhoneState("interrupted", "live");
  }

  function sendDtmf(digit) {
    if (!state.inCall) return;
    if (state.speaking) { state.speaking = false; $("btn-barge").disabled = true; }
    sendFrame({ type: "dtmf", digit });
    caption(`⌨ pressed ${digit}`, "sys");
  }

  function waitForAgentLast(timeout = 20000) {
    return new Promise((resolve) => {
      const t = setTimeout(() => { document.removeEventListener("agent-last", h); resolve(false); }, timeout);
      function h() { clearTimeout(t); document.removeEventListener("agent-last", h); resolve(true); }
      document.addEventListener("agent-last", h);
    });
  }

  function waitForSpeaking(timeout = 8000) {
    return new Promise((resolve) => {
      const t0 = Date.now();
      const iv = setInterval(() => {
        if (state.speaking || Date.now() - t0 > timeout) { clearInterval(iv); resolve(state.speaking); }
      }, 30);
    });
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function runScenario(sc, btn) {
    if (state.inCall) hangup(true);
    await sleep(250);
    state.scenarioRunning = true;
    if (btn) btn.classList.add("running");
    await startCall({ from: sc.from });
    await sleep(600);
    for (let i = 0; i < sc.turns.length; i++) {
      if (!state.scenarioRunning) return;
      sayPrompt(sc.turns[i]);
      if (sc.barge_in_after_turn === i + 1) {
        await waitForSpeaking();
        await sleep(1100); // let a few tokens stream, then barge in mid-reply
        if (state.speaking) {
          bargeIn();
          await sleep(500);
          sayPrompt("Sorry to interrupt, but should I just read them the code if they call back?");
        }
      }
      await waitForAgentLast();
      await sleep(900);
    }
    state.scenarioRunning = false;
  }

  // ---------------------------------------------------------------- mic
  function toggleMic() {
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) { caption("Speech recognition is not supported in this browser. Type instead.", "sys"); return; }
    if (state.recognition) { state.recognition.stop(); return; }
    const rec = new SR();
    rec.lang = "en-US"; rec.interimResults = false;
    rec.onresult = (ev) => { const text = ev.results[0][0].transcript; sayPrompt(text); };
    rec.onend = () => { state.recognition = null; $("btn-mic").classList.remove("primary"); };
    state.recognition = rec;
    $("btn-mic").classList.add("primary");
    if (!state.inCall) startCall().then(() => rec.start()); else rec.start();
  }

  // ---------------------------------------------------------------- wiring
  $("btn-call").onclick = () => startCall();
  $("btn-hang").onclick = () => hangup(true);
  $("btn-barge").onclick = () => bargeIn();
  $("btn-mic").onclick = () => toggleMic();
  $("say-form").onsubmit = (ev) => {
    ev.preventDefault();
    const v = $("say-input").value; $("say-input").value = "";
    if (!state.inCall) startCall().then(() => sayPrompt(v)); else sayPrompt(v);
  };
  $("keypad").querySelectorAll("button").forEach((b) => b.onclick = () => sendDtmf(b.dataset.digit));

  fetch("/api/scenarios").then((r) => r.json()).then(({ scenarios }) => {
    const box = $("scenarios");
    scenarios.forEach((sc) => {
      const b = document.createElement("button");
      b.className = "scenario" + (sc.id === "pharmacy" ? " benign" : "");
      b.id = "scenario-" + sc.id;
      b.innerHTML = `<span>${sc.title}</span><span class="tag">${sc.tag}</span>`;
      b.onclick = () => runScenario(sc, b);
      box.appendChild(b);
    });
  });

  connectDashboard();
  loadHealth();
  refreshCalls();
  window.CallShieldSim = { state, startCall, sayPrompt, bargeIn, sendDtmf, runScenario };
})();
