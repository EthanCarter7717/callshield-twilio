"""Capture dashboard screenshots with headless Chrome via the DevTools protocol.

Usage: python scripts/capture_screenshots.py [base_url]
Requires a running CallShield server (default http://127.0.0.1:8000).
"""
import asyncio
import base64
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import websockets

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
OUT = Path(__file__).resolve().parent.parent / "screenshots"
PORT = 9333


class CDP:
    def __init__(self, ws):
        self.ws = ws
        self.i = 0

    async def call(self, method, **params):
        self.i += 1
        mid = self.i
        await self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(await self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg.get("result", {})

    async def js(self, expr):
        r = await self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        return r.get("result", {}).get("value")

    async def shot(self, name):
        r = await self.call("Page.captureScreenshot", format="png")
        (OUT / name).write_bytes(base64.b64decode(r["data"]))
        print("saved", OUT / name)


async def wait_for(cdp, expr, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if await cdp.js(expr):
            return True
        await asyncio.sleep(0.2)
    raise TimeoutError(expr)


async def main():
    OUT.mkdir(exist_ok=True)
    profile = tempfile.mkdtemp(prefix="cs-chrome-")
    chrome = subprocess.Popen([
        "google-chrome", "--headless=new", f"--remote-debugging-port={PORT}", f"--user-data-dir={profile}",
        "--window-size=1680,1050", "--hide-scrollbars", "--no-first-run", "--mute-audio", "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                tabs = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json").read())
                page = next(t for t in tabs if t["type"] == "page")
                break
            except Exception:
                time.sleep(0.2)
        async with websockets.connect(page["webSocketDebuggerUrl"], max_size=64 * 1024 * 1024) as ws:
            cdp = CDP(ws)
            await cdp.call("Page.enable")
            await cdp.call("Emulation.setDeviceMetricsOverride", width=1680, height=1050, deviceScaleFactor=1, mobile=False)
            await cdp.call("Page.navigate", url=BASE + "/")
            await wait_for(cdp, "document.querySelectorAll('.scenario').length >= 4 && document.getElementById('dash-state').textContent === 'live'")
            await cdp.js("document.getElementById('tts-toggle').checked = false")
            await asyncio.sleep(0.8)
            await cdp.shot("dashboard_idle.png")

            await cdp.js("document.getElementById('scenario-bank_otp').click()")
            # wait until the scenario finished its barge-in and follow-up turn
            await wait_for(cdp, "document.querySelectorAll('.barge').length >= 1 && !window.CallShieldSim.state.scenarioRunning", timeout=60)
            await asyncio.sleep(0.6)
            await cdp.shot("dashboard_live_scam.png")
            risk = await cdp.js("document.getElementById('risk-score').textContent + ' ' + document.getElementById('risk-badge').textContent")
            print("risk after scenario:", risk)

            await cdp.js("document.querySelector('#keypad button[data-digit=\"1\"]').click()")
            await wait_for(cdp, "document.querySelectorAll('.feed-item.alert').length >= 1")
            await wait_for(cdp, "!window.CallShieldSim.state.speaking", timeout=30)
            await asyncio.sleep(0.5)
            await cdp.shot("dashboard_alert.png")
            print("alerts shown:", await cdp.js("document.getElementById('alert-count').textContent"))
            print("barge marker:", await cdp.js("(document.querySelector('.barge')||{}).textContent"))
            errs = await cdp.js("window.__errs || ''")
            print("page errors:", errs)
    finally:
        chrome.terminate()
        try:
            chrome.wait(timeout=5)
        except Exception:
            chrome.kill()


asyncio.run(main())
