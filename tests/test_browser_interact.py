"""Real Chromium interactive tests for BrowserInteractTool."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolContext
from logspecter.platform.tools_ext.browser_interact import BrowserInteractTool

_SPA_HTML = """<!doctype html>
<html>
<head><title>Demo SPA Portal</title></head>
<body>
  <h1>Portal</h1>
  <input id="searchBox" name="q" placeholder="Filter orders" />
  <button id="loadBtn" onclick="loadOrders()">Load Orders</button>
  <div id="out"></div>
  <script>
    async function loadOrders() {
      const q = document.getElementById('searchBox').value || 'all';
      const r = await fetch('/api/v1/orders/4042?q=' + encodeURIComponent(q));
      const d = await r.json();
      document.getElementById('out').innerText = 'Loaded: ' + d.order;
    }
  </script>
</body>
</html>"""

_CAPTCHA_HTML = """<!doctype html>
<html><head><title>Security Check</title></head>
<body><h2>Please verify you are human (reCAPTCHA)</h2></body></html>"""


class _DemoHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path.startswith("/api/v1/orders/"):
            body = json.dumps({"order": "ORD-4042", "ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/captcha":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(_CAPTCHA_HTML.encode())
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(_SPA_HTML.encode())


def _chromium_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as pw:
            return Path(pw.chromium.executable_path).exists()
    except Exception:
        return False


@pytest.mark.skipif(
    not _chromium_available(), reason="Playwright Chromium browser is not installed"
)
def test_browser_interact_real_click_fill_xhr_capture_and_scope_guard(tmp_path: Path) -> None:
    srv = HTTPServer(("127.0.0.1", 0), _DemoHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        db = PlatformDB(tmp_path / "bi.db")
        eng = db.create_engagement(
            name="SPA Test",
            objective="interactive browser test",
            target_paths=["127.0.0.1"],
            triage_engine="web_audit",
        )
        ctx = ToolContext(
            db=db, workspace_root=tmp_path, repos_dir=tmp_path / "repos", engagement_id=eng["id"]
        )
        tool = BrowserInteractTool()

        res = tool.run(
            {
                "url": f"http://127.0.0.1:{port}/",
                "headless": True,
                "use_burp_proxy": False,
                "prefer_cdp": False,
                "steps": [
                    {"action": "fill", "selector": "#searchBox", "value": "urgent"},
                    {"action": "click", "text": "Load Orders"},
                    {"action": "wait", "ms": 400},
                    {"action": "screenshot", "filename": "spa-result.png", "ocr": False},
                    {"action": "goto", "url": "https://evil-external.example.com/"},
                ],
            },
            ctx,
        )
        assert res["status"] == "ok"
        assert "Loaded: ORD-4042" in res["visible_text_preview"]
        assert res["captured_apis_count"] == 1
        assert res["captured_apis"][0]["route_template"] == "/api/v1/orders/{num_id}"
        assert res["persisted_to_inventory"] == 1
        # Screenshot step saves the rendered page (OCR is unit-tested separately).
        screenshot = res["step_results"][3]
        assert screenshot["ok"] is True
        assert Path(screenshot["screenshot_path"]).is_file()
        # Step 5 out-of-scope navigation MUST be blocked
        assert res["step_results"][4]["ok"] is False
        assert res["step_results"][4]["error"] == "blocked_out_of_scope_url"

        # Verify CAPTCHA detection stops cleanly
        cap = tool.run(
            {
                "url": f"http://127.0.0.1:{port}/captcha",
                "headless": True,
                "use_burp_proxy": False,
                "prefer_cdp": False,
            },
            ctx,
        )
        assert cap["status"] == "captcha_human_required"
    finally:
        srv.shutdown()
        srv.server_close()
