"""UI/approval-flow unit tests for the write-approval queue and endpoints."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

from starlette.testclient import TestClient

from logspecter.platform.server import create_app

CSRF = "UI-CSRF-1234"
SIGN = "UI-SIG-5678"


class _Handler(BaseHTTPRequestHandler):
    hits: ClassVar[list[str]] = []

    def log_message(self, *args):
        pass

    def _send(self, payload: dict, status: int = 200) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/upload"):
            self.send_response(200)
            self.send_header(
                "Location",
                f"http://127.0.0.1:{self.server.server_port}/put?X-Amz-Signature={SIGN}&X-Amz-Expires=300",
            )
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        self._send({"ok": True})

    def do_PUT(self):
        type(self).hits.append(self.path)
        self._send({"ok": True, "uploaded": True})


def test_pending_write_approval_execute_endpoint(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    app = create_app(tmp_path / "approval-exec.db")
    try:
        with TestClient(app) as client:
            db = app.state.db
            eng = db.create_engagement(
                name="Approval exec",
                objective="ui flow",
                target_paths=["127.0.0.1"],
            )
            eid = eng["id"]
            base = f"http://127.0.0.1:{port}"

            captured = client.post(
                "/api/tools/http_replay/run",
                json={
                    "engagement_id": eid,
                    "args": {
                        "url": f"{base}/upload",
                        "vault_capture": {
                            "upload": {
                                "from": "header",
                                "name": "Location",
                                "kind": "signed_url",
                            }
                        },
                    },
                },
            ).json()
            assert captured["status"] == "success", captured
            handle = captured["vault_handles"][0]["handle"]

            blocked = client.post(
                "/api/tools/http_replay/run",
                json={
                    "engagement_id": eid,
                    "args": {"url": handle, "method": "PUT", "body": "x"},
                },
            ).json()
            assert blocked["status"] == "approval_required", blocked
            approval = blocked["approvals"][0]
            assert approval["approval_id"].startswith("wa-")
            assert approval["host"] == "127.0.0.1"
            assert approval["body_length"] == 1
            assert SIGN not in json.dumps(blocked, ensure_ascii=False)

            listed = client.get(f"/api/engagements/{eid}/write-approvals").json()
            assert listed["approvals"][0]["approval_id"] == approval["approval_id"]

            executed = client.post(
                f"/api/engagements/{eid}/write-approvals/{approval['approval_id']}/execute"
            )
            assert executed.status_code == 200, executed.text
            body = executed.json()
            assert body["executed"] is True
            assert body["result"]["status"] == "success", body["result"]
            assert _Handler.hits, "PUT should reach the local server"
            assert SIGN not in json.dumps(body, ensure_ascii=False)

            listed2 = client.get(f"/api/engagements/{eid}/write-approvals").json()
            assert listed2["approvals"] == []
    finally:
        server.shutdown()
        server.server_close()
