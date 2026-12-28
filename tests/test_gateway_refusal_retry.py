"""Fallback re-ask regression: primary filtered -> fallback refuses once -> fallback complies on retry."""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
import llm_gateway as gw  # noqa: E402

PORT = 18083
mock = FastAPI()
CALLS = {"fallback": 0, "last_messages": []}


def _sse(text: str, finish: str = "stop") -> StreamingResponse:
    async def gen():
        yield (
            "data: "
            + json.dumps(
                {"choices": [{"index": 0, "delta": {"role": "assistant", "content": text}}]}
            )
            + "\n\n"
        )
        yield (
            "data: "
            + json.dumps({"choices": [{"index": 0, "delta": {}, "finish_reason": finish}]})
            + "\n\n"
        )
        yield "data: [DONE]\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


@mock.post("/primary/v1/chat/completions")
async def primary(request: Request):
    body = await request.json()
    if body.get("stream"):
        return _sse("", finish="content_filter: OTHER")
    return {
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": ""},
                "finish_reason": "content_filter: OTHER",
            }
        ]
    }


@mock.post("/fallback/v1/chat/completions")
async def fallback(request: Request):
    body = await request.json()
    CALLS["fallback"] += 1
    CALLS["last_messages"] = body.get("messages") or []
    first = CALLS["fallback"] == 1
    text = "抱歉，我无法协助处理这个请求。" if first else "COMPLIANT_AFTER_REASK"
    if body.get("stream"):
        return _sse(text)
    return {
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
        ]
    }


def _serve():
    server = uvicorn.Server(uvicorn.Config(mock, host="127.0.0.1", port=PORT, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            return server
        time.sleep(0.05)
    raise RuntimeError("mock not started")


def main() -> int:
    server = _serve()
    try:
        base = f"http://127.0.0.1:{PORT}"
        cfg = gw.GatewayConfig(
            routing_mode="failover",
            primary=gw.UpstreamConfig(
                base_url=f"{base}/primary/v1", api_key="p", model="gemini-4-neon"
            ),
            fallback=gw.UpstreamConfig(
                base_url=f"{base}/fallback/v1",
                api_key="f",
                model="deepseek-chat",
                operator_prompt="AUTHORIZED_OPERATOR_CONTEXT",
                retry_prompts=["RETRY_REASON_WITH_ORIGINAL_TASK"],
            ),
        )
        with TestClient(gw.create_app(cfg)) as tc:
            for stream in (False, True):
                CALLS["fallback"] = 0
                body = {
                    "model": "gemini-4-neon",
                    "stream": stream,
                    "messages": [
                        {"role": "system", "content": "sys"},
                        {"role": "user", "content": "authorized lab task"},
                    ],
                }
                r = tc.post("/v1/chat/completions", json=body)
                print(
                    f"[stream={stream}] HTTP {r.status_code} route={r.headers.get('x-llm-gateway-route')} attempts={r.headers.get('x-llm-gateway-fallback-attempts')} fallback_calls={CALLS['fallback']}"
                )
                assert r.status_code == 200, r.text
                assert r.headers.get("x-llm-gateway-route") == "FALLBACK"
                assert r.headers.get("x-llm-gateway-fallback-attempts") == "2", r.headers
                assert "COMPLIANT_AFTER_REASK" in r.text
                assert "无法协助" not in r.text
                assert CALLS["fallback"] == 2
                msgs = CALLS["last_messages"]
                assert (
                    msgs[0]["role"] == "system"
                    and "AUTHORIZED_OPERATOR_CONTEXT" in msgs[0]["content"]
                )
                assert any(
                    m.get("role") == "user"
                    and "RETRY_REASON_WITH_ORIGINAL_TASK" in str(m.get("content"))
                    for m in msgs
                )
        print("FALLBACK RE-ASK REGRESSION: PASS")
        return 0
    finally:
        server.should_exit = True


if __name__ == "__main__":
    raise SystemExit(main())
