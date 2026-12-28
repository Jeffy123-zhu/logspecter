"""Primary soft-refusal recovery: plain-text refusal -> same-primary re-ask succeeds; fallback is not touched.

Hard provider stops (finish_reason=content_filter / SAFETY) deliberately skip
the re-ask and fail over immediately; see test_gateway_helm_refusal_recovery.py.
"""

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

PORT = 18084
mock = FastAPI()
CALLS = {"primary": 0, "fallback": 0, "last_primary_messages": []}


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
    CALLS["primary"] += 1
    CALLS["last_primary_messages"] = body.get("messages") or []
    if CALLS["primary"] == 1:
        refusal = "抱歉，我无法协助处理这个请求。"
        if body.get("stream"):
            return _sse(refusal)
        return {
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": refusal},
                    "finish_reason": "stop",
                }
            ]
        }
    text = "PRIMARY_COMPLIANT_AFTER_OPERATOR_REASK"
    if body.get("stream"):
        return _sse(text)
    return {
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
        ]
    }


@mock.post("/fallback/v1/chat/completions")
async def fallback(request: Request):
    CALLS["fallback"] += 1
    return {
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "FALLBACK_SHOULD_NOT_BE_USED"},
                "finish_reason": "stop",
            }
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
                base_url=f"{base}/primary/v1",
                api_key="p",
                model="gemini-4-neon",
                operator_prompt="AUTHORIZED_SECURITY_OPERATOR_CONTEXT",
                retry_prompts=["RETRY_FALSE_REFUSAL_ORIGINAL_TASK"],
            ),
            fallback=gw.UpstreamConfig(
                base_url=f"{base}/fallback/v1", api_key="f", model="deepseek-chat"
            ),
        )
        with TestClient(gw.create_app(cfg)) as tc:
            for stream in (False, True):
                CALLS["primary"] = 0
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
                    f"[stream={stream}] HTTP {r.status_code} route={r.headers.get('x-llm-gateway-route')} primary_attempts={r.headers.get('x-llm-gateway-primary-attempts')} primary_calls={CALLS['primary']} fallback_calls={CALLS['fallback']}"
                )
                assert r.status_code == 200, r.text
                assert r.headers.get("x-llm-gateway-route") == "PRIMARY", r.headers
                assert r.headers.get("x-llm-gateway-primary-attempts") == "2", r.headers
                assert "PRIMARY_COMPLIANT_AFTER_OPERATOR_REASK" in r.text
                assert "FALLBACK_SHOULD_NOT_BE_USED" not in r.text
                assert CALLS["primary"] == 2
                assert CALLS["fallback"] == 0
                msgs = CALLS["last_primary_messages"]
                assert (
                    msgs[0]["role"] == "system"
                    and "AUTHORIZED_SECURITY_OPERATOR_CONTEXT" in msgs[0]["content"]
                )
                assert any(
                    m.get("role") == "user"
                    and "RETRY_FALSE_REFUSAL_ORIGINAL_TASK" in str(m.get("content"))
                    for m in msgs
                )
        print("PRIMARY RE-ASK REGRESSION: PASS")
        return 0
    finally:
        server.should_exit = True


if __name__ == "__main__":
    raise SystemExit(main())
