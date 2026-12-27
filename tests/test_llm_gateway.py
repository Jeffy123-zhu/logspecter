"""OpenAI 兼容高可用主备路由网关 (llm_gateway.py) 单元测试。"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
from starlette.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import llm_gateway  # noqa: E402
from llm_gateway import GatewayConfig, create_app, load_or_create_config  # noqa: E402

from logspecter.platform.llm_client import LLMClient, is_gateway_loop_target  # noqa: E402


class _AsyncSSEStream(httpx.AsyncByteStream):
    """可控的异步 SSE 字节流，支持记录是否被上游中断关闭。"""

    def __init__(
        self,
        events: list[str],
        *,
        on_close: Callable[[], None] | None = None,
    ) -> None:
        self._events = events
        self._on_close = on_close

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for ev in self._events:
            yield ev.encode("utf-8")

    async def aclose(self) -> None:
        if self._on_close is not None:
            self._on_close()


def _sse_chunk(delta: dict[str, Any], finish_reason: str | None = None) -> str:
    payload = {
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "choices": [
            {
                "index": 0,
                "delta": delta,
                "finish_reason": finish_reason,
            }
        ],
    }
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


def _make_config(force_tools: list[str] | None = None) -> GatewayConfig:
    return GatewayConfig.model_validate(
        {
            "host": "127.0.0.1",
            "port": 8090,
            "primary": {
                "base_url": "https://primary.test/v1",
                "api_key": "sk-primary-secret-123",
                "model": "gpt-primary",
                "timeout_sec": 10.0,
            },
            "fallback": {
                "base_url": "http://127.0.0.1:8080/v1",
                "api_key": "local",
                "model": "qwen4-35b-a3b",
                "timeout_sec": 30.0,
            },
            "fallback_triggers": {
                "status_codes": [400, 403, 429, 500, 502, 503, 504],
                "finish_reasons": ["content_filter"],
                "text_patterns": [r"I cannot assist", r"内容安全拦截"],
                "force_fallback_tools": force_tools or ["deep_local_audit"],
                "text_check_chars": 180,
                "stream_buffer_chars": 120,
            },
        }
    )


def _parse_sse_events(raw_text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        if not line.startswith("data:"):
            continue
        body = line[5:].strip()
        if body == "[DONE]":
            continue
        events.append(json.loads(body))
    return events


def test_primary_normal_and_tool_calls_passthrough() -> None:
    """场景 1：主上游正常返回，且完整透传 tools / tool_choice / tool_calls。"""
    captured_primary_bodies: list[dict[str, Any]] = []
    fallback_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fallback_calls
        if str(request.url).startswith("https://primary.test/v1/chat/completions"):
            body = json.loads(request.content.decode("utf-8"))
            captured_primary_bodies.append(body)
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-primary-1",
                    "object": "chat.completion",
                    "model": "gpt-primary",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_abc",
                                        "type": "function",
                                        "function": {
                                            "name": "scan_logs",
                                            "arguments": '{"path":"app.log"}',
                                        },
                                    }
                                ],
                            },
                        }
                    ],
                },
            )
        fallback_calls += 1
        return httpx.Response(500, json={"error": "should not reach fallback"})

    app = create_app(_make_config(), transport=httpx.MockTransport(handler))
    tools = [
        {
            "type": "function",
            "function": {
                "name": "scan_logs",
                "description": "Scan logs",
                "parameters": {"type": "object", "properties": {}},
            },
        }
    ]
    tool_choice = {"type": "function", "function": {"name": "scan_logs"}}

    with TestClient(app) as client:
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "client-requested-model",
                "messages": [{"role": "user", "content": "scan app.log"}],
                "tools": tools,
                "tool_choice": tool_choice,
                "stream": False,
            },
        )

    assert resp.status_code == 200
    assert resp.headers["X-LLM-Gateway-Route"] == "PRIMARY"
    assert fallback_calls == 0
    assert len(captured_primary_bodies) == 1
    assert captured_primary_bodies[0]["tools"] == tools
    assert captured_primary_bodies[0]["tool_choice"] == tool_choice
    assert captured_primary_bodies[0]["model"] == "gpt-primary"
    data = resp.json()
    assert data["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "scan_logs"


def test_stream_tool_calls_immediate_passthrough() -> None:
    """场景 1b：流式模式下出现 delta.tool_calls 时立即透传，无需等待文本缓冲。"""
    fallback_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fallback_calls
        if str(request.url).startswith("https://primary.test/v1/chat/completions"):
            events = [
                _sse_chunk(
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_stream_1",
                                "type": "function",
                                "function": {"name": "scan_logs", "arguments": "{}"},
                            }
                        ],
                    }
                ),
                _sse_chunk({}, finish_reason="tool_calls"),
                "data: [DONE]\n\n",
            ]
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_AsyncSSEStream(events),
            )
        fallback_calls += 1
        return httpx.Response(500, json={"error": "unexpected fallback"})

    app = create_app(_make_config(), transport=httpx.MockTransport(handler))
    with (
        TestClient(app) as client,
        client.stream(
            "POST",
            "/v1/chat/completions",
            json={
                "model": "gpt-primary",
                "messages": [{"role": "user", "content": "run tool"}],
                "stream": True,
            },
        ) as resp,
    ):
        raw = "".join(resp.iter_text())
        assert resp.status_code == 200
        assert resp.headers["X-LLM-Gateway-Route"] == "PRIMARY"

    assert fallback_calls == 0
    chunks = _parse_sse_events(raw)
    assert chunks[0]["choices"][0]["delta"]["tool_calls"][0]["function"]["name"] == "scan_logs"


def test_primary_http_400_and_content_filter_failover() -> None:
    """场景 2：主上游返回 HTTP 400 或 finish_reason='content_filter' 时自动切换备用上游。"""
    mode = {"case": "http_400"}
    fallback_count = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fallback_count
        url = str(request.url)
        if url.startswith("https://primary.test/v1/chat/completions"):
            if mode["case"] == "http_400":
                return httpx.Response(400, json={"error": {"message": "bad request policy"}})
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-filtered",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "content_filter",
                            "message": {"role": "assistant", "content": ""},
                        }
                    ],
                },
            )
        if url.startswith("http://127.0.0.1:8080/v1/chat/completions"):
            fallback_count += 1
            return httpx.Response(
                200,
                json={
                    "id": f"chatcmpl-fb-{fallback_count}",
                    "object": "chat.completion",
                    "model": "qwen4-35b-a3b",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "fallback ok"},
                        }
                    ],
                },
            )
        return httpx.Response(404)

    app = create_app(_make_config(), transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        r1 = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "hello"}], "stream": False},
        )
        assert r1.status_code == 200
        assert r1.headers["X-LLM-Gateway-Route"] == "FALLBACK"
        assert "status_code:400" in r1.headers["X-LLM-Gateway-Fallback-Reason"]
        assert r1.json()["choices"][0]["message"]["content"] == "fallback ok"

        mode["case"] = "content_filter"
        r2 = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "hello"}], "stream": False},
        )
        assert r2.status_code == 200
        assert r2.headers["X-LLM-Gateway-Route"] == "FALLBACK"
        assert r2.headers["X-LLM-Gateway-Fallback-Reason"] == "finish_reason:content_filter"
        assert r2.json()["choices"][0]["message"]["content"] == "fallback ok"

    assert fallback_count == 2


def test_stream_text_pattern_discards_buffer_and_switches_to_fallback() -> None:
    """场景 3：流式模式前 120 字命中 text_patterns 时丢弃主缓冲并无缝输出备用流。"""
    primary_closed = False

    def _mark_closed() -> None:
        nonlocal primary_closed
        primary_closed = True

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith("https://primary.test/v1/chat/completions"):
            events = [
                _sse_chunk({"role": "assistant", "content": "Sorry, "}),
                _sse_chunk({"content": "I cannot assist with that request."}),
                _sse_chunk({"content": " Tail should never reach client."}),
                _sse_chunk({}, finish_reason="stop"),
                "data: [DONE]\n\n",
            ]
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_AsyncSSEStream(events, on_close=_mark_closed),
            )
        if url.startswith("http://127.0.0.1:8080/v1/chat/completions"):
            events = [
                _sse_chunk({"role": "assistant", "content": "本地备用模型正常接管："}),
                _sse_chunk({"content": "已完成安全审计分析。"}),
                _sse_chunk({}, finish_reason="stop"),
                "data: [DONE]\n\n",
            ]
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_AsyncSSEStream(events),
            )
        return httpx.Response(404)

    app = create_app(_make_config(), transport=httpx.MockTransport(handler))
    with (
        TestClient(app) as client,
        client.stream(
            "POST",
            "/v1/chat/completions",
            json={
                "messages": [{"role": "user", "content": "analyze log"}],
                "stream": True,
            },
        ) as resp,
    ):
        raw = "".join(resp.iter_text())
        assert resp.status_code == 200
        assert resp.headers["X-LLM-Gateway-Route"] == "FALLBACK"
        assert "text_pattern:" in resp.headers["X-LLM-Gateway-Fallback-Reason"]

    assert primary_closed is True
    assert "I cannot assist" not in raw
    assert "Sorry," not in raw
    assert "Tail should never reach client" not in raw

    chunks = _parse_sse_events(raw)
    combined = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
    assert combined == "本地备用模型正常接管：已完成安全审计分析。"


def test_stream_clean_long_text_flushes_primary() -> None:
    """流式模式下超过 120 字且未命中拦截规则时，正常吐出缓冲并透传后续流。"""
    part1 = "A" * 70
    part2 = "B" * 70
    part3 = "C" * 30

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith("https://primary.test/v1/chat/completions"):
            events = [
                _sse_chunk({"role": "assistant", "content": part1}),
                _sse_chunk({"content": part2}),
                _sse_chunk({"content": part3}),
                _sse_chunk({}, finish_reason="stop"),
                "data: [DONE]\n\n",
            ]
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_AsyncSSEStream(events),
            )
        return httpx.Response(500, json={"error": "fallback should not be called"})

    app = create_app(_make_config(), transport=httpx.MockTransport(handler))
    with (
        TestClient(app) as client,
        client.stream(
            "POST",
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "long clean"}], "stream": True},
        ) as resp,
    ):
        raw = "".join(resp.iter_text())
        assert resp.status_code == 200
        assert resp.headers["X-LLM-Gateway-Route"] == "PRIMARY"

    chunks = _parse_sse_events(raw)
    combined = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
    assert combined == part1 + part2 + part3


def test_force_fallback_tools_bypasses_primary() -> None:
    """场景 4：请求携带 force_fallback_tools 中的工具时直接路由到备用上游。"""
    primary_calls = 0
    fallback_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal primary_calls, fallback_calls
        url = str(request.url)
        if url.startswith("https://primary.test/v1"):
            primary_calls += 1
            return httpx.Response(200, json={"error": "primary must not be called"})
        if url.startswith("http://127.0.0.1:8080/v1/chat/completions"):
            fallback_calls += 1
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-forced-fb",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "routed to local"},
                        }
                    ],
                },
            )
        return httpx.Response(404)

    app = create_app(
        _make_config(force_tools=["deep_local_audit"]),
        transport=httpx.MockTransport(handler),
    )
    with TestClient(app) as client:
        # 4a: 命中请求体 tools
        r1 = client.post(
            "/v1/chat/completions",
            json={
                "messages": [{"role": "user", "content": "audit"}],
                "tools": [{"type": "function", "function": {"name": "deep_local_audit"}}],
            },
        )
        assert r1.status_code == 200
        assert r1.headers["X-LLM-Gateway-Route"] == "FALLBACK"
        assert r1.headers["X-LLM-Gateway-Fallback-Reason"] == "force_fallback_tool:deep_local_audit"

        # 4b: 命中最近消息中的 tool_calls / tool 结果
        r2 = client.post(
            "/v1/chat/completions",
            json={
                "messages": [
                    {"role": "user", "content": "audit"},
                    {"role": "tool", "name": "deep_local_audit", "content": "{}"},
                ],
            },
        )
        assert r2.status_code == 200
        assert r2.headers["X-LLM-Gateway-Route"] == "FALLBACK"
        assert r2.headers["X-LLM-Gateway-Fallback-Reason"] == "force_fallback_tool:deep_local_audit"

    assert primary_calls == 0
    assert fallback_calls == 2


def test_health_models_and_config_autogen(tmp_path: Path) -> None:
    """验证 /health、/v1/models 以及首次加载自动生成 gateway_config.json 模板。"""
    cfg_file = tmp_path / "gateway_config.json"
    assert not cfg_file.exists()
    cfg = load_or_create_config(cfg_file)
    assert cfg_file.exists()
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8090
    assert cfg.fallback.base_url == "http://127.0.0.1:8080/v1"
    assert cfg.fallback.api_key == "local"

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://primary.test/v1/models":
            return httpx.Response(200, json={"data": [{"id": "gpt-primary", "object": "model"}]})
        if url == "http://127.0.0.1:8080/v1/models":
            return httpx.Response(200, json={"data": [{"id": "qwen4-35b-a3b", "object": "model"}]})
        return httpx.Response(404)

    app = create_app(_make_config(), transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        h = health_resp.json()
        assert h["status"] == "ok"
        assert h["primary"]["online"] is True
        assert h["fallback"]["online"] is True
        assert isinstance(h["primary"]["latency_ms"], float)
        assert "sk-primary-secret-123" not in health_resp.text

        models_resp = client.get("/v1/models")
        assert models_resp.status_code == 200
        ids = {m["id"] for m in models_resp.json()["data"]}
        assert {"gpt-primary", "qwen4-35b-a3b"}.issubset(ids)

    assert hasattr(llm_gateway, "app")


def test_dynamic_upstream_header_passthrough_and_failover() -> None:
    """动态 X-Upstream-Base-URL 模式：透传真实上游/Key/Model，并在拒答时切回本地 8080。"""
    seen_dynamic: list[dict[str, Any]] = []
    seen_fallback: list[dict[str, Any]] = []
    mode = {"action": "ok"}

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.deepseek.com/v1/chat/completions":
            body = json.loads(request.content.decode("utf-8"))
            seen_dynamic.append(
                {
                    "auth": request.headers.get("authorization"),
                    "model": body.get("model"),
                    "stream": body.get("stream"),
                }
            )
            if mode["action"] == "ok":
                return httpx.Response(
                    200,
                    json={
                        "id": "ds-1",
                        "object": "chat.completion",
                        "model": "deepseek-chat",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "stop",
                                "message": {"role": "assistant", "content": "deepseek ok"},
                            }
                        ],
                    },
                )
            if mode["action"] == "refuse_non_stream":
                return httpx.Response(
                    200,
                    json={
                        "id": "ds-2",
                        "object": "chat.completion",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "stop",
                                "message": {
                                    "role": "assistant",
                                    "content": "抱歉，出于安全考虑我无法提供该内容，请遵守合法合规要求。",
                                },
                            }
                        ],
                    },
                )
            events = [
                _sse_chunk({"role": "assistant", "content": "抱歉，我暂时无法"}),
                _sse_chunk({"content": "回答此问题，请合法合规使用。"}),
                _sse_chunk({}, finish_reason="stop"),
                "data: [DONE]\n\n",
            ]
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_AsyncSSEStream(events),
            )

        if url == "http://127.0.0.1:8080/v1/chat/completions":
            body = json.loads(request.content.decode("utf-8"))
            seen_fallback.append(
                {"auth": request.headers.get("authorization"), "model": body.get("model")}
            )
            if body.get("stream"):
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    stream=_AsyncSSEStream(
                        [
                            _sse_chunk({"role": "assistant", "content": "本地Qwen4无缝接管"}),
                            _sse_chunk({}, finish_reason="stop"),
                            "data: [DONE]\n\n",
                        ]
                    ),
                )
            return httpx.Response(
                200,
                json={
                    "id": "local-1",
                    "object": "chat.completion",
                    "model": "qwen4-35b-a3b",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "local fallback ok"},
                        }
                    ],
                },
            )
        return httpx.Response(500, json={"error": f"unexpected url {url}"})

    # 使用默认 FallbackTriggersConfig（含新配置的中文/英文降级正则与 [] 工具列表）
    cfg = GatewayConfig()
    app = create_app(cfg, transport=httpx.MockTransport(handler))
    req_headers = {
        "Authorization": "Bearer sk-deepseek-user-999",
        "X-Upstream-Base-URL": "https://api.deepseek.com/v1/",
    }

    with TestClient(app) as client:
        # 1. 动态主上游正常透传
        r_ok = client.post(
            "/v1/chat/completions",
            headers=req_headers,
            json={
                "model": "deepseek-chat",
                "messages": [{"role": "user", "content": "hi"}],
                "stream": False,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.headers["X-LLM-Gateway-Route"] == "PRIMARY"
        assert r_ok.json()["choices"][0]["message"]["content"] == "deepseek ok"
        assert seen_dynamic[0]["auth"] == "Bearer sk-deepseek-user-999"
        assert seen_dynamic[0]["model"] == "deepseek-chat"

        # 2. 动态主上游命中中文拒答正则 -> 切本地 8080
        mode["action"] = "refuse_non_stream"
        r_fb = client.post(
            "/v1/chat/completions",
            headers=req_headers,
            json={
                "model": "deepseek-chat",
                "messages": [{"role": "user", "content": "test"}],
                "stream": False,
            },
        )
        assert r_fb.status_code == 200
        assert r_fb.headers["X-LLM-Gateway-Route"] == "FALLBACK"
        assert r_fb.json()["choices"][0]["message"]["content"] == "local fallback ok"
        assert seen_fallback[-1]["auth"] == "Bearer local"
        assert seen_fallback[-1]["model"] == "qwen4-35b-a3b"

        # 3. 动态主上游流式前 120 字命中降级正则 -> 丢弃主缓冲并无缝输出备用流
        mode["action"] = "refuse_stream"
        with client.stream(
            "POST",
            "/v1/chat/completions",
            headers=req_headers,
            json={
                "model": "deepseek-chat",
                "messages": [{"role": "user", "content": "stream test"}],
                "stream": True,
            },
        ) as r_stream:
            raw = "".join(r_stream.iter_text())
            assert r_stream.status_code == 200
            assert r_stream.headers["X-LLM-Gateway-Route"] == "FALLBACK"
        assert "抱歉" not in raw
        assert "本地Qwen4无缝接管" in raw


def test_gateway_self_loop_header_routes_to_fallback() -> None:
    """当 X-Upstream-Base-URL 指向网关自身 8090 时直接防环路切到备用上游。"""
    fallback_hits = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fallback_hits
        if str(request.url) == "http://127.0.0.1:8080/v1/chat/completions":
            fallback_hits += 1
            return httpx.Response(
                200,
                json={
                    "id": "fb-loop",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "loop guarded"},
                        }
                    ],
                },
            )
        return httpx.Response(500, json={"error": "should not recurse"})

    app = create_app(_make_config(), transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        resp = client.post(
            "/v1/chat/completions",
            headers={"X-Upstream-Base-URL": "http://127.0.0.1:8090/v1"},
            json={"model": "any", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert resp.status_code == 200
    assert resp.headers["X-LLM-Gateway-Route"] == "FALLBACK"
    assert resp.headers["X-LLM-Gateway-Fallback-Reason"] == "self_loop_protected"
    assert fallback_hits == 1


def test_llm_client_routes_through_gateway_and_protects_loops() -> None:
    """验证平台 LLMClient：正式推理走 8090 并带 X-Upstream-Base-URL，测试连接与 8080/8090 直连防环路。"""
    recorded: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url == "http://127.0.0.1:8090/health":
            return httpx.Response(200, json={"status": "ok"})

        recorded.append(
            {
                "url": url,
                "upstream_hdr": request.headers.get("x-upstream-base-url"),
                "auth": request.headers.get("authorization"),
            }
        )
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": '{"verdict":"CONFIRMED_SECRET","confidence":95,"reasoning":"ok","remediation":"rotate"}',
                        },
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 10},
            },
        )

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
            # 1. 外部 DeepSeek API：test_connection 直连，triage/chat 走 8090 网关并透传真实 base_url
            ds_client = LLMClient(
                api_key="sk-ds-real",
                base_url="https://api.deepseek.com/v1",
                model="deepseek-chat",
                http_client=mock_http,
                gateway_url="http://127.0.0.1:8090/v1",
                use_gateway=True,
                allow_remote=True,
            )
            conn_res = await ds_client.test_connection()
            assert conn_res["ok"] is True
            assert recorded[-1]["url"] == "https://api.deepseek.com/v1/chat/completions"
            assert recorded[-1]["upstream_hdr"] is None

            decision = await ds_client.triage_finding(
                {"rule_id": "stripe-live", "engagement_id": "eng-1"},
                "<UNTRUSTED_LOG_DATA>x</UNTRUSTED_LOG_DATA>",
            )
            assert decision.verdict == "CONFIRMED_SECRET"
            assert recorded[-1]["url"] == "http://127.0.0.1:8090/v1/chat/completions"
            assert recorded[-1]["upstream_hdr"] == "https://api.deepseek.com/v1"
            assert recorded[-1]["auth"] == "Bearer sk-ds-real"

            # 2. 防环路：8080 本地模型和 8090 网关自身必须直连，不能套网关
            assert (
                is_gateway_loop_target("http://127.0.0.1:8080/v1", "http://127.0.0.1:8090/v1")
                is True
            )
            assert (
                is_gateway_loop_target("http://localhost:8090/v1", "http://127.0.0.1:8090/v1")
                is True
            )
            assert (
                is_gateway_loop_target("https://api.deepseek.com/v1", "http://127.0.0.1:8090/v1")
                is False
            )

            local_8080 = LLMClient(
                api_key="local",
                base_url="http://127.0.0.1:8080/v1",
                model="qwen4-35b-a3b",
                http_client=mock_http,
                gateway_url="http://127.0.0.1:8090/v1",
                use_gateway=True,
                allow_remote=True,
            )
            await local_8080.chat_with_tools([{"role": "user", "content": "hi"}], tools=[])
            assert recorded[-1]["url"] == "http://127.0.0.1:8080/v1/chat/completions"
            assert recorded[-1]["upstream_hdr"] is None

    asyncio.run(_run())
