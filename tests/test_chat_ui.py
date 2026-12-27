"""Chat UI Markdown 渲染、SSE 流式对话、工具耗时卡片与遥测计数器测试。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
from starlette.testclient import TestClient

from logspecter.platform.db import PlatformDB
from logspecter.platform.llm_client import LLMClient
from logspecter.platform.server import create_app


def _parse_sse_json_events(raw_text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        if not line.startswith("data:"):
            continue
        body = line[5:].strip()
        if not body or body == "[DONE]":
            continue
        events.append(json.loads(body))
    return events


def test_vendor_assets_and_index_html(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "ui.db")
    with TestClient(app) as client:
        for asset in ("marked.min.js", "purify.min.js", "highlight.min.js"):
            r = client.get(f"/vendor/{asset}")
            assert r.status_code == 200
            assert "javascript" in r.headers["content-type"]
            assert len(r.content) > 10_000

        assert client.get("/vendor/missing.js").status_code == 404
        assert client.get("/vendor/..%2Fserver.py").status_code == 404

        html = client.get("/").text
        assert "/vendor/marked.min.js" in html
        assert "/vendor/purify.min.js" in html
        assert "/vendor/highlight.min.js" in html
        assert "/messages/stream" in html
        assert "stopChatGeneration" in html
        assert "tool-exec-card" in html
        assert "chatRouteBadge" in html
        assert "chatTaskBanner" in html
        assert "renderChatTaskBanner" in html
        assert "RECON_NOTE" in html
        assert "switchToolsTab" in html
        assert "chat-tool-summary-bar" in html
        assert "findingsKanban" in html
        assert "findingsInfoDrawer" in html
        assert "setFindingsViewMode" in html
        assert "toggleFindingsInfoDrawer" in html
        assert "drawer-terminal-pre" in html
        assert "sev-critical" in html
        assert "sev-high" in html
        assert "sev-medium" in html
        assert "sev-low" in html
        assert "SSE_IDLE_TIMEOUT_MS" in html
        assert "resetSseWatchdog" in html
        # 原有任务列表与详情页结构完整保留
        assert 'id="view-tasks"' in html
        assert 'id="view-task-detail"' in html


def test_chat_stream_sse_tools_usage_and_route(tmp_path: Path, monkeypatch: Any) -> None:
    db_path = tmp_path / "stream.db"
    step = {"count": 0}

    def _sse_line(payload: dict[str, Any]) -> str:
        return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url == "http://127.0.0.1:8090/health":
            return httpx.Response(200, json={"status": "ok"})

        if url == "http://127.0.0.1:8090/v1/chat/completions":
            assert request.headers.get("x-upstream-base-url") == "https://api.deepseek.com/v1"
            step["count"] += 1
            if step["count"] == 1:
                # 第一步：流式返回 tool_calls
                sse = "".join(
                    [
                        _sse_line(
                            {
                                "id": "c1",
                                "object": "chat.completion.chunk",
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {
                                            "role": "assistant",
                                            "tool_calls": [
                                                {
                                                    "index": 0,
                                                    "id": "call_list_1",
                                                    "type": "function",
                                                    "function": {
                                                        "name": "list_tasks",
                                                        "arguments": "{}",
                                                    },
                                                }
                                            ],
                                        },
                                        "finish_reason": None,
                                    }
                                ],
                            }
                        ),
                        _sse_line(
                            {
                                "id": "c1",
                                "object": "chat.completion.chunk",
                                "choices": [
                                    {"index": 0, "delta": {}, "finish_reason": "tool_calls"}
                                ],
                                "usage": {"prompt_tokens": 55, "completion_tokens": 12},
                            }
                        ),
                        "data: [DONE]\n\n",
                    ]
                )
            else:
                # 第二步：流式返回 Markdown + 表格 + 代码块
                sse = "".join(
                    [
                        _sse_line(
                            {
                                "id": "c2",
                                "object": "chat.completion.chunk",
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {
                                            "role": "assistant",
                                            "content": "## 审计摘要\n\n",
                                        },
                                        "finish_reason": None,
                                    }
                                ],
                            }
                        ),
                        _sse_line(
                            {
                                "id": "c2",
                                "object": "chat.completion.chunk",
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {
                                            "content": "| 工具 | 状态 |\n| --- | --- |\n| list_tasks | READY |\n\n```python\nprint('ok')\n```"
                                        },
                                        "finish_reason": None,
                                    }
                                ],
                            }
                        ),
                        _sse_line(
                            {
                                "id": "c2",
                                "object": "chat.completion.chunk",
                                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                                "usage": {"prompt_tokens": 90, "completion_tokens": 35},
                            }
                        ),
                        "data: [DONE]\n\n",
                    ]
                )
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/event-stream",
                    "X-LLM-Gateway-Route": "FALLBACK",
                    "X-LLM-Gateway-Fallback-Reason": "text_pattern",
                },
                content=sse.encode("utf-8"),
            )
        return httpx.Response(404)

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    db_pre = PlatformDB(db_path)
    prof = db_pre.create_llm_profile(
        {
            "name": "DeepSeek Stream",
            "format": "openai",
            "model": "deepseek-chat",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-stream-test",
        }
    )
    db_pre.activate_llm_profile(prof["id"])
    db_pre.close()

    orig_from_config = LLMClient.from_config

    def _patched_from_config(cfg: dict[str, Any], *, db: PlatformDB | None = None) -> LLMClient:
        return LLMClient(
            api_key=str(cfg.get("api_key") or ""),
            base_url=str(cfg.get("base_url") or ""),
            model=str(cfg.get("model") or ""),
            db=db,
            api_format=str(cfg.get("format") or "openai"),
            http_client=mock_http,
            gateway_url="http://127.0.0.1:8090/v1",
            use_gateway=True,
            allow_remote=True,
        )

    assert callable(orig_from_config)
    monkeypatch.setattr(
        LLMClient,
        "from_config",
        classmethod(lambda cls, cfg, *, db=None: _patched_from_config(cfg, db=db)),
    )

    app = create_app(db_path=db_path)
    try:
        with TestClient(app) as client:
            conv_resp = client.post("/api/conversations", json={"title": "Stream Test"})
            assert conv_resp.status_code == 201
            cid = conv_resp.json()["id"]

            with client.stream(
                "POST",
                f"/api/conversations/{cid}/messages/stream",
                json={"content": "检查当前任务状态"},
            ) as stream_resp:
                assert stream_resp.status_code == 200
                raw_sse = "".join(stream_resp.iter_text())

            events = _parse_sse_json_events(raw_sse)
            etypes = [e["type"] for e in events]
            assert "user_message" in etypes
            assert "status" in etypes
            assert "route" in etypes
            assert "tool_start" in etypes
            assert "tool_end" in etypes
            assert "usage_update" in etypes
            assert "delta" in etypes
            assert "assistant_message" in etypes
            assert etypes[-1] == "done"

            route_ev = next(e for e in events if e["type"] == "route")
            assert route_ev["route"] == "FALLBACK"
            assert route_ev["fallback_reason"] == "text_pattern"

            tool_end_ev = next(e for e in events if e["type"] == "tool_end")
            assert tool_end_ev["message"]["tool_name"] == "list_tasks"
            assert tool_end_ev["message"]["status"] == "done"
            assert isinstance(tool_end_ev["duration_ms"], int)
            assert tool_end_ev["duration_ms"] >= 0

            done_ev = events[-1]
            assert done_ev["route"] == "FALLBACK"
            assert done_ev["usage"]["turns"] == 1
            assert done_ev["usage"]["input_tokens"] == 145
            assert done_ev["usage"]["output_tokens"] == 47

            detail = client.get(f"/api/conversations/{cid}").json()
            assert detail["conversation"]["turns"] == 1
            assert detail["conversation"]["input_tokens"] == 145
            assert detail["conversation"]["output_tokens"] == 47
            assert detail["conversation"]["last_route"] == "FALLBACK"
            assistant_msgs = [m for m in detail["messages"] if m["role"] == "assistant"]
            assert assistant_msgs[-1]["route"] == "FALLBACK"
            assert "## 审计摘要" in assistant_msgs[-1]["content"]
    finally:
        import asyncio

        asyncio.run(mock_http.aclose())


def test_chat_non_stream_updates_turns_tokens_and_tool_duration(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "nonstream.db")
    with TestClient(app) as client:
        cid = client.post("/api/conversations", json={"title": "Non-stream Test"}).json()["id"]
        resp = client.post(
            f"/api/conversations/{cid}/messages",
            json={"content": "check existing tasks"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["route"] == "LOCAL"
        conv = body["conversation"]
        assert conv["turns"] == 1
        assert conv["input_tokens"] > 0
        assert conv["output_tokens"] > 0
        assert conv["last_route"] == "LOCAL"
        tool_msgs = [m for m in body["messages"] if m["role"] == "tool"]
        assert tool_msgs and isinstance(tool_msgs[0]["duration_ms"], int)


def _setup_mock_llm_stream(
    db_path: Path,
    monkeypatch: Any,
    steps_builder: Any,
) -> httpx.AsyncClient:
    def _sse_line(payload: dict[str, Any]) -> str:
        return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

    step = {"count": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url == "http://127.0.0.1:8090/health":
            return httpx.Response(200, json={"status": "ok"})
        if url == "http://127.0.0.1:8090/v1/chat/completions":
            step["count"] += 1
            chunks = steps_builder(step["count"], _sse_line)
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/event-stream",
                    "X-LLM-Gateway-Route": "PRIMARY",
                },
                content="".join(chunks).encode("utf-8"),
            )
        return httpx.Response(404)

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    db_pre = PlatformDB(db_path)
    prof = db_pre.create_llm_profile(
        {
            "name": "Test Agent",
            "format": "openai",
            "model": "deepseek-chat",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "sk-task-link-test",
        }
    )
    db_pre.activate_llm_profile(prof["id"])
    db_pre.close()

    monkeypatch.setattr(
        LLMClient,
        "from_config",
        classmethod(
            lambda cls, cfg, *, db=None: LLMClient(
                api_key=str(cfg.get("api_key") or ""),
                base_url=str(cfg.get("base_url") or ""),
                model=str(cfg.get("model") or ""),
                db=db,
                api_format=str(cfg.get("format") or "openai"),
                http_client=mock_http,
                gateway_url="http://127.0.0.1:8090/v1",
                use_gateway=True,
                allow_remote=True,
            )
        ),
    )
    return mock_http


def test_chat_explicit_assessment_task_lifecycle_and_assets(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """验证显式 create_assessment_task -> report_finding -> update_assessment_task 全链路联动。"""
    db_path = tmp_path / "explicit_task.db"

    def _steps(step_no: int, sse_line: Any) -> list[str]:
        if step_no == 1:
            tc_args = json.dumps(
                {
                    "name": "Example Web Recon",
                    "target": "example.com",
                    "engine": "agent_recon",
                    "description": "Web & API recon on example.com",
                }
            )
            return [
                sse_line(
                    {
                        "id": "s1",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_create_task",
                                            "type": "function",
                                            "function": {
                                                "name": "create_assessment_task",
                                                "arguments": tc_args,
                                            },
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                ),
                sse_line(
                    {
                        "id": "s1",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                        "usage": {"prompt_tokens": 40, "completion_tokens": 20},
                    }
                ),
                "data: [DONE]\n\n",
            ]
        if step_no == 2:
            # 故意不传 task_id，验证通过对话上下文 engagement_id 自动绑定到任务
            find_args = json.dumps(
                {
                    "task_id": "",
                    "rule_id": "exposed-admin-api",
                    "severity": "high",
                    "title": "Exposed Admin Swagger Endpoint",
                    "location": "https://api.example.com/swagger.json",
                    "evidence": "HTTP 200 public schema",
                }
            )
            upd_args = json.dumps(
                {
                    "task_id": "",
                    "status": "completed",
                    "summary": "发现 api.example.com 与暴露的 Swagger 文档。",
                    "assets": ["api.example.com", "nginx/1.25"],
                }
            )
            return [
                sse_line(
                    {
                        "id": "s2",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_report",
                                            "type": "function",
                                            "function": {
                                                "name": "report_finding",
                                                "arguments": find_args,
                                            },
                                        },
                                        {
                                            "index": 1,
                                            "id": "call_update",
                                            "type": "function",
                                            "function": {
                                                "name": "update_assessment_task",
                                                "arguments": upd_args,
                                            },
                                        },
                                    ]
                                },
                            }
                        ],
                    }
                ),
                sse_line(
                    {
                        "id": "s2",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                        "usage": {"prompt_tokens": 80, "completion_tokens": 35},
                    }
                ),
                "data: [DONE]\n\n",
            ]
        return [
            sse_line(
                {
                    "id": "s3",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "content": "已完成对 example.com 的侦察评估并同步至任务列表。"
                            },
                        }
                    ],
                }
            ),
            sse_line(
                {
                    "id": "s3",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 22},
                }
            ),
            "data: [DONE]\n\n",
        ]

    mock_http = _setup_mock_llm_stream(db_path, monkeypatch, _steps)
    app = create_app(db_path=db_path)
    try:
        with TestClient(app) as client:
            cid = client.post("/api/conversations", json={"title": "Recon Chat"}).json()["id"]
            with client.stream(
                "POST",
                f"/api/conversations/{cid}/messages/stream",
                json={"content": "请帮我侦察 example.com"},
            ) as resp:
                assert resp.status_code == 200
                events = _parse_sse_json_events("".join(resp.iter_text()))

            task_bound_evs = [e for e in events if e["type"] == "task_bound"]
            assert len(task_bound_evs) >= 2
            tid = task_bound_evs[0]["task"]["id"]
            assert events[-1]["active_task"]["id"] == tid
            assert events[-1]["active_task"]["status"] == "completed"

            # 任务列表接口可见
            tasks = client.get("/api/engagements").json()["engagements"]
            assert any(
                t["id"] == tid
                and t["status"] == "completed"
                and t["triage_engine"] == "agent_recon"
                and "api.example.com" in t["summary"]
                for t in tasks
            )

            # 资产图已记录子域与技术栈
            graphs = client.get(f"/api/engagements/{tid}/graphs").json()
            asset_labels = {n["label"] for n in graphs["asset"]["nodes"]}
            assert {"example.com", "api.example.com", "nginx/1.25"}.issubset(asset_labels)

            # 漏洞与凭据已绑定该任务
            findings = client.get(f"/api/engagements/{tid}/findings").json()["findings"]
            assert any(f["rule_id"] == "exposed-admin-api" for f in findings)

            # 会话详情携带 active_task
            conv_detail = client.get(f"/api/conversations/{cid}").json()
            assert conv_detail["active_task"]["id"] == tid
    finally:
        import asyncio

        asyncio.run(mock_http.aclose())


def test_chat_implicit_task_auto_creation_on_security_tool(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """兜底机制：模型未先调 create_assessment_task 而直接调检测工具时，后端自动立项并写入日志流。"""
    db_path = tmp_path / "implicit_task.db"
    sample_log = tmp_path / "app.log"
    sample_log.write_text("2026-12-04 INFO healthy service started\n", encoding="utf-8")

    def _steps(step_no: int, sse_line: Any) -> list[str]:
        if step_no == 1:
            scan_args = json.dumps({"target_path": str(sample_log)})
            return [
                sse_line(
                    {
                        "id": "i1",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_scan_direct",
                                            "type": "function",
                                            "function": {
                                                "name": "logspecter_scan",
                                                "arguments": scan_args,
                                            },
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                ),
                sse_line(
                    {
                        "id": "i1",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                        "usage": {"prompt_tokens": 35, "completion_tokens": 14},
                    }
                ),
                "data: [DONE]\n\n",
            ]
        return [
            sse_line(
                {
                    "id": "i2",
                    "choices": [{"index": 0, "delta": {"content": "已完成直接工具扫描。"}}],
                }
            ),
            sse_line(
                {
                    "id": "i2",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 12},
                }
            ),
            "data: [DONE]\n\n",
        ]

    mock_http = _setup_mock_llm_stream(db_path, monkeypatch, _steps)
    app = create_app(db_path=db_path)
    try:
        with TestClient(app) as client:
            cid = client.post("/api/conversations", json={"title": "Direct Tool Chat"}).json()["id"]
            with client.stream(
                "POST",
                f"/api/conversations/{cid}/messages/stream",
                json={"content": f"直接扫描 {sample_log}"},
            ) as resp:
                assert resp.status_code == 200
                events = _parse_sse_json_events("".join(resp.iter_text()))

            bound_evs = [e for e in events if e["type"] == "task_bound"]
            assert len(bound_evs) == 1
            auto_task = bound_evs[0]["task"]
            tid = auto_task["id"]
            assert auto_task["status"] == "running"
            assert auto_task["triage_engine"] == "repo_audit"

            # 任务列表可见该自动立项的任务
            engs = client.get("/api/engagements").json()["engagements"]
            assert any(e["id"] == tid and e["status"] == "running" for e in engs)

            # 工具执行记录已绑定 engagement_id
            execs = client.get("/api/tool-executions").json()["executions"]
            assert any(
                x["tool_name"] == "logspecter_scan" and x["engagement_id"] == tid for x in execs
            )

            # 任务详情 SSE 事件流已写入 worker_start 与包含入参/输出的 worker_done 日志
            task_events = app.state.db.list_events(tid)
            assert any(
                ev["event_type"] == "worker_start" and ev["actor"] == "PLANNER"
                for ev in task_events
            )
            done_evs = [
                ev
                for ev in task_events
                if ev["event_type"] == "worker_done" and ev["actor"] == "TOOL"
            ]
            assert len(done_evs) == 1
            assert done_evs[0]["payload"]["tool_name"] == "logspecter_scan"
            assert done_evs[0]["payload"]["args"]["target_path"] == str(sample_log)
            assert "output_preview" in done_evs[0]["payload"]
    finally:
        import asyncio

        asyncio.run(mock_http.aclose())


def test_report_finding_verdict_classification_and_historical_backfill(tmp_path: Path) -> None:
    """验证 report_finding 分类映射、历史误标回填与 CONFIRMED 优先排序筛选。"""
    import asyncio

    from logspecter.platform.tools import ToolRunner

    db_path = tmp_path / "findings_cls.db"
    db = PlatformDB(db_path)
    eng = db.create_engagement(
        name="Classification Audit",
        objective="Test verdict mapping",
        target_paths=["example.com"],
        triage_engine="agent_recon",
        status="running",
    )
    tid = eng["id"]

    # 1. 模拟历史硬编码为 CONFIRMED_SECRET (90%) 的旧记录
    db.insert_finding(
        {
            "engagement_id": tid,
            "fingerprint": "legacy-info-1",
            "rule_id": "outdated-js-lib-negative",
            "rule_name": "jQuery is up to date",
            "severity": "info",
            "confidence": "high",
            "confidence_score": 0.9,
            "source": "https://example.com/app.js",
            "line": 1,
            "secret_masked": "jquery-3.7.1",
            "verdict": "CONFIRMED_SECRET",
            "ai_confidence": 90,
            "triage_engine": "tool",
        }
    )
    db.insert_finding(
        {
            "engagement_id": tid,
            "fingerprint": "legacy-scope-2",
            "rule_id": "intel-scope-mismatch",
            "rule_name": "Missing CSP Header (Out of Scope)",
            "severity": "low",
            "confidence": "high",
            "confidence_score": 0.9,
            "source": "https://example.com",
            "line": 1,
            "secret_masked": "no-csp",
            "verdict": "CONFIRMED_SECRET",
            "ai_confidence": 90,
            "triage_engine": "tool",
        }
    )
    db.insert_finding(
        {
            "engagement_id": tid,
            "fingerprint": "legacy-secret-3",
            "rule_id": "stripe-live-secret-key",
            "rule_name": "Stripe Live Key",
            "severity": "critical",
            "confidence": "high",
            "confidence_score": 0.9,
            "source": ".env",
            "line": 1,
            "secret_masked": "sk_live_***",
            "verdict": "CONFIRMED_SECRET",
            "ai_confidence": 90,
            "triage_engine": "tool",
        }
    )
    db.close()

    # 重新打开触发幂等历史修复，并再打开一次验证幂等性
    db2 = PlatformDB(db_path)
    db2.close()
    db3 = PlatformDB(db_path)
    try:
        runner = ToolRunner(db3, tmp_path / "ws")

        # 2. 新上报各种类型的发现
        res_info = asyncio.run(
            runner.execute(
                "report_finding",
                {
                    "task_id": tid,
                    "rule_id": "tech-stack-banner",
                    "severity": "info",
                    "title": "Nginx 1.25 detected",
                    "location": "https://example.com",
                    "evidence": "Server: nginx/1.25",
                },
                engagement_id=tid,
            )
        )
        assert res_info["finding"]["verdict"] == "RECON_NOTE"
        assert res_info["finding"]["finding_type"] == "recon_note"
        assert res_info["finding"]["ai_confidence"] == 0

        res_default = asyncio.run(
            runner.execute(
                "report_finding",
                {
                    "task_id": tid,
                    "rule_id": "cors-wildcard-check",
                    "severity": "medium",
                    "title": "Potential permissive CORS",
                    "location": "https://api.example.com",
                    "evidence": "Access-Control-Allow-Origin: *",
                },
                engagement_id=tid,
            )
        )
        assert res_default["finding"]["verdict"] == "NEEDS_REVIEW"
        assert res_default["finding"]["verdict"] != "CONFIRMED_SECRET"

        idor_hyp = db3.upsert_hypothesis(
            engagement_id=tid,
            hypothesis_type="authz_boundary",
            title="IDOR on /api/orders/{id}",
            location="https://api.example.com/api/orders/1002",
            confidence=75,
        )
        db3.update_hypothesis(
            idor_hyp["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "authz_diff",
                "tool": "auth_matrix",
                "summary": "anonymous read another user's order",
                "data": {"permission_matrix": [{"verdict": "identity_differential"}]},
            },
        )
        db3.update_hypothesis(idor_hyp["id"], critic_verdict="approved", status="confirmed")

        res_vuln = asyncio.run(
            runner.execute(
                "report_finding",
                {
                    "task_id": tid,
                    "rule_id": "idor-order-read",
                    "severity": "high",
                    "finding_type": "confirmed_vuln",
                    "title": "Confirmed IDOR on /api/orders/{id}",
                    "location": "https://api.example.com/api/orders/1002",
                    "evidence": "HTTP 200 returned another user order JSON",
                    "hypothesis_id": idor_hyp["id"],
                },
                engagement_id=tid,
            )
        )
        assert res_vuln["finding"]["verdict"] == "CONFIRMED_VULN"
        assert res_vuln["finding"]["finding_type"] == "confirmed_vuln"

        res_sec = asyncio.run(
            runner.execute(
                "report_finding",
                {
                    "task_id": tid,
                    "rule_id": "verified-aws-key",
                    "severity": "critical",
                    "finding_type": "confirmed_secret",
                    "title": "Active AWS Key",
                    "location": "config.py",
                    "evidence": "STS GetCallerIdentity succeeded",
                },
                engagement_id=tid,
            )
        )
        assert res_sec["finding"]["verdict"] == "CONFIRMED_SECRET"
    finally:
        db3.close()

    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        all_f = client.get("/api/findings").json()["findings"]
        by_fp = {f["fingerprint"]: f for f in all_f}
        assert by_fp["legacy-info-1"]["verdict"] == "RECON_NOTE"
        assert by_fp["legacy-info-1"]["ai_confidence"] == 0
        assert by_fp["legacy-scope-2"]["verdict"] == "RECON_NOTE"
        assert by_fp["legacy-secret-3"]["verdict"] == "CONFIRMED_SECRET"

        # 排序确认：所有 CONFIRMED_* 排在最前面，NEEDS_REVIEW 居中，RECON_NOTE 靠后
        verdicts_order = [f["verdict"] for f in all_f]
        first_review = verdicts_order.index("NEEDS_REVIEW")
        first_recon = verdicts_order.index("RECON_NOTE")
        last_confirmed = max(
            i for i, v in enumerate(verdicts_order) if v in {"CONFIRMED_SECRET", "CONFIRMED_VULN"}
        )
        assert last_confirmed < first_review < first_recon

        confirmed_only = client.get("/api/findings?verdict=CONFIRMED").json()["findings"]
        assert {f["verdict"] for f in confirmed_only} == {"CONFIRMED_SECRET", "CONFIRMED_VULN"}

        recon_only = client.get("/api/findings?verdict=RECON_NOTE").json()["findings"]
        assert len(recon_only) == 3
        assert all(f["verdict"] == "RECON_NOTE" for f in recon_only)


def test_tool_executions_api_filters_pagination_and_usage_counts(tmp_path: Path) -> None:
    """验证 GET /api/tool-executions 的完整字段、筛选、分页与工具累计计数。"""
    db_path = tmp_path / "tool_audit.db"
    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        # 1. 手动执行工具 (source="manual")
        r_manual = client.post("/api/tools/list_tasks/run", json={"args": {}})
        assert r_manual.status_code == 200

        # 2. 对话自动调用工具 (source="chat")
        cid = client.post("/api/conversations", json={"title": "Tool Audit Chat"}).json()["id"]
        r_chat = client.post(
            f"/api/conversations/{cid}/messages",
            json={"content": "check existing tasks"},
        )
        assert r_chat.status_code == 200

        # 3. 绑定任务的手动执行
        eng_id = app.state.db.create_engagement(
            name="Manual Task Target",
            objective="Test task_id filter",
            target_paths=["app.log"],
        )["id"]
        r_task_tool = client.post(
            "/api/tools/list_workspace_files/run",
            json={"args": {"limit": 5}, "task_id": eng_id},
        )
        assert r_task_tool.status_code == 200

        all_res = client.get("/api/tool-executions").json()
        assert all_res["total"] >= 3
        assert all_res["usage_counts"]["list_tasks"] >= 2
        assert all_res["usage_counts"]["list_workspace_files"] >= 1
        first = all_res["executions"][0]
        for field in (
            "id",
            "tool_name",
            "source",
            "conversation_id",
            "task_id",
            "args_json",
            "status",
            "duration_ms",
            "output_preview",
            "created_at",
        ):
            assert field in first

        # 按 source 筛选
        manual_only = client.get("/api/tool-executions?source=manual").json()
        assert manual_only["total"] == 2
        assert all(x["source"] == "manual" for x in manual_only["executions"])

        chat_only = client.get("/api/tool-executions?source=chat").json()
        assert chat_only["total"] >= 1
        assert all(
            x["source"] == "chat" and x["conversation_id"] == cid for x in chat_only["executions"]
        )

        # 按 task_id + tool_name 筛选
        by_task = client.get(
            f"/api/tool-executions?task_id={eng_id}&tool_name=list_workspace_files"
        ).json()
        assert by_task["total"] == 1
        assert by_task["executions"][0]["task_id"] == eng_id

        # 分页验证
        page1 = client.get("/api/tool-executions?limit=1&offset=0").json()
        page2 = client.get("/api/tool-executions?limit=1&offset=1").json()
        assert len(page1["executions"]) == 1
        assert len(page2["executions"]) == 1
        assert page1["executions"][0]["id"] != page2["executions"][0]["id"]


def test_startup_recovers_stale_running_tool_executions(tmp_path: Path) -> None:
    """服务启动时自动将历史遗留的 running 记录修正为 interrupted，不留僵尸状态。"""
    db_path = tmp_path / "stale_running.db"
    db_pre = PlatformDB(db_path)
    stale_1 = db_pre.start_tool_execution(tool_name="http_replay", args={"url": "https://a.test"})
    stale_2 = db_pre.start_tool_execution(tool_name="asset_discover", args={"domain": "b.test"})
    assert db_pre.count_tool_executions(status="running") == 2
    db_pre.close()

    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        running_res = client.get("/api/tool-executions?status=running").json()
        assert running_res["total"] == 0
        assert running_res["executions"] == []

        interrupted_res = client.get("/api/tool-executions?status=interrupted").json()
        assert interrupted_res["total"] == 2
        ids = {x["id"] for x in interrupted_res["executions"]}
        assert ids == {stale_1["id"], stale_2["id"]}
        for row in interrupted_res["executions"]:
            assert row["exit_code"] == 130
            assert "interrupted" in row["output_preview"]

        # 异常筛选应能聚合 interrupted / cancelled / error
        err_group = client.get("/api/tool-executions?status=error").json()
        assert err_group["total"] == 2


def test_chat_stream_sends_sse_keepalive_during_slow_tool(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """耗时工具执行期间后端按心跳间隔输出 `: keepalive`，防止长连接被静默断开。"""
    import time
    from typing import ClassVar

    from logspecter.platform.tools import DEFAULT_REGISTRY, BaseTool, ToolContext

    class SlowKeepaliveTool(BaseTool):
        name = "slow_keepalive_tool"
        description = "Sleeps briefly to trigger SSE keepalive"
        description_zh = "心跳测试慢工具"
        parameters: ClassVar[dict[str, Any]] = {"type": "object", "properties": {}, "required": []}

        def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
            time.sleep(0.22)
            return {"status": "success", "findings_count": 0}

    db_path = tmp_path / "keepalive.db"
    db_pre = PlatformDB(db_path)
    prof = db_pre.create_llm_profile(
        {
            "name": "Keepalive Mock",
            "format": "openai",
            "model": "gpt-4o-mini",
            "base_url": "https://api.example.com/v1",
            "api_key": "sk-keepalive-test",
        }
    )
    db_pre.activate_llm_profile(prof["id"])
    db_pre.close()

    step = {"count": 0}

    class _FakeLLM:
        enabled = True
        model = "gpt-4o-mini"
        last_route = "DIRECT"
        last_fallback_reason = ""

        async def chat_with_tools_stream(self, messages, *, tools, conversation_id):
            step["count"] += 1
            if step["count"] == 1:
                yield {"type": "route", "route": "DIRECT", "fallback_reason": ""}
                yield {
                    "type": "step_complete",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_ka_1",
                            "type": "function",
                            "function": {"name": "slow_keepalive_tool", "arguments": "{}"},
                        }
                    ],
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "route": "DIRECT",
                    "fallback_reason": "",
                }
            else:
                yield {
                    "type": "step_complete",
                    "content": "完成心跳测试。",
                    "tool_calls": [],
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "route": "DIRECT",
                    "fallback_reason": "",
                }

    app = create_app(db_path=db_path, sse_keepalive_seconds=0.05)
    DEFAULT_REGISTRY.register(SlowKeepaliveTool())
    monkeypatch.setattr(app.state.chat_agent, "_build_llm", lambda: _FakeLLM())
    try:
        with TestClient(app) as client:
            cid = client.post("/api/conversations", json={"title": "Keepalive"}).json()["id"]
            with client.stream(
                "POST",
                f"/api/conversations/{cid}/messages/stream",
                json={"content": "run slow_keepalive_tool"},
            ) as resp:
                assert resp.status_code == 200
                raw_sse = "".join(resp.iter_text())

        assert ": keepalive" in raw_sse
        events = _parse_sse_json_events(raw_sse)
        etypes = [e["type"] for e in events]
        assert "tool_end" in etypes
        assert etypes[-1] == "done"
    finally:
        DEFAULT_REGISTRY.unregister("slow_keepalive_tool")
