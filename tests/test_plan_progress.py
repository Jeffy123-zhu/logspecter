"""Strict, declarative progress-plan tool + dedicated UI/SSE presentation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from logspecter.platform.chat_agent import ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.plan_state import (
    PLAN_STATUSES,
    PLAN_TOOL_NAME,
    plan_counts,
    validate_plan_snapshot,
)
from logspecter.platform.tools import (
    DEFAULT_REGISTRY,
    ToolRunner,
    UpdatePlanTool,
)


VALID_STEPS = [
    {"title": "核对现有实现", "status": "done"},
    {"title": "实现快照校验与工具", "status": "in_progress"},
    {"title": "运行回归验证", "status": "pending"},
]


def test_plan_tool_has_strict_enum_and_snapshot_schema() -> None:
    tool = UpdatePlanTool()
    parameters = tool.parameters
    assert parameters["additionalProperties"] is False
    assert parameters["required"] == ["steps"]
    assert parameters["properties"]["steps"]["minItems"] == 1
    assert parameters["properties"]["steps"]["maxItems"] == 8
    item = parameters["properties"]["steps"]["items"]
    assert item["required"] == ["title", "status"]
    assert item["additionalProperties"] is False
    assert item["properties"]["status"]["enum"] == list(PLAN_STATUSES)
    public = DEFAULT_REGISTRY.get(PLAN_TOOL_NAME)
    assert isinstance(public, UpdatePlanTool)
    assert public.source == "core"


def test_snapshot_validation_normalizes_and_counts() -> None:
    plan, errors = validate_plan_snapshot(
        {
            "steps": [
                {"title": "  实现\t方案  ", "status": "in_progress"},
                {"title": "回归验证", "status": "pending"},
                {"title": "旧的无关步骤", "status": "skipped"},
                {"title": "失败的探测", "status": "failed"},
            ]
        }
    )
    assert errors == []
    assert plan is not None
    assert plan["steps"][0] == {"title": "实现 方案", "status": "in_progress"}
    counts = plan_counts(plan["steps"])
    assert counts == {
        "pending": 1,
        "in_progress": 1,
        "done": 0,
        "skipped": 1,
        "failed": 1,
        "total": 4,
        "completed": 1,
        "remaining": 2,
    }


def test_snapshot_validation_rejects_schema_violations() -> None:
    bad_payloads = [
        {},  # steps is required
        {"steps": []},  # at least one
        {"steps": [{"title": "x", "status": "completed"}]},  # not in strict enum
        {"steps": [{"title": "x", "status": "done", "extra": "nope"}]},  # extra step field
        {"steps": [{"title": "", "status": "done"}]},
        {"steps": [{"title": "x", "status": "done"}] * 9},
        {"steps": [{"title": "x", "status": "in_progress"}], "delta": True},
    ]
    for payload in bad_payloads:
        plan, errors = validate_plan_snapshot(payload)
        assert plan is None, payload
        assert errors, payload


def test_update_plan_tool_returns_structured_error_without_raising() -> None:
    tool = UpdatePlanTool()
    bad = tool.run({"steps": [{"title": "x", "status": "bogus"}]}, None)  # type: ignore[arg-type]
    assert bad["status"] == "error"
    assert bad["error_code"] == "invalid_plan"
    assert bad["errors"]
    good = tool.run({"steps": VALID_STEPS}, None)  # type: ignore[arg-type]
    assert good["status"] == "success"
    assert good["replaced"] is True
    assert good["steps"] == VALID_STEPS
    assert good["counts"]["total"] == 3


def test_index_has_inline_plan_panel_and_status_styles() -> None:
    path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "logspecter"
        / "platform"
        / "static"
        / "index.html"
    )
    html = path.read_text(encoding="utf-8")
    for marker in (
        'id="chatPlanPanel"',
        'class="chat-stage"',
        "function renderPlanPanel",
        "function getLatestPlan",
        "function getPlanAnchorIndex",
        "function planStatusIcon",
        "function formatPlanStepTitle",
        "ev.type === 'plan_update'",
        "togglePlanCollapsed",
        "planCollapsed: false",
        "chat-plan-body",
        ".chat-plan-step.is-pending",
        ".chat-plan-step.is-in_progress",
        ".chat-plan-step.is-done",
        ".chat-plan-step.is-skipped",
        ".chat-plan-step.is-failed",
        "function buildPlanPanelHtml",
        "ev.tool_name === 'update_plan'",
        "if (i === planAnchor)",
        "livePlanEl",
        "inner.insertBefore(existing, statusBar)",
        "statusBar.style.display = 'none'",
    ):
        assert marker in html, marker
    # The separate right-hand rail is gone: the plan is anchored in the message stream.
    assert 'id="chatPlanRail"' not in html
    assert "chat-plan-rail" not in html


def test_plan_is_inline_borderless_and_uses_original_theme_tokens() -> None:
    path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "logspecter"
        / "platform"
        / "static"
        / "index.html"
    )
    html = path.read_text(encoding="utf-8")
    start = html.index("    /* ── Execution plan: inline, borderless")
    end = html.index("  </style>", start)
    plan_css = html[start:end]
    # Typography-only plan with explicit light/dark tokens; no card surface.
    for token in (
        "--pi-label: #1d1d1f;",
        "--pi-label: #f5f5f7;",
        "--pi-ok: #1f8a4c;",
        "--pi-ok: #34d399;",
        "--pi-active: #0071e3;",
        "--pi-active: #60a5fa;",
    ):
        assert token in plan_css, token
    assert "background: transparent; border: 0; border-radius: 0; box-shadow: none;" in plan_css
    assert "width: 100%; max-width: 100%; align-self: stretch;" in plan_css
    assert ".chat-plan-spinner" in plan_css
    assert ".chat-plan-ring" in plan_css
    assert "@media (prefers-reduced-motion: reduce)" in plan_css
    # Same background and theme as the rest of the app: nothing becomes an overlay.
    assert "backdrop-filter" not in plan_css
    assert "position: absolute" not in plan_css
    assert "flex: 0 0 376px" not in plan_css
    assert "\n    body {" not in plan_css
    # Expanded by default; the user can still fold it away.
    assert "planCollapsed: true" not in html
    assert "state.planCollapsed = !state.planCollapsed" in html


class _FakePlanLLM:
    enabled = True
    model = "fake-plan-model"
    last_route = "DIRECT"
    gateway_url = ""

    def __init__(self) -> None:
        self.calls = 0

    async def chat_with_tools_stream(self, messages: list[dict], **kwargs: Any):
        self.calls += 1
        yield {"type": "route", "route": "DIRECT", "fallback_reason": ""}
        if self.calls == 1:
            tool_calls = [
                {
                    "id": "call_plan_1",
                    "type": "function",
                    "function": {
                        "name": "update_plan",
                        "arguments": json.dumps({"steps": VALID_STEPS}, ensure_ascii=False),
                    },
                },
                {
                    "id": "call_list_1",
                    "type": "function",
                    "function": {"name": "list_tasks", "arguments": "{}"},
                },
            ]
            yield {
                "type": "step_complete",
                "content": "开始执行并更新进度。",
                "input_tokens": 12,
                "output_tokens": 8,
                "route": "DIRECT",
                "fallback_reason": "",
                "finish_reason": "tool_calls",
                "tool_calls": tool_calls,
            }
            return
        yield {
            "type": "step_complete",
            "content": "进度已更新，任务完成。",
            "input_tokens": 10,
            "output_tokens": 6,
            "route": "DIRECT",
            "fallback_reason": "",
            "finish_reason": "stop",
            "tool_calls": [],
        }


def test_update_plan_streams_dedicated_event_no_card_no_task(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "plan.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        agent = ChatAgent(db, runner)
        conv = db.create_conversation(title="plan-test")
        fake_llm = _FakePlanLLM()
        agent._build_llm = lambda: fake_llm  # type: ignore[method-assign]

        async def _collect() -> list[dict[str, Any]]:
            return [ev async for ev in agent.handle_turn_stream(conv["id"], "执行多步开发任务")]

        events = asyncio.run(_collect())
        plan_events = [ev for ev in events if ev.get("type") == "plan_update"]
        assert len(plan_events) == 1
        plan_event = plan_events[0]
        assert plan_event["call_id"] == "call_plan_1"
        assert plan_event["steps"] == VALID_STEPS
        assert plan_event["counts"]["in_progress"] == 1
        assert plan_event["message"]["role"] == "tool"
        assert plan_event["message"]["tool_name"] == PLAN_TOOL_NAME
        assert plan_event["message"]["status"] == "done"

        # update_plan is UI metadata: no generic live tool card and no task bind.
        started = [ev.get("tool_name") for ev in events if ev.get("type") == "tool_start"]
        assert PLAN_TOOL_NAME not in started
        assert "list_tasks" in started
        assert not [ev for ev in events if ev.get("type") == "task_bound"]

        # Persisted as a normal tool message so reload derives the same plan.
        stored = db.list_messages(conv["id"])
        plan_msgs = [
            m for m in stored if m.get("role") == "tool" and m.get("tool_name") == PLAN_TOOL_NAME
        ]
        assert len(plan_msgs) == 1
        payload = plan_msgs[0]["tool_result"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        assert payload["status"] == "success"
        assert payload["steps"] == VALID_STEPS
        assert payload["replaced"] is True
        assert db.get_conversation(conv["id"])["turns"] == 1
    finally:
        runner.shutdown()
        db.close()
