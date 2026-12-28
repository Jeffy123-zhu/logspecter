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


def test_index_has_dedicated_plan_panel_and_status_styles() -> None:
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
        'id="chatPlanRail"',
        'class="chat-stage"',
        "function renderPlanPanel",
        "function getLatestPlan",
        "function planStatusIcon",
        "function formatPlanStepTitle",
        "ev.type === 'plan_update'",
        "togglePlanCollapsed",
        "planCollapsed: true",
        "chat-plan-body",
        ".chat-plan-step.is-pending",
        ".chat-plan-step.is-in_progress",
        ".chat-plan-step.is-done",
        ".chat-plan-step.is-skipped",
        ".chat-plan-step.is-failed",
        "function buildPlanPanelHtml",
        "ev.tool_name === 'update_plan'",
    ):
        assert marker in html, marker


def test_plan_card_is_solid_light_dark_rail_not_an_overlay() -> None:
    path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "logspecter"
        / "platform"
        / "static"
        / "index.html"
    )
    html = path.read_text(encoding="utf-8")
    start = html.index("    /* ── Execution plan: one solid card")
    end = html.index("  </style>", start)
    plan_css = html[start:end]
    # Restrained native surfaces with explicit light and dark tokens.
    assert "--plan-surface: #ffffff;" in plan_css
    assert "--plan-surface: #171b25;" in plan_css
    assert "--plan-ok: #16a34a;" in plan_css
    assert "--plan-ok: #34d399;" in plan_css
    assert "background: var(--plan-surface)" in plan_css
    assert "border-radius: 10px" in plan_css
    assert "box-shadow: var(--plan-shadow)" in plan_css
    # The card takes layout space in a right-hand rail; no floating glass popover.
    assert ".chat-plan-rail[hidden] { display: none; }" in plan_css
    assert "flex: 0 0 376px" in plan_css
    assert "backdrop-filter" not in plan_css
    assert "border-radius: 999px" not in plan_css
    assert "position: absolute" not in plan_css
    # Default state stays quiet; the user can explicitly expand the snapshot.
    assert "planCollapsed: true" in html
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
