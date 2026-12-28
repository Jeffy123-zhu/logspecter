"""Strict, declarative progress-plan tool + dedicated UI/SSE presentation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from logspecter.platform.chat_agent import _PROGRESS_PLAN_PROMPT, ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.plan_state import (
    PLAN_STATUSES,
    PLAN_TOOL_NAME,
    PlanProgressTracker,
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


def test_plan_tracker_derives_timing_from_backend_clock_only() -> None:
    tracker = PlanProgressTracker()
    first = tracker.observe(
        [
            {"title": "调查", "status": "in_progress"},
            {"title": "汇总", "status": "pending"},
        ],
        now=100.0,
    )
    assert first[0] == {
        "started_at": 100.0,
        "completed_at": None,
        "duration_ms": None,
        "elapsed_ms": 0,
    }
    assert first[1]["started_at"] is None

    second = tracker.observe(
        [
            {"title": "调查", "status": "done"},
            {"title": "汇总", "status": "in_progress"},
        ],
        now=103.25,
    )
    assert second[0]["started_at"] == 100.0
    assert second[0]["completed_at"] == 103.25
    assert second[0]["duration_ms"] == 3250
    assert second[1]["started_at"] == 103.25
    assert second[1]["completed_at"] is None
    assert second[1]["elapsed_ms"] == 0

    # Repeating the same snapshot never resets original timestamps.
    repeated = tracker.observe(
        [
            {"title": "调查", "status": "done"},
            {"title": "汇总", "status": "in_progress"},
        ],
        now=110.0,
    )
    assert repeated[0]["completed_at"] == 103.25
    assert repeated[0]["duration_ms"] == 3250
    assert repeated[1]["started_at"] == 103.25
    assert repeated[1]["elapsed_ms"] == 6750

    # Restored persisted timing continues from the original start/finish.
    restored = PlanProgressTracker()
    restored.restore(
        [
            {"title": "调查", "status": "done"},
            {"title": "汇总", "status": "in_progress"},
        ],
        second,
    )
    finished = restored.observe(
        [
            {"title": "调查", "status": "done"},
            {"title": "汇总", "status": "done"},
        ],
        now=105.0,
    )
    assert finished[0]["duration_ms"] == 3250
    assert finished[1]["duration_ms"] == 1750
    assert finished[1]["completed_at"] == 105.0

    # A step first observed as done can expose completed_at but never invents
    # a started_at/duration it never actually observed.
    direct = PlanProgressTracker().observe([{"title": "瞬时步骤", "status": "done"}], now=20.0)
    assert direct[0]["started_at"] is None
    assert direct[0]["completed_at"] == 20.0
    assert direct[0]["duration_ms"] is None


def test_plan_prompt_requires_parallel_progress_and_final_cleanup() -> None:
    assert "SAME tool-call round as the real work tool call(s)" in _PROGRESS_PLAN_PROMPT
    assert "Close the loop before your final summary" in _PROGRESS_PLAN_PROMPT
    assert "update_plan`-only cleanup call" in _PROGRESS_PLAN_PROMPT
    assert "never finish a turn with work left marked `in_progress`" in _PROGRESS_PLAN_PROMPT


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
        "function formatPlanDuration",
        "function parsePlanTimings",
        "function isPlanStale",
        "function updatePlanRunningDurations",
        "ev.type === 'plan_update'",
        "togglePlanCollapsed",
        "planCollapsed: false",
        "chat-plan-body",
        ".chat-plan-step.is-pending",
        ".chat-plan-step.is-in_progress",
        ".chat-plan-step.is-done",
        ".chat-plan-step.is-skipped",
        ".chat-plan-step.is-failed",
        ".chat-plan-step.is-stale",
        "chat-plan-step-meta",
        "function buildPlanPanelHtml",
        "ev.tool_name === 'update_plan'",
        "if (i === planAnchor)",
        "livePlanEl",
        "inner.insertBefore(existing, statusBar)",
        "statusBar.style.display = 'none'",
        "step_timings",
        "未更新",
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


def test_tool_trace_is_quiet_by_default_and_reveals_on_demand() -> None:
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
        ".chat-tool-group.is-quiet { display: none; }",
        ".chat-tool-group.is-quiet.is-revealed,",
        ".chat-tool-group.is-quiet.needs-attention { display: flex; }",
        "function syncToolGroupAttention(grp)",
        "function toggleToolGroupVisibility(groupId, btn)",
        "grp.classList.toggle('needs-attention', !!grp.querySelector('.write-approval-card:not(.done)'))",
        'class="chat-tool-group is-quiet" id="${esc(groupId)}"',
        "lastToolGroup = { id: groupId, count: batch.length };",
        "inner.querySelectorAll('.chat-tool-group.is-quiet').forEach(syncToolGroupAttention);",
        "liveToolGroup.className = 'chat-tool-group is-quiet';",
        "syncToolGroupAttention(liveToolGroup);",
        "syncToolGroupAttention(card.closest('.chat-tool-group'));",
        'data-tool-count="${nTools}" aria-expanded="false"',
        "toolGroupId = '', toolCount = 0",
        "liveToolGroup ? liveToolGroupId : ''",
        "liveToolGroup ? liveToolGroupItems.length : 0",
        "if (reveal) grp.scrollIntoView({ behavior: 'smooth', block: 'nearest' });",
    ):
        assert marker in html, marker
    assert "liveToolGroup.className = 'chat-tool-group';" not in html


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
        timings = plan_event["step_timings"]
        assert len(timings) == 3
        assert timings[0]["started_at"] is None
        assert timings[0]["completed_at"] is not None
        assert timings[0]["duration_ms"] is None
        assert isinstance(timings[1]["started_at"], float)
        assert timings[1]["completed_at"] is None
        assert timings[1]["elapsed_ms"] >= 0
        assert timings[2]["started_at"] is None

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
        assert payload["step_timings"] == timings
        assert db.get_conversation(conv["id"])["turns"] == 1
    finally:
        runner.shutdown()
        db.close()
