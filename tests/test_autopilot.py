"""Tests for Dual-Model Director x Executor Auto-Pilot Orchestrator."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from logspecter.platform.autopilot import (
    AutoPilotConfig,
    AutoPilotOrchestrator,
    parse_director_decision,
)
from logspecter.platform.db import PlatformDB


def test_parse_director_decision_handles_fenced_and_malformed() -> None:
    fenced = """
    Here is my review:
    ```json
    {
      "action": "continue",
      "reason": "还有 2 个高价值上传接口未核验",
      "critique": "第一轮只看了根路径，漏了 /api/upload",
      "next_instruction": "对 /api/upload 做单点权限与参数复核",
      "plain_summary": "已摸清主机，下一轮查上传接口"
    }
    ```
    """
    dec = parse_director_decision(fenced)
    assert dec.action == "continue"
    assert "/api/upload" in dec.next_instruction
    assert "上传" in dec.plain_summary

    # Malformed non-JSON degrades safely to stop
    bad = parse_director_decision("sorry I cannot format json right now")
    assert bad.action == "stop"
    assert bad.next_instruction == ""


def test_autopilot_multi_round_director_relay_and_stop(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "ap_relay.db")
    conv = db.create_conversation(title="AutoPilot Test")
    eng = db.create_engagement(
        name="AP Target",
        objective="autopilot relay test",
        target_paths=["example.com"],
        triage_engine="agent_recon",
    )
    db.update_conversation(conv["id"], active_task_id=eng["id"])

    executor_calls: list[str] = []
    director_calls: list[list[dict[str, Any]]] = []

    class _FakeDirectorLLM:
        enabled = True
        model = "gemini-4-neon"

        async def chat_with_tools(self, messages: list[dict[str, Any]], **kwargs: Any) -> Any:
            director_calls.append(messages)
            assert kwargs.get("tools") is None
            assert kwargs.get("force_fallback") is False
            if len(director_calls) == 1:
                payload = {
                    "action": "continue",
                    "reason": "发现了新子域，需要继续深挖权限边界",
                    "critique": "第一轮找到了 api.example.com，但还没测越权",
                    "next_instruction": "对 api.example.com 跑 auth_matrix 权限核验",
                    "plain_summary": "第 1 轮摸清了接口，第 2 轮查越权。",
                }
            else:
                payload = {
                    "action": "stop",
                    "reason": "高价值面已核验完毕，无进一步收益",
                    "critique": "证据链完整",
                    "next_instruction": "",
                    "plain_summary": "全部检查完毕，未发现越权漏洞。",
                }
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content=json.dumps(payload, ensure_ascii=False))
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=900, completion_tokens=150),
            )

    class _FakeChatAgent:
        def _build_llm(self) -> Any:
            return _FakeDirectorLLM()

        def _get_active_task_for_conv(self, cid: str) -> dict[str, Any] | None:
            return db.get_engagement(eng["id"])

        async def handle_turn_stream(self, cid: str, text: str) -> AsyncIterator[dict[str, Any]]:
            executor_calls.append(text)
            round_no = len(executor_calls)
            # Simulate real DB progress each round so stall brake doesn't trip
            db.upsert_inventory_assets(
                engagement_id=eng["id"],
                root_domain="example.com",
                assets=[
                    {
                        "value": f"host{round_no}.example.com",
                        "url": f"https://host{round_no}.example.com",
                    }
                ],
                source_tool="asset_discover",
            )
            msg = db.add_message(
                cid, role="assistant", content=f"Executor round {round_no} done.", route="FALLBACK"
            )
            yield {"type": "assistant_message", "message": msg}
            yield {
                "type": "done",
                "conversation": db.get_conversation(cid),
                "usage": {"turn_input_tokens": 5000, "turn_output_tokens": 500},
                "route": "FALLBACK",
            }

    pilot = AutoPilotOrchestrator(db, _FakeChatAgent())  # type: ignore[arg-type]

    async def _collect() -> list[dict[str, Any]]:
        out = []
        async for ev in pilot.run_stream(
            conv["id"], "开始全自动测绘", AutoPilotConfig(max_rounds=4)
        ):
            out.append(ev)
        return out

    events = asyncio.run(_collect())
    assert len(executor_calls) == 2
    assert "auth_matrix" in executor_calls[1]
    assert len(director_calls) == 2
    done_ev = [e for e in events if e.get("type") == "done"][-1]
    assert done_ev["autopilot"]["rounds_completed"] == 2
    assert "核验完毕" in done_ev["autopilot"]["stop_reason"]


def test_autopilot_stall_brake_and_budget_brake(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "ap_brakes.db")
    conv = db.create_conversation(title="Brakes Test")

    class _AlwaysContinueDirector:
        enabled = True
        model = "gemini-4-neon"

        async def chat_with_tools(self, messages: list[dict[str, Any]], **kwargs: Any) -> Any:
            payload = {
                "action": "continue",
                "reason": "try again",
                "critique": "keep trying",
                "next_instruction": "retry scan",
                "plain_summary": "trying",
            }
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload)))],
                usage=SimpleNamespace(prompt_tokens=500, completion_tokens=100),
            )

    class _NoProgressAgent:
        def __init__(self, turn_tokens: int) -> None:
            self.turn_tokens = turn_tokens
            self.calls = 0

        def _build_llm(self) -> Any:
            return _AlwaysContinueDirector()

        def _get_active_task_for_conv(self, cid: str) -> dict[str, Any] | None:
            return None

        async def handle_turn_stream(self, cid: str, text: str) -> AsyncIterator[dict[str, Any]]:
            self.calls += 1
            msg = db.add_message(
                cid, role="assistant", content="No new findings.", route="FALLBACK"
            )
            yield {"type": "assistant_message", "message": msg}
            yield {
                "type": "done",
                "conversation": db.get_conversation(cid),
                "usage": {"turn_input_tokens": self.turn_tokens, "turn_output_tokens": 0},
                "route": "FALLBACK",
            }

    # 1. Stall brake: max_stalled_rounds=2 must stop after 2 empty rounds even if max_rounds=5
    agent1 = _NoProgressAgent(turn_tokens=2000)
    pilot1 = AutoPilotOrchestrator(db, agent1)  # type: ignore[arg-type]

    async def _run(p: AutoPilotOrchestrator, cfg: AutoPilotConfig) -> list[dict[str, Any]]:
        return [ev async for ev in p.run_stream(conv["id"], "go", cfg)]

    evs1 = asyncio.run(
        _run(pilot1, AutoPilotConfig(max_rounds=5, max_stalled_rounds=2, token_budget=500_000))
    )
    assert agent1.calls == 2
    assert (
        "连续 2 轮无新增"
        in [e for e in evs1 if e.get("type") == "done"][-1]["autopilot"]["stop_reason"]
    )

    # 2. Token budget brake: stops after 1 round when turn exceeds budget
    agent2 = _NoProgressAgent(turn_tokens=40_000)
    pilot2 = AutoPilotOrchestrator(db, agent2)  # type: ignore[arg-type]
    evs2 = asyncio.run(
        _run(pilot2, AutoPilotConfig(max_rounds=5, max_stalled_rounds=4, token_budget=30_000))
    )
    assert agent2.calls == 1
    assert (
        "预算上限" in [e for e in evs2 if e.get("type") == "done"][-1]["autopilot"]["stop_reason"]
    )
