"""Cost controls for the chat agent: stage tool routing, compact prompt, tool-output cap, read-only dedupe."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from logspecter.platform.chat_agent import (
    _TOOL_STAGE_GROUPS,
    DEFAULT_MAX_TOOL_ROUNDS,
    DEFAULT_TOOL_OUTPUT_MAX_CHARS,
    ChatAgent,
)
from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolRunner


def test_default_rounds_stage_routing_and_full_coverage(tmp_path) -> None:
    assert DEFAULT_MAX_TOOL_ROUNDS == 8
    db = PlatformDB(tmp_path / "route.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        agent = ChatAgent(db, runner)
        assert agent.max_tool_rounds == 8
        all_tools = runner.registry.openai_tools()
        all_names = {t["function"]["name"] for t in all_tools}
        covered = set().union(*(set(v) for v in _TOOL_STAGE_GROUPS.values())) | set(
            agent._ENGINEER_TOOL_NAMES
        )
        assert all_names <= covered, f"unrouted tools: {sorted(all_names - covered)}"
        conv = db.create_conversation(title="stage routing")

        recon, is_eng = agent._select_tools_for_turn(
            conv, "对 acme.example 开始资产发现并绘制攻击面"
        )
        assert is_eng is False
        recon_names = {t["function"]["name"] for t in recon}
        assert {"asset_discover", "url_harvest", "arch_radar", "list_assets"} <= recon_names
        assert {"create_assessment_task", "update_assessment_task", "program_manage"} <= recon_names
        assert not (
            {"semgrep_scan", "self_upgrade_plugin", "http_replay", "report_finding"} & recon_names
        )
        assert (
            len(json.dumps(recon, ensure_ascii=False))
            < len(json.dumps(all_tools, ensure_ascii=False)) * 0.5
        )

        code_tools, _ = agent._select_tools_for_turn(
            conv, "帮我审计这个 GitHub 仓库的 patch，做代码审计"
        )
        code_names = {t["function"]["name"] for t in code_tools}
        assert {"git_clone_repo", "git_diff", "semgrep_scan", "read_workspace_file"} <= code_names
        assert not ({"asset_discover", "http_replay", "list_findings"} & code_names)

        web_tools, _ = agent._select_tools_for_turn(
            conv, "用 http_replay 和 auth_matrix 验证这个越权"
        )
        web_names = {t["function"]["name"] for t in web_tools}
        assert {"http_replay", "auth_matrix", "param_probe"} <= web_names
        assert not ({"semgrep_scan", "asset_discover", "read_workspace_file"} & web_names)

        triage_tools, _ = agent._select_tools_for_turn(
            conv, "帮我汇总 findings 做研判，复核 hypotheses"
        )
        triage_names = {t["function"]["name"] for t in triage_tools}
        assert {
            "list_findings",
            "critic_review",
            "retest_findings",
            "list_hypotheses",
        } <= triage_names
        assert not ({"asset_discover", "http_replay", "semgrep_scan"} & triage_names)

        general, _ = agent._select_tools_for_turn(conv, "你好")
        assert {t["function"]["name"] for t in general} == set(_TOOL_STAGE_GROUPS["core"])

        desktop_tools, _ = agent._select_tools_for_turn(
            conv, "请帮我操控电脑桌面：移动鼠标，打开记事本，用键盘输入文字"
        )
        desktop_names = {t["function"]["name"] for t in desktop_tools}
        assert "desktop_control" in desktop_names
        assert "image_ocr" in desktop_names
        assert "desktop_control" not in {t["function"]["name"] for t in general}
        assert "image_ocr" not in {t["function"]["name"] for t in general}

        vision_tools, _ = agent._select_tools_for_turn(
            conv, "帮我截图看看浏览器里的网页长什么样，用 OCR 读出图片文字"
        )
        vision_names = {t["function"]["name"] for t in vision_tools}
        assert {"image_ocr", "browser_interact"} <= vision_names

        # Explicitly naming a tool pulls in its group ("用 list_assets 看看").
        named, _ = agent._select_tools_for_turn(conv, "用 list_assets 看一下")
        assert "list_assets" in {t["function"]["name"] for t in named}

        # Continuation reuses the previous stage for this conversation.
        cont, _ = agent._select_tools_for_turn(conv, "继续")
        assert "asset_discover" in {t["function"]["name"] for t in cont}
    finally:
        runner.shutdown()
        db.close()


def test_compact_stage_prompt_and_parallel_instruction(tmp_path) -> None:
    db = PlatformDB(tmp_path / "prompt.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        agent = ChatAgent(db, runner)
        conv = db.create_conversation(title="prompt")
        tools, is_eng = agent._select_tools_for_turn(conv, "对 example.com 做资产发现和攻击面测绘")
        compact = agent._build_stage_system_prompt(tools, is_engineer=is_eng)
        full = agent._build_system_prompt()
        assert len(compact) < len(full) * 0.6, (len(compact), len(full))
        assert "Parallel read-only calls" in compact and "tool_calls" in compact
        assert "asset_discover" in compact
        assert "semgrep_scan" not in compact
        # The canonical full prompt (used by tests/reference) still lists every tool.
        for tool in runner.registry.openai_tools():
            assert tool["function"]["name"] in full
    finally:
        runner.shutdown()
        db.close()


def test_tool_content_hard_cap_keeps_counts_and_preview() -> None:
    big = {
        "status": "success",
        "tool": "list_assets",
        "count": 50,
        "assets": [
            {
                "id": f"a-{i}",
                "url": f"https://example.com/{i}/" + "x" * 400,
                "meta": {"k": "v" * 300},
            }
            for i in range(50)
        ],
        "next_tool_hints": [{"tool": "nuclei_targeted", "reason": "verify"}],
    }
    raw = json.dumps(big, ensure_ascii=False)
    out = ChatAgent._tool_content_for_model(big, tool_name="list_assets")
    assert len(out) <= DEFAULT_TOOL_OUTPUT_MAX_CHARS == 3500
    assert len(out) < len(raw) / 3
    parsed = json.loads(out)
    assert parsed["_truncated"] is True
    assert parsed["_original_chars"] == len(raw)
    assert parsed["count"] == 50
    assert parsed["assets"]["count"] == 50
    assert 1 <= len(parsed["assets"]["preview"]) <= 8
    assert "_note" in parsed and "paginate" in parsed["_note"]
    small = {"status": "success", "count": 1}
    assert ChatAgent._tool_content_for_model(small) == json.dumps(small, ensure_ascii=False)


def test_readonly_cache_dedupe_and_invalidation(tmp_path) -> None:
    db = PlatformDB(tmp_path / "dedupe.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        agent = ChatAgent(db, runner)
        args = {"limit": 10}
        result = {"status": "success", "count": 3, "assets": [{"id": "a"}]}
        agent._record_tool_cache("c1", "list_assets", args, result)
        dup = agent._duplicate_readonly_result("c1", "list_assets", args)
        assert dup is not None and dup["duplicate"] is True and dup["cached"] is True
        assert dup["count"] == 3
        assert len(json.dumps(dup, ensure_ascii=False)) < 260
        # Different args are a different query.
        assert agent._duplicate_readonly_result("c1", "list_assets", {"limit": 11}) is None
        # Any other (possibly mutating) tool invalidates the cached read-only results.
        agent._record_tool_cache("c1", "report_finding", {"x": 1}, {"status": "success"})
        assert agent._duplicate_readonly_result("c1", "list_assets", args) is None
    finally:
        runner.shutdown()
        db.close()


def test_openai_loop_uses_capped_preview_and_skips_duplicate_readonly_execution(tmp_path) -> None:
    db = PlatformDB(tmp_path / "loop.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        agent = ChatAgent(db, runner)
        conv = db.create_conversation(title="loop")
        eng = db.create_engagement(name="loop", objective="test", target_paths=[], status="running")
        db.update_conversation(conv["id"], active_task_id=eng["id"])

        big = {
            "status": "success",
            "tool": "list_assets",
            "count": 50,
            "assets": [{"id": f"a-{i}", "body": "Z" * 500} for i in range(50)],
        }
        execute_count = {"n": 0}

        async def fake_execute(name, args, **kwargs):
            execute_count["n"] += 1
            return big, 1

        agent._execute_tool_timed = fake_execute  # type: ignore[assignment]

        class _FakeLLM:
            enabled = True
            model = "fake"
            last_route = "DIRECT"
            last_fallback_reason = ""

            def __init__(self) -> None:
                self.calls: list[tuple[list[dict], list]] = []
                self.step = 0

            async def chat_with_tools(self, messages, *, tools, conversation_id):
                self.calls.append(([dict(m) for m in messages], tools))
                self.step += 1
                if self.step <= 2:
                    tc = SimpleNamespace(
                        id=f"call_{self.step}",
                        function=SimpleNamespace(name="list_assets", arguments="{}"),
                    )
                    msg = SimpleNamespace(content="", tool_calls=[tc])
                else:
                    msg = SimpleNamespace(content="done", tool_calls=None)
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=msg, finish_reason="stop")],
                    usage=SimpleNamespace(prompt_tokens=10, completion_tokens=2),
                )

        llm = _FakeLLM()
        created, total_in, total_out = asyncio.run(
            agent._run_openai_loop(conv["id"], llm, user_text="列出已发现的资产")
        )
        assert execute_count["n"] == 1, "identical read-only query must not execute twice"
        assert len(llm.calls) == 3
        assert total_in == 30 and total_out == 6

        # Second call sees the capped preview (not the 25KB+ raw JSON).
        step2_tools = [m for m in llm.calls[1][0] if m.get("role") == "tool"]
        assert len(step2_tools) == 1
        assert len(step2_tools[0]["content"]) <= DEFAULT_TOOL_OUTPUT_MAX_CHARS
        preview = json.loads(step2_tools[0]["content"])
        assert preview["_truncated"] is True and preview["count"] == 50

        # Third call sees both tool messages; the duplicate is only a tiny hint.
        step3_tools = [m for m in llm.calls[2][0] if m.get("role") == "tool"]
        assert len(step3_tools) == 2
        dup = json.loads(step3_tools[1]["content"])
        assert dup["duplicate"] is True and dup["count"] == 50
        assert len(step3_tools[1]["content"]) < 260
        assert created and created[-1]["content"] == "done"
    finally:
        runner.shutdown()
        db.close()
