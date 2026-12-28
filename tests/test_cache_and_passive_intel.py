"""Tests for Prefix-Stable Prompt Caching + Passive Cyberspace Asset Intel (FOFA/Shodan/Quake)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from logspecter.platform.chat_agent import ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.llm_client import _extract_cache_hit_tokens
from logspecter.platform.tools import ToolContext, ToolRegistry, ToolRunner
from logspecter.platform.tools_ext.passive_asset_intel import PassiveAssetIntelTool


def test_prefix_cache_system_prompt_stays_immutable_across_state_changes(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "cache_test.db")
    registry = ToolRegistry()
    runner = ToolRunner(db, tmp_path / "ws", registry=registry)
    agent = ChatAgent(db, runner)

    conv = db.create_conversation(title="cache test")
    eng = db.create_engagement(
        name="Cache Target",
        objective="cache stability test",
        target_paths=["example.com"],
        triage_engine="agent_recon",
    )
    db.update_conversation(conv["id"], active_task_id=eng["id"])
    db.add_message(conv["id"], role="user", content="帮我测绘 example.com")
    db.add_message(conv["id"], role="assistant", content="正在测绘。")
    db.add_message(conv["id"], role="user", content="继续查看状态")

    tools, is_eng = agent._select_tools_for_turn(conv, "帮我测绘 example.com")
    # Tool list must be canonically sorted by function name for stable JSON prefix
    names = [t["function"]["name"] for t in tools]
    assert names == sorted(names)

    msgs_before = agent._build_oai_history(conv["id"], available_tools=tools, is_engineer=is_eng)

    # Mutate engagement DB state (add assets)
    db.upsert_inventory_assets(
        engagement_id=eng["id"],
        root_domain="example.com",
        assets=[
            {"value": "api.example.com", "url": "https://api.example.com", "asset_type": "host"}
        ],
        source_tool="asset_discover",
    )

    msgs_after = agent._build_oai_history(conv["id"], available_tools=tools, is_engineer=is_eng)

    # System prompt at index 0 MUST be byte-for-byte identical so KV prefix cache hits!
    assert msgs_before[0]["role"] == "system"
    assert msgs_before[0]["content"] == msgs_after[0]["content"]
    assert "[Working Memory]" not in msgs_after[0]["content"]

    # Earlier history turns (index 1, 2) MUST also stay byte-for-byte identical
    assert msgs_before[1] == msgs_after[1]
    assert msgs_before[2] == msgs_after[2]

    # Dynamic [Working Memory] MUST be attached to the latest user message and reflect updated state
    assert msgs_after[-1]["role"] == "user"
    assert "[Runtime Context]" in msgs_after[-1]["content"]
    assert "[Working Memory]" in msgs_after[-1]["content"]
    assert "api.example.com" in msgs_after[-1]["content"] or "assets=1" in msgs_after[-1]["content"]


def test_extract_cache_hit_tokens_across_providers() -> None:
    # DeepSeek format
    assert _extract_cache_hit_tokens(SimpleNamespace(prompt_cache_hit_tokens=18500)) == 18500
    assert _extract_cache_hit_tokens({"prompt_cache_hit_tokens": 9200}) == 9200
    # OpenAI / Gemini format
    assert (
        _extract_cache_hit_tokens(
            SimpleNamespace(prompt_tokens_details=SimpleNamespace(cached_tokens=14200))
        )
        == 14200
    )
    assert _extract_cache_hit_tokens({"prompt_tokens_details": {"cached_tokens": 6400}}) == 6400
    # Anthropic format
    assert _extract_cache_hit_tokens({"cache_read_input_tokens": 7700}) == 7700
    # Empty / None
    assert _extract_cache_hit_tokens(None) == 0
    assert _extract_cache_hit_tokens(SimpleNamespace(prompt_tokens=100)) == 0


def test_fold_tool_outputs_respects_cache_preserve_threshold() -> None:
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "go"},
        {"role": "tool", "name": "list_assets", "content": "x" * 1500},
        {"role": "assistant", "content": "next"},
        {"role": "tool", "name": "list_assets", "content": "y" * 200},
        {"role": "assistant", "content": "next2"},
        {"role": "tool", "name": "list_assets", "content": "z" * 200},
    ]
    # Under 24k watermark -> untouched to preserve KV prefix cache
    preserved = ChatAgent._fold_tool_outputs(msgs, keep_recent_rounds=2, min_total_chars=24000)
    assert preserved[2]["content"] == "x" * 1500
    # With threshold=0 (default) -> older tool output folded
    folded = ChatAgent._fold_tool_outputs(msgs, keep_recent_rounds=2, min_total_chars=0)
    assert len(folded[2]["content"]) < 700


def test_passive_asset_intel_unconfigured_graceful(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for var in ("FOFA_EMAIL", "FOFA_KEY", "SHODAN_API_KEY", "QUAKE_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    tool = PassiveAssetIntelTool()
    db = PlatformDB(tmp_path / "unconf.db")
    ctx = ToolContext(db=db, workspace_root=tmp_path, repos_dir=tmp_path / "repos")
    res = tool.run({"domain": "example.com"}, ctx)
    assert res["status"] == "unconfigured"
    assert res["total_unique_assets"] == 0
    assert res["sources"]["fofa"]["status"] == "unconfigured"
    assert res["sources"]["shodan"]["status"] == "unconfigured"
    assert res["sources"]["quake"]["status"] == "unconfigured"


def test_passive_asset_intel_fofa_shodan_quake_dedup_and_persist(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("FOFA_EMAIL", "ops@example.com")
    monkeypatch.setenv("FOFA_KEY", "SECRET_FOFA_KEY_123")
    monkeypatch.setenv("SHODAN_API_KEY", "SECRET_SHODAN_KEY_456")
    monkeypatch.setenv("QUAKE_API_KEY", "SECRET_QUAKE_KEY_789")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "fofa.info" in url:
            return httpx.Response(
                200,
                json={
                    "error": False,
                    "size": 2,
                    "results": [
                        [
                            "https://api.example.com",
                            "1.2.3.4",
                            "443",
                            "https",
                            "API Portal",
                            "nginx",
                        ],
                        ["admin.example.com:8443", "1.2.3.5", "8443", "https", "Admin", "envoy"],
                    ],
                },
            )
        if "api.shodan.io" in url:
            return httpx.Response(
                200,
                json={
                    "total": 1,
                    "matches": [
                        {
                            "ip_str": "1.2.3.4",
                            "port": 443,
                            "hostnames": ["api.example.com"],
                            "product": "nginx",
                            "http": {"title": "API Portal"},
                            "_shodan": {"module": "https"},
                        }
                    ],
                },
            )
        if "quake.360.net" in url:
            return httpx.Response(
                200,
                json={
                    "code": 0,
                    "data": [
                        {
                            "ip": "1.2.3.6",
                            "port": 8080,
                            "service": {
                                "name": "http",
                                "http": {
                                    "host": "dev.example.com",
                                    "title": "Dev Console",
                                    "server": "caddy",
                                },
                            },
                        }
                    ],
                    "meta": {"pagination": {"total": 1}},
                },
            )
        return httpx.Response(404)

    class _MockPassiveTool(PassiveAssetIntelTool):
        def _build_client(self, *, timeout: float) -> Any:
            return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    db = PlatformDB(tmp_path / "intel.db")
    eng = db.create_engagement(
        name="Intel Test",
        objective="passive asset intel",
        target_paths=["example.com"],
        triage_engine="agent_recon",
    )
    ctx = ToolContext(
        db=db, workspace_root=tmp_path, repos_dir=tmp_path / "repos", engagement_id=eng["id"]
    )

    res = _MockPassiveTool().run({"domain": "example.com"}, ctx)
    assert res["status"] == "ok"
    # api.example.com:443 returned by both FOFA and Shodan -> merged into 1 unique asset
    assert res["total_unique_assets"] == 3
    assert res["persisted_to_inventory"] == 3

    api_row = next(a for a in res["assets"] if a["host"] == "api.example.com")
    assert set(api_row["sources"]) == {"fofa", "shodan"}

    # Verify DB persistence
    stored = db.list_inventory_assets(engagement_id=eng["id"])
    stored_hosts = {a["value"] for a in stored}
    assert {"api.example.com", "admin.example.com", "dev.example.com"}.issubset(stored_hosts)

    # Verify zero secret leakage in output
    dumped = json.dumps(res)
    assert "SECRET_FOFA_KEY_123" not in dumped
    assert "SECRET_SHODAN_KEY_456" not in dumped
    assert "SECRET_QUAKE_KEY_789" not in dumped


def test_smart_stage_model_routing_splits_tools_and_summary() -> None:
    # Active BOLA / recon / auto-verify turns -> DeepSeek (zero content_filter + 90% cache)
    assert (
        ChatAgent._should_prefer_deepseek_for_turn("启动双账号越权审计 dual_account_bola", [])
        is True
    )
    assert ChatAgent._should_prefer_deepseek_for_turn("对当前任务全量开扫", []) is True
    assert (
        ChatAgent._should_prefer_deepseek_for_turn("AI 自动验收所有 needs_human 线索", []) is True
    )
    # Pure summary & next-step advice turns -> Gemini Primary
    assert ChatAgent._should_prefer_deepseek_for_turn("用大白话总结现状并给下一步建议", []) is False
    assert ChatAgent._should_prefer_deepseek_for_turn("目前进度怎么样，下一步怎么选", []) is False
