"""Tests for tool-output folding, finding_regression_diff, and sarif_har_importer."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from logspecter.platform.chat_agent import ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.tools_ext.finding_regression_diff import FindingRegressionDiffTool
from logspecter.platform.tools_ext.sarif_har_importer import SarifHarImporterTool


def test_fold_tool_outputs_preserves_recent_two_rounds_and_folds_older() -> None:
    big_json = json.dumps(
        {
            "status": "success",
            "tool": "asset_discover",
            "items": [{"host": f"h{i}.example.com"} for i in range(80)],
        }
    )
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "start"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c1"}]},
        {"role": "tool", "tool_call_id": "c1", "name": "asset_discover", "content": big_json},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c2"}]},
        {"role": "tool", "tool_call_id": "c2", "name": "url_harvest", "content": "A" * 1500},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c3"}]},
        {"role": "tool", "tool_call_id": "c3", "name": "list_tasks", "content": big_json},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c4"}]},
        {"role": "tool", "tool_call_id": "c4", "name": "list_findings", "content": big_json},
    ]

    folded = ChatAgent._fold_tool_outputs(msgs, keep_recent_rounds=2, max_folded_chars=600)
    # Rounds 1 & 2 folded
    r1 = json.loads(folded[3]["content"])
    assert r1["_folded"] is True
    assert r1["list_counts"]["items"] == 80
    assert len(folded[3]["content"]) <= 600
    assert "[folded url_harvest output" in folded[5]["content"]
    assert len(folded[5]["content"]) <= 600
    # Rounds 3 & 4 untouched
    assert folded[7]["content"] == big_json
    assert folded[9]["content"] == big_json


def _insert_sample_finding(
    db: PlatformDB,
    eng_id: str,
    *,
    fp: str,
    rule_id: str,
    source: str,
    verdict: str,
    severity: str = "high",
    json_path: str = "",
) -> None:
    db.insert_finding(
        {
            "engagement_id": eng_id,
            "fingerprint": fp,
            "rule_id": rule_id,
            "rule_name": rule_id,
            "severity": severity,
            "confidence": "high",
            "confidence_score": 0.9,
            "source": source,
            "line": 10,
            "json_path": json_path,
            "secret_masked": "[MASKED]",
            "verdict": verdict,
        }
    )


def test_finding_regression_diff_and_dedup(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "test.db")
    try:
        eng_base = db.create_engagement(name="base", objective="baseline scan", target_paths=[])
        eng_curr = db.create_engagement(name="curr", objective="current scan", target_paths=[])

        # Persistent (active in both) + duplicate in baseline
        _insert_sample_finding(
            db,
            eng_base["id"],
            fp="b1",
            rule_id="r.auth",
            source="https://api.example.com/v1/users",
            verdict="CONFIRMED_VULN",
        )
        _insert_sample_finding(
            db,
            eng_base["id"],
            fp="b1_dup",
            rule_id="r.auth",
            source="https://api.example.com/v1/users",
            verdict="NEEDS_REVIEW",
        )
        _insert_sample_finding(
            db,
            eng_curr["id"],
            fp="c1",
            rule_id="r.auth",
            source="https://api.example.com/v1/users",
            verdict="CONFIRMED_VULN",
        )

        # Resolved (active in base, missing in curr)
        _insert_sample_finding(
            db,
            eng_base["id"],
            fp="b2",
            rule_id="r.old",
            source="https://api.example.com/v1/old",
            verdict="CONFIRMED_VULN",
        )

        # Regressed (FALSE_POSITIVE in base, active in curr)
        _insert_sample_finding(
            db,
            eng_base["id"],
            fp="b3",
            rule_id="r.reg",
            source="https://api.example.com/v1/reg",
            verdict="FALSE_POSITIVE",
        )
        _insert_sample_finding(
            db,
            eng_curr["id"],
            fp="c3",
            rule_id="r.reg",
            source="https://api.example.com/v1/reg",
            verdict="CONFIRMED_VULN",
        )

        # New (only in curr)
        _insert_sample_finding(
            db,
            eng_curr["id"],
            fp="c4",
            rule_id="r.new",
            source="https://api.example.com/v1/new",
            verdict="NEEDS_REVIEW",
        )

        tool = FindingRegressionDiffTool()
        ctx = SimpleNamespace(db=db, workspace_root=tmp_path)
        res = tool.run(
            {
                "action": "diff",
                "baseline_engagement_id": eng_base["id"],
                "current_engagement_id": eng_curr["id"],
            },
            ctx,  # type: ignore[arg-type]
        )
        assert res["status"] == "success"
        c = res["counts"]
        assert c["baseline_duplicates_collapsed"] == 1
        assert c["new"] == 1
        assert c["persistent"] == 1
        assert c["resolved"] == 1
        assert c["regressed"] == 1
    finally:
        db.close()


def test_sarif_and_har_importer_with_redaction_and_dedup(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "imp.db")
    try:
        eng = db.create_engagement(name="imp", objective="import test", target_paths=[])
        ws = tmp_path / "ws"
        ws.mkdir()

        sarif_path = ws / "scan.sarif"
        sarif_path.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {
                                "driver": {
                                    "name": "Semgrep",
                                    "rules": [{"id": "py.sec.01", "name": "Hardcoded token"}],
                                }
                            },
                            "results": [
                                {
                                    "ruleId": "py.sec.01",
                                    "level": "error",
                                    "message": {
                                        "text": "Found key sk-1234567890abcdef1234567890abcdef in config"
                                    },
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "app/config.py"},
                                                "region": {"startLine": 42},
                                            }
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        har_path = ws / "traffic.har"
        har_path.write_text(
            json.dumps(
                {
                    "log": {
                        "version": "1.2",
                        "entries": [
                            {
                                "request": {
                                    "method": "GET",
                                    "url": "https://app.example.com/api/v1/profile?id=1",
                                    "queryString": [{"name": "id", "value": "1"}],
                                },
                                "response": {
                                    "status": 200,
                                    "content": {"mimeType": "application/json"},
                                },
                            },
                            {
                                "request": {
                                    "method": "GET",
                                    "url": "https://app.example.com/api/v1/profile?id=2",
                                    "queryString": [{"name": "id", "value": "2"}],
                                },
                                "response": {
                                    "status": 200,
                                    "content": {"mimeType": "application/json"},
                                },
                            },
                        ],
                    }
                }
            ),
            encoding="utf-8",
        )

        tool = SarifHarImporterTool()
        ctx = SimpleNamespace(db=db, workspace_root=ws)

        r1 = tool.run({"file_path": "scan.sarif", "engagement_id": eng["id"]}, ctx)  # type: ignore[arg-type]
        assert r1["status"] == "success"
        assert r1["format"] == "sarif"
        assert r1["imported"] == 1

        # Re-importing same SARIF skips duplicate
        r1_again = tool.run({"file_path": "scan.sarif", "engagement_id": eng["id"]}, ctx)  # type: ignore[arg-type]
        assert r1_again["imported"] == 0
        assert r1_again["skipped_duplicates"] == 1

        # HAR import deduplicates same method+host+path
        r2 = tool.run({"file_path": "traffic.har", "engagement_id": eng["id"]}, ctx)  # type: ignore[arg-type]
        assert r2["status"] == "success"
        assert r2["format"] == "har"
        assert r2["imported"] == 1
        assert r2["skipped_duplicates"] == 1

        # Path traversal outside workspace rejected
        r3 = tool.run({"file_path": "../imp.db", "engagement_id": eng["id"]}, ctx)  # type: ignore[arg-type]
        assert r3["status"] == "error"
    finally:
        db.close()


def test_long_text_tool_selection_capped_and_no_union_explosion(tmp_path: Path) -> None:
    from logspecter.platform.tools import DEFAULT_REGISTRY, ToolRunner

    db = PlatformDB(tmp_path / "cap.db")
    try:
        agent = ChatAgent(db, ToolRunner(db, tmp_path / "ws", registry=DEFAULT_REGISTRY))
        pasted_scope = "开始资产面评估 https://app.example.com 。\n" + (
            "子域名枚举端口资产发现补丁代码审计证据假设报告汇总验证注入绕过poc idor " * 25
        )
        chosen, is_eng = agent._select_tools_for_turn(
            {"id": "c-cap", "agent_type": "auto"}, pasted_scope
        )
        assert is_eng is False
        assert len(chosen) <= agent._MAX_TURN_TOOLS
        assert len(chosen) < 25
    finally:
        db.close()


def test_llm_client_records_actual_gateway_model_and_upstream(tmp_path: Path) -> None:
    from logspecter.platform.llm_client import LLMClient

    db = PlatformDB(tmp_path / "rec.db")
    try:
        client = LLMClient(
            api_key="test-key",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai",
            model="gemini-4-neon",
            db=db,
            api_format="gemini",
            allow_remote=True,
        )
        route, reason = client._extract_route_headers(
            {
                "x-llm-gateway-route": "FALLBACK",
                "x-llm-gateway-fallback-reason": "finish_reason:content_filter",
                "x-llm-gateway-model": "deepseek-flash",
                "x-llm-gateway-upstream": "https://api.deepseek.com/v1",
            },
            via_gateway=True,
        )
        assert route == "FALLBACK"
        assert "content_filter" in reason
        client._record(
            purpose="chat",
            req_preview="hi",
            resp_preview="ok",
            usage=SimpleNamespace(prompt_tokens=100, completion_tokens=10),
            latency_ms=50,
            status="success",
        )
        recs = db.list_llm_recordings(limit=1)
        assert recs[0]["model"] == "deepseek-flash"
        assert recs[0]["base_url"] == "https://api.deepseek.com/v1"
    finally:
        db.close()


def test_dual_graph_read_loop_injects_compact_memory(tmp_path: Path) -> None:
    from logspecter.platform.tools import DEFAULT_REGISTRY, ToolRunner

    db = PlatformDB(tmp_path / "graph_mem.db")
    try:
        eng = db.create_engagement(name="gmem", objective="dual graph test", target_paths=[])
        tid = eng["id"]
        db.upsert_graph_assets_batch(
            tid,
            "scope:root",
            ["api.example.com", "admin.example.com", "cdn.example.com"],
            source_label="asset_discover",
            create_root_if_missing=True,
        )
        db.upsert_graph_node(
            tid,
            "exploration",
            "exp:1",
            node_type="hypothesis",
            label="IDOR on /api/v1/orders",
            status="active",
        )
        db.upsert_graph_node(
            tid,
            "exploration",
            "exp:2",
            node_type="hypothesis",
            label="Static CDN XSS",
            status="refuted",
        )
        agent = ChatAgent(db, ToolRunner(db, tmp_path / "ws", registry=DEFAULT_REGISTRY))
        summary = agent._task_state_summary(eng)
        assert "[Working Memory]" in summary
        assert "graph_memory(" in summary
        assert "Static CDN XSS" in summary
        assert "IDOR on /api/v1/orders" in summary
        assert "api.example.com" in summary
    finally:
        db.close()


def test_fold_preserves_task_ids_and_continue_reuses_running_task(tmp_path: Path) -> None:
    import asyncio

    from logspecter.platform.tools import DEFAULT_REGISTRY, ToolRunner

    # 1. Folding list_tasks keeps compact task IDs
    raw_tasks = json.dumps(
        {
            "status": "success",
            "tool": "list_tasks",
            "tasks": [
                {
                    "id": "eng-961d9b272b",
                    "name": "Acme VDP Recon",
                    "status": "running",
                    "objective": "x" * 300,
                }
                for _ in range(5)
            ],
        },
        ensure_ascii=False,
    )
    folded = ChatAgent._summarize_tool_payload(raw_tasks, tool_name="list_tasks", max_chars=600)
    assert "eng-961d9b272b" in folded

    # 2. Saying "继续挖" reuses latest running task instead of creating a dummy task
    db = PlatformDB(tmp_path / "resume.db")
    try:
        real_eng = db.create_engagement(
            name="Acme VDP Recon",
            objective="Recon acme.example",
            target_paths=["https://acme.example"],
            status="running",
        )
        conv = db.create_conversation(title="New Chat", agent_type="auto")
        agent = ChatAgent(db, ToolRunner(db, tmp_path / "ws", registry=DEFAULT_REGISTRY))
        tid, bound, created = asyncio.run(
            agent._ensure_task_for_tool(conv["id"], "arch_radar", {}, "继续挖")
        )
        assert created is False
        assert tid == real_eng["id"]
        assert bound is not None and bound["id"] == real_eng["id"]
    finally:
        db.close()


def test_asset_coverage_tracker_and_token_budget_brake(tmp_path: Path, monkeypatch) -> None:
    from logspecter.platform.tools import DEFAULT_REGISTRY, ToolRunner

    monkeypatch.setenv("LOGSPECTER_TURN_TOKEN_BUDGET", "80000")
    assert ChatAgent._resolve_turn_token_budget() == 80000

    db = PlatformDB(tmp_path / "cov.db")
    try:
        eng = db.create_engagement(name="cov", objective="coverage test", target_paths=[])
        tid = eng["id"]
        db.upsert_inventory_assets(
            engagement_id=tid,
            root_domain="example.com",
            assets=[
                {"asset_type": "host", "value": "alpha.example.com"},
                {"asset_type": "host", "value": "beta.example.com"},
                {"asset_type": "host", "value": "gamma.example.com"},
            ],
            source_tool="asset_discover",
        )
        db.record_tool_execution(
            tool_name="url_harvest",
            args={"target": "https://alpha.example.com"},
            status="success",
            output_preview="ok",
            duration_ms=100,
            engagement_id=tid,
        )
        agent = ChatAgent(db, ToolRunner(db, tmp_path / "ws", registry=DEFAULT_REGISTRY))
        cov = agent._summarize_asset_coverage(tid)
        assert "tested=1/3" in cov
        assert "beta.example.com" in cov
        assert "gamma.example.com" in cov
        assert "alpha.example.com" not in cov
    finally:
        db.close()
