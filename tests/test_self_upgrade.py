"""Tests for LogSpecter controlled self-upgrade engine (worktree + gates + hot-reload + rollback)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from logspecter.platform.self_upgrade import (
    SelfUpgradeManager,
    plugin_scaffold_template,
    validate_plugin_name,
)
from logspecter.platform.tools import DEFAULT_REGISTRY
from logspecter.platform.tools_ext.self_upgrade_plugin import SelfUpgradePluginTool


def test_validate_plugin_name_blocks_traversal_and_reserved() -> None:
    assert validate_plugin_name("my_custom_tool") == "my_custom_tool"
    for bad in ("../db", "a/b", "_private", "self_upgrade_plugin", "program_manage", "1bad", ""):
        with pytest.raises(ValueError):
            validate_plugin_name(bad)


def test_stage_rejects_broken_plugin_code(tmp_path: Path) -> None:
    mgr = SelfUpgradeManager(worktree_base=tmp_path / "wt")
    res = mgr.stage(
        plugin_name="broken_demo_probe",
        plugin_code="def broken(:\n    pass\n",
        test_code="def test_x(): assert True\n",
    )
    assert res.status == "failed"
    assert res.gates[0].name == "py_compile"
    assert res.gates[0].passed is False
    mgr.cleanup("broken_demo_probe")


def test_full_lifecycle_stage_apply_hot_reload_and_rollback(tmp_path: Path) -> None:
    mgr = SelfUpgradeManager(worktree_base=tmp_path / "wt")
    tpl = plugin_scaffold_template("demo_self_echo")

    baseline_count = len(DEFAULT_REGISTRY.list_tools())
    assert DEFAULT_REGISTRY.get("demo_self_echo") is None

    # 1. Stage in isolated worktree & pass all 3 gates
    staged = mgr.stage(
        plugin_name=tpl["plugin_name"],
        plugin_code=tpl["plugin_code"],
        test_code=tpl["test_code"],
    )
    assert staged.status == "ready_for_approval", f"gates={staged.gates}"
    assert [g.name for g in staged.gates] == ["py_compile", "contract_and_registry", "pytest"]
    assert all(g.passed for g in staged.gates)
    assert "class DemoSelfEchoTool" in staged.diff

    # 2. Apply without confirm=True must be rejected
    denied = mgr.apply("demo_self_echo", confirm=False)
    assert denied["status"] == "approval_required"
    assert DEFAULT_REGISTRY.get("demo_self_echo") is None

    # 3. Apply with confirm=True merges and hot-reloads into DEFAULT_REGISTRY
    applied = mgr.apply("demo_self_echo", confirm=True, hot_reload=True)
    try:
        assert applied["status"] == "applied"
        assert applied["reloaded"] is True
        assert applied["tools_count"] == baseline_count + 1
        assert DEFAULT_REGISTRY.get("demo_self_echo") is not None
    finally:
        # 4. Rollback restores clean repo & baseline registry
        rb = mgr.rollback("demo_self_echo", hot_reload=True)
        assert rb["status"] == "rolled_back"
        assert rb["tools_count"] == baseline_count
        assert DEFAULT_REGISTRY.get("demo_self_echo") is None


def test_self_upgrade_tool_interface(tmp_path: Path) -> None:
    tool = SelfUpgradePluginTool()
    assert tool.name == "self_upgrade_plugin"
    assert tool.is_installed() is True
    ctx = SimpleNamespace(db=None, workspace_root=tmp_path)
    out = tool.run({"action": "scaffold", "plugin_name": "sample_ping"}, ctx)  # type: ignore[arg-type]
    assert out["status"] == "success"
    assert "class SamplePingTool" in out["plugin_code"]


def test_incremental_worktree_open_read_search_edit_verify(tmp_path: Path) -> None:
    mgr = SelfUpgradeManager(worktree_base=tmp_path / "wt")
    opened = mgr.open_worktree("demo_inc_tool", scaffold=True)
    assert opened["status"] == "success"
    assert opened["scaffolded"] is True

    try:
        read_res = mgr.read_worktree_file(
            "demo_inc_tool", opened["plugin_relpath"], start_line=1, end_line=40
        )
        assert read_res["status"] == "success"
        assert "class DemoIncToolTool" in read_res["content"]

        search_res = mgr.search_worktree("demo_inc_tool", "DemoIncToolTool")
        assert search_res["status"] == "success"
        assert len(search_res["hits"]) >= 1

        edit_res = mgr.edit_worktree_target(
            "demo_inc_tool",
            "plugin",
            'return {"status": "success", "tool": self.name, "input": value}',
            'return {"status": "success", "tool": self.name, "input": value, "edited": True}',
        )
        assert edit_res["status"] == "success"
        assert edit_res["replacements"] == 1

        verified = mgr.verify_worktree("demo_inc_tool")
        assert verified.status == "ready_for_approval", f"gates={verified.gates}"
        assert '"edited": True' in verified.diff
    finally:
        mgr.cleanup("demo_inc_tool")


def test_engineer_mode_tool_slim_and_empty_reply_diagnostic() -> None:
    from logspecter.platform.chat_agent import ChatAgent

    assert ChatAgent._is_engineer_turn({"agent_type": "engineer"}, "hello") is True
    assert ChatAgent._is_engineer_turn({"agent_type": "auto"}, "帮我自我升级一个插件") is True
    assert ChatAgent._is_engineer_turn({"agent_type": "auto"}, "你好") is False

    fake_agent = SimpleNamespace(
        tool_runner=SimpleNamespace(registry=DEFAULT_REGISTRY),
        _ENGINEER_TOOL_NAMES=ChatAgent._ENGINEER_TOOL_NAMES,
        _is_engineer_turn=ChatAgent._is_engineer_turn,
    )
    slim_tools, is_eng = ChatAgent._select_tools_for_turn(
        fake_agent, {"agent_type": "auto"}, "用 self_upgrade_plugin 写个插件"
    )
    assert is_eng is True
    # The slim self-upgrade set now also carries the universal update_plan tool.
    assert 1 <= len(slim_tools) <= 7
    names = {t["function"]["name"] for t in slim_tools}
    assert "self_upgrade_plugin" in names

    diag = ChatAgent._format_empty_reply_diagnostic(
        model="gemini-4-neon",
        finish_reason="content_filter",
        input_tokens=18279,
        output_tokens=0,
        route="PRIMARY",
    )
    assert "content_filter" in diag
    assert "18279" in diag
