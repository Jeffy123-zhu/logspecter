"""Tests for the BurpSuite embedded-Chromium browser backend."""

from __future__ import annotations

from pathlib import Path

from logspecter.platform import chat_agent
from logspecter.platform.chat_agent import ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolRunner
from logspecter.platform.tools_ext import burp_browser
from logspecter.platform.tools_ext.dual_account_bola import DualAccountBolaTool


def test_burp_browser_env_overrides_and_launch_kwargs(
    monkeypatch, tmp_path: Path
) -> None:
    chrome = (
        tmp_path
        / "BurpSuite"
        / "burpbrowser"
        / "159.0.8154.59"
        / "chrome.exe"
    )
    chrome.parent.mkdir(parents=True)
    chrome.write_bytes(b"fake-browser-exe")
    profile = tmp_path / "pre-wired-browser"
    profile.mkdir()

    monkeypatch.setenv("LOGSPECTER_BURP_BROWSER_EXE", str(chrome))
    monkeypatch.setenv("LOGSPECTER_BURP_BROWSER_PROFILE", str(profile))

    assert burp_browser.find_burp_browser_executable() == str(chrome)
    assert burp_browser.burp_browser_profile_dir() == str(profile)
    assert burp_browser.burp_browser_available() is True
    assert burp_browser.burp_persistent_context_kwargs(
        headless=True,
        proxy_url="http://127.0.0.1:8080",
        viewport={"width": 1366, "height": 860},
    ) == {
        "user_data_dir": str(profile),
        "executable_path": str(chrome),
        "headless": True,
        "ignore_https_errors": True,
        "proxy": {"server": "http://127.0.0.1:8080"},
        "viewport": {"width": 1366, "height": 860},
    }


def test_burp_browser_unavailable_without_install(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("LOGSPECTER_BURP_BROWSER_EXE", raising=False)
    monkeypatch.delenv("BURP_BROWSER_EXE", raising=False)
    monkeypatch.delenv("LOGSPECTER_BURP_BROWSER_PROFILE", raising=False)
    monkeypatch.setenv("APPDATA", str(tmp_path / "no-appdata"))
    monkeypatch.setattr(burp_browser, "_burp_install_roots", lambda: [])

    assert burp_browser.find_burp_browser_executable() is None
    assert burp_browser.burp_browser_profile_dir() == ""
    assert burp_browser.burp_browser_available() is False
    assert burp_browser.burp_persistent_context_kwargs(headless=True) is None


def test_dual_account_burp_policy_in_full_and_compact_prompts(tmp_path: Path) -> None:
    assert "dual_account_bola" in chat_agent._DUAL_ACCOUNT_BURP_PROMPT
    assert "use_burp_browser=true" in chat_agent._DUAL_ACCOUNT_BURP_PROMPT
    assert "pre-wired-browser" in chat_agent._DUAL_ACCOUNT_BURP_PROMPT
    assert "playwright_profile" in chat_agent._DUAL_ACCOUNT_BURP_PROMPT

    db = PlatformDB(tmp_path / "prompt.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        agent = ChatAgent(db, runner)
        conv = db.create_conversation(title="burp prompt")
        tools, is_engineer = agent._select_tools_for_turn(
            conv, "用 dual_account_bola 做双账号越权抓包"
        )
        compact = agent._build_stage_system_prompt(tools, is_engineer=is_engineer)
        full = agent._build_system_prompt()
        assert "Dual-account BOLA / IDOR capture backend" in compact
        assert "Dual-account BOLA / IDOR capture backend" in full
        assert "BurpSuite's embedded Chromium" in compact
        assert "use_burp_browser=true" in compact
        assert len(compact) < len(full) * 0.6
    finally:
        runner.shutdown()
        db.close()


def test_dual_account_capture_exposes_visible_interactive_login_window() -> None:
    """A login capture must opt into a visible Burp browser; status=ok alone is not auth."""
    interactive = DualAccountBolaTool.parameters["properties"]["interactive"]
    assert interactive["type"] == "boolean"
    assert "visible" in interactive["description"].lower()
    assert "interactive=true" in chat_agent._DUAL_ACCOUNT_BURP_PROMPT
    assert "headless" in chat_agent._DUAL_ACCOUNT_BURP_PROMPT
    assert "auth_header_names" in chat_agent._DUAL_ACCOUNT_BURP_PROMPT
