"""Regression tests for consistent tool success statuses across backend and UI."""

from pathlib import Path

from logspecter.platform.tools import tool_status_succeeded


def test_tool_status_succeeded_accepts_success_spellings() -> None:
    for value in ("success", "ok", "done", "completed", "passed", " OK "):
        assert tool_status_succeeded(value)

    for value in ("error", "failed", "timeout", "unavailable", "missing_sessions", None, ""):
        assert not tool_status_succeeded(value)


def test_tool_execution_log_maps_ok_to_green_success() -> None:
    html = (
        Path(__file__).parents[1]
        / "src"
        / "logspecter"
        / "platform"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    assert "function isSuccessfulToolStatus(status)" in html
    assert "['success', 'ok', 'done', 'completed', 'passed']" in html
    assert "if (isSuccessfulToolStatus(s)) return '<span class=\"tool-status-pill tool-status-done\">✓ SUCCESS</span>';" in html
    assert "const ok = isSuccessfulToolMessage(m);" in html
    assert "const succeeded = isSuccessfulToolMessage(it);" in html
