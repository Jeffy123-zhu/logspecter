from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from PIL import Image

from logspecter.platform.tools import DEFAULT_REGISTRY
from logspecter.platform.tools_ext import desktop_control as desktop


class _FakeAutoGUI:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    def size(self) -> tuple[int, int]:
        return (1920, 1080)

    def position(self) -> SimpleNamespace:
        return SimpleNamespace(x=111, y=222)

    def moveTo(self, *args: Any, **kwargs: Any) -> None:
        self.calls.append(("moveTo", args, kwargs))

    def click(self, **kwargs: Any) -> None:
        self.calls.append(("click", kwargs))

    def scroll(self, amount: int, **kwargs: Any) -> None:
        self.calls.append(("scroll", amount, kwargs))

    def write(self, text: str, **kwargs: Any) -> None:
        self.calls.append(("write", text, kwargs))

    def press(self, key: str, **kwargs: Any) -> None:
        self.calls.append(("press", key, kwargs))

    def hotkey(self, *keys: str, **kwargs: Any) -> None:
        self.calls.append(("hotkey", keys, kwargs))


def _ctx(tmp_path: Path) -> Any:
    return SimpleNamespace(workspace_root=tmp_path)


def test_desktop_control_requires_explicit_operator_opt_in(
    monkeypatch: Any, tmp_path: Path
) -> None:
    tool = DEFAULT_REGISTRY.get("desktop_control")
    assert tool is not None
    monkeypatch.delenv("LOGSPECTER_DESKTOP_CONTROL", raising=False)
    monkeypatch.setattr(desktop, "_FLAG_PATH", tmp_path / "missing.enabled")
    res = tool.run({"action": "position"}, _ctx(tmp_path))
    assert res["status"] == "unavailable"
    assert "disabled" in res["error"]
    monkeypatch.setenv("LOGSPECTER_DESKTOP_CONTROL", "0")
    monkeypatch.setattr(desktop, "_FLAG_PATH", tmp_path / "present.enabled")
    (tmp_path / "present.enabled").write_text("1", encoding="utf-8")
    assert tool.run({"action": "position"}, _ctx(tmp_path))["status"] == "unavailable"


def test_desktop_control_dispatches_native_actions_and_batches(
    monkeypatch: Any, tmp_path: Path
) -> None:
    fake = _FakeAutoGUI()
    monkeypatch.setenv("LOGSPECTER_DESKTOP_CONTROL", "1")
    monkeypatch.setattr(desktop, "_import_pyautogui", lambda: fake)
    tool = desktop.DesktopControlTool()
    assert tool.run({"action": "position"}, _ctx(tmp_path))["x"] == 111
    assert (
        tool.run({"action": "move", "x": 10, "y": 20, "duration": 0.1}, _ctx(tmp_path))["status"]
        == "success"
    )
    assert fake.calls[-1] == ("moveTo", (10, 20), {"duration": 0.1})
    tool.run({"action": "click", "x": 30, "y": 40, "button": "right", "clicks": 2}, _ctx(tmp_path))
    assert fake.calls[-1][0] == "click"
    assert fake.calls[-1][1]["button"] == "right"
    assert fake.calls[-1][1]["clicks"] == 2
    tool.run({"action": "scroll", "amount": 120}, _ctx(tmp_path))
    assert fake.calls[-1] == ("scroll", 120, {})
    tool.run({"action": "type", "text": "hello", "interval": 0.01}, _ctx(tmp_path))
    assert fake.calls[-1] == ("write", "hello", {"interval": 0.01})
    tool.run({"action": "press", "key": "enter"}, _ctx(tmp_path))
    assert fake.calls[-1][0] == "press"
    tool.run({"action": "hotkey", "keys": ["ctrl", "s"]}, _ctx(tmp_path))
    assert fake.calls[-1][0] == "hotkey"
    batched = tool.run(
        {
            "steps": [
                {"action": "move", "x": 1, "y": 2, "duration": 0},
                {"action": "wait", "seconds": 0},
            ]
        },
        _ctx(tmp_path),
    )
    assert batched["status"] == "success"
    assert len(batched["results"]) == 2


def test_desktop_control_rejects_unknown_action_and_missing_fields(
    monkeypatch: Any, tmp_path: Path
) -> None:
    monkeypatch.setenv("LOGSPECTER_DESKTOP_CONTROL", "1")
    monkeypatch.setattr(desktop, "_import_pyautogui", lambda: _FakeAutoGUI())
    tool = desktop.DesktopControlTool()
    bad = tool.run({"action": "format_disk"}, _ctx(tmp_path))
    assert bad["status"] == "error"
    assert "unsupported action" in bad["error"]
    missing = tool.run({"action": "move", "x": 1}, _ctx(tmp_path))
    assert missing["status"] == "error"
    assert "x and y" in missing["error"]


def test_desktop_screenshot_returns_ocr_text(monkeypatch: Any, tmp_path: Path) -> None:
    class _ShotGui(_FakeAutoGUI):
        def screenshot(self, **kwargs: Any) -> Any:
            return Image.new("RGB", (32, 24), "white")

    monkeypatch.setenv("LOGSPECTER_DESKTOP_CONTROL", "1")
    monkeypatch.setattr(desktop, "_import_pyautogui", lambda: _ShotGui())
    monkeypatch.setattr(
        desktop,
        "ocr_image_file",
        lambda *a, **k: {
            "status": "ok",
            "text": "Visible page text",
            "line_count": 1,
            "truncated": False,
        },
    )
    tool = desktop.DesktopControlTool()
    result = tool.run({"action": "screenshot", "filename": "shot.png"}, _ctx(tmp_path))
    assert result["status"] == "success"
    assert Path(result["path"]).is_file()
    assert result["ocr_text"] == "Visible page text"
    assert result["ocr_line_count"] == 1
