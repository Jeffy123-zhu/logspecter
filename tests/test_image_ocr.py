"""Unit tests for the RapidOCR-backed screenshot reading tool."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from PIL import Image

from logspecter.platform.tools import DEFAULT_REGISTRY
from logspecter.platform.tools_ext import image_ocr


class _FakeEngine:
    def __init__(self) -> None:
        self.last_shape: tuple[int, ...] = ()

    def __call__(self, array: Any) -> tuple[list[Any], list[float]]:
        self.last_shape = tuple(array.shape)
        return (
            [
                [[[2, 2], [70, 2], [70, 18], [2, 18]], "Example Domain", 0.99],
                [[[5, 25], [80, 25], [80, 38], [5, 38]], "More information...", 0.91],
                [[[5, 40], [80, 40], [80, 52], [5, 52]], "noise", 0.2],
            ],
            [0.01],
        )


def _ctx(tmp_path: Path) -> Any:
    return SimpleNamespace(
        workspace_root=tmp_path,
        repos_dir=tmp_path / "repos",
        resolve_target=lambda raw: tmp_path / raw,
    )


def test_image_ocr_tool_registered_and_reads_text(
    monkeypatch: Any, tmp_path: Path
) -> None:
    tool = DEFAULT_REGISTRY.get("image_ocr")
    assert tool is not None
    assert DEFAULT_REGISTRY.load_errors == {}
    path = tmp_path / "screen.png"
    Image.new("RGB", (200, 100), "white").save(path)
    fake = _FakeEngine()
    monkeypatch.setattr(image_ocr, "_load_ocr_engine", lambda: fake)
    result = tool.run({"path": "screen.png", "min_confidence": 0.35}, _ctx(tmp_path))
    assert result["status"] == "ok"
    assert result["line_count"] == 2
    assert result["text"].splitlines() == ["Example Domain", "More information..."]
    assert result["lines"][0]["bbox"] == [2, 2, 70, 18]
    assert "noise" not in result["text"]


def test_image_ocr_region_crop_offsets_boxes_and_honors_limits(
    monkeypatch: Any, tmp_path: Path
) -> None:
    tool = image_ocr.ImageOcrTool()
    path = tmp_path / "screen.png"
    Image.new("RGB", (200, 100), "white").save(path)
    fake = _FakeEngine()
    monkeypatch.setattr(image_ocr, "_load_ocr_engine", lambda: fake)
    result = tool.run(
        {
            "path": str(path),
            "region": [10, 20, 50, 30],
            "max_lines": 1,
            "max_chars": 7,
        },
        _ctx(tmp_path),
    )
    assert fake.last_shape == (30, 50, 3)
    assert result["line_count"] == 1
    assert result["text"] == "Example"
    assert result["truncated"] is True
    assert result["lines"][0]["bbox"] == [12, 22, 80, 38]


def test_image_ocr_rejects_missing_or_non_image(tmp_path: Path) -> None:
    tool = image_ocr.ImageOcrTool()
    missing = tool.run({"path": "nope.png"}, _ctx(tmp_path))
    assert missing["status"] == "error"
    text = tmp_path / "note.txt"
    text.write_text("hello", encoding="utf-8")
    unsupported = tool.run({"path": str(text)}, _ctx(tmp_path))
    assert unsupported["status"] == "error"
    assert "unsupported image suffix" in unsupported["error"]
