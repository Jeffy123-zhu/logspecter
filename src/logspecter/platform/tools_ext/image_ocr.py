"""Offline image text recognition for LogSpecter screenshots.

Uses the mature RapidOCR (PaddleOCR models on ONNX Runtime) package instead of
shipping a custom OCR implementation.  Exposes a reusable helper for
``desktop_control`` / ``browser_interact`` screenshots and a standalone
``image_ocr`` tool the agent can call on any saved image.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, ClassVar

from logspecter.platform.tools import BaseTool, ToolContext

_MAX_IMAGE_BYTES = 40 * 1024 * 1024
_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff"}
_OCR_ENGINE: Any = None
_OCR_LOCK = threading.Lock()


def _load_ocr_engine() -> Any:
    global _OCR_ENGINE
    if _OCR_ENGINE is None:
        from rapidocr_onnxruntime import RapidOCR

        _OCR_ENGINE = RapidOCR()
    return _OCR_ENGINE


def _box_to_rect(box: Any, off_x: int = 0, off_y: int = 0) -> list[int] | None:
    try:
        xs = [round(float(point[0])) + off_x for point in box]
        ys = [round(float(point[1])) + off_y for point in box]
        return [min(xs), min(ys), max(xs), max(ys)]
    except Exception:
        return None


def ocr_image_file(
    image_path: str | Path,
    *,
    region: list[int] | tuple[int, ...] | None = None,
    max_lines: int = 120,
    max_chars: int = 6000,
    min_confidence: float = 0.35,
) -> dict[str, Any]:
    """Run RapidOCR on an image (or cropped region) and return text + boxes."""
    path = Path(image_path).expanduser().resolve()
    if not path.is_file():
        return {"status": "error", "error": f"image not found: {path}"}
    if path.suffix.lower() not in _SUFFIXES:
        return {"status": "error", "error": f"unsupported image suffix: {path.suffix}"}
    try:
        if path.stat().st_size > _MAX_IMAGE_BYTES:
            return {"status": "error", "error": "image exceeds 40 MB safety limit"}
        import numpy as np
        from PIL import Image

        with Image.open(path) as source:
            source.load()
            rgb = source.convert("RGB")
        full_width, full_height = rgb.size
        off_x = 0
        off_y = 0
        if region is not None:
            if not isinstance(region, (list, tuple)) or len(region) != 4:
                return {"status": "error", "error": "region must be [left, top, width, height]"}
            left, top, width, height = (int(v) for v in region)
            off_x = max(0, min(full_width - 1, left))
            off_y = max(0, min(full_height - 1, top))
            right = max(off_x + 1, min(full_width, off_x + max(1, width)))
            bottom = max(off_y + 1, min(full_height, off_y + max(1, height)))
            rgb = rgb.crop((off_x, off_y, right, bottom))
        array = np.asarray(rgb)
    except Exception as exc:
        return {"status": "error", "error": f"image load failed: {type(exc).__name__}: {exc}"}

    started = time.perf_counter()
    try:
        with _OCR_LOCK:
            raw, _timings = _load_ocr_engine()(array)
    except Exception as exc:
        return {"status": "error", "error": f"RapidOCR failed: {type(exc).__name__}: {exc}"}
    elapsed_ms = int((time.perf_counter() - started) * 1000)

    parsed: list[dict[str, Any]] = []
    for item in raw or []:
        try:
            box, text, confidence = item[0], str(item[1]).strip(), float(item[2])
        except Exception:
            continue
        if not text or confidence < float(min_confidence):
            continue
        parsed.append(
            {
                "text": text,
                "confidence": round(confidence, 4),
                "bbox": _box_to_rect(box, off_x, off_y),
            }
        )

    lines: list[dict[str, Any]] = []
    used = 0
    truncated = len(parsed) > int(max_lines)
    for item in parsed[: max(1, int(max_lines))]:
        remaining = int(max_chars) - used
        if remaining <= 0:
            truncated = True
            break
        text = item["text"]
        if len(text) > remaining:
            text = text[:remaining]
            truncated = True
        copy = dict(item)
        copy["text"] = text
        lines.append(copy)
        used += len(text) + 1
    return {
        "status": "ok",
        "engine": "RapidOCR",
        "image": str(path),
        "width": full_width,
        "height": full_height,
        "region": list(region) if region is not None else None,
        "line_count": len(lines),
        "text": "\n".join(item["text"] for item in lines),
        "lines": lines,
        "truncated": truncated,
        "elapsed_ms": elapsed_ms,
    }


class ImageOcrTool(BaseTool):
    name = "image_ocr"
    category = "vision"
    description = (
        "Read text from a local screenshot or image with offline RapidOCR (no vision API key). "
        "Returns recognized text plus pixel bounding boxes in reading order. Use this to inspect "
        "what is actually visible on screen/web pages without asking the operator to transcribe; "
        "accepts workspace-relative or absolute paths (png/jpg/webp/bmp/tiff) and an optional "
        "[left, top, width, height] region."
    )
    description_zh = (
        "用离线 RapidOCR 识别本地截图/图片里的文字并返回文本框坐标；用于让只有文本输入的模型"
        "真正“看见”桌面截图与网页画面，不需要额外视觉 API Key。支持 png/jpg/webp/bmp/tiff 和区域裁剪。"
    )
    binary = None
    python_module = "rapidocr_onnxruntime"
    install_hint = "uv pip install --python .venv\\Scripts\\python.exe rapidocr-onnxruntime"
    timeout_seconds = 90
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Image path; absolute or relative to the LogSpecter workspace.",
            },
            "region": {
                "type": "array",
                "items": {"type": "integer"},
                "minItems": 4,
                "maxItems": 4,
                "description": "Optional crop [left, top, width, height] in pixels.",
            },
            "min_confidence": {
                "type": "number",
                "default": 0.35,
                "description": "Discard OCR lines below this confidence (0-1).",
            },
            "max_lines": {"type": "integer", "default": 120},
            "max_chars": {"type": "integer", "default": 6000},
        },
        "required": ["path"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw = str(args.get("path") or "").strip()
        if not raw:
            return {"status": "error", "tool": self.name, "error": "path is required"}
        try:
            target = ctx.resolve_target(raw)
        except Exception:
            target = Path(raw).expanduser()
        result = ocr_image_file(
            target,
            region=args.get("region"),
            max_lines=int(args.get("max_lines", 120)),
            max_chars=int(args.get("max_chars", 6000)),
            min_confidence=float(args.get("min_confidence", 0.35)),
        )
        result.setdefault("tool", self.name)
        return result
