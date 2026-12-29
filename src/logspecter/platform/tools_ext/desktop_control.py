"""Opt-in local desktop control for LogSpecter (Windows-first).

This is real OS-level mouse/keyboard control, not the isolated Playwright browser.
It stays disabled until the operator explicitly opts in, either with
``LOGSPECTER_DESKTOP_CONTROL=1`` or by creating::

    ~/.logspecter/desktop_control.enabled

Set ``LOGSPECTER_DESKTOP_CONTROL=0`` to force-disable it even if the marker file
exists. PyAutoGUI's FAILSAFE stays enabled: moving the physical pointer to the
top-left corner aborts an automation run.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import time
from pathlib import Path
from typing import Any, ClassVar

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext.image_ocr import ocr_image_file

_INSTALL_HINT = (
    "uv pip install --python .venv\\Scripts\\python.exe pyautogui pillow pygetwindow pyperclip "
    "rapidocr-onnxruntime"
)
_FLAG_PATH = Path.home() / ".logspecter" / "desktop_control.enabled"
_ACTIONS = frozenset(
    {
        "screen_size",
        "position",
        "screenshot",
        "windows",
        "focus_window",
        "move",
        "click",
        "double_click",
        "right_click",
        "drag",
        "scroll",
        "type",
        "press",
        "hotkey",
        "wait",
        "launch",
    }
)
_MAX_STEPS = 20


def desktop_control_enabled() -> bool:
    """Return whether the local operator opted in to real desktop control."""
    raw = os.environ.get("LOGSPECTER_DESKTOP_CONTROL", "").strip().lower()
    if raw in {"0", "false", "off", "no"}:
        return False
    if raw in {"1", "true", "on", "yes"}:
        return True
    try:
        return _FLAG_PATH.is_file()
    except OSError:
        return False


def _import_pyautogui() -> Any:
    import pyautogui

    pyautogui.FAILSAFE = True
    return pyautogui


def _import_pygetwindow() -> Any:
    import pygetwindow

    return pygetwindow


def _int_arg(args: dict[str, Any], key: str, default: int | None = None) -> int | None:
    raw = args.get(key, default)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be an integer") from exc


def _float_arg(args: dict[str, Any], key: str, default: float, low: float, high: float) -> float:
    raw = args.get(key, default)
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be a number") from exc
    return max(low, min(high, value))


def _text_arg(args: dict[str, Any], key: str) -> str:
    value = str(args.get(key) or "")
    if not value:
        raise ValueError(f"{key} is required for this action")
    return value


class DesktopControlTool(BaseTool):
    name = "desktop_control"
    category = "desktop"
    description = (
        "Operate the operator's LOCAL computer with real mouse and keyboard input on Windows. "
        "Opt-in only. Use action=windows to list open windows (with screen bounds), focus_window "
        "to bring one to the foreground, screenshot to save a PNG under the LogSpecter workspace "
        "(returns its path, size, and OCR text recognized by RapidOCR so the model can read what "
        "is on screen), move/click/"
        "double_click/right_click/drag/scroll for pointer input, type for Unicode-safe text "
        "input, press for one key, hotkey for combinations such as ['ctrl','s'], wait, and "
        "launch for a file path, URL, or executable on PATH. You may also pass steps=[...] "
        "with up to 20 action objects to execute sequentially. Coordinates are logical screen "
        "pixels. Only call this for tasks the operator explicitly authorized; stop on unexpected "
        "dialogs or when the pointer hits the top-left FAILSAFE corner."
    )
    description_zh = (
        "本机桌面操控（Windows，需操作者显式开启）：真实鼠标/键盘输入。支持 screen_size/"
        "position/windows/screenshot/focus_window/move/click/double_click/right_click/drag/"
        "scroll/type/press/hotkey/wait/launch，也支持 steps 顺序批处理。"
    )
    install_hint = _INSTALL_HINT
    timeout_seconds = 90
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": sorted(_ACTIONS),
                "description": "Single desktop action to execute.",
            },
            "steps": {
                "type": "array",
                "items": {"type": "object"},
                "maxItems": _MAX_STEPS,
                "description": "Optional ordered batch of action objects (same keys as this schema).",
            },
            "x": {"type": "integer", "description": "Screen X coordinate."},
            "y": {"type": "integer", "description": "Screen Y coordinate."},
            "x1": {"type": "integer", "description": "Drag start X."},
            "y1": {"type": "integer", "description": "Drag start Y."},
            "x2": {"type": "integer", "description": "Drag end X."},
            "y2": {"type": "integer", "description": "Drag end Y."},
            "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
            "clicks": {"type": "integer", "default": 1},
            "interval": {"type": "number", "default": 0.05},
            "duration": {"type": "number", "default": 0.2},
            "amount": {"type": "integer", "description": "Scroll wheel amount; positive is up."},
            "text": {"type": "string", "description": "Text to type/paste."},
            "key": {"type": "string", "description": "Single key, e.g. enter, esc, tab, f5, win."},
            "keys": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Hotkey chord, e.g. ['ctrl','s'].",
            },
            "title": {"type": "string", "description": "Window title substring for focus_window."},
            "seconds": {"type": "number", "description": "Wait duration in seconds."},
            "target": {
                "type": "string",
                "description": "File path, URL, or executable on PATH for launch.",
            },
            "filename": {"type": "string", "description": "Optional screenshot filename."},
            "region": {
                "type": "array",
                "items": {"type": "integer"},
                "minItems": 4,
                "maxItems": 4,
                "description": "Optional screenshot rectangle [left, top, width, height].",
            },
            "paste": {
                "type": "boolean",
                "description": "Force clipboard paste for type (automatic for non-ASCII/newlines).",
            },
            "ocr": {
                "type": "boolean",
                "default": True,
                "description": "For screenshot: recognize visible text with RapidOCR (default True).",
            },
        },
        "required": [],
    }

    def _window_list(self, pgw: Any) -> list[dict[str, Any]]:
        active_title = ""
        try:
            active = pgw.getActiveWindow()
            active_title = str(getattr(active, "title", "") or "")
        except Exception:
            active_title = ""
        out: list[dict[str, Any]] = []
        for win in pgw.getAllWindows():
            title = str(getattr(win, "title", "") or "").strip()
            if not title:
                continue
            try:
                width = int(win.width)
                height = int(win.height)
            except Exception:
                continue
            if width <= 0 or height <= 0:
                continue
            out.append(
                {
                    "title": title[:160],
                    "left": int(getattr(win, "left", 0)),
                    "top": int(getattr(win, "top", 0)),
                    "width": width,
                    "height": height,
                    "minimized": bool(getattr(win, "isMinimized", False)),
                    "active": bool(active_title and title == active_title),
                }
            )
            if len(out) >= 40:
                break
        return out

    def _focus_window(self, pgw: Any, title: str) -> dict[str, Any]:
        matches = [
            w for w in pgw.getWindowsWithTitle(title) if str(getattr(w, "title", "")).strip()
        ]
        if not matches:
            raise ValueError(f"window not found: {title}")
        win = matches[0]
        if bool(getattr(win, "isMinimized", False)):
            win.restore()
            time.sleep(0.25)
        win.activate()
        time.sleep(0.25)
        return {"focused": str(win.title), "left": int(win.left), "top": int(win.top)}

    def _type_text(self, pag: Any, text: str, *, interval: float, paste: bool) -> None:
        use_paste = paste or not text.isascii() or "\n" in text or "\r" in text
        if not use_paste:
            pag.write(text, interval=interval)
            return
        import pyperclip

        try:
            previous = pyperclip.paste()
        except Exception:
            previous = None
        pyperclip.copy(text)
        pag.hotkey("ctrl", "v")
        time.sleep(0.25)
        if previous is not None:
            with contextlib.suppress(Exception):
                pyperclip.copy(previous)

    def _screenshot(self, pag: Any, ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
        region = args.get("region")
        kwargs: dict[str, Any] = {}
        if region is not None:
            if not isinstance(region, list) or len(region) != 4:
                raise ValueError("region must be [left, top, width, height]")
            kwargs["region"] = tuple(int(v) for v in region)
        image = pag.screenshot(**kwargs)
        out_dir = Path(ctx.workspace_root) / "desktop_screenshots"
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_name = str(args.get("filename") or "").strip()
        safe = "".join(ch for ch in Path(raw_name).name if ch.isalnum() or ch in "._-")
        if not safe:
            safe = f"screen-{time.strftime('%Y%m%d-%H%M%S')}.png"
        if not safe.lower().endswith(".png"):
            safe += ".png"
        path = out_dir / safe
        image.save(path)
        result: dict[str, Any] = {
            "path": str(path),
            "width": int(image.width),
            "height": int(image.height),
        }
        if bool(args.get("ocr", True)):
            ocr = ocr_image_file(path, max_lines=120, max_chars=3000)
            if ocr.get("status") == "ok":
                result["ocr_text"] = ocr.get("text", "")
                result["ocr_line_count"] = ocr.get("line_count", 0)
                result["ocr_truncated"] = bool(ocr.get("truncated", False))
            else:
                result["ocr_error"] = ocr.get("error", "OCR failed")
        return result

    def _perform(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        action = str(args.get("action") or "").strip().lower()
        if action not in _ACTIONS:
            raise ValueError(f"unsupported action: {action or '(empty)'}")
        if action == "wait":
            seconds = _float_arg(args, "seconds", 0.5, 0.0, 30.0)
            time.sleep(seconds)
            return {"status": "success", "tool": self.name, "action": action, "slept": seconds}
        if action == "launch":
            target = _text_arg(args, "target")
            if not hasattr(os, "startfile"):
                raise ValueError("launch is only supported on Windows")
            candidate = Path(target).expanduser()
            if not (candidate.exists() or "://" in target or shutil.which(target)):
                raise ValueError(f"launch target not found: {target}")
            os.startfile(target)  # type: ignore[attr-defined]
            return {"status": "success", "tool": self.name, "action": action, "launched": target}

        pag = _import_pyautogui()
        if action == "screen_size":
            w, h = pag.size()
            return {
                "status": "success",
                "tool": self.name,
                "action": action,
                "width": int(w),
                "height": int(h),
            }
        if action == "position":
            pos = pag.position()
            return {
                "status": "success",
                "tool": self.name,
                "action": action,
                "x": int(pos.x),
                "y": int(pos.y),
            }
        if action == "screenshot":
            res = self._screenshot(pag, ctx, args)
            return {"status": "success", "tool": self.name, "action": action, **res}
        if action in {"windows", "focus_window"}:
            pgw = _import_pygetwindow()
            if action == "windows":
                wins = self._window_list(pgw)
                return {
                    "status": "success",
                    "tool": self.name,
                    "action": action,
                    "windows": wins,
                    "count": len(wins),
                }
            res = self._focus_window(pgw, _text_arg(args, "title"))
            return {"status": "success", "tool": self.name, "action": action, **res}

        duration = _float_arg(args, "duration", 0.2, 0.0, 10.0)
        interval = _float_arg(args, "interval", 0.05, 0.0, 1.0)
        button = str(args.get("button") or "left").lower()
        if button not in {"left", "right", "middle"}:
            raise ValueError("button must be left, right or middle")
        if action == "move":
            x, y = _int_arg(args, "x"), _int_arg(args, "y")
            if x is None or y is None:
                raise ValueError("x and y are required for move")
            pag.moveTo(x, y, duration=duration)
        elif action in {"click", "double_click", "right_click"}:
            x, y = _int_arg(args, "x"), _int_arg(args, "y")
            kwargs = {"duration": duration}
            if x is not None and y is not None:
                kwargs.update({"x": x, "y": y})
            if action == "click":
                clicks = max(1, min(5, _int_arg(args, "clicks", 1) or 1))
                pag.click(clicks=clicks, interval=interval, button=button, **kwargs)
            elif action == "double_click":
                pag.doubleClick(interval=interval, button=button, **kwargs)
            else:
                pag.rightClick(**kwargs)
        elif action == "drag":
            x1, y1 = _int_arg(args, "x1"), _int_arg(args, "y1")
            x2, y2 = _int_arg(args, "x2"), _int_arg(args, "y2")
            if None in (x1, y1, x2, y2):
                raise ValueError("x1, y1, x2 and y2 are required for drag")
            pag.moveTo(x1, y1, duration=min(duration, 1.0))
            pag.dragTo(x2, y2, duration=duration, button=button)
        elif action == "scroll":
            amount = _int_arg(args, "amount")
            if amount is None:
                raise ValueError("amount is required for scroll")
            x, y = _int_arg(args, "x"), _int_arg(args, "y")
            if x is not None and y is not None:
                pag.scroll(amount, x=x, y=y)
            else:
                pag.scroll(amount)
        elif action == "type":
            text = _text_arg(args, "text")
            self._type_text(pag, text, interval=interval, paste=bool(args.get("paste", False)))
        elif action == "press":
            key = _text_arg(args, "key")
            presses = max(1, min(20, _int_arg(args, "clicks", 1) or 1))
            pag.press(key, presses=presses, interval=interval)
        elif action == "hotkey":
            raw_keys = args.get("keys")
            if not isinstance(raw_keys, list) or not raw_keys:
                raise ValueError("keys must be a non-empty array for hotkey")
            keys = [str(k).strip() for k in raw_keys if str(k).strip()]
            if not keys or len(keys) > 6:
                raise ValueError("hotkey needs 1-6 keys")
            pag.hotkey(*keys, interval=interval)
        pos = pag.position()
        return {
            "status": "success",
            "tool": self.name,
            "action": action,
            "cursor": [int(pos.x), int(pos.y)],
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        if not desktop_control_enabled():
            return {
                "status": "unavailable",
                "tool": self.name,
                "error": (
                    "Desktop control is disabled. Ask the local operator to opt in by creating "
                    f"{_FLAG_PATH} or setting LOGSPECTER_DESKTOP_CONTROL=1."
                ),
            }
        steps = args.get("steps")
        try:
            if isinstance(steps, list) and steps:
                if len(steps) > _MAX_STEPS:
                    raise ValueError(f"steps is capped at {_MAX_STEPS}")
                results: list[dict[str, Any]] = []
                for index, step in enumerate(steps, start=1):
                    if not isinstance(step, dict):
                        raise ValueError(f"step {index} must be an object")
                    part = self._perform(step, ctx)
                    results.append({"step": index, **part})
                    if str(part.get("status") or "") != "success":
                        return {
                            "status": "error",
                            "tool": self.name,
                            "completed_steps": index - 1,
                            "results": results,
                            "error": f"step {index} failed",
                        }
                return {"status": "success", "tool": self.name, "results": results}
            return self._perform(args, ctx)
        except Exception as exc:
            return {"status": "error", "tool": self.name, "error": f"{type(exc).__name__}: {exc}"}
