"""LogSpecter Native Desktop Application Launcher (pywebview / Edge WebView2).

Starts the local LLM gateway (8090) and LogSpecter platform server (8003) silently
without console windows if they are not already running, opens a persistent native
desktop window pointing at http://127.0.0.1:8003/, and cleanly terminates any
background processes it spawned when the window is closed.
"""

from __future__ import annotations

import atexit
import contextlib
import ctypes
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HOST = "127.0.0.1"
PLATFORM_PORT = 8003
GATEWAY_PORT = 8090
BILI_PORT = 8787
_LOCAL_HTTP_SCHEME = "http"
PLATFORM_URL = urllib.parse.urlunsplit((_LOCAL_HTTP_SCHEME, f"{HOST}:{PLATFORM_PORT}", "/", "", ""))
HEALTH_URL = urllib.parse.urlunsplit(
    (_LOCAL_HTTP_SCHEME, f"{HOST}:{PLATFORM_PORT}", "/api/health", "", "")
)
APP_USER_MODEL_ID = "LogSpecter.Desktop.App"


def _repo_root() -> Path:
    # src/logspecter/desktop.py -> repo root
    return Path(__file__).resolve().parents[2]


def _port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _health_ok(timeout: float = 1.2) -> bool:
    try:
        with urllib.request.urlopen(HEALTH_URL, timeout=timeout) as resp:
            return resp.status == 200
    except (urllib.error.URLError, OSError):
        return False


def _creation_flags() -> int:
    if sys.platform == "win32":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return 0


def _python_exe(repo: Path) -> str:
    venv_py = repo / ".venv" / "Scripts" / "python.exe"
    if venv_py.exists():
        return str(venv_py)
    return sys.executable


class DesktopSupervisor:
    """Manages child processes spawned by the desktop wrapper."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self.spawned: list[subprocess.Popen[bytes]] = []
        self._env = self._build_env()

    def _build_env(self) -> dict[str, str]:
        env = os.environ.copy()
        tooltmp = self.repo / ".tooltmp"
        tooltmp.mkdir(parents=True, exist_ok=True)
        env["TEMP"] = str(tooltmp)
        env["TMP"] = str(tooltmp)
        return env

    def ensure_services(self, *, wait_seconds: float = 20.0) -> bool:
        py = _python_exe(self.repo)
        flags = _creation_flags()

        # 0. Start billion-context proxy if installed globally and not running
        if not _port_open(HOST, BILI_PORT):
            bili_js = (
                Path(os.environ.get("APPDATA", ""))
                / "npm"
                / "node_modules"
                / "billion-context"
                / "dist"
                / "index.js"
            )
            node = shutil.which("node")
            if bili_js.is_file() and node:
                proc = subprocess.Popen(
                    [node, str(bili_js), "start", "--port", str(BILI_PORT)],
                    cwd=str(Path.home()),
                    env=self._env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                )
                self.spawned.append(proc)

        # 1. Start LLM Gateway (8090) if present and not running
        gateway_script = self.repo / "llm_gateway.py"
        if gateway_script.exists() and not _port_open(HOST, GATEWAY_PORT):
            proc = subprocess.Popen(
                [py, str(gateway_script)],
                cwd=str(self.repo),
                env=self._env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            self.spawned.append(proc)

        # 2. Start LogSpecter Platform Server (8003) if not running
        if not _health_ok():
            proc = subprocess.Popen(
                [py, "-m", "logspecter", "serve", "--host", HOST, "--port", str(PLATFORM_PORT)],
                cwd=str(self.repo),
                env=self._env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            self.spawned.append(proc)

        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            if _health_ok():
                return True
            time.sleep(0.25)
        return _health_ok()

    def shutdown(self) -> None:
        for proc in reversed(self.spawned):
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.terminate()
        deadline = time.monotonic() + 3.0
        for proc in reversed(self.spawned):
            if proc.poll() is None:
                rem = max(0.1, deadline - time.monotonic())
                try:
                    proc.wait(timeout=rem)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(OSError):
                        proc.kill()
        self.spawned.clear()


def _set_windows_app_identity_and_icon(ico_path: Path, window_title: str) -> None:
    """Bind native Win32 window titlebar & taskbar icon to logspecter.ico."""
    if sys.platform != "win32" or not ico_path.exists():
        return
    try:
        user32 = ctypes.windll.user32
        hwnd = 0
        for _ in range(20):
            hwnd = user32.FindWindowW(None, window_title)
            if hwnd:
                break
            time.sleep(0.1)
        if not hwnd:
            return
        IMAGE_ICON = 1
        LR_LOADFROMFILE = 0x0010
        LR_DEFAULTSIZE = 0x0040
        WM_SETICON = 0x0080
        hicon_big = user32.LoadImageW(None, str(ico_path), IMAGE_ICON, 48, 48, LR_LOADFROMFILE)
        hicon_small = user32.LoadImageW(None, str(ico_path), IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
        if not hicon_big:
            hicon_big = user32.LoadImageW(
                None, str(ico_path), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE
            )
        if hicon_big:
            user32.SendMessageW(hwnd, WM_SETICON, 1, hicon_big)
        if hicon_small or hicon_big:
            user32.SendMessageW(hwnd, WM_SETICON, 0, hicon_small or hicon_big)
    except Exception:
        pass


def main() -> int:
    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)

    import webview

    repo = _repo_root()
    ico_path = repo / "assets" / "logspecter.ico"
    sup = DesktopSupervisor(repo)
    atexit.register(sup.shutdown)

    ready = sup.ensure_services(wait_seconds=20.0)
    url = PLATFORM_URL if ready else "about:blank"

    storage_dir = repo / ".logspecter-desktop-profile"
    storage_dir.mkdir(parents=True, exist_ok=True)

    window = webview.create_window(
        title="LogSpecter",
        url=url,
        width=1420,
        height=900,
        min_size=(1024, 680),
        resizable=True,
        text_select=True,
        background_color="#09090b",
    )
    if not ready:
        window.load_html(
            "<html><body style='background:#09090b;color:#e4e4e7;font-family:sans-serif;"
            "display:flex;align-items:center;justify-content:center;height:100vh;margin:0'>"
            "<div><h2>LogSpecter 启动超时</h2><p>请检查 8003 端口占用或本地配置。</p></div>"
            "</body></html>"
        )

    window.events.shown += lambda: _set_windows_app_identity_and_icon(ico_path, "LogSpecter")
    window.events.closed += lambda: sup.shutdown()
    start_kwargs: dict[str, object] = {
        "gui": "edgechromium" if sys.platform == "win32" else None,
        "private_mode": False,
        "storage_path": str(storage_dir),
    }
    if ico_path.exists():
        start_kwargs["icon"] = str(ico_path)
    webview.start(**start_kwargs)
    sup.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
