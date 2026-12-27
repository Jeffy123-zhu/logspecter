"""无控制台窗口的一键桌面启动器：拉起 LogSpecter Platform 并打开浏览器。"""

from __future__ import annotations

import contextlib
import ctypes
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

HOST = "127.0.0.1"
PORT_RANGE = range(8000, 8021)
STATE_DIR = Path.home() / ".logspecter"
LOG_PATH = STATE_DIR / "server.log"
STATE_FILE = STATE_DIR / "server.json"


def _platform_health(port: int) -> dict[str, object] | None:
    url = f"http://{HOST}:{port}/api/health"
    try:
        with urllib.request.urlopen(url, timeout=0.6) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("status") == "ok" and "tools_count" in data:
                return data
            return None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def _is_logspecter_healthy(port: int) -> bool:
    return _platform_health(port) is not None


def _expected_tools_count(repo_root: Path, py_exe: str) -> int:
    """从源码注册表计算期望工具数，用于识别仍在跑旧代码的平台实例。"""
    code = "from logspecter.platform.tools import DEFAULT_REGISTRY; print(len(DEFAULT_REGISTRY.list_tools()))"
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        proc = subprocess.run(
            [py_exe, "-c", code],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=25,
            creationflags=creationflags,
        )
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        return int(lines[-1]) if lines else 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


def _expected_build(repo_root: Path, py_exe: str) -> str:
    """源码构建签名，工具数不变但代码有修复时也能触发重启。"""
    code = "from logspecter.platform.build_info import build_signature; print(build_signature())"
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        proc = subprocess.run(
            [py_exe, "-c", code],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=25,
            creationflags=creationflags,
        )
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        return lines[-1] if lines else ""
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""


def _kill_pid(pid: int) -> None:
    if pid <= 0:
        return
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/F"],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=10,
        )


def _is_port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((HOST, port))
            return True
        except OSError:
            return False


def _show_error(message: str) -> None:
    if sys.platform == "win32":
        ctypes.windll.user32.MessageBoxW(0, message, "LogSpecter 启动失败", 0x10)
    else:
        sys.stderr.write(message + "\n")


def _find_running_port() -> int | None:
    if STATE_FILE.is_file():
        try:
            info = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            saved_port = int(info.get("port", 0))
            if saved_port and _is_logspecter_healthy(saved_port):
                return saved_port
        except (ValueError, OSError, TypeError):
            pass
    for port in PORT_RANGE:
        if _is_logspecter_healthy(port):
            return port
    return None


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    venv_python = repo_root / ".venv" / "Scripts" / "python.exe"
    py_exe = str(venv_python) if venv_python.is_file() else sys.executable
    expected_tools = _expected_tools_count(repo_root, py_exe)
    expected_build = _expected_build(repo_root, py_exe)

    existing_port = _find_running_port()
    if existing_port is not None:
        health = _platform_health(existing_port)
        running_tools = int(health.get("tools_count", 0)) if health else 0
        running_build = str(health.get("build", "")) if health else ""
        stale = (expected_tools > 0 and running_tools != expected_tools) or bool(
            expected_build and running_build and running_build != expected_build
        )
        if not stale:
            webbrowser.open(f"http://{HOST}:{existing_port}")
            return 0

        # 运行中的实例仍是旧代码：按 state 文件 pid 停止后重启，确保新工具自动加载
        saved_pid = 0
        with contextlib.suppress(ValueError, OSError, TypeError):
            info = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if int(info.get("port", 0)) == existing_port:
                saved_pid = int(info.get("pid", 0))
        if saved_pid:
            _kill_pid(saved_pid)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not _is_port_free(existing_port):
                time.sleep(0.2)
        if not _is_port_free(existing_port):
            _show_error(
                f"检测到端口 {existing_port} 上仍是旧版本 LogSpecter（tools="
                f"{running_tools}，期望 {expected_tools}），但无法自动停止该进程。\n"
                "请手动结束该进程后重新点击图标。"
            )
            return 1

    preferred_port = existing_port if existing_port and _is_port_free(existing_port) else None
    chosen_port = preferred_port or next((p for p in PORT_RANGE if _is_port_free(p)), None)
    if chosen_port is None:
        _show_error("8000-8020 端口均已被占用，请关闭冲突服务后重试。")
        return 1

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    creationflags = 0
    if sys.platform == "win32":
        creationflags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
        )

    try:
        with open(LOG_PATH, "a", encoding="utf-8", errors="replace") as log_fp:
            proc = subprocess.Popen(
                [py_exe, "-m", "logspecter", "serve", "--host", HOST, "--port", str(chosen_port)],
                cwd=str(repo_root),
                stdin=subprocess.DEVNULL,
                stdout=log_fp,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
                close_fds=True,
            )
    except OSError as exc:
        _show_error(f"无法启动 LogSpecter 后端服务：{exc}")
        return 1

    url = f"http://{HOST}:{chosen_port}"
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if _is_logspecter_healthy(chosen_port):
            with contextlib.suppress(OSError):
                STATE_FILE.write_text(
                    json.dumps({"url": url, "port": chosen_port, "pid": proc.pid}, indent=2),
                    encoding="utf-8",
                )
            webbrowser.open(url)
            return 0
        if proc.poll() is not None:
            break
        time.sleep(0.25)

    _show_error(f"LogSpecter 服务未能在 15 秒内就绪，请检查日志：\n{LOG_PATH}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
