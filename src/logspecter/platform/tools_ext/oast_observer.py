"""Interactsh 带外（OAST）回调会话管理插件（oast_observer）。

补齐黑盒 DAST 中 **异步无回显** 观测盲区：SSRF、Webhook 回连、盲 XXE、DNS 解析链、
邮件/短信触发等场景不会在 HTTP 响应中回显结果，只能通过带外回调确认。

能力：

- 封装 ``interactsh-client`` 会话生命周期（公共节点或自建 server + token）；
- ``generate_callback_url(tag)``：为每个探测动作生成带唯一关联标识的临时回调地址；
- ``poll_interactions(session_id)``：拉取异步回连记录（协议、源 IP、时间戳、请求摘要），
  并以 ``findings`` 结构化返回，可直接被 http_replay / nuclei_targeted / 其他 DAST 工具复用。

实现要点：

- 单例 ``OastManager`` 在进程内维护若干会话，后台线程逐行消费 ``interactsh-client -json``
  的 stdout/stderr 合并流；会话空闲超过 ``interactsh.session_ttl`` 自动回收；
- 进程结束时通过 ``atexit`` 统一 terminate，避免残留僵尸进程；
- 所有对外文本在工具层经 ``LogSpecter`` 多重脱敏后输出。

其他插件可直接调用模块级函数：

.. code-block:: python

    from logspecter.platform.tools_ext.oast_observer import generate_callback_for_tool

    cb = generate_callback_for_tool("ssrf-profile-url", ctx=ctx)
    # cb["callback_url"] -> https://<id>.oast.pro/ssrf-profile-url-1a2b3c4d
"""

from __future__ import annotations

import atexit
import contextlib
import json
import re
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, ClassVar

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._config import (
    get_section,
    load_toolchain_config,
    resolve_binary,
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_BARE_PAYLOAD_RE = re.compile(r"^([a-z0-9]{10,64}\.(?:[a-z0-9-]+\.)+[a-z]{2,24})$", re.IGNORECASE)
_URL_PAYLOAD_RE = re.compile(
    r"(?<![a-z0-9])([a-z0-9]{10,64}(?:\.[a-z0-9-]+)*\.(?:oast\.(?:pro|live|site|online|fun|me)|"
    r"interact\.sh|oastify\.com))(?![a-z0-9])",
    re.IGNORECASE,
)
_SAFE_TAG_RE = re.compile(r"[^a-z0-9]+")
_INTERACTION_PROTOCOLS = {"dns", "http", "https", "smtp", "ldap", "ftp", "responder", "smb", "rdp"}

_MAX_SESSIONS_HARD_CAP = 8
_MAX_INTERACTIONS_PER_SESSION = 500
_MAX_PREVIEW_CHARS = 1600


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _now() -> float:
    return time.time()


def _safe_tag(tag: str, fallback: str = "oast") -> str:
    cleaned = _SAFE_TAG_RE.sub("-", (tag or "").strip().lower()).strip("-")
    return (cleaned or fallback)[:32]


def _host_of(url: str) -> str:
    raw = (url or "").strip()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    return raw.split("/", 1)[0].split("?", 1)[0].strip().lower()


def _try_json(line: str) -> dict[str, Any] | None:
    text = line.strip()
    if not text.startswith("{"):
        return None
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _request_summary(raw_request: str) -> str:
    for line in (raw_request or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:300]
    return ""


@dataclass
class _OastSession:
    session_id: str
    server: str
    token: str
    proc: Any = None
    base_url: str = ""
    started_at: float = field(default_factory=_now)
    last_used: float = field(default_factory=_now)
    seq: int = 0
    alive: bool = True
    exit_note: str = ""
    callbacks: dict[str, dict[str, Any]] = field(default_factory=dict)
    interactions: list[dict[str, Any]] = field(default_factory=list)
    log_tail: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)


class OastManager:
    """进程内 Interactsh 会话管理器（线程安全，单例使用）。"""

    def __init__(self) -> None:
        self._sessions: dict[str, _OastSession] = {}
        self._lock = threading.RLock()
        self._closed = False

    # ---------------------------------------------------------------- session
    def start_session(
        self,
        *,
        server: str = "",
        token: str = "",
        poll_interval: int = 5,
        wait_seconds: float = 20.0,
        max_sessions: int = 4,
        config: dict[str, Any] | None = None,
        ctx: Any = None,
    ) -> dict[str, Any]:
        """启动（或复用）一个 interactsh-client 会话，等待其公布回调域名。"""
        cfg = get_section(config, "interactsh") if config is not None else {}
        if not cfg:
            cfg = get_section(load_toolchain_config(ctx), "interactsh")
        server = (server or str(cfg.get("server") or "")).strip()
        token = (token or str(cfg.get("token") or "")).strip()
        max_sessions = max(
            1, min(_MAX_SESSIONS_HARD_CAP, int(max_sessions or cfg.get("max_sessions") or 4))
        )
        poll_interval = max(2, min(60, int(poll_interval or 5)))

        with self._lock:
            self._cleanup_locked(ttl=float(cfg.get("session_ttl") or 900))
            for session in self._sessions.values():
                if session.alive and session.server == server and session.token == token:
                    session.last_used = _now()
                    return self._session_state(session, reused=True)
            if len(self._sessions) >= max_sessions:
                oldest = min(
                    self._sessions.values(),
                    key=lambda s: (s.alive, s.last_used),
                )
                self._terminate(oldest)

            binary = resolve_binary("interactsh-client", config=config, ctx=ctx)
            if not binary:
                return {
                    "status": "error",
                    "error": (
                        "宿主机未检测到 interactsh-client，安装建议: "
                        "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
                    ),
                }

            cmd = [binary, "-json", "-duc", "-n", "1", "-pi", str(poll_interval)]
            if server:
                cmd.extend(["-s", server])
            if token:
                cmd.extend(["-t", token])

            session_id = f"oast-{secrets.token_hex(4)}"
            session = _OastSession(session_id=session_id, server=server, token=token)
            try:
                session.proc = _spawn_client(cmd)
            except OSError as exc:
                return {"status": "error", "error": f"interactsh-client 启动失败: {exc}"}
            self._sessions[session_id] = session

        reader = threading.Thread(
            target=self._reader_loop,
            args=(session,),
            name=f"logspecter-oast-{session_id}",
            daemon=True,
        )
        reader.start()

        deadline = _now() + max(3.0, min(60.0, float(wait_seconds or 20.0)))
        while _now() < deadline:
            with session.lock:
                if session.base_url:
                    break
                if not session.alive:
                    break
            time.sleep(0.2)

        with session.lock:
            state = self._session_state(session, reused=False)
            if not session.base_url:
                self._terminate_locked(session)
                state["status"] = "error"
                state["error"] = (
                    "未能获取 interactsh 回调域名（检查网络连通性或自建 server/token 配置）"
                    + (
                        f"；客户端日志: {' | '.join(session.log_tail[-3:])}"
                        if session.log_tail
                        else ""
                    )
                )
                return state
            state["status"] = "success"
            return state

    def _session_state(self, session: _OastSession, *, reused: bool) -> dict[str, Any]:
        return {
            "status": "success",
            "session_id": session.session_id,
            "base_url": session.base_url,
            "server": session.server or "official-public",
            "token_configured": bool(session.token),
            "reused": reused,
            "alive": session.alive,
            "uptime_seconds": round(_now() - session.started_at, 1),
            "callbacks_issued": len(session.callbacks),
            "interactions_received": len(session.interactions),
        }

    # ------------------------------------------------------------ observation
    def generate_callback_url(
        self,
        tag: str,
        *,
        session_id: str = "",
        wait_seconds: float = 0.0,
        config: dict[str, Any] | None = None,
        ctx: Any = None,
    ) -> dict[str, Any]:
        """生成带唯一关联标识的临时回调地址。"""
        with self._lock:
            session = self._pick_session(session_id)
        if session is None:
            started = self.start_session(wait_seconds=wait_seconds, config=config, ctx=ctx)
            if started.get("status") != "success":
                return started
            with self._lock:
                session = self._sessions.get(str(started["session_id"]))
        assert session is not None

        with session.lock:
            session.last_used = _now()
            if not session.base_url:
                return {
                    "status": "error",
                    "error": "会话尚未取得回调域名，请稍后重试或重新 start_session",
                    "session_id": session.session_id,
                }
            slug = _safe_tag(tag)
            token = secrets.token_hex(4)
            callback_url = f"{session.base_url.rstrip('/')}/{slug}-{token}"
            host = _host_of(session.base_url)
            record = {
                "tag": tag or slug,
                "slug": slug,
                "token": token,
                "callback_url": callback_url,
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            session.callbacks[token] = record
            return {
                "status": "success",
                "session_id": session.session_id,
                "tag": tag or slug,
                "correlation_token": token,
                "callback_url": callback_url,
                "raw_callback_url": f"{session.base_url.rstrip('/')}/",
                "dns_callback_host": f"{token}.{host}" if host else "",
                "match_hints": [token, slug],
                "note": (
                    "HTTP 类回调优先使用 callback_url（路径携带唯一 token）；dns_callback_host "
                    "仅在自建 Interactsh 服务端支持通配子域时可精确关联，否则请以 correlation_token "
                    "在交互记录中出现为匹配依据。"
                ),
            }

    def poll_interactions(
        self,
        *,
        session_id: str = "",
        since_seq: int = 0,
        wait_seconds: float = 0.0,
        limit: int = 100,
        config: dict[str, Any] | None = None,
        ctx: Any = None,
    ) -> dict[str, Any]:
        """拉取异步回连记录（可选长轮询等待新事件）。"""
        with self._lock:
            session = self._pick_session(session_id)
        if session is None:
            return {
                "status": "error",
                "error": "没有可用的 OAST 会话，请先执行 action=start_session 或 action=generate_callback",
                "interactions": [],
                "findings_count": 0,
            }

        deadline = _now() + max(0.0, min(60.0, float(wait_seconds or 0.0)))
        with session.cond:
            session.last_used = _now()
            while session.seq <= max(0, int(since_seq)) and _now() < deadline:
                session.cond.wait(timeout=min(1.0, max(0.05, deadline - _now())))
            items = [
                item for item in session.interactions if int(item["seq"]) > max(0, int(since_seq))
            ]
            last_seq = session.seq
        items = items[-max(1, min(200, int(limit or 100))) :]
        return {
            "status": "success",
            "session_id": session.session_id,
            "since_seq": int(since_seq),
            "last_seq": last_seq,
            "wait_seconds": float(wait_seconds or 0.0),
            "protocols": sorted({str(i["protocol"]) for i in items if i.get("protocol")}),
            "findings_count": len(items),
            "interactions": items,
            "alive": session.alive,
        }

    def stop_session(self, session_id: str = "") -> dict[str, Any]:
        with self._lock:
            session = self._pick_session(session_id)
            if session is None:
                return {"status": "error", "error": "未找到指定 OAST 会话"}
            state = self._session_state(session, reused=False)
            self._terminate(session)
            state["status"] = "success"
            state["alive"] = False
            return state

    def status(self, session_id: str = "") -> dict[str, Any]:
        with self._lock:
            if session_id:
                session = self._sessions.get(session_id)
                if session is None:
                    return {"status": "error", "error": f"未知会话: {session_id}"}
                return {
                    "status": "success",
                    "sessions": [self._session_state(session, reused=False)],
                }
            return {
                "status": "success",
                "sessions_count": len(self._sessions),
                "sessions": [self._session_state(s, reused=False) for s in self._sessions.values()],
            }

    def close_all(self) -> None:
        with self._lock:
            self._closed = True
            for session in list(self._sessions.values()):
                self._terminate(session)

    # ---------------------------------------------------------------- internals
    def _pick_session(self, session_id: str) -> _OastSession | None:
        if session_id:
            return self._sessions.get(session_id)
        live = [s for s in self._sessions.values() if s.alive]
        if not live:
            return None
        return max(live, key=lambda s: s.last_used)

    def _cleanup_locked(self, ttl: float) -> None:
        if ttl <= 0:
            return
        cutoff = _now() - ttl
        for session in list(self._sessions.values()):
            if session.last_used < cutoff and session.proc is not None:
                self._terminate(session)

    def _terminate(self, session: _OastSession) -> None:
        self._terminate_locked(session)

    def _terminate_locked(self, session: _OastSession) -> None:
        self._sessions.pop(session.session_id, None)
        proc = session.proc
        session.proc = None
        with session.cond:
            session.alive = False
            session.cond.notify_all()
        if proc is None:
            return
        with contextlib.suppress(Exception):
            proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except Exception:
            with contextlib.suppress(Exception):
                proc.kill()

    def _reader_loop(self, session: _OastSession) -> None:
        proc = session.proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                self._ingest_line(session, line)
        except Exception as exc:  # pragma: no cover - 读线程兜底
            with session.lock:
                session.log_tail.append(f"reader-error: {type(exc).__name__}: {exc}")
        finally:
            try:
                exited = proc.poll() is not None
            except Exception:
                exited = True
            if exited:
                with session.cond:
                    session.alive = False
                    session.cond.notify_all()

    def _ingest_line(self, session: _OastSession, raw_line: str) -> None:
        """解析一行 interactsh-client 输出（注册信息 / 交互 JSON / 日志）。"""
        line = _strip_ansi(raw_line).strip()
        if not line:
            return

        obj = _try_json(line)
        if obj is not None:
            protocol = str(obj.get("protocol") or "").strip().lower()
            if protocol and (
                protocol in _INTERACTION_PROTOCOLS or obj.get("raw-request") or obj.get("full-id")
            ):
                self._record_interaction(session, obj, protocol)
                return
            for key in ("url", "domain", "callback", "full-id", "unique-id"):
                value = str(obj.get(key) or "").strip()
                if not value:
                    continue
                candidate = value if "://" in value else f"https://{value}"
                host = _host_of(candidate)
                if "." in host and len(host.split(".")[0]) >= 8:
                    self._set_base_url(session, f"https://{host}")
                    return
            # 可能是 JSON 化日志（例如 {"message": ...}）
            message = str(obj.get("message") or "").strip()
            if message:
                with session.lock:
                    session.log_tail.append(message[:300])
                    session.log_tail = session.log_tail[-20:]
                self._maybe_register_from_text(session, message)
            return

        if self._maybe_register_from_text(session, line):
            return
        with session.lock:
            session.log_tail.append(line[:300])
            session.log_tail = session.log_tail[-20:]

    def _maybe_register_from_text(self, session: _OastSession, text: str) -> bool:
        bare = _BARE_PAYLOAD_RE.match(text)
        if bare:
            self._set_base_url(session, f"https://{bare.group(1).lower()}")
            return True
        match = _URL_PAYLOAD_RE.search(text)
        if match:
            self._set_base_url(session, f"https://{match.group(1).lower()}")
            return True
        # 自建 Interactsh server：按配置的 server host 动态匹配回调域名
        server_host = _host_of(session.server)
        if server_host and server_host in text.lower():
            dynamic = re.search(
                r"([a-z0-9]{8,64}(?:\.[a-z0-9-]+)*\." + re.escape(server_host) + r")(?![a-z0-9])",
                text,
                re.IGNORECASE,
            )
            if dynamic:
                self._set_base_url(session, f"https://{dynamic.group(1).lower()}")
                return True
        return False

    def _set_base_url(self, session: _OastSession, base_url: str) -> None:
        with session.cond:
            if not session.base_url:
                session.base_url = base_url.rstrip("/")
            session.cond.notify_all()

    def _record_interaction(
        self, session: _OastSession, obj: dict[str, Any], protocol: str
    ) -> None:
        raw_request = str(obj.get("raw-request") or "")
        full_id = str(obj.get("full-id") or obj.get("unique-id") or "")
        remote = str(obj.get("remote-address") or obj.get("remote_address") or "")
        timestamp = str(obj.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        haystack = f"{full_id}\n{raw_request}\n{obj.get('input') or ''}".lower()

        tags: list[str] = []
        with session.cond:
            for token, record in session.callbacks.items():
                if token and token in haystack:
                    for key in ("tag", "slug"):
                        value = str(record.get(key) or "")
                        if value and value not in tags:
                            tags.append(value)
            if not tags:
                for record in session.callbacks.values():
                    slug = str(record.get("slug") or "")
                    if slug and slug in haystack:
                        for key in ("tag", "slug"):
                            value = str(record.get(key) or "")
                            if value and value not in tags:
                                tags.append(value)
            session.seq += 1
            item = {
                "seq": session.seq,
                "protocol": protocol,
                "full_id": full_id,
                "remote_address": remote,
                "timestamp": timestamp,
                "request_summary": _request_summary(raw_request),
                "tags": sorted(set(tags)),
                "tool": str(obj.get("tool") or ""),
                "raw_request_preview": raw_request[:_MAX_PREVIEW_CHARS],
                "raw_response_preview": str(obj.get("raw-response") or "")[:_MAX_PREVIEW_CHARS],
            }
            session.interactions.append(item)
            if len(session.interactions) > _MAX_INTERACTIONS_PER_SESSION:
                del session.interactions[:-_MAX_INTERACTIONS_PER_SESSION]
            session.cond.notify_all()


def _spawn_client(cmd: list[str]) -> Any:
    """启动 interactsh-client 子进程（独立函数便于离线单元测试注入假进程）。"""
    creationflags = 0
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        creationflags = subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    return subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        shell=False,
        creationflags=creationflags,
    )


_MANAGER: OastManager | None = None
_MANAGER_LOCK = threading.Lock()


def get_manager() -> OastManager:
    """返回进程内 OAST 会话管理器单例。"""
    global _MANAGER
    if _MANAGER is None:
        with _MANAGER_LOCK:
            if _MANAGER is None:
                _MANAGER = OastManager()
    assert _MANAGER is not None
    return _MANAGER


def reset_manager() -> None:
    """销毁单例（测试用）。"""
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is not None:
            _MANAGER.close_all()
        _MANAGER = None


def generate_callback_for_tool(
    tag: str, *, ctx: Any = None, session_id: str = ""
) -> dict[str, Any] | None:
    """供其他 DAST 工具复用的回调地址生成接口（失败返回 ``None``）。"""
    try:
        res = get_manager().generate_callback_url(tag, session_id=session_id, ctx=ctx)
    except Exception:
        return None
    return res if res.get("status") == "success" else None


def poll_interactions_for_tool(
    session_id: str = "", *, since_seq: int = 0, ctx: Any = None
) -> list[dict[str, Any]]:
    """供其他 DAST 工具复用的交互拉取接口。"""
    try:
        res = get_manager().poll_interactions(session_id=session_id, since_seq=since_seq, ctx=ctx)
    except Exception:
        return []
    return list(res.get("interactions") or [])


atexit.register(lambda: _MANAGER.close_all() if _MANAGER is not None else None)


class OastObserverTool(BaseTool):
    name = "oast_observer"
    category = "dast"
    description = (
        "Interactsh out-of-band (OAST) callback manager for async blind vulnerabilities. "
        "Actions: start_session (public server or self-hosted `server`+`token`), generate_callback "
        "(returns a unique callback URL carrying a correlation token for SSRF/webhook/blind-XSS payloads), "
        "poll (long-polls DNS/HTTP/SMTP interaction records with protocol, source IP, timestamp and "
        "request summary), stop_session, status. Use whenever a request may not echo its effect "
        "(SSRF, webhook fetch, blind XXE, DNS rebinding) and record confirmed callbacks as evidence."
    )
    description_zh = (
        "Interactsh 带外（OAST）回调管理插件：start_session / generate_callback / poll / stop_session；"
        "生成带唯一关联标识的回调地址并轮询 DNS/HTTP/SMTP 异步回连记录（协议、源 IP、时间戳、请求摘要），"
        "用于补齐 SSRF、Webhook 回连、盲 XXE 等无回显盲区观测。"
    )
    binary = "interactsh-client"
    install_hint = (
        "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest "
        "(https://github.com/projectdiscovery/interactsh)"
    )
    timeout_seconds = 75
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["start_session", "generate_callback", "poll", "stop_session", "status"],
                "description": "OAST session action",
            },
            "tag": {
                "type": "string",
                "default": "",
                "description": "Correlation tag for generate_callback (e.g., 'ssrf-avatar-url')",
            },
            "session_id": {
                "type": "string",
                "default": "",
                "description": "Target OAST session id (defaults to the most recently used session)",
            },
            "server": {
                "type": "string",
                "default": "",
                "description": "Self-hosted Interactsh server URL (empty = official public nodes)",
            },
            "token": {
                "type": "string",
                "default": "",
                "description": "Authentication token for the self-hosted Interactsh server",
            },
            "wait_seconds": {
                "type": "number",
                "default": 0,
                "description": "Long-poll wait for new interactions or session registration (0-60)",
            },
            "since_seq": {
                "type": "integer",
                "default": 0,
                "description": "Only return interactions with seq greater than this value",
            },
            "limit": {
                "type": "integer",
                "default": 100,
                "description": "Maximum interactions returned (1-200)",
            },
        },
        "required": ["action"],
    }

    def is_installed(self) -> bool:
        return resolve_binary(self.binary) is not None

    def missing_binaries(self) -> list[str]:
        return [] if self.is_installed() else [self.binary]

    def _cfg(self, ctx: ToolContext) -> dict[str, Any]:
        return load_toolchain_config(ctx)

    def _wait(self, args: dict[str, Any]) -> float:
        raw = args.get("wait_seconds", 0)
        try:
            return max(0.0, min(60.0, float(raw)))
        except (TypeError, ValueError):
            return 0.0

    def _limit(self, args: dict[str, Any]) -> int:
        try:
            return max(1, min(200, int(args.get("limit", 100))))
        except (TypeError, ValueError):
            return 100

    def _redact_interactions(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cleaned: list[dict[str, Any]] = []
        for item in items:
            entry = dict(item)
            for key in ("request_summary", "raw_request_preview", "raw_response_preview"):
                if entry.get(key):
                    entry[key] = self.redact_text(str(entry[key]))
            cleaned.append(entry)
        return cleaned

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        action = str(args.get("action") or "").strip().lower()
        if action not in {"start_session", "generate_callback", "poll", "stop_session", "status"}:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"不支持的 action: {action or '<empty>'}",
            }

        cfg = self._cfg(ctx)
        section = get_section(cfg, "interactsh")
        manager = get_manager()
        session_id = str(args.get("session_id") or "").strip()

        if action == "start_session":
            res = manager.start_session(
                server=str(args.get("server") or "").strip(),
                token=str(args.get("token") or "").strip(),
                poll_interval=5,
                wait_seconds=self._wait(args) or float(section.get("client_timeout") or 20),
                max_sessions=int(section.get("max_sessions") or 4),
                config=cfg,
                ctx=ctx,
            )
        elif action == "generate_callback":
            tag = str(args.get("tag") or "").strip()
            if not tag:
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error": "generate_callback 需要提供 tag（用于关联探测动作）",
                }
            res = manager.generate_callback_url(
                tag,
                session_id=session_id,
                wait_seconds=self._wait(args) or float(section.get("client_timeout") or 20),
                config=cfg,
                ctx=ctx,
            )
        elif action == "poll":
            res = manager.poll_interactions(
                session_id=session_id,
                since_seq=max(0, int(args.get("since_seq") or 0)),
                wait_seconds=self._wait(args) or float(section.get("poll_wait") or 0),
                limit=self._limit(args),
                config=cfg,
                ctx=ctx,
            )
            res["interactions"] = self._redact_interactions(list(res.get("interactions") or []))
            res["findings_count"] = len(res["interactions"])
            if res["interactions"]:
                res["next_tool_hints"] = [
                    {
                        "tool": "record_weak_signal",
                        "reason": (
                            "已观测到带外回连（非 HTTP 回显），请以 signal_type=oast_callback 记录"
                            "源 IP/协议/时间戳并关联具体注入点；如需业务影响闭环，再用 http_replay "
                            "对同一注入点做受控复现。"
                        ),
                        "targets": [
                            i["request_summary"]
                            for i in res["interactions"][:3]
                            if i.get("request_summary")
                        ],
                    }
                ]
        elif action == "stop_session":
            res = manager.stop_session(session_id)
        else:
            res = manager.status(session_id)

        res = dict(res)
        res.setdefault("tool", self.name)
        if res.get("status") == "success":
            res.setdefault("exit_code", 0)
            res.setdefault("findings_count", 0)
            res["config"] = {
                "server": str(section.get("server") or "") or "official-public",
                "token_configured": bool(str(section.get("token") or "").strip()),
                "session_ttl": int(section.get("session_ttl") or 900),
            }
        else:
            res.setdefault("exit_code", 1)
            res.setdefault("findings_count", 0)
        return res
