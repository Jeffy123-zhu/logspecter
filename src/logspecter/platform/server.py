"""LogSpecter Platform Starlette ASGI 服务与 REST/SSE 接口。"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import uuid
from pathlib import Path
from typing import Any

from sse_starlette.sse import EventSourceResponse
from starlette.applications import Starlette
from starlette.datastructures import Headers, UploadFile
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Route

from logspecter import __version__
from logspecter.platform.agents import Orchestrator
from logspecter.platform.build_info import build_signature
from logspecter.platform.chat_agent import ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.event_bus import EventBus
from logspecter.platform.llm_client import PROVIDER_PRESETS, LLMClient, get_gateway_url
from logspecter.platform.orchestra import WebAuditSupervisor, build_handoff_package
from logspecter.platform.programs import (
    ProgramRegistry,
    SwitchablePlatformDB,
    program_from_target,
)
from logspecter.platform.tools import (
    DEFAULT_REGISTRY,
    ToolRunner,
    reload_tools,
    tool_status_succeeded,
)
from logspecter.platform.vault import APPROVALS, PENDING_WRITES

_STATIC_DIR = Path(__file__).parent / "static"
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

_TOKEN_ENV = "LOGSPECTER_PLATFORM_TOKEN"
_TOKEN_COOKIE = "logspecter_session"
_TOKEN_FILE_SUFFIX = ".token"
_PUBLIC_PATHS = {"/login", "/favicon.ico", "/api/health"}
_PUBLIC_PREFIXES = ("/vendor/",)


def resolve_platform_token(db_path: str | os.PathLike[str] | None = None) -> str:
    """Return the platform API token, generating and persisting one when needed.

    Precedence: ``LOGSPECTER_PLATFORM_TOKEN`` -> sibling ``<db>.token`` file -> freshly
    generated. The generated token is written next to the database with 0600 where the OS
    allows it; if the data directory is read-only the token stays in memory for the life of
    the process rather than failing startup.
    """
    env_token = (os.environ.get(_TOKEN_ENV) or "").strip()
    if env_token:
        return env_token
    base = Path(db_path) if db_path else Path.home() / ".logspecter" / "platform.db"
    token_file = base.with_name(base.name + _TOKEN_FILE_SUFFIX)
    with contextlib.suppress(OSError):
        if token_file.is_file():
            existing = token_file.read_text(encoding="utf-8").strip()
            if existing:
                return existing
    token = secrets.token_urlsafe(32)
    with contextlib.suppress(OSError):
        token_file.parent.mkdir(parents=True, exist_ok=True)
        token_file.write_text(token + "\n", encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(token_file, 0o600)
    return token


def _login_html(error: str = "", tokenless: bool = False) -> str:
    message = f'<p class="err">{error}</p>' if error else ""
    hint = (
        "<p class=hint>The token is printed by <code>logspecter serve</code> at startup and "
        "stored in <code>&lt;db&gt;.token</code> next to the database file, or set via "
        "<code>LOGSPECTER_PLATFORM_TOKEN</code>.</p>"
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogSpecter Platform · Sign in</title>
<style>
 body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0f17;
      color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}
 .card{{background:#131a24;border:1px solid #263141;border-radius:12px;padding:32px;width:min(420px,92vw)}}
 h1{{font-size:18px;margin:0 0 18px}} input{{width:100%;box-sizing:border-box;padding:10px 12px;
      border-radius:8px;border:1px solid #2c3a4d;background:#0d141d;color:#e6edf3;font-size:14px}}
 button{{margin-top:14px;width:100%;padding:10px;border-radius:8px;border:0;background:#2f6feb;
      color:#fff;font-size:14px;font-weight:600;cursor:pointer}} .err{{color:#f85149;font-size:13px}}
 .hint{{color:#7d8590;font-size:12px;line-height:1.5;margin-top:16px}} code{{background:#0d141d;
      padding:1px 5px;border-radius:4px}}
</style></head><body>
<div class="card">
  <h1>LogSpecter Platform</h1>
  {message}
  <form method="post" action="/login">
    <input type="password" name="token" placeholder="Platform token" autocomplete="current-password" autofocus>
    <button type="submit">Sign in</button>
  </form>
  {hint}
</div></body></html>"""


class PlatformAuthMiddleware:
    """Bearer-token / session-cookie gate for the whole ASGI tree.

    Implemented as raw ASGI rather than ``BaseHTTPMiddleware``: the SSE routes stream, and
    the base middleware buffers the response body, which would break them.
    """

    def __init__(self, app: Any, token: str) -> None:
        self.app = app
        self.token = token

    @staticmethod
    def _cookie_token(header: str) -> str:
        for part in header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == _TOKEN_COOKIE:
                return value
        return ""

    def _supplied(self, headers: Headers) -> str:
        auth = headers.get("authorization", "")
        if auth[:7].lower() == "bearer ":
            candidate = auth[7:].strip()
            if candidate:
                return candidate
        return self._cookie_token(headers.get("cookie", ""))

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or "/"
        if path in _PUBLIC_PATHS or any(path.startswith(p) for p in _PUBLIC_PREFIXES):
            await self.app(scope, receive, send)
            return
        if secrets.compare_digest(self._supplied(Headers(scope=scope)), self.token):
            await self.app(scope, receive, send)
            return
        if path.startswith("/api/"):
            response: Response = JSONResponse(
                {
                    "error": "unauthorized",
                    "detail": "missing or invalid platform token; send "
                    "'Authorization: Bearer <token>' or sign in at /login",
                },
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer realm="logspecter"'},
            )
        else:
            response = RedirectResponse("/login", status_code=303)
        await response(scope, receive, send)


def _safe_filename(name: str) -> str:
    base = Path(name or "upload.log").name
    cleaned = _SAFE_NAME_RE.sub("_", base).strip("._")
    return cleaned or "upload.log"


def _build_sarif(eng: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = f["rule_id"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f["rule_name"],
                "shortDescription": {"text": f["rule_name"]},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "warning")},
                "properties": {"severity": f["severity"]},
            }

        item: dict[str, Any] = {
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {
                "text": (
                    f"[{f['verdict']} ({f['ai_confidence']}%)] {f['rule_name']}: "
                    f"{f['context_summary']} (masked={f['secret_masked']})"
                )
            },
            "partialFingerprints": {"logspecterFingerprint/v1": f["fingerprint"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(f["source"]).replace("\\", "/")},
                        "region": {
                            "startLine": max(1, int(f["line"])),
                            "startColumn": max(1, int(f["column"] or 1)),
                        },
                    },
                    "logicalLocations": (
                        [{"name": f["json_path"], "kind": "member"}] if f["json_path"] else []
                    ),
                }
            ],
            "properties": {
                "verdict": f["verdict"],
                "aiConfidence": f["ai_confidence"],
                "aiReasoning": f["ai_reasoning"],
                "remediation": f["remediation"],
                "triageEngine": f["triage_engine"],
                "envHint": f["env_hint"],
                "injectionDetected": f["injection_detected"],
                "entropy": f["entropy"],
                "occurrences": f["occurrences"],
            },
        }
        if f["verdict"] == "FALSE_POSITIVE":
            item["suppressions"] = [
                {
                    "kind": "inSource" if f["suppressed_by_rule_id"] else "external",
                    "justification": f["ai_reasoning"] or "Triaged as false positive",
                }
            ]
        results.append(item)

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LogSpecter Platform",
                        "version": __version__,
                        "informationUri": "https://github.com/Jeffy123-zhu/logspecter",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "engagementId": eng["id"],
                    "objective": eng["objective"],
                    "triageEngine": eng["triage_engine"],
                },
            }
        ],
    }


def _build_markdown(eng: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    confirmed = [f for f in findings if f["verdict"] in {"CONFIRMED_SECRET", "CONFIRMED_VULN"}]
    review = [f for f in findings if f["verdict"] == "NEEDS_REVIEW"]
    recon = [f for f in findings if f["verdict"] == "RECON_NOTE"]
    fps = [f for f in findings if f["verdict"] == "FALSE_POSITIVE"]

    lines = [
        f"# LogSpecter Platform Audit Report — {eng['name']}",
        "",
        f"- **Engagement ID**: `{eng['id']}`",
        f"- **Objective**: {eng['objective']}",
        f"- **Triage Engine**: `{eng['triage_engine']}`",
        f"- **Status**: `{eng['status']}`",
        f"- **Summary**: {eng['summary'] or 'N/A'}",
        "",
        "## Overview",
        "",
        "| Metric | Count |",
        "| --- | --- |",
        f"| Total Candidates | {len(findings)} |",
        f"| Confirmed Findings | {len(confirmed)} |",
        f"| Needs Review | {len(review)} |",
        f"| Recon Notes | {len(recon)} |",
        f"| False Positives Filtered | {len(fps)} |",
        "",
    ]

    def _append_section(title: str, items: list[dict[str, Any]]) -> None:
        lines.append(f"## {title} ({len(items)})")
        lines.append("")
        if not items:
            lines.append("_None._")
            lines.append("")
            return
        for f in items:
            loc = f"{f['source']}:{f['line']}"
            if f["json_path"]:
                loc += f" (`{f['json_path']}`)"
            lines.extend(
                [
                    f"### [{f['severity'].upper()}] `{f['rule_id']}` — `{f['secret_masked']}`",
                    f"- **Location**: {loc}",
                    f"- **Verdict**: `{f['verdict']}` ({f['ai_confidence']}% via `{f['triage_engine']}`, env=`{f['env_hint']}`)",
                    f"- **Entropy / Occurrences**: `H={f['entropy']}` / `{f['occurrences']}x`",
                    f"- **AI Reasoning**: {f['ai_reasoning'] or 'N/A'}",
                    f"- **Remediation**: {f['remediation'] or 'N/A'}",
                    "",
                ]
            )

    _append_section("Confirmed Secrets & Vulnerabilities", confirmed)
    _append_section("Needs Review", review)
    if recon:
        _append_section("Recon Notes", recon)
    _append_section("Filtered False Positives", fps)
    return "\n".join(lines)


def create_app(
    db_path: str | os.PathLike[str] | None = None,
    *,
    sse_keepalive_seconds: float = 10.0,
    token: str | None = None,
) -> Starlette:
    """构建 LogSpecter Platform Starlette ASGI 应用。"""
    auth_token = token or resolve_platform_token(db_path)
    # 两种模式：
    #   db_path 显式给出 -> 单库模式（测试与 --db-path 显式覆盖走这里，行为不变）
    #   db_path 未给出   -> 多公司模式，每个 programme 一个独立数据库文件
    registry: ProgramRegistry | None = None
    if db_path is None:
        registry = ProgramRegistry()
        db = SwitchablePlatformDB(registry)
    else:
        db = PlatformDB(db_path=db_path)
    db.recover_stale_tool_executions()
    bus = EventBus(db)
    orchestrator = Orchestrator(db, bus)
    # 多公司模式下 workspace 用固定根，避免跟着"当前公司"漂移。
    # 位置跟着 programmes 根走：受限环境里 ~/.logspecter 可能不可写。
    workspace_root = (
        registry.root / "_workspace" if registry is not None else db.db_path.parent / "workspace"
    )
    uploads_root = workspace_root / "uploads"
    uploads_root.mkdir(parents=True, exist_ok=True)
    tasks: set[asyncio.Task[Any]] = set()

    #: 主事件循环。同步工具（ToolRunner 跑在线程池）调回调时本线程没有 running loop，
    #: 直接 asyncio.create_task 会抛 "no running event loop"。这里抓住主循环，用
    #: call_soon_threadsafe 把创建任务的动作切回主循环线程。
    main_loop: asyncio.AbstractEventLoop | None = None

    def _spawn_on_main_loop(coro: Any) -> None:
        def _create() -> None:
            task = asyncio.create_task(coro)
            tasks.add(task)
            task.add_done_callback(tasks.discard)

        loop = main_loop
        if loop is None:
            with contextlib.suppress(RuntimeError):
                loop = asyncio.get_running_loop()
        if loop is None or loop.is_closed():
            coro.close()
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            _create()
        else:
            loop.call_soon_threadsafe(_create)

    def _spawn_engagement(engagement_id: str) -> None:
        _spawn_on_main_loop(orchestrator.run_engagement(engagement_id))

    web_supervisor: WebAuditSupervisor | None = None

    def _spawn_web_audit(engagement_id: str) -> None:
        if web_supervisor is None:
            return
        _spawn_on_main_loop(web_supervisor.run(engagement_id))

    tool_runner = ToolRunner(
        db,
        workspace_root,
        spawn_task_cb=_spawn_engagement,
        event_bus=bus,
        spawn_web_audit_cb=_spawn_web_audit,
    )
    web_supervisor = WebAuditSupervisor(
        db,
        tool_runner,
        bus=bus,
        prescreen=os.environ.get("LOGSPECTER_PRESCREEN", "1").strip().lower()
        not in {"0", "false", "off", "no"},
    )
    chat_agent = ChatAgent(db, tool_runner, event_bus=bus)

    async def index(request: Request) -> Response:
        html_path = _STATIC_DIR / "index.html"
        if not html_path.is_file():
            return HTMLResponse("<h1>LogSpecter Platform static UI missing</h1>", status_code=500)
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    #: 一年。不设 max_age 就是 session cookie，浏览器一关就得重新登录 —— 那才是
    #: "每次都要输 token"的真正原因。
    _TOKEN_COOKIE_MAX_AGE = 60 * 60 * 24 * 365

    def _auto_login_enabled() -> bool:
        raw = os.environ.get("LOGSPECTER_AUTO_LOGIN", "1").strip().lower()
        return raw not in {"0", "false", "off", "no"}

    def _is_loopback(request: Request) -> bool:
        host = (request.client.host if request.client else "") or ""
        return host in {"127.0.0.1", "::1", "localhost"}

    def _issue_token_cookie(response: Response, request: Request) -> Response:
        response.set_cookie(
            _TOKEN_COOKIE,
            auth_token,
            httponly=True,
            samesite="strict",
            path="/",
            max_age=_TOKEN_COOKIE_MAX_AGE,
            secure=request.url.scheme == "https",
        )
        return response

    async def login_endpoint(request: Request) -> Response:
        """Token sign-in.

        本机访问直接签发票据并跳转 —— 单用户桌面工具，本机再让人抄一串 40 位 token 没有
        实际安全收益（同一台机器上的进程本来就能读到 <db>.token 文件）。非本机访问仍然
        走表单，避免把 token 暴露给网络上的其他人。
        用 ``LOGSPECTER_AUTO_LOGIN=0`` 可以强制回到手工登录。
        """
        if request.method != "POST":
            if _auto_login_enabled() and _is_loopback(request):
                return _issue_token_cookie(RedirectResponse("/", status_code=303), request)
            return HTMLResponse(_login_html())
        form = await request.form()
        candidate = str(form.get("token") or "").strip()
        if not candidate or not secrets.compare_digest(candidate, auth_token):
            return HTMLResponse(_login_html("Invalid token."), status_code=401)
        return _issue_token_cookie(RedirectResponse("/", status_code=303), request)

    async def serve_vendor_asset(request: Request) -> Response:
        filename = str(request.path_params.get("filename") or "")
        if not filename or Path(filename).name != filename or "/" in filename or "\\" in filename:
            return Response(status_code=404)
        vendor_dir = (_STATIC_DIR / "vendor").resolve()
        target = (vendor_dir / filename).resolve()
        if not str(target).startswith(str(vendor_dir)) or not target.is_file():
            return Response(status_code=404)
        media_type = (
            "application/javascript; charset=utf-8"
            if target.suffix == ".js"
            else "text/css; charset=utf-8"
            if target.suffix == ".css"
            else "application/octet-stream"
        )
        return Response(content=target.read_bytes(), media_type=media_type)

    async def health(request: Request) -> JSONResponse:
        cfg = db.get_active_llm_config()
        client = LLMClient.from_config(cfg)
        # 探活要能被桌面启动器 / 监控在未认证时调用（scripts/start_all.ps1 依赖
        # /api/health 的 tools_count 判断服务是否已就绪），但完整环境信息只给认证调用方。
        if not _request_authenticated(request):
            return JSONResponse(
                {
                    "status": "ok",
                    "version": __version__,
                    "tools_count": len(tool_runner.registry.list_specs()),
                }
            )
        dependencies = {
            "playwright": importlib.util.find_spec("playwright") is not None,
            "git": bool(shutil.which("git")),
            "rg": bool(shutil.which("rg")),
            "github_token": bool(os.environ.get("GITHUB_TOKEN")),
        }
        return JSONResponse(
            {
                "status": "ok",
                "version": __version__,
                "triage_engine": "openai" if client.enabled else "heuristic",
                "llm_enabled": client.enabled,
                "api_format": cfg["format"],
                "active_profile_id": cfg["profile_id"],
                "active_profile_name": cfg["name"],
                "model": cfg["model"],
                "tools_count": len(tool_runner.registry.list_specs()),
                "build": build_signature(),
                "gateway_url": get_gateway_url(),
                "dependencies": dependencies,
            }
        )

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    async def get_settings(request: Request) -> JSONResponse:
        return JSONResponse(db.get_public_settings())

    async def put_settings(request: Request) -> JSONResponse:
        body = await request.json()
        updated = db.update_settings(
            {
                "openai_base_url": body.get("openai_base_url"),
                "openai_api_key": body.get("openai_api_key"),
                "openai_model": body.get("openai_model"),
                "max_ai_findings": body.get("max_ai_findings"),
            }
        )
        return JSONResponse(updated)

    async def test_settings(request: Request) -> JSONResponse:
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        raw = db.get_raw_settings()
        api_key = body.get("openai_api_key")
        if not api_key or api_key == "__KEEP__":
            api_key = raw["openai_api_key"]
        base_url = body.get("openai_base_url") or raw["openai_base_url"]
        model = body.get("openai_model") or raw["openai_model"]
        client = LLMClient(api_key=str(api_key), base_url=str(base_url), model=str(model), db=db)
        result = await client.test_connection()
        return JSONResponse(result, status_code=200 if result.get("ok") else 400)

    # ------------------------------------------------------------------
    # Multi-Provider LLM Profiles
    # ------------------------------------------------------------------

    def _resolve_profile_payload(body: dict[str, Any]) -> dict[str, Any]:
        profile_id = str(body.get("profile_id") or "").strip()
        existing = db.get_llm_profile(profile_id, include_secret=True) if profile_id else None
        raw_key = body.get("api_key")
        if (raw_key is None or raw_key == "__KEEP__") and existing is not None:
            api_key = existing["api_key"]
        else:
            api_key = str(raw_key or "").strip()
            if api_key == "__KEEP__":
                api_key = ""
        return {
            "profile_id": profile_id,
            "name": str(body.get("name") or (existing["name"] if existing else "")).strip(),
            "format": str(
                body.get("format") or (existing["format"] if existing else "openai")
            ).strip(),
            "model": str(body.get("model") or (existing["model"] if existing else "")).strip(),
            "base_url": str(
                body.get("base_url")
                if body.get("base_url") is not None
                else (existing["base_url"] if existing else "")
            ).strip(),
            "api_key": api_key,
            "proxy": str(
                body.get("proxy")
                if body.get("proxy") is not None
                else (existing["proxy"] if existing else "")
            ).strip(),
            "custom_session_header": str(
                body.get("custom_session_header")
                if body.get("custom_session_header") is not None
                else (existing["custom_session_header"] if existing else "")
            ).strip(),
        }

    async def list_llm_profiles(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "profiles": db.list_llm_profiles(),
                "presets": list(PROVIDER_PRESETS),
            }
        )

    async def create_llm_profile(request: Request) -> JSONResponse:
        body = await request.json()
        name = str(body.get("name") or "").strip()
        model = str(body.get("model") or "").strip()
        if not name:
            return JSONResponse({"error": "配置名称 Name 不能为空"}, status_code=400)
        if not model:
            return JSONResponse({"error": "模型名称 Model 不能为空"}, status_code=400)
        created = db.create_llm_profile(body)
        return JSONResponse({"profile": created}, status_code=201)

    async def update_llm_profile(request: Request) -> JSONResponse:
        pid = request.path_params["id"]
        body = await request.json()
        updated = db.update_llm_profile(pid, body)
        if updated is None:
            return JSONResponse({"error": "LLM profile not found"}, status_code=404)
        return JSONResponse({"profile": updated})

    async def delete_llm_profile(request: Request) -> JSONResponse:
        pid = request.path_params["id"]
        if not db.delete_llm_profile(pid):
            return JSONResponse({"error": "LLM profile not found"}, status_code=404)
        return JSONResponse({"deleted": True, "id": pid, "profiles": db.list_llm_profiles()})

    async def activate_llm_profile(request: Request) -> JSONResponse:
        pid = request.path_params["id"]
        activated = db.activate_llm_profile(pid)
        if activated is None:
            return JSONResponse({"error": "LLM profile not found"}, status_code=404)
        return JSONResponse({"profile": activated, "profiles": db.list_llm_profiles()})

    async def test_llm_profile_by_id(request: Request) -> JSONResponse:
        pid = request.path_params["id"]
        prof = db.get_llm_profile(pid, include_secret=True)
        if prof is None:
            return JSONResponse({"error": "LLM profile not found"}, status_code=404)
        client = LLMClient.from_config(prof, db=db)
        result = await client.test_connection()
        updated = db.update_llm_profile_health(
            pid,
            health_status="healthy" if result.get("ok") else "error",
            last_error="" if result.get("ok") else str(result.get("error") or ""),
        )
        return JSONResponse(
            {**result, "profile": updated},
            status_code=200 if result.get("ok") else 400,
        )

    async def test_llm_profile_draft(request: Request) -> JSONResponse:
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        cfg = _resolve_profile_payload(body)
        client = LLMClient.from_config(cfg, db=db)
        result = await client.test_connection()
        updated = None
        if cfg["profile_id"]:
            updated = db.update_llm_profile_health(
                cfg["profile_id"],
                health_status="healthy" if result.get("ok") else "error",
                last_error="" if result.get("ok") else str(result.get("error") or ""),
            )
        return JSONResponse(
            {**result, "profile": updated},
            status_code=200 if result.get("ok") else 400,
        )

    async def fetch_llm_profile_models(request: Request) -> JSONResponse:
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        cfg = _resolve_profile_payload(body)
        client = LLMClient.from_config(cfg)
        result = await client.list_models()
        return JSONResponse(result, status_code=200 if result.get("ok") else 400)

    # ------------------------------------------------------------------
    # Conversations & Chat
    # ------------------------------------------------------------------

    async def list_conversations(request: Request) -> JSONResponse:
        agent_type = request.query_params.get("agent_type")
        return JSONResponse({"conversations": db.list_conversations(agent_type=agent_type)})

    async def create_conversation(request: Request) -> JSONResponse:
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        cfg = db.get_active_llm_config()
        llm_enabled = LLMClient.from_config(cfg).enabled
        conv = db.create_conversation(
            title=str(body.get("title") or "New Audit Chat").strip(),
            agent_type=str(body.get("agent_type") or "auto").strip(),
            model=cfg["model"] if llm_enabled else "local-router",
        )
        return JSONResponse(conv, status_code=201)

    async def get_conversation(request: Request) -> JSONResponse:
        conv_id = request.path_params["id"]
        conv = db.get_conversation(conv_id)
        if conv is None:
            return JSONResponse({"error": "Conversation not found"}, status_code=404)
        tid = str(conv.get("active_task_id") or "").strip()
        active_task = db.get_engagement(tid) if tid else None
        return JSONResponse(
            {
                "conversation": conv,
                "messages": db.list_messages(conv_id),
                "active_task": active_task,
            }
        )

    async def delete_conversation(request: Request) -> JSONResponse:
        conv_id = request.path_params["id"]
        if not db.delete_conversation(conv_id):
            return JSONResponse({"error": "Conversation not found"}, status_code=404)
        return JSONResponse({"deleted": True, "id": conv_id})

    async def _extract_chat_input(request: Request) -> str:
        content_type = request.headers.get("content-type", "")
        text = ""
        uploaded_paths: list[str] = []
        if "multipart/form-data" in content_type:
            form = await request.form()
            text = str(form.get("content") or "").strip()
            job_dir = uploads_root / f"chat-{uuid.uuid4().hex[:8]}"
            for item in form.getlist("files"):
                if isinstance(item, UploadFile) and item.filename:
                    job_dir.mkdir(parents=True, exist_ok=True)
                    dest = job_dir / _safe_filename(item.filename)
                    dest.write_bytes(await item.read())
                    uploaded_paths.append(str(dest))
        else:
            body = await request.json()
            text = str(body.get("content") or "").strip()

        if uploaded_paths:
            files_note = "\n".join(f"- {p}" for p in uploaded_paths)
            text = f"{text}\n\nAttached files:\n{files_note}".strip()
        return text

    async def send_chat_message(request: Request) -> JSONResponse:
        conv_id = request.path_params["id"]
        if db.get_conversation(conv_id) is None:
            return JSONResponse({"error": "Conversation not found"}, status_code=404)

        text = await _extract_chat_input(request)
        if not text:
            return JSONResponse({"error": "消息内容不能为空"}, status_code=400)

        result = await chat_agent.handle_turn(conv_id, text)
        return JSONResponse(result)

    async def send_autopilot_stream(request: Request) -> Response:
        """双模型指挥官 × 执行手自动接力 SSE 流（最多 4 轮 + Token 预算 + 停滞自动刹车）。"""
        conv_id = request.path_params["id"]
        if db.get_conversation(conv_id) is None:
            return JSONResponse({"error": "Conversation not found"}, status_code=404)

        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        text = str(body.get("content") or body.get("message") or "").strip()

        from logspecter.platform.autopilot import AutoPilotConfig, AutoPilotOrchestrator

        cfg = AutoPilotConfig.from_payload(body)
        pilot = AutoPilotOrchestrator(db, chat_agent)
        keepalive_sec = max(0.02, float(sse_keepalive_seconds))

        async def _sse_gen():
            queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()

            async def _producer() -> None:
                try:
                    async for ev in pilot.run_stream(conv_id, text, config=cfg):
                        await queue.put(("event", ev))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    await queue.put(("error", exc))
                finally:
                    await queue.put(("done", None))

            prod_task = asyncio.create_task(_producer())
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        kind, payload = await asyncio.wait_for(queue.get(), timeout=keepalive_sec)
                    except (asyncio.TimeoutError, TimeoutError):
                        if await request.is_disconnected():
                            break
                        yield b": keepalive\n\n"
                        continue

                    if kind == "event":
                        yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode()
                    elif kind == "error":
                        err_ev = {"type": "error", "error": f"{type(payload).__name__}: {payload}"}
                        yield f"data: {json.dumps(err_ev, ensure_ascii=False)}\n\n".encode()
                        break
                    elif kind == "done":
                        break
            finally:
                if not prod_task.done():
                    prod_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await prod_task

        return StreamingResponse(
            _sse_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    async def send_chat_message_stream(request: Request) -> Response:
        conv_id = request.path_params["id"]
        if db.get_conversation(conv_id) is None:
            return JSONResponse({"error": "Conversation not found"}, status_code=404)

        text = await _extract_chat_input(request)
        if not text:
            return JSONResponse({"error": "消息内容不能为空"}, status_code=400)

        keepalive_sec = max(0.02, float(sse_keepalive_seconds))

        async def _sse_gen():
            queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()

            async def _producer() -> None:
                try:
                    async for ev in chat_agent.handle_turn_stream(conv_id, text):
                        await queue.put(("event", ev))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    await queue.put(("error", exc))
                finally:
                    await queue.put(("done", None))

            prod_task = asyncio.create_task(_producer())
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        kind, payload = await asyncio.wait_for(queue.get(), timeout=keepalive_sec)
                    except (asyncio.TimeoutError, TimeoutError):
                        if await request.is_disconnected():
                            break
                        yield b": keepalive\n\n"
                        continue

                    if kind == "event":
                        yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode()
                    elif kind == "error":
                        err_ev = {
                            "type": "error",
                            "error": f"{type(payload).__name__}: {payload}",
                        }
                        yield f"data: {json.dumps(err_ev, ensure_ascii=False)}\n\n".encode()
                        break
                    elif kind == "done":
                        break
            except asyncio.CancelledError:
                raise
            finally:
                if not prod_task.done():
                    prod_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await prod_task

        return StreamingResponse(
            _sse_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    # ------------------------------------------------------------------
    # Engagements (Tasks)
    # ------------------------------------------------------------------

    async def list_engagements(request: Request) -> JSONResponse:
        return JSONResponse({"engagements": db.list_engagements()})

    async def create_engagement(request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "")
        name = ""
        objective = ""
        target_paths: list[str] = []
        #: web scope。黑盒任务没有本地文件，靠它把 URL 声明成测试目标而不是代码仓库。
        web_policy: dict[str, Any] | None = None

        if "multipart/form-data" in content_type:
            form = await request.form()
            name = str(form.get("name") or "").strip()
            objective = str(form.get("objective") or "").strip()
            raw_path = str(form.get("target_path") or "").strip()
            if raw_path:
                for p in raw_path.splitlines():
                    if p.strip():
                        target_paths.append(p.strip())

            upload_dir = uploads_root / f"job-{uuid.uuid4().hex[:8]}"
            for item in form.getlist("files"):
                if isinstance(item, UploadFile) and item.filename:
                    upload_dir.mkdir(parents=True, exist_ok=True)
                    dest = upload_dir / _safe_filename(item.filename)
                    data = await item.read()
                    dest.write_bytes(data)
                    target_paths.append(str(dest))
        else:
            body = await request.json()
            name = str(body.get("name") or "").strip()
            objective = str(body.get("objective") or "").strip()
            raw_paths = body.get("target_paths") or []
            if isinstance(raw_paths, str):
                raw_paths = [raw_paths]
            target_paths = [str(p).strip() for p in raw_paths if str(p).strip()]
            if isinstance(body.get("policy"), dict):
                web_policy = body["policy"]
            target_urls = body.get("target_urls") or []
            if isinstance(target_urls, str):
                target_urls = [target_urls]
            target_urls = [str(u).strip() for u in target_urls if str(u).strip()]
            if target_urls and web_policy is None:
                # 便捷写法：target_urls 自动折算成「这些主机在 scope 内」的策略
                web_policy = {"targets": target_urls}
                target_paths = target_paths + target_urls

        # 支持直接在路径框填入 Git 仓库 URL：先克隆再扫描。
        # 但调用方显式给了 web scope（policy / target_urls）时，URL 是测试目标而不是代码
        # 仓库 —— 黑盒任务本来就没有本地文件可扫。
        final_paths: list[str] = []
        for entry in target_paths:
            if entry.startswith(("https://", "http://")) and not web_policy:
                clone_res = await tool_runner.execute(
                    "git_clone_repo", {"repo_url": entry}, source="task"
                )
                if clone_res.get("status") != "success" or not clone_res.get("repo_path"):
                    return JSONResponse(
                        {
                            "error": f"克隆仓库失败: {clone_res.get('output') or clone_res.get('error')}"
                        },
                        status_code=400,
                    )
                final_paths.append(str(clone_res["repo_path"]))
            else:
                final_paths.append(entry)

        if not final_paths and not web_policy:
            return JSONResponse(
                {"error": "请至少上传一个文件、填写本地路径或提供 Git 仓库 URL"},
                status_code=400,
            )

        if not name:
            name = f"Audit · {Path(final_paths[0]).name}"
        if not objective:
            objective = "扫描云端日志或代码仓库中的凭据泄露，过滤测试误报并阻断 Prompt Injection。"

        cfg = db.get_active_llm_config()
        llm_enabled = LLMClient.from_config(cfg).enabled
        # 多公司模式：默认把新任务建在"当前公司"里。
        # 只有显式开了 LOGSPECTER_AUTO_PROGRAM 才按目标域名自动开新公司 —— 否则一个
        # 客户的上百个根域会被撕成上百个空壳库，读写路径就此错位。
        if registry is not None and os.environ.get(
            "LOGSPECTER_AUTO_PROGRAM", ""
        ).strip().lower() in {"1", "true", "on"}:
            hints = target_paths + (web_policy or {}).get("targets", [])
            derived = program_from_target(list(hints))
            if derived:
                registry.set_current(registry.ensure(derived, name=derived)["id"])

        eng = db.create_engagement(
            name=name,
            objective=objective,
            target_paths=final_paths,
            triage_engine="openai" if llm_enabled else "heuristic",
            policy=web_policy,
        )
        _spawn_engagement(eng["id"])
        return JSONResponse(eng, status_code=201)

    async def get_engagement(request: Request) -> JSONResponse:
        eng_id = request.path_params["id"]
        eng = db.get_engagement(eng_id)
        if eng is None:
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        return JSONResponse(eng)

    async def delete_engagement(request: Request) -> JSONResponse:
        eng_id = request.path_params["id"]
        if not db.delete_engagement(eng_id):
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        return JSONResponse({"deleted": True, "id": eng_id})

    async def get_task_hints(request: Request) -> JSONResponse:
        eng_id = request.path_params["id"]
        if db.get_engagement(eng_id) is None:
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        return JSONResponse({"hints": db.list_task_hints(eng_id)})

    async def add_task_hint(request: Request) -> JSONResponse:
        eng_id = request.path_params["id"]
        if db.get_engagement(eng_id) is None:
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        body = await request.json()
        text = str(body.get("text") or "").strip()
        if not text:
            return JSONResponse({"error": "hint text 不能为空"}, status_code=400)
        return JSONResponse(db.add_task_hint(eng_id, text), status_code=201)

    async def stream_engagement(request: Request) -> Response:
        eng_id = request.path_params["id"]
        if db.get_engagement(eng_id) is None:
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        after_id = int(request.query_params.get("after_id", "0") or 0)

        async def _gen():
            async for ev in bus.subscribe(eng_id, after_id=after_id):
                yield {
                    "id": str(ev["id"]),
                    "event": ev["event_type"],
                    "data": json.dumps(ev, ensure_ascii=False),
                }

        return EventSourceResponse(_gen())

    async def get_graphs(request: Request) -> JSONResponse:
        eng_id = request.path_params["id"]
        if db.get_engagement(eng_id) is None:
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        return JSONResponse(db.get_graphs(eng_id))

    # ------------------------------------------------------------------
    # Findings & Feedback
    # ------------------------------------------------------------------

    async def get_all_findings(request: Request) -> JSONResponse:
        verdict = request.query_params.get("verdict")
        severity = request.query_params.get("severity")
        return JSONResponse(
            {"findings": db.list_findings(None, verdict=verdict, severity=severity)}
        )

    async def get_findings(request: Request) -> JSONResponse:
        eng_id = request.path_params["id"]
        if db.get_engagement(eng_id) is None:
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        verdict = request.query_params.get("verdict")
        severity = request.query_params.get("severity")
        return JSONResponse(
            {"findings": db.list_findings(eng_id, verdict=verdict, severity=severity)}
        )

    async def finding_feedback(request: Request) -> JSONResponse:
        finding_id = request.path_params["id"]
        finding = db.get_finding(finding_id)
        if finding is None:
            return JSONResponse({"error": "Finding not found"}, status_code=404)

        body = await request.json()
        feedback = str(body.get("feedback") or "").strip().lower()
        reason = str(body.get("reason") or "").strip()
        if feedback not in {"false_positive", "confirmed"}:
            return JSONResponse(
                {"error": "feedback 必须为 false_positive 或 confirmed"},
                status_code=400,
            )

        eng_id = finding["engagement_id"]
        suppression = None
        if feedback == "false_positive":
            suppression = db.add_suppression(
                fingerprint=finding["fingerprint"],
                rule_id=finding["rule_id"],
                json_path_pattern=finding["json_path"],
                reason=reason or "人工标记为误报",
                source_finding_id=finding_id,
            )
            updated = db.update_finding(
                finding_id,
                verdict="FALSE_POSITIVE",
                user_feedback="false_positive",
                suppressed_by_rule_id=suppression["id"],
                ai_confidence=100,
                ai_reasoning=(
                    f"[人工反馈闭环] 已确认误报并生成抑制规则 {suppression['id']}："
                    f"{reason or '团队白名单沉淀'}"
                ),
            )
            db.upsert_graph_node(
                eng_id,
                "exploration",
                f"decision:{finding_id}",
                node_type="dismissed",
                label=f"USER_FP: {finding['rule_id']}",
                status="false_positive",
                metadata={"suppression_id": suppression["id"]},
            )
            db.upsert_graph_node(
                eng_id,
                "asset",
                f"finding:{finding_id}",
                node_type="finding",
                label=f"{finding['rule_id']} · {finding['secret_masked']}",
                status="false_positive",
                metadata={"verdict": "FALSE_POSITIVE"},
            )
        else:
            is_vuln_type = finding.get("finding_type") in {
                "confirmed_vuln",
                "suspected_vuln",
                "config_issue",
            }
            confirmed_verdict = "CONFIRMED_VULN" if is_vuln_type else "CONFIRMED_SECRET"
            updated = db.update_finding(
                finding_id,
                verdict=confirmed_verdict,
                user_feedback="confirmed",
                ai_confidence=100,
                ai_reasoning=f"[人工确认] 确认为真实安全问题。{reason}".strip(),
            )
            db.upsert_graph_node(
                eng_id,
                "exploration",
                f"decision:{finding_id}",
                node_type="verified",
                label=f"USER_CONFIRMED: {finding['rule_id']}",
                status="confirmed",
            )
            db.upsert_graph_node(
                eng_id,
                "asset",
                f"finding:{finding_id}",
                node_type="finding",
                label=f"{finding['rule_id']} · {finding['secret_masked']}",
                status="confirmed",
                metadata={"verdict": confirmed_verdict},
            )

        all_findings = db.list_findings(eng_id)
        total = len(all_findings)
        confirmed_n = sum(
            1 for item in all_findings if item["verdict"] in {"CONFIRMED_SECRET", "CONFIRMED_VULN"}
        )
        fp_n = sum(1 for item in all_findings if item["verdict"] == "FALSE_POSITIVE")
        review_n = sum(1 for item in all_findings if item["verdict"] == "NEEDS_REVIEW")
        eng = db.get_engagement(eng_id)
        if eng:
            stats = dict(eng["stats"])
            triage_stats = dict(stats.get("triage", {}))
            triage_stats.update(
                {
                    "total_candidates": total,
                    "confirmed": confirmed_n,
                    "false_positive": fp_n,
                    "needs_review": review_n,
                    "fp_reduction_pct": round((fp_n / total) * 100, 1) if total else 0.0,
                }
            )
            stats["triage"] = triage_stats
            db.update_engagement(eng_id, stats=stats)

        return JSONResponse({"finding": updated, "suppression": suppression})

    # ------------------------------------------------------------------
    # Suppressions, Tools, LLM Recordings, Workspace, Export
    # ------------------------------------------------------------------

    async def list_suppressions(request: Request) -> JSONResponse:
        return JSONResponse({"suppressions": db.list_suppressions()})

    async def delete_suppression(request: Request) -> JSONResponse:
        sup_id = request.path_params["id"]
        if not db.delete_suppression(sup_id):
            return JSONResponse({"error": "Suppression not found"}, status_code=404)
        return JSONResponse({"deleted": True, "id": sup_id})

    async def get_tools(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "tools": tool_runner.registry.list_specs(),
                "load_errors": tool_runner.registry.load_errors,
            }
        )

    async def reload_tools_endpoint(request: Request) -> JSONResponse:
        if tool_runner.registry is DEFAULT_REGISTRY:
            tools = reload_tools()
        else:
            tools = tool_runner.registry.reload()
        return JSONResponse(
            {
                "reloaded": True,
                "tools": tools,
                "load_errors": tool_runner.registry.load_errors,
            }
        )

    async def get_tool_executions(request: Request) -> JSONResponse:
        qp = request.query_params
        tool_name = qp.get("tool_name")
        status = qp.get("status")
        source = qp.get("source")
        task_id = qp.get("task_id") or qp.get("engagement_id")
        conversation_id = qp.get("conversation_id")
        try:
            limit = max(1, min(500, int(qp.get("limit") or 50)))
        except ValueError:
            limit = 50
        try:
            offset = max(0, int(qp.get("offset") or 0))
        except ValueError:
            offset = 0

        executions = db.list_tool_executions(
            limit=limit,
            offset=offset,
            tool_name=tool_name,
            status=status,
            source=source,
            task_id=task_id,
            conversation_id=conversation_id,
        )
        total = db.count_tool_executions(
            tool_name=tool_name,
            status=status,
            source=source,
            task_id=task_id,
            conversation_id=conversation_id,
        )
        return JSONResponse(
            {
                "executions": executions,
                "total": total,
                "limit": limit,
                "offset": offset,
                "usage_counts": db.get_tool_usage_counts(),
            }
        )

    async def run_tool(request: Request) -> JSONResponse:
        tool_name = request.path_params["name"]
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        args = body.get("args") if isinstance(body.get("args"), dict) else body
        task_id = str(body.get("task_id") or body.get("engagement_id") or "").strip()
        res = await tool_runner.execute(
            tool_name,
            args or {},
            engagement_id=task_id,
            source="manual",
        )
        return JSONResponse(res)

    # ------------------------------------------------------------------ agent API
    # 供外部 agent（脚本/CLI/其它编排器）直接驱动，不经过聊天 LLM。
    # 自主度由 settings.agent_autonomy 控制：off 拒绝 / read_only 只放行侦察类 / full 全放行。
    _READONLY_TOOLS = frozenset(
        {
            "url_harvest",
            "browser_capture",
            "browser_inspect",
            "js_api_extract",
            "js_bundle_diff",
            "asset_discover",
            "schema_parse",
            "auth_matrix",
            "code_intel",
            "arch_radar",
            "logspecter_scan",
            "trufflehog_scan",
            "semgrep_scan",
            "trivy_scan",
            "nmap_scan",
            "git_diff",
            "oast_observer",
            "list_workspace_files",
            "read_workspace_file",
            # 公司/项目管理只动本地元数据和库文件，不改目标状态，read_only 下也放行
            "program_manage",
        }
    )

    def _autonomy() -> str:
        return str(db.get_public_settings().get("agent_autonomy") or "read_only")

    def _request_authenticated(request: Request) -> bool:
        """当前请求是否带了正确的平台 token（Bearer 或会话 cookie）。"""
        auth = request.headers.get("authorization", "")
        supplied = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        if not supplied:
            for part in request.headers.get("cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == _TOKEN_COOKIE:
                    supplied = value
                    break
        return bool(supplied) and secrets.compare_digest(supplied, auth_token)

    def _autonomy_denies(tool_name: str, level: str) -> str | None:
        if level == "full":
            return None
        if level == "off":
            return "agent autonomy is off (set settings.agent_autonomy to read_only or full)"
        if tool_name not in _READONLY_TOOLS:
            return (
                f"tool {tool_name!r} can change target state; current autonomy is "
                f"'read_only'. Set settings.agent_autonomy=full to allow it."
            )
        return None

    async def agent_capabilities(request: Request) -> JSONResponse:
        level = _autonomy()
        specs = tool_runner.registry.list_specs()
        allowed = [s for s in specs if _autonomy_denies(str(s.get("name") or ""), level) is None]
        return JSONResponse(
            {
                "autonomy": level,
                "autonomy_levels": ["off", "read_only", "full"],
                "tools_total": len(specs),
                "tools_allowed": len(allowed),
                "readonly_allowlist": sorted(_READONLY_TOOLS),
                "tools": allowed,
                "load_errors": tool_runner.registry.load_errors,
            }
        )

    async def agent_run(request: Request) -> JSONResponse:
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        tool_name = str(body.get("tool") or "").strip()
        if not tool_name:
            return JSONResponse({"error": "missing 'tool'"}, status_code=400)
        level = _autonomy()
        denial = _autonomy_denies(tool_name, level)
        if denial:
            return JSONResponse(
                {"error": "denied", "detail": denial, "autonomy": level, "tool": tool_name},
                status_code=403,
            )
        args = body.get("args") if isinstance(body.get("args"), dict) else {}
        engagement_id = str(body.get("engagement_id") or body.get("task_id") or "").strip()
        res = await tool_runner.execute(
            tool_name, args or {}, engagement_id=engagement_id, source="agent"
        )
        return JSONResponse({"autonomy": level, "tool": tool_name, "result": res})

    async def agent_state(request: Request) -> JSONResponse:
        engagement_id = (
            request.query_params.get("engagement_id") or request.query_params.get("task_id") or ""
        ).strip()
        graphs = db.get_graphs(engagement_id) if engagement_id else {}
        assets = db.list_inventory_assets(engagement_id=engagement_id) if engagement_id else []
        out: dict[str, Any] = {
            "autonomy": _autonomy(),
            "engagement_id": engagement_id,
            "assets": len(assets),
            "asset_sample": assets[:20],
            "graph_nodes": {k: len(v) for k, v in (graphs or {}).items()},
            "hypothesis_stats": db.hypothesis_stats(engagement_id or None),
            "weak_signals": len(db.list_weak_signals(engagement_id=engagement_id or None)),
        }
        if engagement_id:
            out["findings"] = db.list_findings(engagement_id=engagement_id)[:100]
        return JSONResponse(out)

    async def agent_blackbox(request: Request) -> JSONResponse:
        """确定性黑盒链路：收链接 → 抓真实 XHR → 抽接口。不走 LLM。

        这是 ARTEX 那套「资产/流量/发现三者绑定」的最小可跑版本：每一阶段都落
        asset_inventory 与 tool_executions，失败阶段不中断后续阶段。
        """
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        target = str(body.get("target") or "").strip()
        if not target:
            return JSONResponse({"error": "missing 'target'"}, status_code=400)
        level = _autonomy()
        if level == "off":
            return JSONResponse(
                {"error": "denied", "detail": "agent autonomy is off", "autonomy": level},
                status_code=403,
            )
        engagement_id = str(body.get("engagement_id") or body.get("task_id") or "").strip()
        cdp_url = str(body.get("cdp_url") or "").strip()
        stages: list[dict[str, Any]] = []

        # 每个阶段单独给超时：Chromium 首次冷启动在 Windows 上就能吃掉 60s+，
        # 用默认的全局硬上限会把浏览器阶段直接掐掉。
        plan: list[tuple[str, dict[str, Any], float]] = [
            ("url_harvest", {"target": target, "task_id": engagement_id}, 120.0),
            (
                "browser_capture",
                {
                    "url": target,
                    "task_id": engagement_id,
                    "wait_ms": int(body.get("wait_ms") or 3500),
                    "max_requests": int(body.get("max_requests") or 50),
                    **({"cdp_url": cdp_url} if cdp_url else {}),
                },
                300.0,
            ),
            ("js_api_extract", {"url": target, "task_id": engagement_id}, 120.0),
        ]

        for name, args, stage_timeout in plan:
            denial = _autonomy_denies(name, level)
            if denial:
                stages.append({"stage": name, "status": "denied", "detail": denial})
                continue
            try:
                res = await tool_runner.execute(
                    name,
                    args,
                    engagement_id=engagement_id,
                    source="agent",
                    timeout_seconds=stage_timeout,
                )
            except Exception as exc:
                stages.append(
                    {"stage": name, "status": "error", "detail": f"{type(exc).__name__}: {exc}"}
                )
                continue
            stages.append(
                {
                    "stage": name,
                    "status": (res or {}).get("status"),
                    "requests_count": (res or {}).get("requests_count"),
                    "assets_persisted": (res or {}).get("assets_persisted"),
                    "findings_count": (res or {}).get("findings_count"),
                    "session": (res or {}).get("session"),
                    "error": (res or {}).get("error"),
                }
            )

        endpoint_count = (
            db.count_inventory_assets(engagement_id=engagement_id) if engagement_id else 0
        )
        return JSONResponse(
            {
                "autonomy": level,
                "target": target,
                "engagement_id": engagement_id,
                "authenticated_session": bool(cdp_url),
                "stages": stages,
                "assets_total": endpoint_count,
            }
        )

    # ------------------------------------------------- 跨任务全局资产视图
    async def assets_overview(request: Request) -> JSONResponse:
        """按根域聚合的全部资产，不限定 engagement —— 回答「这个域名我总共见过什么」。"""
        qp = request.query_params
        try:
            limit = max(1, min(1000, int(qp.get("limit") or 200)))
        except ValueError:
            limit = 200
        try:
            min_eng = max(1, int(qp.get("min_engagements") or 1))
        except ValueError:
            min_eng = 1
        return JSONResponse(
            {
                "stats": db.global_asset_stats(),
                "domains": db.asset_overview_by_domain(limit=limit, min_engagements=min_eng),
            }
        )

    async def assets_global(request: Request) -> JSONResponse:
        """跨任务检索资产。可按 root_domain / asset_type / engagement_id / 关键字过滤。"""
        qp = request.query_params
        try:
            limit = max(1, min(1000, int(qp.get("limit") or 200)))
        except ValueError:
            limit = 200
        try:
            offset = max(0, int(qp.get("offset") or 0))
        except ValueError:
            offset = 0
        assets = db.list_global_assets(
            root_domain=(qp.get("root_domain") or "").strip() or None,
            asset_type=(qp.get("asset_type") or "").strip() or None,
            query=(qp.get("q") or "").strip() or None,
            engagement_id=(qp.get("engagement_id") or "").strip() or None,
            limit=limit,
            offset=offset,
        )
        return JSONResponse({"count": len(assets), "assets": assets})

    async def get_llm_recordings(request: Request) -> JSONResponse:
        return JSONResponse({"recordings": db.list_llm_recordings()})

    async def get_workspace(request: Request) -> JSONResponse:
        res = await tool_runner.execute(
            "list_workspace_files", {"limit": 200}, source="system", record_execution=False
        )
        return JSONResponse(res)

    async def get_weak_signals(request: Request) -> JSONResponse:
        qp = request.query_params
        task_id = (qp.get("task_id") or qp.get("engagement_id") or "").strip() or None
        root_domain = (qp.get("root_domain") or "").strip() or None
        auth_realm = (qp.get("auth_realm") or "").strip() or None
        category = (qp.get("category") or "").strip() or None
        status = (qp.get("status") or "open").strip() or "open"
        aggregate_raw = (qp.get("aggregate") or "true").strip().lower()
        aggregate = aggregate_raw not in {"0", "false", "no"}

        signals = db.list_weak_signals(
            engagement_id=task_id,
            root_domain=root_domain,
            auth_realm=auth_realm,
            category=category,
            status=status,
            limit=300,
        )
        groups = (
            db.aggregate_weak_signals_by_domain(
                engagement_id=task_id,
                root_domain=root_domain,
                category=category,
                status=status,
            )
            if aggregate
            else []
        )
        return JSONResponse({"total": len(signals), "groups": groups, "signals": signals})

    async def get_js_snapshots(request: Request) -> JSONResponse:
        qp = request.query_params
        task_id = (qp.get("task_id") or qp.get("engagement_id") or "").strip() or None
        root_domain = (qp.get("root_domain") or "").strip() or None
        try:
            limit = max(1, min(500, int(qp.get("limit") or 100)))
        except ValueError:
            limit = 100
        snaps = db.list_js_bundle_snapshots(
            engagement_id=task_id, root_domain=root_domain, limit=limit
        )
        return JSONResponse({"total": len(snaps), "snapshots": snaps})

    async def get_patch_audits(request: Request) -> JSONResponse:
        qp = request.query_params
        task_id = (qp.get("task_id") or qp.get("engagement_id") or "").strip() or None
        component_name = (qp.get("component_name") or "").strip() or None
        try:
            limit = max(1, min(500, int(qp.get("limit") or 100)))
        except ValueError:
            limit = 100
        audits = db.list_patch_audits(
            engagement_id=task_id, component_name=component_name, limit=limit
        )
        return JSONResponse({"total": len(audits), "audits": audits})

    async def export_engagement(request: Request) -> Response:
        eng_id = request.path_params["id"]
        eng = db.get_engagement(eng_id)
        if eng is None:
            return JSONResponse({"error": "Engagement not found"}, status_code=404)
        fmt = (request.query_params.get("format") or "json").strip().lower()
        findings = db.list_findings(eng_id)

        if fmt == "sarif":
            payload = json.dumps(_build_sarif(eng, findings), indent=2, ensure_ascii=False)
            return Response(
                content=payload,
                media_type="application/sarif+json",
                headers={"Content-Disposition": f'attachment; filename="{eng_id}.sarif.json"'},
            )
        if fmt == "markdown":
            md = _build_markdown(eng, findings)
            return Response(
                content=md,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{eng_id}.md"'},
            )
        if fmt == "json":
            payload = json.dumps(
                {"engagement": eng, "findings": findings, "graphs": db.get_graphs(eng_id)},
                indent=2,
                ensure_ascii=False,
            )
            return Response(
                content=payload,
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{eng_id}.json"'},
            )
        return JSONResponse({"error": "format 仅支持 sarif | markdown | json"}, status_code=400)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette):
        # 抓住主循环：同步工具在线程池里调 spawn 回调时需要用它在主线程建 task
        nonlocal main_loop
        main_loop = asyncio.get_running_loop()
        try:
            yield
        finally:
            for t in list(tasks):
                t.cancel()
            tool_runner.shutdown()
            db.close()

    async def orchestrate_engagement(request: Request) -> JSONResponse:
        engagement_id = str(request.path_params.get("id") or "").strip()
        if db.get_engagement(engagement_id) is None:
            return JSONResponse({"status": "error", "error": "unknown engagement"}, status_code=404)
        _spawn_web_audit(engagement_id)
        return JSONResponse(
            {
                "status": "accepted",
                "task_id": engagement_id,
                "engine": "web_audit_supervisor",
                "agents": ["recon", "code_audit", "boundary", "verify", "critic"],
            },
            status_code=202,
        )

    async def get_hypotheses(request: Request) -> JSONResponse:
        engagement_id = str(request.path_params.get("id") or "").strip()
        qp = request.query_params
        status = (qp.get("status") or "ALL").strip() or "ALL"
        hypothesis_type = (qp.get("hypothesis_type") or "ALL").strip() or "ALL"
        items = db.list_hypotheses(
            engagement_id=engagement_id,
            status=status,
            hypothesis_type=hypothesis_type,
            limit=300,
        )
        return JSONResponse(
            {
                "total": len(items),
                "stats": db.hypothesis_stats(engagement_id),
                "hypotheses": items,
            }
        )

    async def decide_hypothesis(request: Request) -> JSONResponse:
        """小白决策副驾驶接口：对 needs_human 假设一键拍板（正常业务忽略 / 异常继续深挖）。"""
        hyp_id = str(request.path_params.get("id") or "").strip()
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid JSON body"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected"}, status_code=400)
        decision = str(body.get("decision") or "").strip().lower()
        note = str(body.get("note") or "").strip()[:300]
        tech_stack = str(body.get("tech_stack") or "general").strip() or "general"

        existing = db.get_hypothesis(hyp_id) if hasattr(db, "get_hypothesis") else None
        if existing is None:
            return JSONResponse({"error": "hypothesis not found"}, status_code=404)

        if decision == "dismiss":
            updated = db.update_hypothesis(
                hyp_id,
                status="ruled_out",
                critic_reason=f"操作员判定为正常业务（忽略）{': ' + note if note else ''}",
            )
            try:
                from logspecter.platform.playbook_memory import PlaybookMemoryStore

                store = PlaybookMemoryStore()
                try:
                    store.upsert_lesson(
                        tech_stack=tech_stack,
                        kind="false_positive_skip",
                        title=str(existing.get("title") or hyp_id),
                        guidance=note
                        or "Operator confirmed expected business behavior; skip repeat checks.",
                    )
                finally:
                    store.close()
            except Exception:
                pass
            return JSONResponse({"status": "ok", "decision": "dismiss", "hypothesis": updated})

        if decision == "investigate":
            updated = db.update_hypothesis(
                hyp_id,
                status="verifying",
                critic_reason=f"操作员确认为异常业务线索，要求优先深挖{': ' + note if note else ''}",
            )
            title = str(existing.get("title") or hyp_id)
            followup = f"操作员已确认假设 {hyp_id}（{title}）不属于正常业务，请优先围绕这条线索深挖验证，完成后用大白话汇报结论。"
            return JSONResponse(
                {
                    "status": "ok",
                    "decision": "investigate",
                    "hypothesis": updated,
                    "suggested_prompt": followup,
                }
            )

        return JSONResponse(
            {"error": "decision must be 'dismiss' or 'investigate'"}, status_code=400
        )

    async def ingest_core_report(request: Request) -> JSONResponse:
        from logspecter.platform.core_bridge import ingest_core_json_passive

        engagement_id = str(request.path_params.get("id") or "").strip()
        if not db.get_engagement(engagement_id):
            return JSONResponse({"error": "engagement not found"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid JSON body"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON object expected"}, status_code=400)
        payload = body.get("report") if isinstance(body.get("report"), dict) else body
        create_hyps = bool(body.get("create_hypotheses", False))
        min_risk = int(body.get("min_risk_score", 40) or 40)
        summary = ingest_core_json_passive(
            db,
            engagement_id,
            payload,
            create_hypotheses=create_hyps,
            min_risk_score=min_risk,
        )
        return JSONResponse(summary.to_dict())

    async def get_handoff(request: Request) -> JSONResponse:
        engagement_id = str(request.path_params.get("id") or "").strip()
        if db.get_engagement(engagement_id) is None:
            return JSONResponse({"status": "error", "error": "unknown engagement"}, status_code=404)
        return JSONResponse(build_handoff_package(db, engagement_id))

    async def get_agent_runs(request: Request) -> JSONResponse:
        engagement_id = str(request.path_params.get("id") or "").strip()
        runs = db.list_agent_runs(engagement_id=engagement_id, limit=100)
        return JSONResponse({"total": len(runs), "runs": runs})

    async def create_write_approval(request: Request) -> JSONResponse:
        """Human/UI-issued one-time approval for state-changing vault requests."""
        engagement_id = str(request.path_params.get("id") or "").strip()
        if not engagement_id or db.get_engagement(engagement_id) is None:
            return JSONResponse({"status": "error", "error": "unknown engagement"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        method = str(body.get("method") or "PUT").strip().upper()
        target = str(body.get("target") or body.get("handle") or body.get("url") or "").strip()
        if not target:
            return JSONResponse(
                {
                    "status": "error",
                    "error": "target/handle 不能为空（引用 Vault URL 句柄时传 {{vault:...}}）",
                },
                status_code=400,
            )
        try:
            ttl = float(body.get("ttl") or 300)
        except (TypeError, ValueError):
            ttl = 300.0
        issued = APPROVALS.issue(
            engagement_id=engagement_id,
            method=method,
            target=target,
            ttl=ttl,
        )
        return JSONResponse({"status": "ok", **issued}, status_code=201)

    async def list_write_approvals(request: Request) -> JSONResponse:
        engagement_id = str(request.path_params.get("id") or "").strip()
        if not engagement_id or db.get_engagement(engagement_id) is None:
            return JSONResponse({"status": "error", "error": "unknown engagement"}, status_code=404)
        return JSONResponse(
            {
                "engagement_id": engagement_id,
                "approvals": PENDING_WRITES.list(engagement_id),
            }
        )

    async def execute_write_approval(request: Request) -> JSONResponse:
        engagement_id = str(request.path_params.get("id") or "").strip()
        approval_id = str(request.path_params.get("approval_id") or "").strip()
        pending = PENDING_WRITES.get(approval_id)
        if pending is None or pending.engagement_id != engagement_id:
            return JSONResponse(
                {"status": "error", "error": "approval not found, expired or already consumed"},
                status_code=404,
            )
        issued = APPROVALS.issue(
            engagement_id=engagement_id,
            method=pending.method,
            target=pending.target,
            ttl=300,
        )
        resume_args = dict(pending.resume_args)
        resume_args["write_mode"] = "allow"
        resume_args["approval_token"] = issued["approval_token"]
        result = await tool_runner.execute(
            "http_replay",
            resume_args,
            conversation_id=pending.conversation_id,
            engagement_id=engagement_id,
            source="chat",
        )
        PENDING_WRITES.consume(approval_id)
        message = None
        if pending.conversation_id:
            safe_args = {k: v for k, v in resume_args.items() if k != "approval_token"}
            message = db.add_message(
                pending.conversation_id,
                role="tool",
                tool_name="http_replay",
                tool_args=safe_args,
                tool_result=result,
                status="done" if tool_status_succeeded(result.get("status")) else "error",
                duration_ms=int(result.get("duration_ms") or 0),
            )
        return JSONResponse(
            {
                "status": "success",
                "executed": True,
                "approval_id": approval_id,
                "result": result,
                "message": message,
            }
        )

    async def reject_write_approval(request: Request) -> JSONResponse:
        engagement_id = str(request.path_params.get("id") or "").strip()
        approval_id = str(request.path_params.get("approval_id") or "").strip()
        pending = PENDING_WRITES.get(approval_id)
        if pending is None or pending.engagement_id != engagement_id:
            return JSONResponse(
                {"status": "error", "error": "approval not found or already handled"},
                status_code=404,
            )
        PENDING_WRITES.reject(approval_id)
        return JSONResponse({"status": "ok", "approval_id": approval_id, "decision": "rejected"})

    routes = [
        Route("/login", login_endpoint, methods=["GET", "POST"]),
        Route("/", index, methods=["GET"]),
        Route("/vendor/{filename}", serve_vendor_asset, methods=["GET"]),
        Route("/tasks", index, methods=["GET"]),
        Route("/tasks/{id}", index, methods=["GET"]),
        Route("/system/llm", index, methods=["GET"]),
        Route("/api/health", health, methods=["GET"]),
        Route("/api/settings", get_settings, methods=["GET"]),
        Route("/api/settings", put_settings, methods=["PUT"]),
        Route("/api/settings/test", test_settings, methods=["POST"]),
        Route("/api/llm-profiles", list_llm_profiles, methods=["GET"]),
        Route("/api/llm-profiles", create_llm_profile, methods=["POST"]),
        Route("/api/llm-profiles/test", test_llm_profile_draft, methods=["POST"]),
        Route("/api/llm-profiles/models", fetch_llm_profile_models, methods=["POST"]),
        Route("/api/llm-profiles/{id}", update_llm_profile, methods=["PUT"]),
        Route("/api/llm-profiles/{id}", delete_llm_profile, methods=["DELETE"]),
        Route("/api/llm-profiles/{id}/activate", activate_llm_profile, methods=["POST"]),
        Route("/api/llm-profiles/{id}/test", test_llm_profile_by_id, methods=["POST"]),
        Route("/api/conversations", list_conversations, methods=["GET"]),
        Route("/api/conversations", create_conversation, methods=["POST"]),
        Route("/api/conversations/{id}", get_conversation, methods=["GET"]),
        Route("/api/conversations/{id}", delete_conversation, methods=["DELETE"]),
        Route("/api/conversations/{id}/messages", send_chat_message, methods=["POST"]),
        Route(
            "/api/conversations/{id}/messages/stream",
            send_chat_message_stream,
            methods=["POST"],
        ),
        Route(
            "/api/conversations/{id}/autopilot/stream",
            send_autopilot_stream,
            methods=["POST"],
        ),
        Route("/api/engagements", list_engagements, methods=["GET"]),
        Route("/api/engagements", create_engagement, methods=["POST"]),
        Route("/api/engagements/{id}", get_engagement, methods=["GET"]),
        Route("/api/engagements/{id}", delete_engagement, methods=["DELETE"]),
        Route("/api/engagements/{id}/hints", get_task_hints, methods=["GET"]),
        Route("/api/engagements/{id}/hints", add_task_hint, methods=["POST"]),
        Route("/api/engagements/{id}/stream", stream_engagement, methods=["GET"]),
        Route("/api/engagements/{id}/graphs", get_graphs, methods=["GET"]),
        Route("/api/engagements/{id}/findings", get_findings, methods=["GET"]),
        Route("/api/engagements/{id}/orchestrate", orchestrate_engagement, methods=["POST"]),
        Route("/api/engagements/{id}/hypotheses", get_hypotheses, methods=["GET"]),
        Route("/api/hypotheses/{id}/decide", decide_hypothesis, methods=["POST"]),
        Route("/api/engagements/{id}/ingest-core", ingest_core_report, methods=["POST"]),
        Route("/api/engagements/{id}/handoff", get_handoff, methods=["GET"]),
        Route("/api/engagements/{id}/agent-runs", get_agent_runs, methods=["GET"]),
        Route(
            "/api/engagements/{id}/write-approvals",
            create_write_approval,
            methods=["POST"],
        ),
        Route(
            "/api/engagements/{id}/write-approvals",
            list_write_approvals,
            methods=["GET"],
        ),
        Route(
            "/api/engagements/{id}/write-approvals/{approval_id}/execute",
            execute_write_approval,
            methods=["POST"],
        ),
        Route(
            "/api/engagements/{id}/write-approvals/{approval_id}/reject",
            reject_write_approval,
            methods=["POST"],
        ),
        Route("/api/engagements/{id}/export", export_engagement, methods=["GET"]),
        Route("/api/findings", get_all_findings, methods=["GET"]),
        Route("/api/findings/{id}/feedback", finding_feedback, methods=["POST"]),
        Route("/api/suppressions", list_suppressions, methods=["GET"]),
        Route("/api/suppressions/{id}", delete_suppression, methods=["DELETE"]),
        Route("/api/tools", get_tools, methods=["GET"]),
        Route("/api/agent/capabilities", agent_capabilities, methods=["GET"]),
        Route("/api/agent/state", agent_state, methods=["GET"]),
        Route("/api/agent/run", agent_run, methods=["POST"]),
        Route("/api/agent/blackbox", agent_blackbox, methods=["POST"]),
        Route("/api/assets/overview", assets_overview, methods=["GET"]),
        Route("/api/assets/global", assets_global, methods=["GET"]),
        Route("/api/tools/reload", reload_tools_endpoint, methods=["POST"]),
        Route("/api/tool-executions", get_tool_executions, methods=["GET"]),
        Route("/api/tools/{name}/run", run_tool, methods=["POST"]),
        Route("/api/llm-recordings", get_llm_recordings, methods=["GET"]),
        Route("/api/workspace", get_workspace, methods=["GET"]),
        Route("/api/weak-signals", get_weak_signals, methods=["GET"]),
        Route("/api/js-snapshots", get_js_snapshots, methods=["GET"]),
        Route("/api/patch-audits", get_patch_audits, methods=["GET"]),
    ]

    # ------------------------------------------------ 多公司：当前 programme 解析
    class ProgramScopeMiddleware:
        """把请求映射到某个 programme 的数据库。

        优先级：``?program=`` 查询参数 > ``X-LogSpecter-Program`` 头 > ``program`` cookie
        > 上次选择。写入 ContextVar 而不是全局变量，避免并发请求互相串库。
        """

        def __init__(self, app: Any) -> None:
            self.app = app

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if registry is None or scope.get("type") != "http":
                await self.app(scope, receive, send)
                return
            qs = scope.get("query_string") or b""
            chosen = ""
            for pair in qs.decode("latin-1").split("&"):
                key, _, value = pair.partition("=")
                if key == "program" and value:
                    chosen = value
                    break
            if not chosen:
                for raw_name, raw_value in scope.get("headers") or []:
                    name = raw_name.decode("latin-1").lower()
                    if name == "x-logspecter-program":
                        chosen = raw_value.decode("latin-1").strip()
                        break
                    if name == "cookie":
                        for part in raw_value.decode("latin-1").split(";"):
                            cname, _, cvalue = part.strip().partition("=")
                            if cname == "program" and cvalue:
                                chosen = cvalue
            if chosen:
                with contextlib.suppress(Exception):
                    registry.set_current(chosen)
            await self.app(scope, receive, send)

    # ------------------------------------------------ 多公司：programme 接口
    async def list_programs(request: Request) -> JSONResponse:
        if registry is None:
            return JSONResponse(
                {
                    "multi_program": False,
                    "current": "",
                    "programs": [],
                    "note": "服务以 --db-path 单库模式启动，未启用多公司隔离",
                }
            )
        return JSONResponse(
            {
                "multi_program": True,
                "current": registry.current_id(),
                "programs": registry.list_programs(),
            }
        )

    async def select_program(request: Request) -> JSONResponse:
        if registry is None:
            return JSONResponse(
                {"error": "multi-program mode is disabled (started with --db-path)"},
                status_code=409,
            )
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        pid = str(body.get("program") or body.get("id") or "").strip()
        if not pid:
            return JSONResponse({"error": "missing 'program'"}, status_code=400)
        meta = registry.ensure(pid, name=str(body.get("name") or "").strip())
        registry.set_current(meta["id"])
        resp = JSONResponse({"ok": True, "current": meta["id"], "program": meta})
        # cookie 让前端刷新后保持在同一个公司
        resp.set_cookie(
            "program",
            meta["id"],
            max_age=60 * 60 * 24 * 365,
            httponly=True,
            secure=True,
            samesite="strict",
        )
        return resp

    async def create_program(request: Request) -> JSONResponse:
        if registry is None:
            return JSONResponse({"error": "multi-program mode is disabled"}, status_code=409)
        body: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            body = await request.json()
        auto_placeholder = bool(body.get("auto_placeholder"))
        name = str(body.get("name") or body.get("program") or "").strip()
        if not name and auto_placeholder:
            name = f"prog-{uuid.uuid4().hex[:6]}"
            display_name = "新公司（待粘贴规则）"
        else:
            if not name:
                return JSONResponse({"error": "missing 'name'"}, status_code=400)
            display_name = str(body.get("display_name") or name).strip()
        meta = registry.ensure(name, name=display_name)
        if auto_placeholder:
            with contextlib.suppress(Exception):
                new_db = registry.db_for(meta["id"])
                if not new_db.list_conversations():
                    new_db.create_conversation(title="粘贴 VDP 规则开始审计", agent_type="auto")
        return JSONResponse({"ok": True, "program": meta}, status_code=201)

    app = Starlette(
        routes=routes,
        lifespan=lifespan,
        middleware=[
            Middleware(ProgramScopeMiddleware),
            Middleware(PlatformAuthMiddleware, auth_token),
        ],
    )
    # programme 的几个 handler 定义在 routes 列表之后（它们要闭包 registry），
    # 所以在这里挂到路由表上。
    app.router.routes.extend(
        [
            Route("/api/programs", list_programs, methods=["GET"]),
            Route("/api/programs/select", select_program, methods=["POST"]),
            Route("/api/programs/create", create_program, methods=["POST"]),
        ]
    )
    app.state.db = db
    app.state.bus = bus
    app.state.tasks = tasks
    app.state.tool_runner = tool_runner
    app.state.chat_agent = chat_agent
    return app
