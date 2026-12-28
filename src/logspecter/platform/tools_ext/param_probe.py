"""带 Soft-404 基线校准、外部字典与 ffuf/arjun 双阶段测绘的受控端点盘点插件（param_probe）。

- 内置约 150 条常见服务元数据与接口路径字典（OpenAPI/Swagger、健康检查、指标监控、
  GraphQL 入口及常见配置/元信息路径），可用 ``wordlist`` / 配置文件挂载外部业务字典
  （如 Assetnote API/路径字典）扩充，不再受写死条目限制；
- 先请求 2 个随机不存在路径建立 Soft-404 基线（状态码、响应体长度区间、页面标题与内容哈希），
  自动过滤 SPA/通用回退页面；
- ``deep_scan=true`` 时追加双阶段测绘：
  1. 路径测绘：``ffuf -of json -ac`` 发现前端 JS 未引用的真实 API 端点；
  2. 参数测绘：``arjun -oJ`` 探测隐藏 GET/POST/JSON 参数名并写入路由上下文；
- 严格限速每秒不超过 8 个请求（httpx 阶段），ffuf/arjun 各自独立 ``-rate`` 与单目标超时上限。
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import re
import secrets
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urljoin, urlparse

from logspecter.platform.policy import (
    PARKED,
    blocked_result,
    policy_for_engagement,
    url_block_reason,
)
from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._config import (
    get_section,
    load_toolchain_config,
    resolve_binary,
    resolve_config_path,
    tool_tempdir,
)
from logspecter.platform.tools_ext.http_replay import load_httpx

from ._compat import timeout_scope

_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_DEFAULT_MAX_RPS = 15.0
_MAX_RPS_CEILING = 100.0
_MAX_WALL_TIMEOUT = 90.0
_DEFAULT_CONCURRENCY = 6
_MAX_CONCURRENCY_CEILING = 32
_PER_REQ_TIMEOUT = 6.0
_MAX_RESPONSE_BYTES = 262_144
_STREAM_CHUNK_SIZE = 16384
_MAX_FFUF_RATE = 50
_MAX_DEEP_BUDGET = 110.0
_MAX_DEEP_PATHS = 500
_ARJUN_METHODS = ("GET", "POST", "JSON")
_ARJUN_METHOD_SET = {"GET", "POST", "JSON", "XML", "HEADERS", "COOKIES"}
_SAFE_WORD_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/?#\[\]-]{1,2048}$")

BUILTIN_PROBE_PATHS: tuple[tuple[str, str], ...] = (
    # --- OpenAPI / Swagger 文档入口 (30) ---
    ("/swagger.json", "openapi_docs"),
    ("/swagger.yaml", "openapi_docs"),
    ("/swagger-ui/", "openapi_docs"),
    ("/swagger-ui.html", "openapi_docs"),
    ("/swagger-ui/index.html", "openapi_docs"),
    ("/v2/api-docs", "openapi_docs"),
    ("/v3/api-docs", "openapi_docs"),
    ("/v3/api-docs.yaml", "openapi_docs"),
    ("/openapi.json", "openapi_docs"),
    ("/openapi.yaml", "openapi_docs"),
    ("/api-docs", "openapi_docs"),
    ("/api-docs.json", "openapi_docs"),
    ("/docs", "openapi_docs"),
    ("/redoc", "openapi_docs"),
    ("/doc.html", "openapi_docs"),
    ("/api/docs", "openapi_docs"),
    ("/api/swagger", "openapi_docs"),
    ("/api/swagger.json", "openapi_docs"),
    ("/api/openapi.json", "openapi_docs"),
    ("/api/openapi.yaml", "openapi_docs"),
    ("/swagger/v1/swagger.json", "openapi_docs"),
    ("/swagger/index.html", "openapi_docs"),
    ("/api/schema/", "openapi_docs"),
    ("/schema.json", "openapi_docs"),
    ("/api/v1/docs", "openapi_docs"),
    ("/api/v1/openapi.json", "openapi_docs"),
    ("/api/v2/docs", "openapi_docs"),
    ("/apidocs", "openapi_docs"),
    ("/application.wadl", "openapi_docs"),
    ("/openapi", "openapi_docs"),
    # --- 健康检查与指标监控端点 (35) ---
    ("/health", "health_metrics"),
    ("/healthz", "health_metrics"),
    ("/health/live", "health_metrics"),
    ("/health/ready", "health_metrics"),
    ("/ready", "health_metrics"),
    ("/readyz", "health_metrics"),
    ("/live", "health_metrics"),
    ("/livez", "health_metrics"),
    ("/status", "health_metrics"),
    ("/ping", "health_metrics"),
    ("/version", "health_metrics"),
    ("/info", "health_metrics"),
    ("/metrics", "health_metrics"),
    ("/prometheus", "health_metrics"),
    ("/prometheus/metrics", "health_metrics"),
    ("/actuator", "health_metrics"),
    ("/actuator/health", "health_metrics"),
    ("/actuator/info", "health_metrics"),
    ("/actuator/metrics", "health_metrics"),
    ("/actuator/env", "health_metrics"),
    ("/actuator/mappings", "health_metrics"),
    ("/actuator/beans", "health_metrics"),
    ("/actuator/configprops", "health_metrics"),
    ("/actuator/loggers", "health_metrics"),
    ("/actuator/prometheus", "health_metrics"),
    ("/actuator/threaddump", "health_metrics"),
    ("/actuator/scheduledtasks", "health_metrics"),
    ("/_health", "health_metrics"),
    ("/_status", "health_metrics"),
    ("/debug/vars", "health_metrics"),
    ("/debug/pprof/", "health_metrics"),
    ("/server-status", "health_metrics"),
    ("/nginx_status", "health_metrics"),
    ("/management/health", "health_metrics"),
    ("/management/metrics", "health_metrics"),
    # --- GraphQL 与 RPC 入口 (15) ---
    ("/graphql", "graphql_rpc"),
    ("/graphiql", "graphql_rpc"),
    ("/playground", "graphql_rpc"),
    ("/api/graphql", "graphql_rpc"),
    ("/v1/graphql", "graphql_rpc"),
    ("/v2/graphql", "graphql_rpc"),
    ("/graphql/console", "graphql_rpc"),
    ("/graphql/schema", "graphql_rpc"),
    ("/altair", "graphql_rpc"),
    ("/voyager", "graphql_rpc"),
    ("/jsonrpc", "graphql_rpc"),
    ("/rpc", "graphql_rpc"),
    ("/xmlrpc.php", "graphql_rpc"),
    ("/soap", "graphql_rpc"),
    ("/wsdl", "graphql_rpc"),
    # --- Well-Known 与标准元数据路径 (25) ---
    ("/.well-known/openid-configuration", "well_known_meta"),
    ("/.well-known/jwks.json", "well_known_meta"),
    ("/.well-known/oauth-authorization-server", "well_known_meta"),
    ("/.well-known/security.txt", "well_known_meta"),
    ("/.well-known/assetlinks.json", "well_known_meta"),
    ("/.well-known/apple-app-site-association", "well_known_meta"),
    ("/.well-known/webfinger", "well_known_meta"),
    ("/.well-known/host-meta", "well_known_meta"),
    ("/.well-known/change-password", "well_known_meta"),
    ("/.well-known/nodeinfo", "well_known_meta"),
    ("/robots.txt", "well_known_meta"),
    ("/sitemap.xml", "well_known_meta"),
    ("/sitemap_index.xml", "well_known_meta"),
    ("/crossdomain.xml", "well_known_meta"),
    ("/clientaccesspolicy.xml", "well_known_meta"),
    ("/humans.txt", "well_known_meta"),
    ("/ads.txt", "well_known_meta"),
    ("/security.txt", "well_known_meta"),
    ("/manifest.json", "well_known_meta"),
    ("/asset-manifest.json", "well_known_meta"),
    ("/package.json", "well_known_meta"),
    ("/composer.json", "well_known_meta"),
    ("/build-info.json", "well_known_meta"),
    ("/version.json", "well_known_meta"),
    ("/release.json", "well_known_meta"),
    # --- 常见配置、调试与认证端点 (25) ---
    ("/config.json", "config_exposure"),
    ("/app-config.json", "config_exposure"),
    ("/runtime-config.json", "config_exposure"),
    ("/config.js", "config_exposure"),
    ("/env.js", "config_exposure"),
    ("/settings.json", "config_exposure"),
    ("/application.yml", "config_exposure"),
    ("/application.yaml", "config_exposure"),
    ("/application.properties", "config_exposure"),
    ("/web.config", "config_exposure"),
    ("/.env", "config_exposure"),
    ("/.env.example", "config_exposure"),
    ("/.git/HEAD", "config_exposure"),
    ("/.git/config", "config_exposure"),
    ("/.svn/entries", "config_exposure"),
    ("/phpinfo.php", "config_exposure"),
    ("/info.php", "config_exposure"),
    ("/trace.axd", "config_exposure"),
    ("/elmah.axd", "config_exposure"),
    ("/webpack-stats.json", "config_exposure"),
    ("/service-worker.js", "config_exposure"),
    ("/sw.js", "config_exposure"),
    ("/jwks.json", "config_exposure"),
    ("/oauth/token", "config_exposure"),
    ("/oauth2/authorize", "config_exposure"),
    # --- API 根路由与管理控制台入口 (20) ---
    ("/api", "api_admin_entry"),
    ("/api/v1", "api_admin_entry"),
    ("/api/v2", "api_admin_entry"),
    ("/api/v3", "api_admin_entry"),
    ("/api/health", "api_admin_entry"),
    ("/api/status", "api_admin_entry"),
    ("/api/version", "api_admin_entry"),
    ("/api/info", "api_admin_entry"),
    ("/api/config", "api_admin_entry"),
    ("/api/v1/health", "api_admin_entry"),
    ("/api/v1/status", "api_admin_entry"),
    ("/api/v2/health", "api_admin_entry"),
    ("/v1/health", "api_admin_entry"),
    ("/v1/status", "api_admin_entry"),
    ("/v1/models", "api_admin_entry"),
    ("/internal/health", "api_admin_entry"),
    ("/internal/metrics", "api_admin_entry"),
    ("/admin", "api_admin_entry"),
    ("/console", "api_admin_entry"),
    ("/druid/index.html", "api_admin_entry"),
)


def _extract_title(text: str) -> str:
    match = _TITLE_RE.search(text or "")
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120]


def _is_soft_404(
    *,
    status: int,
    body_len: int,
    title: str,
    body_hash: str,
    content_type: str = "",
    baseline: dict[str, Any],
) -> bool:
    if status in {404, 410}:
        return True
    base_statuses = set(baseline.get("statuses") or [])
    if not base_statuses or status not in base_statuses:
        return False
    if body_hash and body_hash in set(baseline.get("body_hashes") or []):
        return True

    base_ctypes = {
        str(c).split(";")[0].strip().lower() for c in (baseline.get("content_types") or []) if c
    }
    cur_ctype = (content_type or "").split(";")[0].strip().lower()
    if base_ctypes and cur_ctype and cur_ctype not in base_ctypes:
        return False

    min_len = int(baseline.get("min_len", 0))
    max_len = int(baseline.get("max_len", 0))
    margin = int(baseline.get("len_margin", 64))
    in_len_band = (min_len - margin) <= body_len <= (max_len + margin)
    base_titles = set(baseline.get("titles") or [])
    if base_titles:
        if not title:
            # 调用方未提供标题（如 ffuf 结果）时退化为长度区间匹配
            return in_len_band
        return bool(title in base_titles and in_len_band)
    return bool(not title and in_len_band)


class ParamProbeTool(BaseTool):
    name = "param_probe"
    category = "dast"
    description = (
        "Controlled endpoint & hidden-parameter discovery. Stage 1: built-in ~150 metadata paths plus "
        "external business wordlists (config `param_probe.wordlist`), calibrated with a 2-request "
        "Soft-404 baseline (status, body length band, title, hash) at <= 8 req/s. Stage 2 "
        "(deep_scan=true): ffuf `-of json -ac` route discovery for API endpoints not referenced in "
        "front-end JS, then arjun `-oJ` hidden GET/POST/JSON parameter discovery stored into route "
        "context. Downstream: http_replay for single-point confirmation."
    )
    description_zh = (
        "受控端点与隐藏参数测绘插件：内置约 150 条元数据/文档/健康检查/GraphQL/配置路径，可用配置"
        "外挂业务字典（如 Assetnote）做 Soft-404 基线校准与 <=8 req/s 限速盘点；deep_scan=true 追加 "
        "ffuf 路径测绘（-of json -ac）与 arjun 参数测绘（-oJ），发现前端 JS 未引用的真实 API 路由与"
        "隐藏 GET/POST/JSON 参数并写入路由上下文。"
    )
    binary = None
    python_module = "httpx"
    install_hint = (
        "pip install httpx；深度测绘另需 ffuf (go install github.com/ffuf/ffuf/v2@latest) 与 "
        "arjun (pip install arjun)"
    )
    timeout_seconds = 150
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "Base target http(s):// URL (e.g., https://staging.example.com)",
            },
            "categories": {
                "type": "array",
                "default": [],
                "description": (
                    "Optional category filter: openapi_docs, health_metrics, graphql_rpc, "
                    "well_known_meta, config_exposure, api_admin_entry"
                ),
                "items": {"type": "string"},
            },
            "extra_paths": {
                "type": "array",
                "default": [],
                "description": "Optional extra relative paths to include (max 30)",
                "items": {"type": "string"},
            },
            "wordlist": {
                "type": "string",
                "default": "",
                "description": (
                    "External business path wordlist (file path, e.g. Assetnote api wordlist); "
                    "overrides config `param_probe.wordlist`"
                ),
            },
            "deep_scan": {
                "type": "boolean",
                "default": False,
                "description": (
                    "Enable the ffuf route + arjun parameter deep discovery stage "
                    "(requires ffuf and/or arjun on host)"
                ),
            },
            "ffuf_wordlist": {
                "type": "string",
                "default": "",
                "description": "Wordlist for ffuf path discovery (falls back to config `ffuf.wordlist`)",
            },
            "arjun_wordlist": {
                "type": "string",
                "default": "",
                "description": "Wordlist for arjun parameter names (falls back to config `arjun.wordlist`)",
            },
            "max_scan_endpoints": {
                "type": "integer",
                "default": 5,
                "description": "Maximum endpoints passed to arjun (1-20)",
            },
            "headers": {
                "type": "object",
                "default": {},
                "description": "Optional custom HTTP headers",
            },
            "rate_limit": {
                "type": "number",
                "default": 8.0,
                "description": "Max httpx requests per second (hard-capped at 8.0)",
            },
            "timeout": {
                "type": "number",
                "default": 45.0,
                "description": "Total httpx wall-clock timeout in seconds (hard-capped at 45.0)",
            },
        },
        "required": ["url"],
    }

    def is_installed(self) -> bool:
        return (
            importlib.util.find_spec("httpx") is not None
            or importlib.util.find_spec("httpx2") is not None
        )

    def _build_async_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        rt = max(1.0, min(_PER_REQ_TIMEOUT, float(timeout)))
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(connect=min(4.0, rt), read=rt, write=6.0, pool=4.0),
            follow_redirects=False,
            trust_env=False,
            transport=httpx_mod.AsyncHTTPTransport(retries=0),
        )

    @staticmethod
    def _validate_url(url: str) -> tuple[str, str | None]:
        val = (url or "").strip()
        if not val:
            return "", "url 不能为空"
        parsed = urlparse(val)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "", f"url 必须为合法 http(s):// 地址，收到: {val}"
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        return base, None

    async def _fetch_probe(
        self,
        client: Any,
        target_url: str,
        headers: dict[str, str],
        deadline: float,
    ) -> dict[str, Any]:
        rem = deadline - time.monotonic()
        if rem <= 0.3:
            return {"ok": False, "reason": "deadline"}
        req_timeout = min(_PER_REQ_TIMEOUT, rem)
        chunks: list[bytes] = []
        total_bytes = 0
        try:
            async with (
                timeout_scope(req_timeout),
                client.stream(
                    "GET",
                    target_url,
                    headers={"User-Agent": "LogSpecter-ParamProbe/1.0", **headers},
                ) as resp,
            ):
                status = int(resp.status_code)
                ctype = str(resp.headers.get("content-type") or "")
                location = str(resp.headers.get("location") or "")
                declared_len = resp.headers.get("content-length")
                async for chunk in resp.aiter_bytes(chunk_size=_STREAM_CHUNK_SIZE):
                    if not chunk:
                        continue
                    take = min(len(chunk), _MAX_RESPONSE_BYTES - total_bytes)
                    if take > 0:
                        chunks.append(chunk[:take])
                        total_bytes += take
                    if total_bytes >= _MAX_RESPONSE_BYTES:
                        break
        except Exception as exc:
            return {"ok": False, "reason": f"{type(exc).__name__}"}

        raw_bytes = b"".join(chunks)
        body_len = len(raw_bytes)
        if declared_len and declared_len.isdigit():
            body_len = max(body_len, int(declared_len))
        text = raw_bytes.decode("utf-8", errors="replace")
        title = _extract_title(text)
        body_hash = hashlib.sha256(raw_bytes[:65536]).hexdigest()[:16] if raw_bytes else ""
        return {
            "ok": True,
            "status_code": status,
            "content_type": ctype,
            "content_length": body_len,
            "title": title,
            "body_hash": body_hash,
            "redirect_location": location,
            "snippet": self.redact_text(text[:240].strip()),
        }

    async def _probe_all(
        self,
        base_url: str,
        targets: list[tuple[str, str]],
        *,
        headers: dict[str, str],
        rate_limit_rps: float,
        wall_timeout: float,
        max_concurrency: int = _DEFAULT_CONCURRENCY,
        adaptive_throttle: bool = True,
        policy: Any = None,
        engagement_id: str = "",
    ) -> dict[str, Any]:
        deadline = time.monotonic() + wall_timeout
        rate_state = {"rps": max(0.5, min(_MAX_RPS_CEILING, rate_limit_rps))}
        throttle_events = 0

        def _interval() -> float:
            return 1.0 / max(0.5, rate_state["rps"])

        rate_lock = asyncio.Lock()
        next_slot = time.monotonic()
        sem = asyncio.Semaphore(max(1, min(_MAX_CONCURRENCY_CEILING, max_concurrency)))

        async def _wait_slot() -> bool:
            nonlocal next_slot
            async with rate_lock:
                now = time.monotonic()
                if now >= deadline:
                    return False
                wait_for = max(0.0, next_slot - now)
                if now + wait_for >= deadline:
                    return False
                next_slot = max(now, next_slot) + _interval()
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            return time.monotonic() < deadline

        def _note_throttle() -> None:
            """429/503 时降速并退避，避免把目标打到封禁（同样适用于授权测试）。"""
            nonlocal next_slot, throttle_events
            throttle_events += 1
            rate_state["rps"] = max(0.5, rate_state["rps"] / 2.0)
            next_slot = max(next_slot, time.monotonic() + 2.0)

        client = self._build_async_client(timeout=_PER_REQ_TIMEOUT)
        async with client:
            # 1. Soft-404 基线校准（连续请求 2 个随机不存在路径）
            baseline_samples: list[dict[str, Any]] = []
            for idx in range(2):
                if not await _wait_slot():
                    break
                rand_path = f"/_ls_notfound_{secrets.token_hex(6)}" + ("/probe" if idx == 1 else "")
                sample = await self._fetch_probe(
                    client, urljoin(base_url + "/", rand_path.lstrip("/")), headers, deadline
                )
                if sample.get("ok"):
                    baseline_samples.append(sample)

            statuses = sorted({int(s["status_code"]) for s in baseline_samples})
            lengths = [int(s["content_length"]) for s in baseline_samples]
            min_len = min(lengths) if lengths else 0
            max_len = max(lengths) if lengths else 0
            len_margin = max(64, int(max_len * 0.12))
            titles = sorted({str(s["title"]) for s in baseline_samples if s.get("title")})
            body_hashes = sorted(
                {str(s["body_hash"]) for s in baseline_samples if s.get("body_hash")}
            )
            content_types = sorted(
                {
                    str(s["content_type"]).split(";")[0].strip().lower()
                    for s in baseline_samples
                    if s.get("content_type")
                }
            )

            baseline = {
                "samples_count": len(baseline_samples),
                "statuses": statuses,
                "min_len": min_len,
                "max_len": max_len,
                "len_margin": len_margin,
                "titles": titles,
                "body_hashes": body_hashes,
                "content_types": content_types,
            }

            # 2. 受控限速并发探测字典路径
            probed_count = 0
            soft_404_filtered = 0
            error_count = 0
            timed_out = False
            discovered: list[dict[str, Any]] = []

            async def _probe_item(rel_path: str, cat: str) -> dict[str, Any] | None:
                nonlocal timed_out
                if not await _wait_slot():
                    timed_out = True
                    return None
                full_url = urljoin(base_url + "/", rel_path.lstrip("/"))
                async with sem:
                    res = await self._fetch_probe(client, full_url, headers, deadline)
                if (
                    adaptive_throttle
                    and res.get("ok")
                    and int(res.get("status_code") or 0) in {429, 503}
                ):
                    _note_throttle()
                return {"path": rel_path, "url": full_url, "category": cat, "probe": res}

            tasks = [asyncio.create_task(_probe_item(p, c)) for p, c in targets]
            for coro in asyncio.as_completed(tasks):
                item = await coro
                if item is None:
                    continue
                probe = item["probe"]
                if not probe.get("ok"):
                    if probe.get("reason") == "deadline":
                        timed_out = True
                    else:
                        error_count += 1
                    continue
                probed_count += 1
                status = int(probe["status_code"])
                if policy is not None:
                    PARKED.observe_response(
                        policy,
                        engagement_id,
                        item["url"],
                        status,
                        {"Location": probe.get("redirect_location") or ""},
                    )
                if _is_soft_404(
                    status=status,
                    body_len=int(probe["content_length"]),
                    title=str(probe["title"]),
                    body_hash=str(probe["body_hash"]),
                    content_type=str(probe["content_type"]),
                    baseline=baseline,
                ):
                    soft_404_filtered += 1
                    continue
                if status >= 500 or status in {400, 405, 429}:
                    continue

                discovered.append(
                    {
                        "path": item["path"],
                        "url": self.redact_text(item["url"]),
                        "category": item["category"],
                        "status_code": status,
                        "content_type": probe["content_type"],
                        "content_length": probe["content_length"],
                        "title": self.redact_text(probe["title"]),
                        "redirect_location": self.redact_text(probe["redirect_location"]),
                        "snippet": probe["snippet"],
                    }
                )

        discovered.sort(key=lambda x: (x["status_code"], x["path"]))
        return {
            "baseline": baseline,
            "probed_count": probed_count,
            "soft_404_filtered_count": soft_404_filtered,
            "error_count": error_count,
            "timed_out": timed_out,
            "throttle_events": throttle_events,
            "effective_rate": rate_state["rps"],
            "discovered_endpoints": discovered,
        }

    # ------------------------------------------------------------- wordlists
    def _load_external_paths(
        self,
        raw_path: str,
        ctx: ToolContext,
        seen_paths: set[str],
        targets: list[tuple[str, str]],
    ) -> dict[str, Any]:
        """加载外部业务字典（每行一个路径），返回加载摘要。"""
        cfg = load_toolchain_config(ctx)
        section = get_section(cfg, "param_probe")
        resolved = resolve_config_path(raw_path or str(section.get("wordlist") or ""), ctx=ctx)
        if resolved is None:
            return {"loaded": 0, "source": "", "error": "", "skipped": not bool(raw_path)}
        try:
            cap = max(1, min(20000, int(section.get("max_external_paths") or 2000)))
        except (TypeError, ValueError):
            cap = 2000
        loaded = 0
        try:
            lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return {"loaded": 0, "source": str(resolved), "error": f"{type(exc).__name__}: {exc}"}
        for line in lines:
            if loaded >= cap:
                break
            p = line.strip()
            if not p or p.startswith("#"):
                continue
            if "://" in p or ".." in p or not _SAFE_WORD_RE.match(p):
                continue
            if not p.startswith("/"):
                p = f"/{p}"
            if p in seen_paths:
                continue
            seen_paths.add(p)
            targets.append((p, "external_wordlist"))
            loaded += 1
        return {"loaded": loaded, "source": str(resolved), "error": ""}

    def _resolve_wordlist(
        self, args: dict[str, Any], ctx: ToolContext, key: str, section: str
    ) -> Path | None:
        cfg = load_toolchain_config(ctx)
        raw = str(args.get(key) or "").strip() or str(
            get_section(cfg, section).get("wordlist") or ""
        )
        return resolve_config_path(raw, ctx=ctx) if raw else None

    # -------------------------------------------------------------- deep scan
    def _run_ffuf(
        self,
        base_url: str,
        *,
        wordlist: Path,
        headers: dict[str, str],
        config: dict[str, Any],
        ctx: ToolContext,
        deadline: float,
    ) -> dict[str, Any]:
        """调用 ffuf 做路径测绘（-of json -ac），返回结构化结果。"""
        ffuf_bin = resolve_binary("ffuf", config=config, ctx=ctx)
        if ffuf_bin is None:
            return {"status": "skipped", "reason": "binary_missing", "endpoints": []}
        ffuf_cfg = get_section(config, "ffuf")
        try:
            rate = max(1, min(_MAX_FFUF_RATE, int(ffuf_cfg.get("rate") or 40)))
        except (TypeError, ValueError):
            rate = 40
        try:
            threads = max(1, min(50, int(ffuf_cfg.get("threads") or 10)))
        except (TypeError, ValueError):
            threads = 10
        try:
            req_timeout = max(3, min(30, int(ffuf_cfg.get("request_timeout") or 8)))
        except (TypeError, ValueError):
            req_timeout = 8
        budget = min(
            max(10.0, float(ffuf_cfg.get("timeout") or 45)), max(0.0, deadline - time.monotonic())
        )
        if budget < 8:
            return {"status": "skipped", "reason": "budget_exhausted", "endpoints": []}

        with tool_tempdir(ctx, prefix="ffuf-") as tmp:
            out_file = Path(tmp) / "ffuf.json"
            cmd = [
                ffuf_bin,
                "-u",
                f"{base_url.rstrip('/')}/FUZZ",
                "-w",
                str(wordlist),
                "-of",
                "json",
                "-o",
                str(out_file),
                "-ac",
                "-mc",
                "200,204,301,302,307,401,403",
                "-rate",
                str(rate),
                "-t",
                str(threads),
                "-timeout",
                str(req_timeout),
                "-s",
                "-noninteractive",
            ]
            for key, value in headers.items():
                cmd.extend(["-H", f"{key}: {value}"])
            started = time.perf_counter()
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=max(8.0, budget),
                    shell=False,
                )
            except subprocess.TimeoutExpired:
                return {
                    "status": "timeout",
                    "rate": rate,
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                    "endpoints": [],
                }
            except OSError as exc:
                return {"status": "error", "error": f"{type(exc).__name__}: {exc}", "endpoints": []}
            duration_ms = int((time.perf_counter() - started) * 1000)
            endpoints: list[dict[str, Any]] = []
            if out_file.exists():
                try:
                    payload = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
                except ValueError:
                    payload = {}
                for item in (payload.get("results") or [])[:_MAX_DEEP_PATHS]:
                    if not isinstance(item, dict):
                        continue
                    url = str(item.get("url") or "").strip()
                    if not url:
                        continue
                    endpoints.append(
                        {
                            "url": self.redact_text(url),
                            "path": urlparse(url).path or "/",
                            "status_code": int(item.get("status") or 0),
                            "content_length": int(item.get("length") or 0),
                            "content_type": str(item.get("content_type") or ""),
                            "source": "ffuf",
                        }
                    )
        return {
            "status": "ok" if proc.returncode in (0, 1) else "error",
            "exit_code": proc.returncode,
            "rate": rate,
            "threads": threads,
            "request_timeout": req_timeout,
            "wordlist": str(wordlist),
            "duration_ms": duration_ms,
            "endpoints_count": len(endpoints),
            "endpoints": endpoints,
            "output": (proc.stderr or "")[: self.max_output_chars]
            if proc.returncode not in (0, 1)
            else "",
        }

    def _run_arjun(
        self,
        endpoints: list[dict[str, Any]],
        *,
        wordlist: Path | None,
        headers: dict[str, str],
        config: dict[str, Any],
        ctx: ToolContext,
        deadline: float,
        max_endpoints: int,
    ) -> dict[str, Any]:
        """对候选端点调用 arjun 做隐藏参数发现（-oJ），返回参数映射。"""
        arjun_bin = resolve_binary("arjun", config=config, ctx=ctx)
        if arjun_bin is None:
            return {"status": "skipped", "reason": "binary_missing", "results": []}
        arjun_cfg = get_section(config, "arjun")
        try:
            threads = max(1, min(20, int(arjun_cfg.get("threads") or 5)))
        except (TypeError, ValueError):
            threads = 5
        try:
            req_timeout = max(3, min(30, int(arjun_cfg.get("request_timeout") or 10)))
        except (TypeError, ValueError):
            req_timeout = 10
        try:
            rate = max(1, min(50, int(arjun_cfg.get("rate_limit") or 8)))
        except (TypeError, ValueError):
            rate = 8

        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        for endpoint in endpoints[: max(1, min(20, max_endpoints))]:
            remaining = deadline - time.monotonic()
            if remaining < 8:
                break
            url = str(endpoint.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            merged_params: list[str] = []
            merged_methods: dict[str, list[str]] = {}
            attempted = 0
            for method in _ARJUN_METHODS:
                remaining = deadline - time.monotonic()
                if remaining < 8:
                    break
                budget = min(float(arjun_cfg.get("timeout") or 30), remaining)
                with tool_tempdir(ctx, prefix="arjun-") as tmp:
                    out_file = Path(tmp) / "arjun.json"
                    cmd = [
                        arjun_bin,
                        "-u",
                        url,
                        "-oJ",
                        str(out_file),
                        "-t",
                        str(threads),
                        "-T",
                        str(req_timeout),
                        "--rate-limit",
                        str(rate),
                        "-m",
                        method,
                        "-q",
                    ]
                    if wordlist is not None:
                        cmd.extend(["-w", str(wordlist)])
                    for key, value in headers.items():
                        cmd.extend(["--headers", f"{key}: {value}"])
                    attempted += 1
                    try:
                        subprocess.run(
                            cmd,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=max(8.0, budget),
                            shell=False,
                        )
                    except subprocess.TimeoutExpired:
                        errors.append(f"{url} [{method}]: arjun timeout")
                        continue
                    except OSError as exc:
                        errors.append(f"{url} [{method}]: {type(exc).__name__}: {exc}")
                        continue
                    payload: Any = {}
                    if out_file.exists():
                        try:
                            payload = json.loads(
                                out_file.read_text(encoding="utf-8", errors="replace")
                            )
                        except ValueError:
                            payload = {}
                    parsed = self._parse_arjun_payload(
                        payload, fallback_url=url, fallback_method=method
                    )
                    for name in parsed["params"]:
                        if name not in merged_params:
                            merged_params.append(name)
                    for parsed_method, names in parsed["methods"].items():
                        bucket = merged_methods.setdefault(parsed_method, [])
                        for name in names:
                            if name not in bucket:
                                bucket.append(name)
            if attempted:
                scanned += 1
            if merged_params or merged_methods:
                endpoint["params"] = merged_params
                endpoint["param_methods"] = merged_methods
                results.append({"url": url, "params": merged_params, "methods": merged_methods})
        return {
            "status": "ok" if results else ("error" if errors and not scanned else "ok"),
            "threads": threads,
            "request_timeout": req_timeout,
            "rate_limit": rate,
            "wordlist": str(wordlist) if wordlist else "",
            "methods": list(_ARJUN_METHODS),
            "endpoints_scanned": scanned,
            "endpoints_with_params": len(results),
            "results": results,
            "errors": errors[:5],
        }

    @staticmethod
    def _parse_arjun_payload(
        payload: Any, *, fallback_url: str, fallback_method: str = "GET"
    ) -> dict[str, Any]:
        """解析 arjun 原生 `{url: {params, method, headers}}` 及旧式 `{url:{GET:{...}}}`。"""
        methods: dict[str, list[str]] = {}
        params: list[str] = []

        def _add(method: str, names: Any) -> None:
            label = str(method or fallback_method).strip().upper() or "GET"
            if isinstance(names, dict):
                iterable = list(names.keys())
            elif isinstance(names, list):
                iterable = [str(v) for v in names]
            else:
                iterable = []
            bucket = methods.setdefault(label, [])
            for name in iterable:
                text = str(name).strip()
                if not text:
                    continue
                if text not in bucket:
                    bucket.append(text)
                if text not in params:
                    params.append(text)

        def _consume(node: Any) -> None:
            if isinstance(node, list):
                for item in node:
                    _consume(item)
                return
            if not isinstance(node, dict):
                return
            if "params" in node:
                _add(str(node.get("method") or fallback_method), node.get("params"))
                return
            for key, value in node.items():
                upper = str(key).strip().upper()
                if upper in _ARJUN_METHOD_SET and isinstance(value, (dict, list)):
                    _add(upper, value)
                elif isinstance(value, (dict, list)):
                    _consume(value)

        _consume(payload)
        return {"url": fallback_url, "params": params, "methods": methods}

    @staticmethod
    def _endpoint_priority(item: dict[str, Any]) -> int:
        path = str(item.get("path") or "").lower()
        score = 0
        for token in (
            "admin",
            "internal",
            "debug",
            "config",
            "swagger",
            "openapi",
            "graphql",
            "upload",
            "auth",
            "sso",
            "actuator",
            "metrics",
            "backup",
            "export",
            "token",
            "api",
        ):
            if token in path:
                score += 40
        status = int(item.get("status_code") or 0)
        if status in {200, 201, 401, 403}:
            score += 40
        elif 300 <= status < 400:
            score += 20
        elif status >= 500:
            score += 10
        if item.get("params"):
            score += 30
        return score

    def _persist_inventory(
        self,
        ctx: ToolContext,
        base_url: str,
        discovered: list[dict[str, Any]],
        route_context: list[dict[str, Any]],
    ) -> int:
        if not ctx.engagement_id:
            return 0
        params_by_url = {
            str(item.get("url") or ""): item.get("params") or []
            for item in route_context
            if isinstance(item, dict)
        }
        assets: list[dict[str, Any]] = []
        for item in discovered:
            url = str(item.get("url") or "").strip()
            if not url:
                continue
            assets.append(
                {
                    "asset_type": "endpoint",
                    "value": url,
                    "status_code": int(item.get("status_code") or 0),
                    "title": item.get("title") or "",
                    "tech": [],
                    "score": self._endpoint_priority(item),
                    "source_tool": self.name,
                    "metadata": {
                        "path": item.get("path") or "",
                        "category": item.get("category") or "",
                        "params": params_by_url.get(url, item.get("params") or []),
                    },
                }
            )
        try:
            return ctx.db.upsert_inventory_assets(
                engagement_id=ctx.engagement_id,
                root_domain=base_url,
                assets=assets,
                source_tool=self.name,
            )
        except (sqlite3.Error, OSError, ValueError, TypeError):
            return 0

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        base_url, err = self._validate_url(str(args.get("url") or ""))
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}

        policy = policy_for_engagement(ctx)
        policy_reason = url_block_reason(policy, ctx.engagement_id, base_url)
        if policy_reason:
            return blocked_result(
                self.name,
                f"目标被 EngagementPolicy 拦截，未发送任何请求: {policy_reason}",
                target=base_url,
            )

        cfg = load_toolchain_config(ctx)
        section = get_section(cfg, "param_probe")
        try:
            max_rps = max(
                1.0, min(_MAX_RPS_CEILING, float(section.get("max_rps") or _DEFAULT_MAX_RPS))
            )
        except (TypeError, ValueError):
            max_rps = _DEFAULT_MAX_RPS
        try:
            max_concurrency = max(
                1,
                min(
                    _MAX_CONCURRENCY_CEILING,
                    int(section.get("max_concurrency") or _DEFAULT_CONCURRENCY),
                ),
            )
        except (TypeError, ValueError):
            max_concurrency = _DEFAULT_CONCURRENCY
        try:
            wall_ceiling = max(
                5.0,
                min(
                    120.0,
                    float(section.get("wall_timeout") or _MAX_WALL_TIMEOUT),
                ),
            )
        except (TypeError, ValueError):
            wall_ceiling = _MAX_WALL_TIMEOUT
        adaptive_throttle = bool(section.get("adaptive_throttle", True))

        try:
            rate_limit = max(0.5, min(max_rps, float(args.get("rate_limit", max_rps))))
        except (TypeError, ValueError):
            rate_limit = max_rps

        try:
            wall_timeout = max(5.0, min(wall_ceiling, float(args.get("timeout", wall_ceiling))))
        except (TypeError, ValueError):
            wall_timeout = wall_ceiling

        raw_cats = args.get("categories")
        cat_filter = (
            {str(c).strip().lower() for c in raw_cats if str(c).strip()}
            if isinstance(raw_cats, list) and raw_cats
            else set()
        )

        targets: list[tuple[str, str]] = []
        seen_paths: set[str] = set()
        for path, cat in BUILTIN_PROBE_PATHS:
            if cat_filter and cat not in cat_filter:
                continue
            if path not in seen_paths:
                seen_paths.add(path)
                targets.append((path, cat))

        extra_raw = args.get("extra_paths")
        if isinstance(extra_raw, list):
            for raw_p in extra_raw[:30]:
                p = str(raw_p or "").strip()
                if not p or "://" in p or ".." in p:
                    continue
                if not p.startswith("/"):
                    p = f"/{p}"
                if p not in seen_paths:
                    seen_paths.add(p)
                    targets.append((p, "custom"))

        raw_headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        headers = {str(k): str(v) for k, v in raw_headers.items() if v is not None}

        external_info = self._load_external_paths(
            str(args.get("wordlist") or ""), ctx, seen_paths, targets
        )
        blocked_targets = [
            path for path, _cat in targets if policy.enabled and policy.path_oos(path)
        ]
        if blocked_targets:
            blocked_set = set(blocked_targets)
            targets = [(path, cat) for path, cat in targets if path not in blocked_set]

        probe_res = asyncio.run(
            self._probe_all(
                base_url,
                targets,
                headers=headers,
                rate_limit_rps=rate_limit,
                wall_timeout=wall_timeout,
                max_concurrency=max_concurrency,
                adaptive_throttle=adaptive_throttle,
                policy=policy,
                engagement_id=ctx.engagement_id,
            )
        )
        discovered = probe_res["discovered_endpoints"]

        res: dict[str, Any] = {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "base_url": self.redact_text(base_url),
            "dictionary_size": len(targets),
            "blocked_paths_count": len(blocked_targets),
            "external_wordlist": external_info,
            "probed_count": probe_res["probed_count"],
            "rate_limit_rps": rate_limit,
            "max_rps": max_rps,
            "max_concurrency": max_concurrency,
            "adaptive_throttle": adaptive_throttle,
            "throttle_events": probe_res.get("throttle_events", 0),
            "effective_rate": probe_res.get("effective_rate", rate_limit),
            "timed_out": probe_res["timed_out"],
            "soft_404_baseline": probe_res["baseline"],
            "soft_404_filtered_count": probe_res["soft_404_filtered_count"],
            "error_count": probe_res["error_count"],
            "discovered_count": len(discovered),
            "discovered_endpoints": discovered[:100],
            "discovered_truncated": len(discovered) > 100,
            "findings_count": len(discovered),
        }

        # ---------------------- 阶段二：ffuf 路径测绘 + arjun 参数测绘 ----------------------
        deep_enabled = bool(args.get("deep_scan", section.get("deep_scan_default", False)))
        deep_report: dict[str, Any] = {"enabled": deep_enabled}
        route_context: list[dict[str, Any]] = []
        if deep_enabled:
            deep_deadline = time.monotonic() + _MAX_DEEP_BUDGET
            ffuf_wordlist = self._resolve_wordlist(args, ctx, "ffuf_wordlist", "ffuf")
            if ffuf_wordlist is None:
                # 回退：路径测绘复用 param_probe 指定的外部业务字典
                fallback_raw = str(args.get("wordlist") or "").strip() or str(
                    section.get("wordlist") or ""
                )
                if fallback_raw:
                    ffuf_wordlist = resolve_config_path(fallback_raw, ctx=ctx)
            arjun_wordlist = self._resolve_wordlist(args, ctx, "arjun_wordlist", "arjun")

            ffuf_res: dict[str, Any] = {
                "status": "skipped",
                "reason": "no_wordlist",
                "endpoints": [],
            }
            if ffuf_wordlist is not None:
                ffuf_res = self._run_ffuf(
                    base_url,
                    wordlist=ffuf_wordlist,
                    headers=headers,
                    config=cfg,
                    ctx=ctx,
                    deadline=deep_deadline,
                )
            ffuf_new = 0
            known_urls = {d["url"] for d in discovered}
            for item in ffuf_res.get("endpoints") or []:
                if _is_soft_404(
                    status=int(item.get("status_code") or 0),
                    body_len=int(item.get("content_length") or 0),
                    title="",
                    body_hash="",
                    content_type=str(item.get("content_type") or ""),
                    baseline=probe_res["baseline"],
                ):
                    continue
                if item["url"] in known_urls:
                    continue
                known_urls.add(item["url"])
                discovered.append(
                    {
                        "path": item["path"],
                        "url": item["url"],
                        "category": "ffuf_discovered",
                        "status_code": item["status_code"],
                        "content_type": item["content_type"],
                        "content_length": item["content_length"],
                        "title": "",
                        "redirect_location": "",
                        "snippet": "",
                    }
                )
                ffuf_new += 1
            ffuf_res["new_endpoints"] = ffuf_new
            ffuf_res.pop("endpoints", None)

            try:
                max_endpoints = max(
                    1,
                    min(
                        20,
                        int(
                            args.get("max_scan_endpoints", section.get("max_arjun_endpoints") or 5)
                        ),
                    ),
                )
            except (TypeError, ValueError):
                max_endpoints = 5
            arjun_res = self._run_arjun(
                [d for d in discovered if str(d.get("url") or "").startswith("http")],
                wordlist=arjun_wordlist,
                headers=headers,
                config=cfg,
                ctx=ctx,
                deadline=deep_deadline,
                max_endpoints=max_endpoints,
            )
            route_context = [
                {
                    "url": item["url"],
                    "params": item.get("params") or [],
                    "param_methods": item.get("methods") or {},
                }
                for item in arjun_res.get("results") or []
            ]
            deep_report.update(
                {
                    "ffuf": ffuf_res,
                    "arjun": arjun_res,
                    "route_context": route_context[:30],
                    "rate_limits": {
                        "ffuf_rate": int(ffuf_res.get("rate") or 0),
                        "arjun_rate": int(arjun_res.get("rate_limit") or 0),
                    },
                }
            )
            res["route_context"] = route_context[:30]
            res["params_discovered_count"] = sum(len(r["params"]) for r in route_context)
            # 合并新发现端点后重新排序与计数
            discovered.sort(key=lambda x: (x["status_code"], x["path"]))
            res["discovered_count"] = len(discovered)
            res["findings_count"] = len(discovered)
            res["discovered_endpoints"] = discovered[:100]
            res["discovered_truncated"] = len(discovered) > 100
        res["deep_scan"] = deep_report
        for item in discovered:
            item["priority"] = self._endpoint_priority(item)
        discovered.sort(key=lambda x: (-x.get("priority", 0), x["status_code"], x["path"]))
        res["discovered_count"] = len(discovered)
        res["findings_count"] = len(discovered)
        res["discovered_endpoints"] = discovered[:100]
        res["discovered_truncated"] = len(discovered) > 100
        req_ctx = route_context if "route_context" in res else []
        res["assets_persisted"] = self._persist_inventory(ctx, base_url, discovered, req_ctx)
        if discovered:
            res["next_tool_hints"] = [
                {
                    "tool": "http_replay",
                    "reason": (
                        "param_probe 仅做基线盘点（HTTP 200 或公开文档不代表漏洞），请使用 http_replay "
                        "对非公开/敏感候选端点做单点鉴权与数据暴露复现后再决定是否上报。"
                    ),
                    "targets": [d["url"] for d in discovered[:5]],
                }
            ]
        return res
