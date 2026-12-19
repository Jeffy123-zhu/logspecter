"""解析前端 .js/.ts 与 SourceMap (.map) 文件提取 API 路径插件（js_api_extract）。"""

from __future__ import annotations

import json
import re
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urljoin, urlparse

from logspecter.platform.tools import BaseTool, ToolContext, redact_text_with_logspecter
from logspecter.platform.tools_ext.http_replay import load_httpx

_JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
_STATIC_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|bmp|css|scss|less|woff2?|ttf|eot|otf|map|html?|mp[34]|webm)(?:[?#].*)?$",
    re.IGNORECASE,
)
_MIME_PREFIXES = ("application/", "text/", "image/", "audio/", "video/", "font/")
_NOISE_URL_DOMAINS = (
    "w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "developer.mozilla.org",
    "opensource.org",
    "reactjs.org",
    "vuejs.org",
)
_MAX_FILE_BYTES = 5 * 1024 * 1024
_CONFIG_KEY_RE = re.compile(
    r"(BYPASS|DEBUG|ADMIN|INTERNAL|TOKEN|ENDPOINT)[A-Z0-9_]*\s*[:=]", re.IGNORECASE
)


def _extract_config_hits(text: str, label: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines()):
        if not _CONFIG_KEY_RE.search(line):
            continue
        hits.append(
            {
                "file": label,
                "line": idx + 1,
                "key": _CONFIG_KEY_RE.search(line).group(1).upper(),  # type: ignore[union-attr]
                "code": line.strip()[:500],
            }
        )
        if len(hits) >= 30:
            break
    return hits


_REMOTE_CONNECT_TIMEOUT_MAX = 8.0
_REMOTE_READ_TIMEOUT_MAX = 15.0
_REMOTE_WRITE_TIMEOUT_MAX = 10.0
_REMOTE_POOL_TIMEOUT_MAX = 8.0
_REMOTE_WALL_TIMEOUT_MAX = 25.0
_REMOTE_MAX_BYTES = 1_572_864
_SOURCE_MAP_MAX_BYTES = 20 * 1024 * 1024
_REMOTE_CHUNK_SIZE = 16384
_SCRIPT_TAG_RE = re.compile(
    r"<script\b([^>]*)>(.*?)</script[\t\n\f\r ]*>", re.IGNORECASE | re.DOTALL
)
_SRC_ATTR_RE = re.compile(r"""\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""", re.IGNORECASE)
_TYPE_ATTR_RE = re.compile(r"""\btype\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""", re.IGNORECASE)
_SOURCEMAP_URL_RE = re.compile(r"(?://|/\*)[ \t]*[#@][ \t]*sourceMappingURL=([^\s*]+)")
_ANALYTICS_SCRIPT_DOMAINS = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "hotjar.com",
    "clarity.ms",
    "hm.baidu.com",
    "cnzz.com",
)

_CALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "fetch",
        re.compile(r"\bfetch\s*\(\s*([\"'`])((?:https?://|/)[^\"'`\s\\]{2,240})\1"),
    ),
    (
        "axios",
        re.compile(
            r"\baxios\.(get|post|put|patch|delete|head|options|request)\s*\(\s*([\"'`])((?:https?://|/)[^\"'`\s\\]{2,240})\2",
            re.IGNORECASE,
        ),
    ),
    (
        "jquery",
        re.compile(
            r"\$\.(get|post|ajax)\s*\(\s*([\"'`])((?:https?://|/)[^\"'`\s\\]{2,240})\2",
            re.IGNORECASE,
        ),
    ),
    (
        "http_client",
        re.compile(
            r"\b(?:http|client|api|request)\.(get|post|put|patch|delete)\s*\(\s*([\"'`])((?:https?://|/)[^\"'`\s\\]{2,240})\2",
            re.IGNORECASE,
        ),
    ),
    (
        "xhr_open",
        re.compile(
            r"\.open\s*\(\s*([\"'])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*([\"'`])((?:https?://|/)[^\"'`\s\\]{2,240})\3",
            re.IGNORECASE,
        ),
    ),
)

_API_PATH_RE = re.compile(
    r"([\"'`])(/(?:api|v[0-9]+|graphql|rest|auth|oauth|oauth2|admin|internal|rpc|webhook|webhooks|ws|wss|public|private|users?|accounts?|sessions?|tokens?|health|metrics|orders?|payments?)(?:/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%${}-]*)?)\1",
    re.IGNORECASE,
)
_GENERIC_ROUTE_RE = re.compile(r"([\"'`])(/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9._~:${}-]+)+)\1")
_FULL_URL_RE = re.compile(
    r"([\"'`])(https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%${}-]*)?)\1"
)


def _is_noise_path(candidate: str) -> bool:
    low = candidate.lower()
    if low in {"/", "//"} or low.startswith("//"):
        return True
    if low.startswith(_MIME_PREFIXES):
        return True
    if _STATIC_EXT_RE.search(low):
        return True
    return any(low.startswith(prefix) for prefix in ("/node_modules/", "/webpack/", "/@vite/"))


def _is_noise_url(url: str) -> bool:
    low = url.lower()
    if any(dom in low for dom in _NOISE_URL_DOMAINS):
        return True
    return _STATIC_EXT_RE.search(low) is not None


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def extract_endpoints_from_js(
    text: str,
    *,
    source_label: str,
    include_external_urls: bool = True,
) -> list[dict[str, Any]]:
    """从单段 JS/TS 源码中提取 HTTP 调用、API 路由与外部接口 URL。"""
    found: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()

    def _record(endpoint: str, method: str, kind: str, pos: int) -> None:
        cleaned = redact_text_with_logspecter(endpoint.strip())
        if not cleaned:
            return
        line_no = _line_number_at(text, pos)
        key = (cleaned, method.upper())
        entry = found.get(key)
        loc = f"{source_label}:{line_no}"
        if entry is None:
            found[key] = {
                "endpoint": cleaned,
                "method": method.upper(),
                "kind": kind,
                "occurrences": 1,
                "locations": [loc],
            }
        else:
            entry["occurrences"] += 1
            if loc not in entry["locations"] and len(entry["locations"]) < 5:
                entry["locations"].append(loc)

    for call_kind, pattern in _CALL_PATTERNS:
        for match in pattern.finditer(text):
            if call_kind == "fetch":
                ep = match.group(2)
                method = "ANY"
            elif call_kind == "xhr_open":
                method = match.group(2).upper()
                ep = match.group(4)
            else:
                raw_m = match.group(1).upper()
                method = "ANY" if raw_m in {"AJAX", "REQUEST"} else raw_m
                ep = match.group(3)
            if ep.startswith("/") and _is_noise_path(ep):
                continue
            if ep.startswith(("http://", "https://")) and (
                not include_external_urls or _is_noise_url(ep)
            ):
                continue
            _record(ep, method, f"call:{call_kind}", match.start())

    for match in _API_PATH_RE.finditer(text):
        ep = match.group(2)
        if not _is_noise_path(ep):
            _record(ep, "ANY", "api_path", match.start())

    for match in _GENERIC_ROUTE_RE.finditer(text):
        ep = match.group(2)
        if not _is_noise_path(ep):
            _record(ep, "ANY", "route_literal", match.start())

    if include_external_urls:
        for match in _FULL_URL_RE.finditer(text):
            url = match.group(2)
            if not _is_noise_url(url):
                _record(url, "ANY", "external_url", match.start())

    return list(found.values())


class JsApiExtractTool(BaseTool):
    name = "js_api_extract"
    category = "sast"
    description = (
        "Parse frontend .js/.ts/.map SourceMap assets (supports both live http(s):// web/JS URLs "
        "and local directories) to extract real backend API routes, hidden endpoints, external URLs, "
        "and hardcoded config. MANDATORY rule: after fingerprinting or liveness-probing any live "
        "Web/Staging/API/Portal target (via asset_discover or http_replay), you MUST call this tool "
        "FIRST to extract real routes from .js/.map before probing; NEVER skip this tool to blindly "
        "guess paths with http_replay. Downstream: pass extracted endpoints to http_replay."
    )
    description_zh = "对任何存活 Web/Staging/API/Portal 目标做完指纹或测活后，必须优先调用本工具提取前端 .js/.map 中的真实路由、隐藏端点和硬编码凭据，禁止跳过本工具直接用 http_replay 盲猜路径。"
    binary = None
    install_hint = ""
    timeout_seconds = 60
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": (
                    "Live web page, .js bundle, or .map SourceMap http(s):// URL "
                    "(use this after asset_discover or http_replay)."
                ),
            },
            "target_path": {
                "type": "string",
                "description": (
                    "Local path to a .js/.map file or directory, OR an http(s):// URL "
                    "to fetch and extract frontend API routes from."
                ),
            },
            "include_maps": {
                "type": "boolean",
                "default": True,
                "description": "Parse .map SourceMap files and their embedded sourcesContent",
            },
            "include_external_urls": {
                "type": "boolean",
                "default": True,
                "description": "Include full http(s):// endpoints found in bundles",
            },
            "max_files": {
                "type": "integer",
                "default": 200,
                "description": "Maximum number of JS/MAP files to inspect (1-1000)",
            },
            "max_endpoints": {
                "type": "integer",
                "default": 300,
                "description": "Maximum number of unique endpoints returned (1-1000)",
            },
            "timeout": {
                "type": "number",
                "default": 15,
                "description": "HTTP timeout in seconds when fetching remote URLs (1-15)",
            },
        },
        "required": [],
    }

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        rt = max(1.0, min(_REMOTE_READ_TIMEOUT_MAX, float(timeout)))
        bounded_timeout = httpx_mod.Timeout(
            connect=min(_REMOTE_CONNECT_TIMEOUT_MAX, rt),
            read=rt,
            write=min(_REMOTE_WRITE_TIMEOUT_MAX, rt),
            pool=min(_REMOTE_POOL_TIMEOUT_MAX, rt),
        )
        return httpx_mod.Client(
            timeout=bounded_timeout,
            follow_redirects=True,
            trust_env=False,
            transport=httpx_mod.HTTPTransport(retries=0),
        )

    @staticmethod
    def _fetch_bounded(
        client: Any,
        url: str,
        *,
        wall_timeout: float,
        max_bytes: int = _REMOTE_MAX_BYTES,
    ) -> tuple[int, str, str, str, bool, bool]:
        req_started = time.monotonic()
        chunks = bytearray()
        truncated = False
        timed_out = False
        with client.stream("GET", url) as resp:
            final_url = str(resp.url)
            ctype = str(resp.headers.get("content-type") or "").lower()
            status_code = int(resp.status_code)
            encoding = resp.encoding or "utf-8"
            for chunk in resp.iter_bytes(chunk_size=_REMOTE_CHUNK_SIZE):
                if time.monotonic() - req_started > wall_timeout:
                    timed_out = True
                    break
                remaining = max_bytes - len(chunks)
                if remaining <= 0:
                    truncated = True
                    break
                if len(chunk) > remaining:
                    chunks.extend(chunk[:remaining])
                    truncated = True
                    break
                chunks.extend(chunk)
        text = bytes(chunks).decode(encoding, errors="replace")
        return status_code, final_url, ctype, text, truncated, timed_out

    @staticmethod
    def _is_analytics_script(script_url: str) -> bool:
        low = script_url.lower()
        return any(dom in low for dom in _ANALYTICS_SCRIPT_DOMAINS)

    def _write_sources(
        self,
        extract_dir: Path | None,
        label: str,
        sources: list[Any],
        contents: list[Any],
        errors: list[dict[str, Any]] | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        if extract_dir is None:
            return 0, []
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label)[-80:] or "bundle"
        root = extract_dir / safe_label
        written = 0
        hits: list[dict[str, Any]] = []
        for idx, content in enumerate(contents):
            if not isinstance(content, str) or not content:
                continue
            raw_name = (
                str(sources[idx]) if idx < len(sources) and sources[idx] else f"source_{idx}.js"
            )
            rel = re.sub(r"^[a-zA-Z]+://", "", raw_name).replace("\\", "/").lstrip("/")
            parts = [
                re.sub(r'[<>:"|?*\x00-\x1f]', "_", p)
                for p in rel.split("/")
                if p and p not in {".", ".."}
            ]
            if not parts:
                parts = [f"source_{idx}.js"]
            target = root.joinpath(*parts)
            if not target.suffix:
                target = target.with_suffix(".js")
            try:
                target.resolve().relative_to(root.resolve())
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                written += 1
                hits.extend(_extract_config_hits(content, f"{safe_label}/{rel}"))
            except (OSError, ValueError) as exc:
                if errors is not None:
                    errors.append(
                        {
                            "stage": "write_source",
                            "file": raw_name,
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
                continue
        return written, hits[:50]

    def _run_remote_url(
        self,
        target_url: str,
        *,
        include_maps: bool,
        include_external_urls: bool,
        max_files: int,
        max_endpoints: int,
        timeout: float,
        extract_dir: Path | None = None,
    ) -> dict[str, Any]:
        httpx_mod = load_httpx()
        aggregated: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        sourcemaps: list[dict[str, Any]] = []
        config_findings: list[dict[str, Any]] = []
        parse_errors: list[dict[str, Any]] = []
        sources_written = 0
        fetched_maps: set[str] = set()
        files_scanned = 0
        scripts_fetched = 0

        def _merge(items: list[dict[str, Any]]) -> None:
            for item in items:
                key = (item["endpoint"], item["method"])
                existing = aggregated.get(key)
                if existing is None:
                    aggregated[key] = item
                else:
                    existing["occurrences"] += item["occurrences"]
                    for loc in item["locations"]:
                        if loc not in existing["locations"] and len(existing["locations"]) < 5:
                            existing["locations"].append(loc)

        def _parse_sourcemap_text(raw_map: str, label: str, *, truncated: bool = False) -> None:
            nonlocal sources_written
            try:
                sm = json.loads(raw_map)
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                parse_errors.append(
                    {
                        "stage": "json_loads",
                        "file": label,
                        "truncated": truncated,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                return
            if not isinstance(sm, dict):
                parse_errors.append(
                    {"stage": "schema", "file": label, "error": "SourceMap root is not an object"}
                )
                return
            sources = sm.get("sources") if isinstance(sm.get("sources"), list) else []
            contents = (
                sm.get("sourcesContent") if isinstance(sm.get("sourcesContent"), list) else []
            )
            sourcemaps.append(
                {
                    "file": label,
                    "version": sm.get("version"),
                    "sources_count": len(sources),
                    "has_sources_content": any(isinstance(c, str) for c in contents),
                }
            )
            written, hits = self._write_sources(extract_dir, label, sources, contents, parse_errors)
            sources_written += written
            config_findings.extend(hits)
            for idx, content in enumerate(contents):
                if not isinstance(content, str) or not content:
                    continue
                src_name = str(sources[idx]) if idx < len(sources) else f"source_{idx}"
                _merge(
                    extract_endpoints_from_js(
                        content,
                        source_label=f"{label} -> {src_name}",
                        include_external_urls=include_external_urls,
                    )
                )

        total_budget_deadline = time.monotonic() + min(45.0, max(10.0, timeout * 2.5))
        per_req_wall = max(1.0, min(_REMOTE_WALL_TIMEOUT_MAX, float(timeout)))

        def _process_js_text(client: Any, js_text: str, js_url: str) -> None:
            nonlocal files_scanned
            files_scanned += 1
            _merge(
                extract_endpoints_from_js(
                    js_text,
                    source_label=redact_text_with_logspecter(js_url),
                    include_external_urls=include_external_urls,
                )
            )
            if not include_maps:
                return
            for match in _SOURCEMAP_URL_RE.finditer(js_text):
                if time.monotonic() >= total_budget_deadline:
                    break
                raw_ref = match.group(1).strip()
                if not raw_ref or raw_ref.startswith("data:"):
                    continue
                map_url = urljoin(js_url, raw_ref)
                if not map_url.startswith(("http://", "https://")) or map_url in fetched_maps:
                    continue
                fetched_maps.add(map_url)
                try:
                    sm_code, _, _, sm_text, sm_trunc, sm_to = self._fetch_bounded(
                        client,
                        map_url,
                        wall_timeout=per_req_wall,
                        max_bytes=_SOURCE_MAP_MAX_BYTES,
                    )
                    if not sm_to and sm_code < 400 and sm_text:
                        _parse_sourcemap_text(
                            sm_text,
                            redact_text_with_logspecter(map_url),
                            truncated=sm_trunc,
                        )
                except httpx_mod.HTTPError:
                    continue

        try:
            with self._build_client(timeout=timeout) as client:
                status_code, final_url, ctype, body, _trunc, timed_out = self._fetch_bounded(
                    client,
                    target_url,
                    wall_timeout=per_req_wall,
                    max_bytes=(
                        _SOURCE_MAP_MAX_BYTES
                        if urlparse(target_url).path.lower().endswith(".map")
                        else _REMOTE_MAX_BYTES
                    ),
                )
                if timed_out:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "mode": "remote",
                        "target_url": redact_text_with_logspecter(final_url),
                        "timed_out": True,
                        "exit_code": 124,
                        "error": f"请求目标 URL 超过总耗时上限 ({per_req_wall:.1f}s)，已强制熔断关闭连接",
                    }
                if status_code >= 400:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "mode": "remote",
                        "target_url": redact_text_with_logspecter(final_url),
                        "status_code": status_code,
                        "exit_code": 1,
                        "error": f"请求目标 URL 返回 HTTP {status_code}",
                    }
                path_low = urlparse(final_url).path.lower()

                if path_low.endswith(".map"):
                    files_scanned += 1
                    _parse_sourcemap_text(
                        body,
                        redact_text_with_logspecter(final_url),
                        truncated=_trunc,
                    )
                elif (
                    path_low.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"))
                    or "javascript" in ctype
                    or "ecmascript" in ctype
                ):
                    _process_js_text(client, body, final_url)
                else:
                    script_urls: list[str] = []
                    inline_idx = 0
                    for match in _SCRIPT_TAG_RE.finditer(body):
                        attrs = match.group(1) or ""
                        inline_code = (match.group(2) or "").strip()
                        src_m = _SRC_ATTR_RE.search(attrs)
                        if src_m:
                            raw_src = next((g for g in src_m.groups() if g), "").strip()
                            if raw_src and not raw_src.startswith("data:"):
                                resolved = urljoin(final_url, raw_src)
                                if (
                                    resolved.startswith(("http://", "https://"))
                                    and not self._is_analytics_script(resolved)
                                    and resolved not in script_urls
                                ):
                                    script_urls.append(resolved)
                            continue
                        type_m = _TYPE_ATTR_RE.search(attrs)
                        script_type = (
                            next((g for g in type_m.groups() if g), "").strip().lower()
                            if type_m
                            else ""
                        )
                        if script_type in {
                            "application/ld+json",
                            "application/json",
                            "text/template",
                        }:
                            continue
                        if inline_code:
                            inline_idx += 1
                            files_scanned += 1
                            _merge(
                                extract_endpoints_from_js(
                                    inline_code,
                                    source_label=f"{redact_text_with_logspecter(final_url)}#inline[{inline_idx}]",
                                    include_external_urls=include_external_urls,
                                )
                            )

                    fetch_cap = min(max_files, 15)
                    for s_url in script_urls[:fetch_cap]:
                        if time.monotonic() >= total_budget_deadline:
                            break
                        try:
                            s_code, s_final, _, s_text, _, s_to = self._fetch_bounded(
                                client, s_url, wall_timeout=per_req_wall
                            )
                        except httpx_mod.HTTPError:
                            continue
                        if not s_to and s_code < 400 and s_text:
                            scripts_fetched += 1
                            _process_js_text(client, s_text, s_final)
        except httpx_mod.HTTPError as exc:
            return {
                "status": "error",
                "tool": self.name,
                "mode": "remote",
                "target_url": redact_text_with_logspecter(target_url),
                "exit_code": 1,
                "error": f"{type(exc).__name__}: {exc}",
            }

        endpoints = list(aggregated.values())
        return {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "mode": "remote",
            "target_url": redact_text_with_logspecter(final_url),
            "status_code": status_code,
            "files_scanned": files_scanned,
            "scripts_fetched": scripts_fetched,
            "sourcemaps_parsed": len(sourcemaps),
            "sourcemaps": sourcemaps[:30],
            "sources_written": sources_written,
            "source_extract_dir": str(extract_dir) if extract_dir is not None else "",
            "config_findings": config_findings[:50],
            "parse_errors": parse_errors[:100],
            "findings_count": len(endpoints),
            "endpoints": endpoints[:max_endpoints],
        }

    def _collect_files(self, target: Path, *, include_maps: bool, max_files: int) -> list[Path]:
        allowed = set(_JS_EXTENSIONS)
        if include_maps:
            allowed.add(".map")
        if target.is_file():
            return [target] if target.suffix.lower() in allowed else []

        collected: list[Path] = []
        for p in sorted(target.rglob("*")):
            if ".git" in p.parts or "node_modules" in p.parts:
                continue
            if not p.is_file() or p.suffix.lower() not in allowed:
                continue
            if p.stat().st_size > _MAX_FILE_BYTES:
                continue
            collected.append(p)
            if len(collected) >= max_files:
                break
        return collected

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw_url = str(args.get("url") or "").strip()
        raw_target = str(args.get("target_path") or "").strip()
        if not raw_url and raw_target.startswith(("http://", "https://")):
            raw_url = raw_target
            raw_target = ""

        include_maps = bool(args.get("include_maps", True))
        include_external_urls = bool(args.get("include_external_urls", True))
        try:
            max_files = max(1, min(1000, int(args.get("max_files", 200))))
        except (TypeError, ValueError):
            max_files = 200
        try:
            max_endpoints = max(1, min(1000, int(args.get("max_endpoints", 300))))
        except (TypeError, ValueError):
            max_endpoints = 300
        try:
            timeout = max(1.0, min(_REMOTE_READ_TIMEOUT_MAX, float(args.get("timeout", 15))))
        except (TypeError, ValueError):
            timeout = _REMOTE_READ_TIMEOUT_MAX

        if raw_url:
            if not raw_url.startswith(("http://", "https://")):
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error": "url 必须以 http:// 或 https:// 开头",
                }
            return self._run_remote_url(
                raw_url,
                include_maps=include_maps,
                include_external_urls=include_external_urls,
                max_files=max_files,
                max_endpoints=max_endpoints,
                timeout=timeout,
                extract_dir=ctx.workspace_root
                / "extracted_sources"
                / (ctx.engagement_id or "global")
                / "js_api_extract",
            )

        if not raw_target:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "url 或 target_path 至少提供一个",
            }
        target = ctx.resolve_target(raw_target)
        if not target.exists():
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"路径不存在: {target}",
            }

        files = self._collect_files(target, include_maps=include_maps, max_files=max_files)
        aggregated: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        sourcemaps: list[dict[str, Any]] = []
        config_findings: list[dict[str, Any]] = []
        parse_errors: list[dict[str, Any]] = []
        sources_written = 0
        extract_dir = (
            ctx.workspace_root
            / "extracted_sources"
            / (ctx.engagement_id or "global")
            / "js_api_extract"
        )

        def _merge(items: list[dict[str, Any]]) -> None:
            for item in items:
                key = (item["endpoint"], item["method"])
                existing = aggregated.get(key)
                if existing is None:
                    aggregated[key] = item
                else:
                    existing["occurrences"] += item["occurrences"]
                    for loc in item["locations"]:
                        if loc not in existing["locations"] and len(existing["locations"]) < 5:
                            existing["locations"].append(loc)

        for file_path in files:
            rel_label = (
                file_path.name
                if target.is_file()
                else str(file_path.relative_to(target)).replace("\\", "/")
            )
            raw_text = file_path.read_text(encoding="utf-8", errors="replace")
            if file_path.suffix.lower() == ".map":
                try:
                    sm = json.loads(raw_text)
                except (json.JSONDecodeError, TypeError, ValueError) as exc:
                    parse_errors.append(
                        {
                            "stage": "json_loads",
                            "file": rel_label,
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
                    continue
                if not isinstance(sm, dict):
                    parse_errors.append(
                        {"stage": "schema", "file": rel_label, "error": "not an object"}
                    )
                    continue
                sources = sm.get("sources") if isinstance(sm.get("sources"), list) else []
                contents = (
                    sm.get("sourcesContent") if isinstance(sm.get("sourcesContent"), list) else []
                )
                sourcemaps.append(
                    {
                        "file": rel_label,
                        "version": sm.get("version"),
                        "sources_count": len(sources),
                        "has_sources_content": any(isinstance(c, str) for c in contents),
                    }
                )
                written, hits = self._write_sources(
                    extract_dir, rel_label, sources, contents, parse_errors
                )
                sources_written += written
                config_findings.extend(hits)
                for idx, content in enumerate(contents):
                    if not isinstance(content, str) or not content:
                        continue
                    src_name = str(sources[idx]) if idx < len(sources) else f"source_{idx}"
                    _merge(
                        extract_endpoints_from_js(
                            content,
                            source_label=f"{rel_label} -> {src_name}",
                            include_external_urls=include_external_urls,
                        )
                    )
            else:
                _merge(
                    extract_endpoints_from_js(
                        raw_text,
                        source_label=rel_label,
                        include_external_urls=include_external_urls,
                    )
                )

        endpoints = list(aggregated.values())
        return {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "target_path": str(target),
            "files_scanned": len(files),
            "sourcemaps_parsed": len(sourcemaps),
            "sourcemaps": sourcemaps[:30],
            "sources_written": sources_written,
            "source_extract_dir": str(extract_dir),
            "config_findings": config_findings[:50],
            "parse_errors": parse_errors[:100],
            "findings_count": len(endpoints),
            "endpoints": endpoints[:max_endpoints],
        }
