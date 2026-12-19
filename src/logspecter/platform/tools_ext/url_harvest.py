"""归档历史 URL 索引与浅层链接提取器（url_harvest）。

优先探测并调用本机 ``gau`` / ``waybackurls`` 与 ``katana``（自动扫描 PATH 与
``%USERPROFILE%\\go\\bin``）；未安装对应二进制时，自动降级为内置异步引擎
（Wayback CDX API 公开历史索引 + 深度不超过 2、并发不超过 5 的同域页面链接提取），
过滤静态资源并输出结构化分类清单。
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import re
import shutil
import subprocess
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._transport import curl_request, transport_choice
from logspecter.platform.tools_ext.http_replay import load_httpx

_SAFE_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_STATIC_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|ico|bmp|tiff?|css|scss|less|woff2?|ttf|eot|otf|svg|mp[34]|webm|avi|mov)(?:[?#].*)?$",
    re.IGNORECASE,
)
_DOC_CONFIG_EXTS = (
    ".json",
    ".yaml",
    ".yml",
    ".xml",
    ".map",
    ".txt",
    ".ini",
    ".conf",
    ".config",
    ".toml",
    ".properties",
    ".wsdl",
    ".wadl",
    ".graphql",
    ".env",
    ".bak",
    ".sql",
)
_LINK_ATTR_RE = re.compile(
    r"""<(?:a|form|script|link|iframe|img)\b[^>]*(?:href|src|action)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""",
    re.IGNORECASE,
)
_INLINE_URL_RE = re.compile(r"""https?://[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+""")
_UUID_SEG_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_SEG_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_NUM_SEG_RE = re.compile(r"^\d+$")
_API_PREFIX_KEYWORDS = {
    "api",
    "rest",
    "graphql",
    "gql",
    "rpc",
    "jsonrpc",
    "oauth",
    "oauth2",
    "auth",
    "sso",
    "admin",
    "internal",
    "webhook",
    "webhooks",
    "public",
    "private",
    "service",
    "services",
    "gateway",
}
_VERSION_SEG_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.IGNORECASE)

_MAX_WALL_TIMEOUT = 60.0
_MAX_CRAWL_DEPTH = 2
_MAX_CONCURRENCY = 5
_MAX_CRAWL_PAGES = 40
_MAX_RESPONSE_BYTES = 1_572_864
_STREAM_CHUNK_SIZE = 16384


def _find_binary(name: str) -> str | None:
    """在系统 PATH 与 %USERPROFILE%/go/bin 中探测二进制文件。"""
    found = shutil.which(name)
    if found:
        return found
    candidates_dirs: list[Path] = []
    user_profile = os.environ.get("USERPROFILE", "").strip()
    if user_profile:
        candidates_dirs.append(Path(user_profile) / "go" / "bin")
    candidates_dirs.append(Path.home() / "go" / "bin")
    go_path = os.environ.get("GOPATH", "").strip()
    if go_path:
        candidates_dirs.append(Path(go_path) / "bin")

    seen_dirs: set[str] = set()
    for d in candidates_dirs:
        key = str(d).lower()
        if key in seen_dirs or not d.is_dir():
            continue
        seen_dirs.add(key)
        for suffix in (".exe", ""):
            candidate = d / f"{name}{suffix}"
            if candidate.is_file():
                return str(candidate)
    return None


def _is_static_asset(url: str) -> bool:
    parsed = urlparse(url)
    path_and_query = f"{parsed.path}{('?' + parsed.query) if parsed.query else ''}"
    return (
        _STATIC_EXT_RE.search(parsed.path) is not None
        or _STATIC_EXT_RE.search(path_and_query) is not None
    )


def _normalize_api_prefix(path: str) -> str | None:
    if not path or path == "/":
        return None
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return None

    first_low = segments[0].lower()
    is_api_like = (
        first_low in _API_PREFIX_KEYWORDS
        or _VERSION_SEG_RE.match(first_low) is not None
        or any(
            seg.lower() in _API_PREFIX_KEYWORDS or _VERSION_SEG_RE.match(seg) is not None
            for seg in segments[:2]
        )
    )
    if not is_api_like:
        return None

    normalized: list[str] = []
    for seg in segments[:3]:
        if _NUM_SEG_RE.match(seg) or _UUID_SEG_RE.match(seg) or _HEX_SEG_RE.match(seg):
            normalized.append("{id}")
        else:
            normalized.append(seg)
    return "/" + "/".join(normalized)


def _same_domain_scope(url: str, root_domain: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    return host == root_domain or host.endswith(f".{root_domain}")


class UrlHarvestTool(BaseTool):
    name = "url_harvest"
    category = "recon"
    description = (
        "Harvest archived historical URLs (gau/waybackurls or Wayback CDX API fallback) and perform "
        "shallow concurrent link extraction (katana or built-in async depth<=2 crawler). Filters static "
        "assets and outputs parameterized URLs with param distributions, doc/config paths, and unique "
        "API prefixes. Trigger: call after asset_discover on live Web/Staging targets; downstream: "
        "browser_inspect, js_api_extract, param_probe, or http_replay."
    )
    description_zh = (
        "归档历史 URL 索引与浅层链接提取（优先调用本机 gau/waybackurls 与 katana，"
        "未安装时自动降级为 Wayback CDX + 深度<=2 异步爬取），过滤静态资源并分类输出带参 URL、配置后缀与 API 前缀。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx (optional: install gau/waybackurls & katana in PATH or %USERPROFILE%\\go\\bin)"
    timeout_seconds = 65
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Authorized domain (e.g., example.com) or http(s):// URL",
            },
            "max_urls": {
                "type": "integer",
                "default": 500,
                "description": "Maximum number of harvested URLs to collect (20-2000)",
            },
            "crawl_depth": {
                "type": "integer",
                "default": 2,
                "description": "Maximum shallow crawl depth (1-2)",
            },
            "concurrency": {
                "type": "integer",
                "default": 5,
                "description": "Maximum concurrent requests for crawling (1-5)",
            },
            "timeout": {
                "type": "number",
                "default": 60,
                "description": "Hard wall-clock budget in seconds (10-60)",
            },
            "transport": {
                "type": "string",
                "enum": ["auto", "httpx", "curl"],
                "default": "auto",
                "description": (
                    "Fetch stack for the crawler. 'curl' uses the OS Schannel stack and gets "
                    "past CDN edges that reject the Python/OpenSSL TLS fingerprint (403 AkamaiGHost)."
                ),
            },
        },
        "required": ["target"],
    }

    def is_installed(self) -> bool:
        has_httpx = (
            importlib.util.find_spec("httpx") is not None
            or importlib.util.find_spec("httpx2") is not None
        )
        return has_httpx or any(
            _find_binary(b) is not None for b in ("gau", "waybackurls", "katana")
        )

    @staticmethod
    def _normalize_target(raw: str) -> tuple[str, str, str | None]:
        val = (raw or "").strip()
        if not val:
            return "", "", "target 不能为空"
        if val.startswith("-"):
            return "", "", f"非法 target 参数: {val}"
        if "://" not in val:
            host = val.split("/")[0].split(":")[0].lower()
            if not _SAFE_HOST_RE.match(host):
                return "", "", f"非法域名 target: {val}"
            return f"https://{val.lstrip('/')}", host, None

        parsed = urlparse(val)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "", "", f"target 仅支持 http(s):// URL 或合法域名，收到: {val}"
        host = parsed.hostname.lower()
        return val, host, None

    def _build_async_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        rt = max(1.0, min(15.0, float(timeout)))
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(connect=min(6.0, rt), read=rt, write=8.0, pool=6.0),
            follow_redirects=True,
            trust_env=False,
            transport=httpx_mod.AsyncHTTPTransport(retries=0),
        )

    @staticmethod
    def _run_cli_lines(
        cmd: list[str], *, timeout: float, input_text: str | None = None
    ) -> list[str]:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(2.0, timeout),
            shell=False,
        )
        lines: list[str] = []
        for line in (proc.stdout or "").splitlines():
            stripped = line.strip()
            if stripped.startswith(("http://", "https://")):
                lines.append(stripped)
        return lines

    async def _fetch_wayback_cdx(
        self,
        domain: str,
        *,
        limit: int,
        deadline: float,
    ) -> tuple[list[str], str | None]:
        remaining = deadline - time.monotonic()
        if remaining <= 1.5:
            return [], "budget_exhausted"
        cdx_url = (
            "https://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit={limit}"
        )
        urls: list[str] = []
        err_msg: str | None = None
        client = self._build_async_client(timeout=min(15.0, remaining))
        try:
            async with client:
                resp = await asyncio.wait_for(
                    client.get(cdx_url, headers={"User-Agent": "LogSpecter-UrlHarvest/1.0"}),
                    timeout=min(15.0, max(1.0, remaining)),
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, list):
                        for row in data:
                            if isinstance(row, list) and row:
                                candidate = str(row[0]).strip()
                                if candidate.startswith(("http://", "https://")):
                                    urls.append(candidate)
                else:
                    err_msg = f"wayback_cdx_http_{resp.status_code}"
        except Exception as exc:
            err_msg = f"wayback_cdx_{type(exc).__name__}"
        return urls[:limit], err_msg

    @staticmethod
    def _extract_links_from_html(base_url: str, html_text: str, domain: str) -> list[str]:
        discovered: list[str] = []
        seen: set[str] = set()

        def _add(raw_link: str) -> None:
            cleaned = (raw_link or "").strip()
            if not cleaned or cleaned.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                return
            absolute, _ = urldefrag(urljoin(base_url, cleaned))
            if absolute not in seen and _same_domain_scope(absolute, domain):
                seen.add(absolute)
                discovered.append(absolute)

        for match in _LINK_ATTR_RE.finditer(html_text):
            candidate = match.group(1) or match.group(2) or match.group(3) or ""
            _add(candidate)

        for match in _INLINE_URL_RE.finditer(html_text):
            _add(match.group(0))

        return discovered

    async def _async_shallow_crawl(
        self,
        root_url: str,
        domain: str,
        *,
        max_depth: int,
        concurrency: int,
        max_urls: int,
        deadline: float,
        transport: str = "httpx",
    ) -> tuple[list[str], int, bool]:
        visited: set[str] = set()
        collected: list[str] = []
        collected_set: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(root_url, 0)])
        sem = asyncio.Semaphore(concurrency)
        timed_out = False
        pages_fetched = 0

        client = self._build_async_client(timeout=10.0)
        async with client:
            while queue and pages_fetched < _MAX_CRAWL_PAGES and len(collected) < max_urls:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break

                batch: list[tuple[str, int]] = []
                while (
                    queue
                    and len(batch) < concurrency
                    and (pages_fetched + len(batch)) < _MAX_CRAWL_PAGES
                ):
                    u, depth = queue.popleft()
                    clean_u, _ = urldefrag(u)
                    if clean_u in visited or not _same_domain_scope(clean_u, domain):
                        continue
                    if _is_static_asset(clean_u):
                        continue
                    visited.add(clean_u)
                    batch.append((clean_u, depth))

                if not batch:
                    continue

                async def _fetch_one(target_u: str, depth: int) -> tuple[str, int, list[str]]:
                    async with sem:
                        rem = deadline - time.monotonic()
                        if rem <= 0.5:
                            return target_u, depth, []
                        per_req = min(10.0, rem)
                        if transport == "curl":
                            got = await asyncio.to_thread(
                                curl_request,
                                target_u,
                                timeout=per_req,
                                follow_redirects=True,
                                max_bytes=_MAX_RESPONSE_BYTES,
                            )
                            ctype = str(
                                (got.get("headers") or {}).get("content-type") or ""
                            ).lower()
                            if ctype and not any(
                                t in ctype for t in ("html", "xml", "json", "javascript", "text/")
                            ):
                                return target_u, depth, []
                            text = (got.get("_raw_body") or "")[:_MAX_RESPONSE_BYTES]
                            return (
                                target_u,
                                depth,
                                self._extract_links_from_html(
                                    got.get("final_url") or target_u, text, domain
                                ),
                            )
                        chunks: list[bytes] = []
                        total_bytes = 0
                        try:
                            async with asyncio.timeout(per_req):
                                async with client.stream(
                                    "GET",
                                    target_u,
                                    headers={"User-Agent": "LogSpecter-UrlHarvest/1.0"},
                                ) as resp:
                                    ctype = (resp.headers.get("content-type") or "").lower()
                                    if ctype and not any(
                                        t in ctype
                                        for t in ("html", "xml", "json", "javascript", "text/")
                                    ):
                                        return target_u, depth, []
                                    async for chunk in resp.aiter_bytes(
                                        chunk_size=_STREAM_CHUNK_SIZE
                                    ):
                                        if not chunk:
                                            continue
                                        take = min(len(chunk), _MAX_RESPONSE_BYTES - total_bytes)
                                        if take > 0:
                                            chunks.append(chunk[:take])
                                            total_bytes += take
                                        if total_bytes >= _MAX_RESPONSE_BYTES:
                                            break
                        except Exception:
                            return target_u, depth, []
                        text = b"".join(chunks).decode("utf-8", errors="replace")
                        links = self._extract_links_from_html(target_u, text, domain)
                        return target_u, depth, links

                results = await asyncio.gather(
                    *(_fetch_one(u, d) for u, d in batch),
                    return_exceptions=True,
                )
                pages_fetched += len(batch)

                for res in results:
                    if isinstance(res, BaseException):
                        continue
                    page_u, depth, links = res
                    if page_u not in collected_set:
                        collected_set.add(page_u)
                        collected.append(page_u)
                    for link in links:
                        if link not in collected_set:
                            collected_set.add(link)
                            collected.append(link)
                        if (
                            depth + 1 <= max_depth
                            and link not in visited
                            and not _is_static_asset(link)
                        ):
                            queue.append((link, depth + 1))

        return collected[:max_urls], pages_fetched, timed_out

    def _classify_urls(self, raw_urls: list[str]) -> dict[str, Any]:
        deduped: list[str] = []
        seen: set[str] = set()
        filtered_static_count = 0

        for raw in raw_urls:
            clean, _ = urldefrag((raw or "").strip())
            if not clean.startswith(("http://", "https://")):
                continue
            if _is_static_asset(clean):
                filtered_static_count += 1
                continue
            redacted = self.redact_text(clean)
            if redacted and redacted not in seen:
                seen.add(redacted)
                deduped.append(redacted)

        parameterized_urls: list[str] = []
        param_counter: Counter[str] = Counter()
        doc_and_config_paths: list[str] = []
        doc_seen: set[str] = set()
        api_prefixes: list[str] = []
        api_seen: set[str] = set()

        for u in deduped:
            parsed = urlparse(u)
            if parsed.query:
                if len(parameterized_urls) < 200:
                    parameterized_urls.append(u)
                qs = parse_qs(parsed.query, keep_blank_values=True)
                for k in qs:
                    cleaned_key = self.redact_text(k.strip())
                    if cleaned_key:
                        param_counter[cleaned_key] += 1

            low_path = parsed.path.lower()
            if (
                any(low_path.endswith(ext) for ext in _DOC_CONFIG_EXTS)
                and u not in doc_seen
                and len(doc_and_config_paths) < 150
            ):
                doc_seen.add(u)
                doc_and_config_paths.append(u)

            prefix = _normalize_api_prefix(parsed.path)
            if prefix and prefix not in api_seen and len(api_prefixes) < 150:
                api_seen.add(prefix)
                api_prefixes.append(prefix)

        param_distribution = [
            {"param": k, "count": cnt} for k, cnt in param_counter.most_common(100)
        ]

        return {
            "total_collected": len(raw_urls),
            "unique_non_static_count": len(deduped),
            "filtered_static_count": filtered_static_count,
            "parameterized_urls": parameterized_urls,
            "param_distribution": param_distribution,
            "param_counts": dict(param_counter.most_common(100)),
            "doc_and_config_paths": doc_and_config_paths,
            "api_path_prefixes": api_prefixes,
            "sample_urls": deduped[:100],
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        root_url, domain, err = self._normalize_target(str(args.get("target") or ""))
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}

        try:
            max_urls = max(20, min(2000, int(args.get("max_urls", 500))))
        except (TypeError, ValueError):
            max_urls = 500
        try:
            crawl_depth = max(1, min(_MAX_CRAWL_DEPTH, int(args.get("crawl_depth", 2))))
        except (TypeError, ValueError):
            crawl_depth = 2
        try:
            concurrency = max(1, min(_MAX_CONCURRENCY, int(args.get("concurrency", 5))))
        except (TypeError, ValueError):
            concurrency = 5
        try:
            wall_timeout = max(
                10.0, min(_MAX_WALL_TIMEOUT, float(args.get("timeout", _MAX_WALL_TIMEOUT)))
            )
        except (TypeError, ValueError):
            wall_timeout = _MAX_WALL_TIMEOUT

        deadline = time.monotonic() + wall_timeout
        transport = transport_choice(str(args.get("transport") or "auto"))
        gau_bin = _find_binary("gau")
        wayback_bin = _find_binary("waybackurls")
        katana_bin = _find_binary("katana")

        engines_used: list[str] = []
        warnings: list[str] = []
        collected_raw: list[str] = []
        timed_out = False
        pages_crawled = 0

        # 1. 历史归档 URL 采集（优先 gau -> waybackurls -> 内置 Wayback CDX API）
        remaining = deadline - time.monotonic()
        if gau_bin and remaining > 2.0:
            engines_used.append("gau")
            try:
                cli_urls = self._run_cli_lines(
                    [gau_bin, "--subs", "--threads", "3", domain],
                    timeout=min(25.0, remaining),
                )
                collected_raw.extend(cli_urls[:max_urls])
            except subprocess.TimeoutExpired:
                timed_out = True
                warnings.append("gau_timeout")
            except Exception as exc:
                warnings.append(f"gau_{type(exc).__name__}")
        elif wayback_bin and remaining > 2.0:
            engines_used.append("waybackurls")
            try:
                cli_urls = self._run_cli_lines(
                    [wayback_bin, domain],
                    timeout=min(25.0, remaining),
                )
                collected_raw.extend(cli_urls[:max_urls])
            except subprocess.TimeoutExpired:
                timed_out = True
                warnings.append("waybackurls_timeout")
            except Exception as exc:
                warnings.append(f"waybackurls_{type(exc).__name__}")
        else:
            engines_used.append("wayback_cdx_builtin")
            cdx_urls, cdx_warn = asyncio.run(
                self._fetch_wayback_cdx(domain, limit=min(max_urls, 500), deadline=deadline)
            )
            collected_raw.extend(cdx_urls)
            if cdx_warn:
                warnings.append(cdx_warn)

        # 2. 浅层页面链接提取（优先 katana -> 内置深度<=2异步并发爬取）
        remaining = deadline - time.monotonic()
        if katana_bin and remaining > 3.0:
            engines_used.append("katana")
            try:
                katana_urls = self._run_cli_lines(
                    [
                        katana_bin,
                        "-u",
                        root_url,
                        "-d",
                        str(crawl_depth),
                        "-c",
                        str(concurrency),
                        "-silent",
                        "-nc",
                    ],
                    timeout=remaining,
                )
                collected_raw.extend(katana_urls[:max_urls])
            except subprocess.TimeoutExpired:
                timed_out = True
                warnings.append("katana_timeout")
            except Exception as exc:
                warnings.append(f"katana_{type(exc).__name__}")
        elif remaining > 1.5:
            engines_used.append("async_crawl_builtin" if transport != "curl" else "curl_crawl")
            crawled_urls, pages_crawled, crawl_timeout = asyncio.run(
                self._async_shallow_crawl(
                    root_url,
                    domain,
                    max_depth=crawl_depth,
                    concurrency=concurrency,
                    max_urls=max_urls,
                    deadline=deadline,
                    transport=transport,
                )
            )
            collected_raw.extend(crawled_urls)
            if crawl_timeout:
                timed_out = True

        classified = self._classify_urls(collected_raw)
        findings_count = (
            len(classified["parameterized_urls"])
            + len(classified["doc_and_config_paths"])
            + len(classified["api_path_prefixes"])
        )

        res: dict[str, Any] = {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "target": root_url,
            "domain": domain,
            "engines_used": engines_used,
            "detected_binaries": {
                "gau": bool(gau_bin),
                "waybackurls": bool(wayback_bin),
                "katana": bool(katana_bin),
            },
            "crawl_depth": crawl_depth,
            "concurrency": concurrency,
            "pages_crawled": pages_crawled,
            "timed_out": timed_out,
            "warnings": warnings,
            **classified,
            "findings_count": findings_count,
        }
        if findings_count > 0 or classified["unique_non_static_count"] > 0:
            res["next_tool_hints"] = [
                {
                    "tool": "browser_inspect",
                    "reason": (
                        "已归档并提取历史与浅层 URL，建议对存活 SPA/Web 入口调用 browser_inspect "
                        "捕获动态 XHR/Fetch 路由与渲染后 DOM 表单，并结合 js_api_extract / param_probe 补全接口清单。"
                    ),
                    "target": root_url,
                }
            ]
        return res
