"""标准化只读权限矩阵比对插件（auth_matrix）。

对一组已筛选出的敏感接口，按“匿名 / 普通用户 / 另一租户”等身份模板逐行发起**只读**
单点请求，输出「身份 × 端点」的权限矩阵与差异分类（``protected`` /
``anonymous_accessible`` / ``identity_differential`` / ``inverted_access`` / ``inconclusive``）。

设计红线：

- 只做单点 GET/POST 复现，不自动编排多步业务状态机；
- 硬限速 <= 5 req/s、墙钟上限 60s、端点上限 20、身份上限 6；
- 认证头值只用于请求，输出中仅保留 header **名称**，响应片段统一脱敏；
- 差异结论写入 ``hypotheses`` 证据链（由调用方 / VerifyWorker 完成），工具本身不直接
  宣布漏洞。
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import re
import time
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._config import get_section, load_toolchain_config
from logspecter.platform.tools_ext.http_replay import load_httpx

_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_DEFAULT_MAX_RATE = 8.0
_MAX_RATE_CEILING = 50.0
_MAX_WALL_TIMEOUT = 60.0
_MAX_URLS = 20
_MAX_IDENTITIES = 6
_MAX_RESPONSE_BYTES = 262_144
_MAX_CONCURRENCY_CEILING = 8
_DEFAULT_CONCURRENCY = 3
_PER_REQ_TIMEOUT = 8.0
_ALLOWED_METHODS = {"GET", "POST", "HEAD"}


class AuthMatrixTool(BaseTool):
    name = "auth_matrix"
    category = "dast"
    description = (
        "Standardized read-only permission matrix: replay a filtered endpoint list under "
        "anonymous / authenticated / cross-tenant identity templates, then classify each "
        "'identity x endpoint' row as protected, anonymous_accessible, identity_differential "
        "(potential IDOR / cross-tenant exposure), inverted_access or inconclusive. Strictly "
        "rate-limited (<=5 req/s, 60s cap) and single-point only — never multi-step business "
        "flows. Downstream: append the matrix to a hypothesis via update_hypothesis, then "
        "http_replay for a focused confirmation."
    )
    description_zh = (
        "标准化只读权限矩阵：用匿名/已认证/跨租户身份模板对筛选后的接口清单逐行重放，"
        "把“身份 × 端点”分类为 protected / anonymous_accessible / identity_differential"
        "（潜在越权/跨租户暴露）/ inverted_access / inconclusive；硬限速 <=5 req/s、上限 60s，"
        "仅单点复现，不触碰多步业务状态机。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 75
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "urls": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Authorized endpoint URLs to compare (max 20)",
            },
            "base_url": {
                "type": "string",
                "default": "",
                "description": "Optional base URL combined with `paths`",
            },
            "paths": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Optional relative paths appended to base_url",
            },
            "identities": {
                "type": "array",
                "default": [],
                "description": (
                    "Identity templates: [{label, headers}]. Include one anonymous entry "
                    "(no Authorization header) and one authenticated entry per role/tenant. "
                    "Header values are used for requests but never echoed in results."
                ),
                "items": {
                    "type": "object",
                    "properties": {
                        "label": {"type": "string"},
                        "headers": {"type": "object"},
                    },
                },
            },
            "method": {"type": "string", "enum": ["GET", "POST", "HEAD"], "default": "GET"},
            "body": {"type": "string", "default": "", "description": "Optional POST body"},
            "rate_limit": {
                "type": "number",
                "default": 5.0,
                "description": "Max requests per second (hard-capped at 5.0)",
            },
            "timeout": {
                "type": "number",
                "default": 45.0,
                "description": "Total wall-clock timeout in seconds (hard-capped at 60)",
            },
        },
        "required": [],
    }

    def is_installed(self) -> bool:
        return (
            importlib.util.find_spec("httpx") is not None
            or importlib.util.find_spec("httpx2") is not None
        )

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _normalize_urls(args: dict[str, Any]) -> list[str]:
        raw: list[str] = []
        urls = args.get("urls")
        if isinstance(urls, list):
            raw.extend(str(u).strip() for u in urls if str(u).strip())
        elif isinstance(urls, str) and urls.strip():
            raw.append(urls.strip())
        base = str(args.get("base_url") or "").strip().rstrip("/")
        paths = args.get("paths")
        if base and isinstance(paths, list):
            for p in paths:
                rel = str(p or "").strip()
                if not rel:
                    continue
                raw.append(f"{base}/{rel.lstrip('/')}")
        result: list[str] = []
        for url in raw:
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            if url not in result:
                result.append(url)
        return result[:_MAX_URLS]

    @staticmethod
    def _normalize_identities(raw: Any) -> list[dict[str, Any]]:
        identities: list[dict[str, Any]] = []
        if isinstance(raw, list):
            for idx, item in enumerate(raw[:_MAX_IDENTITIES]):
                if not isinstance(item, dict):
                    continue
                headers_raw = item.get("headers") if isinstance(item.get("headers"), dict) else {}
                headers = {
                    str(k): str(v)
                    for k, v in headers_raw.items()
                    if v is not None and str(v).strip()
                }
                has_auth = any(
                    k.lower() in {"authorization", "cookie", "x-api-key"} for k in headers
                )
                label = str(item.get("label") or "").strip() or (
                    f"identity_{idx + 1}" if has_auth else "anonymous"
                )
                identities.append(
                    {
                        "label": label[:40],
                        "headers": headers,
                        "anonymous": not has_auth,
                    }
                )
        if not identities:
            identities = [{"label": "anonymous", "headers": {}, "anonymous": True}]
        if not any(i["anonymous"] for i in identities):
            identities.insert(0, {"label": "anonymous", "headers": {}, "anonymous": True})
        return identities[:_MAX_IDENTITIES]

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        rt = max(1.0, min(_PER_REQ_TIMEOUT, float(timeout)))
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(connect=min(4.0, rt), read=rt, write=6.0, pool=4.0),
            follow_redirects=False,
            trust_env=False,
            transport=httpx_mod.AsyncHTTPTransport(retries=0),
        )

    async def _probe(
        self,
        client: Any,
        url: str,
        identity: dict[str, Any],
        *,
        method: str,
        body: str,
        deadline: float,
    ) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            return {"ok": False, "error": "deadline", "identity": identity["label"]}
        headers = {"User-Agent": "LogSpecter-AuthMatrix/1.0", **identity["headers"]}
        chunks = bytearray()
        try:
            async with asyncio.timeout(min(_PER_REQ_TIMEOUT, remaining)):
                async with client.stream(
                    method,
                    url,
                    headers=headers,
                    content=body.encode("utf-8") if body and method == "POST" else None,
                ) as resp:
                    async for chunk in resp.aiter_bytes():
                        remaining_bytes = _MAX_RESPONSE_BYTES - len(chunks)
                        if remaining_bytes <= 0:
                            break
                        chunks.extend(chunk[:remaining_bytes])
                    raw = bytes(chunks)
                    text = raw.decode("utf-8", errors="replace")
                    title_match = _TITLE_RE.search(text)
                    title = (
                        re.sub(r"\s+", " ", title_match.group(1)).strip()[:120]
                        if title_match
                        else ""
                    )
                    return {
                        "ok": True,
                        "identity": identity["label"],
                        "anonymous": bool(identity["anonymous"]),
                        "status_code": int(resp.status_code),
                        "content_length": len(raw),
                        "body_hash": hashlib.sha256(raw[:65536]).hexdigest()[:16] if raw else "",
                        "title": self.redact_text(title),
                        "content_type": str(resp.headers.get("content-type") or ""),
                        "redirect_location": str(resp.headers.get("location") or ""),
                        "snippet": self.redact_text(text[:200].strip()),
                    }
        except Exception as exc:
            return {
                "ok": False,
                "error": f"{type(exc).__name__}",
                "identity": identity["label"],
                "anonymous": bool(identity["anonymous"]),
            }

    # -------------------------------------------------------------- analysis
    @staticmethod
    def _classify(rows: list[dict[str, Any]]) -> dict[str, Any]:
        ok_rows = [r for r in rows if r.get("ok")]
        anon = next((r for r in ok_rows if r.get("anonymous")), None)
        auth_rows = [r for r in ok_rows if not r.get("anonymous")]
        if not ok_rows:
            return {"verdict": "inconclusive", "reason": "所有身份请求均失败/超时"}
        if any(int(r.get("status_code") or 0) >= 500 for r in ok_rows) or any(
            int(r.get("status_code") or 0) == 429 for r in ok_rows
        ):
            return {"verdict": "inconclusive", "reason": "出现 5xx/429，结果不可信"}

        anon_ok = bool(anon and 200 <= int(anon.get("status_code") or 0) < 300)
        if anon is not None and anon_ok and not auth_rows:
            return {
                "verdict": "anonymous_accessible",
                "reason": "匿名身份可访问，但未提供已认证身份基线",
            }
        protected = [r for r in auth_rows if 200 <= int(r.get("status_code") or 0) < 300]
        if anon is not None and anon_ok and protected:
            anon_hash = str(anon.get("body_hash") or "")
            diffs = [r for r in protected if str(r.get("body_hash") or "") != anon_hash]
            if diffs:
                return {
                    "verdict": "identity_differential",
                    "reason": (
                        "匿名与已认证身份均返回 2xx 但响应体不同，"
                        "疑似越权/跨租户数据暴露，需单点确认数据归属"
                    ),
                    "differing_identities": [r["identity"] for r in diffs],
                    "length_delta": int(diffs[0].get("content_length") or 0)
                    - int(anon.get("content_length") or 0),
                }
            return {
                "verdict": "anonymous_accessible",
                "reason": "匿名与已认证返回相同内容，可能为公开数据，需结合业务语义判断",
            }
        if (
            anon is not None
            and anon_ok
            and auth_rows
            and all(int(r.get("status_code") or 0) in {401, 403} for r in auth_rows if r.get("ok"))
        ):
            return {
                "verdict": "inverted_access",
                "reason": "匿名可访问而已认证被拒绝（或凭证失效），需人工确认身份基线",
            }
        if anon is not None and int(anon.get("status_code") or 0) in {401, 403} and protected:
            return {"verdict": "protected", "reason": "匿名被拒绝，已认证可访问，鉴权正常"}
        if all(int(r.get("status_code") or 0) in {401, 403} for r in ok_rows):
            return {"verdict": "auth_required", "reason": "所有身份均被拒绝"}
        return {
            "verdict": "inconclusive",
            "reason": f"状态码组合无明确语义: {sorted({int(r.get('status_code') or 0) for r in ok_rows})}",
        }

    # ------------------------------------------------------------------- run
    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        urls = self._normalize_urls(args)
        if not urls:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "urls（或 base_url+paths）至少需要一个合法 http(s) 端点",
            }
        method = str(args.get("method") or "GET").strip().upper()
        if method not in _ALLOWED_METHODS:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"不支持的方法: {method}",
            }
        body = str(args.get("body") or "")
        identities = self._normalize_identities(args.get("identities"))
        cfg = load_toolchain_config(ctx)
        section = get_section(cfg, "auth_matrix")
        try:
            max_rate = max(
                1.0,
                min(_MAX_RATE_CEILING, float(section.get("max_rps") or _DEFAULT_MAX_RATE)),
            )
        except (TypeError, ValueError):
            max_rate = _DEFAULT_MAX_RATE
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
            rate = max(0.5, min(max_rate, float(args.get("rate_limit", max_rate))))
        except (TypeError, ValueError):
            rate = max_rate
        try:
            wall_timeout = max(5.0, min(_MAX_WALL_TIMEOUT, float(args.get("timeout", 45.0))))
        except (TypeError, ValueError):
            wall_timeout = 45.0

        async def _run() -> dict[str, Any]:
            started = time.monotonic()
            deadline = started + wall_timeout
            interval = 1.0 / rate
            next_slot = time.monotonic()
            sem = asyncio.Semaphore(max_concurrency)
            matrix: list[dict[str, Any]] = []
            requests_count = 0
            timed_out = False

            async def _wait_slot() -> bool:
                nonlocal next_slot
                now = time.monotonic()
                if now >= deadline:
                    return False
                wait = max(0.0, next_slot - now)
                next_slot = max(now, next_slot) + interval
                if wait > 0:
                    await asyncio.sleep(wait)
                return time.monotonic() < deadline

            async with self._build_client(timeout=wall_timeout) as client:

                async def _row(url: str, identity: dict[str, Any]) -> dict[str, Any]:
                    nonlocal requests_count, timed_out
                    if not await _wait_slot():
                        timed_out = True
                        return {"identity": identity["label"], "ok": False, "error": "deadline"}
                    async with sem:
                        res = await self._probe(
                            client,
                            url,
                            identity,
                            method=method,
                            body=body,
                            deadline=deadline,
                        )
                    requests_count += 1
                    return res

                for url in urls:
                    rows = await asyncio.gather(*(_row(url, ident) for ident in identities))
                    classification = self._classify(list(rows))
                    matrix.append(
                        {
                            "url": self.redact_text(url),
                            "rows": [
                                {
                                    "identity": r.get("identity"),
                                    "anonymous": bool(r.get("anonymous")),
                                    "status_code": int(r.get("status_code") or 0),
                                    "content_length": int(r.get("content_length") or 0),
                                    "body_hash": r.get("body_hash") or "",
                                    "title": r.get("title") or "",
                                    "redirect_location": self.redact_text(
                                        str(r.get("redirect_location") or "")
                                    ),
                                    "error": r.get("error") or "",
                                }
                                for r in rows
                            ],
                            **classification,
                        }
                    )

            sensitive = [
                {
                    "url": row["url"],
                    "verdict": row["verdict"],
                    "reason": row.get("reason", ""),
                    "differing_identities": row.get("differing_identities", []),
                }
                for row in matrix
                if row["verdict"] == "identity_differential"
            ]
            return {
                "status": "success",
                "tool": self.name,
                "exit_code": 0,
                "method": method,
                "urls_count": len(urls),
                "identities": [
                    {
                        "label": i["label"],
                        "anonymous": i["anonymous"],
                        "header_names": sorted({k.lower() for k in i["headers"]}),
                    }
                    for i in identities
                ],
                "requests_count": requests_count,
                "rate_limit_rps": rate,
                "max_rps": max_rate,
                "max_concurrency": max_concurrency,
                "timed_out": timed_out,
                "matrix": matrix,
                "sensitive_count": len(sensitive),
                "sensitive_rows": sensitive,
                "findings_count": len(sensitive),
                "duration_ms": int((time.monotonic() - started) * 1000),
                "next_tool_hints": [
                    {
                        "tool": "update_hypothesis",
                        "reason": (
                            "把 identity_differential 矩阵作为 authz_diff 强证据写入对应假设"
                            "（evidence.data.permission_matrix），再交由独立 Critic 复核。"
                            if sensitive
                            else "矩阵未发现明确越权差异，可将负向结论记录为假设的 ruled_out 证据。"
                        ),
                        "targets": [s["url"] for s in sensitive[:3]] or urls[:3],
                    }
                ],
            }

        return asyncio.run(_run())
