"""基于 httpx 的并发 HTTP 请求重放与响应差异对比插件（http_replay）。

额外能力：

- ``oast_tag``：请求模板中的 ``{{OAST_URL}}`` 占位符会替换为 Interactsh 带外回调地址，
  用于无回显 SSRF / Webhook 回连观测（失败时保留占位符并在结果中给出 warning）；
- ``export_format``：把实际发出的请求导出为标准 **cURL 命令** 与 **HAR 1.2 文件**，
  可一键导入 Burp Suite / Caido 继续做多层反代、OAuth/SAML 跳转与复杂状态接口分析。
"""

from __future__ import annotations

import asyncio
import base64
import difflib
import hashlib
import importlib.util
import json
import re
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
from logspecter.platform.tools_ext._exporters import (
    build_curl,
    build_har,
    build_har_entry,
    har_summary,
    write_har,
)
from logspecter.platform.tools_ext._transport import curl_request, transport_choice
from logspecter.platform.vault import APPROVALS, PENDING_WRITES, VAULT, handles_in, has_handle

_ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
}
_VOLATILE_HEADERS = {"date", "x-request-id", "x-trace-id", "etag"}
_MAX_REQUESTS = 25
_MAX_BODY_PREVIEW = 1500
_CONNECT_TIMEOUT_MAX = 8.0
_READ_TIMEOUT_MAX = 15.0
_WRITE_TIMEOUT_MAX = 10.0
_POOL_TIMEOUT_MAX = 8.0
_WALL_TIMEOUT_DEFAULT = 25.0
_WALL_TIMEOUT_MAX = 25.0
_MAX_RESPONSE_BYTES = 1_572_864  # 1.5 MB streaming cap per response
_STREAM_CHUNK_SIZE = 16384
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]{0,4096}>", re.IGNORECASE)
_SCRIPT_SRC_RE = re.compile(
    r"""\bsrc\s*=\s*(?:"([^"]{1,2048})"|'([^']{1,2048})'|([^\s>]{1,2048}))""",
    re.IGNORECASE,
)


def extract_external_js_sources(raw_html: str) -> list[str]:
    """Return script ``src`` values that point to JavaScript bundles."""
    found: list[str] = []
    if not raw_html:
        return found
    for tag_match in _SCRIPT_TAG_RE.finditer(raw_html):
        attr_match = _SCRIPT_SRC_RE.search(tag_match.group(0))
        if attr_match is None:
            continue
        raw_src = (attr_match.group(1) or attr_match.group(2) or attr_match.group(3) or "").strip()
        if not raw_src or raw_src.startswith("data:"):
            continue
        path_only = raw_src.split("#", 1)[0].split("?", 1)[0].lower()
        if not path_only.endswith((".js", ".mjs")):
            continue
        if raw_src not in found:
            found.append(raw_src)
    return found


def load_httpx() -> Any:
    """加载 httpx（兼容部分环境安装的 httpx2）。"""
    try:
        import httpx

        return httpx
    except ImportError:
        import httpx2

        return httpx2


_MULTIPART_SCHEMA: dict[str, Any] = {
    "type": "object",
    "default": {},
    "description": (
        "multipart/form-data 请求体，用于上传接口。文本字段放 fields，二进制文件放 files"
        "（内容用 base64）。boundary 由 httpx 生成，不要手工设置 Content-Type。"
    ),
    "properties": {
        "fields": {"type": "object", "description": "普通文本表单字段"},
        "files": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "表单字段名，如 file"},
                    "filename": {"type": "string", "description": "文件名，如 poc.png"},
                    "content_type": {"type": "string", "description": "如 image/png"},
                    "content_base64": {
                        "type": "string",
                        "description": "二进制内容（base64），用于图片/文件",
                    },
                    "content": {"type": "string", "description": "纯文本内容（utf-8）"},
                },
            },
        },
    },
}


def _multipart_parts(
    spec: dict[str, Any],
) -> tuple[dict[str, str], list[tuple[str, tuple[str, bytes, str]]]] | None:
    """把 multipart 描述转成 httpx 的 (data, files)。

    ``files`` 每项是 ``(字段名, (文件名, 二进制内容, 内容类型))``。文件内容走 base64，
    因为 ``body`` 是 JSON 字符串，二进制图片直接塞进去会被 utf-8 编码破坏 —— 这正是
    之前只能靠手工 Burp 才能测上传接口的原因。

    形状::

        "multipart": {
          "fields": {"name": "value"},
          "files": [{"name": "file", "filename": "a.png",
                     "content_type": "image/png", "content_base64": "iVBORw0..."}]
        }
    """
    raw = spec.get("multipart")
    if not isinstance(raw, dict):
        return None
    data: dict[str, str] = {}
    fields = raw.get("fields")
    if isinstance(fields, dict):
        for key, val in fields.items():
            if val is not None:
                data[str(key)] = str(val)
    files: list[tuple[str, tuple[str, bytes, str]]] = []
    raw_files = raw.get("files")
    if isinstance(raw_files, list):
        for item in raw_files:
            if not isinstance(item, dict):
                continue
            field_name = str(item.get("name") or "file")
            filename = str(item.get("filename") or "blob.bin")
            content_type = str(item.get("content_type") or "application/octet-stream")
            encoded = item.get("content_base64")
            if encoded:
                try:
                    payload = base64.b64decode(str(encoded), validate=False)
                except Exception:
                    payload = b""
            else:
                payload = str(item.get("content") or "").encode("utf-8")
            files.append((field_name, (filename, payload, content_type)))
    if not data and not files:
        return None
    return data, files


class HttpReplayTool(BaseTool):
    name = "http_replay"
    category = "dast"
    description = (
        "Replay low-frequency concurrent HTTP/HTTPS requests with custom methods/headers/bodies and "
        "compare variant responses against a baseline (supports unauth/IDOR checks via headers={Authorization: null} "
        "and CORS checks). Supports STATEFUL multi-step flows: capture response tokens/signed URLs into an "
        "in-memory vault via `vault_capture` (returns opaque `{{vault:label_nn}}` handles plus redacted "
        "metadata), then send later requests with handles in url/headers/body; values are interpolated only "
        "after scope validation and never exposed to the model/logs. State-changing writes that use a vault "
        "URL handle are gated by `write_mode` (block/probe/allow+approval_token). Trigger & chaining: call "
        "AFTER js_api_extract extracts real API routes—NEVER skip js_api_extract to blindly guess paths. If "
        "HTML response contains external .js scripts, follow up with js_api_extract; once a risk is "
        "reproduced, call report_finding."
    )
    description_zh = (
        "基于 httpx 对真实路由做低频验证，并支持有状态多步业务：用 `vault_capture` 把响应中的 "
        "csrf/upload token/预签名 URL 存入进程内 Vault，只返回 `{{vault:...}}` 句柄与脱敏元信息；"
        "后续请求可在 url/header/body 中引用句柄，网关在 Scope 校验后才代填真实值（不进入模型/日志/报告）。"
        "引用 Vault URL 句柄的写操作受 write_mode 闸门控制（block/probe/allow+approval_token）。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 30
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Default target http(s):// URL"},
            "method": {
                "type": "string",
                "enum": sorted(_ALLOWED_METHODS),
                "default": "GET",
            },
            "headers": {
                "type": "object",
                "default": {},
                "description": "Shared base request headers",
            },
            "body": {
                "type": "string",
                "default": "",
                "description": "Shared base request body",
            },
            "multipart": _MULTIPART_SCHEMA,
            "requests": {
                "type": "array",
                "default": [],
                "description": (
                    "Optional list of request variants ({label, url, method, headers, body}); "
                    "headers set to null remove the base header."
                ),
                "items": {
                    "type": "object",
                    "properties": {
                        "label": {"type": "string"},
                        "url": {"type": "string"},
                        "method": {"type": "string"},
                        "headers": {"type": "object"},
                        "body": {"type": "string"},
                        "multipart": _MULTIPART_SCHEMA,
                    },
                },
            },
            "concurrency": {
                "type": "integer",
                "default": 5,
                "description": "Max concurrent requests (1-20)",
            },
            "timeout": {
                "type": "number",
                "default": 15,
                "description": "Per-socket connect/read timeout in seconds (1-15)",
            },
            "wall_timeout": {
                "type": "number",
                "default": 25,
                "description": "Hard wall-clock timeout per request in seconds (1-25)",
            },
            "follow_redirects": {"type": "boolean", "default": False},
            "compare_baseline": {"type": "boolean", "default": True},
            "transport": {
                "type": "string",
                "enum": ["auto", "httpx", "curl"],
                "default": "auto",
                "description": (
                    "HTTP stack. 'curl' uses the OS Schannel stack (curl.exe) and bypasses CDN "
                    "bot filters that fingerprint the Python/OpenSSL TLS ClientHello and answer "
                    "403 AkamaiGHost. 'auto' honours LOGSPECTER_HTTP_TRANSPORT, else httpx."
                ),
            },
            "oast_tag": {
                "type": "string",
                "default": "",
                "description": (
                    "Optional tag: replaces the `{{OAST_URL}}` placeholder in url/headers/body with "
                    "a fresh Interactsh callback URL to observe blind SSRF / webhook fetches"
                ),
            },
            "export_format": {
                "type": "string",
                "enum": ["none", "curl", "har", "both"],
                "default": "none",
                "description": "Export the sent requests as standard cURL commands and/or a HAR 1.2 file",
            },
            "export_name": {
                "type": "string",
                "default": "",
                "description": "File stem for the exported HAR (defaults to target host + timestamp)",
            },
            "vault_capture": {
                "type": "object",
                "default": {},
                "description": (
                    "Capture response values into the in-memory vault. Map label -> spec, e.g. "
                    '{"csrf": {"from": "body_json", "path": "csrf_token", "kind": "csrf"}} or '
                    '{"upload": {"from": "header", "name": "Location", "kind": "signed_url"}}. '
                    'Use {"auto": true} to capture common csrf/token/signed-url fields. '
                    "Only opaque {{vault:...}} handles are returned; values never leave the process."
                ),
            },
            "vault_ttl": {
                "type": "number",
                "default": 900,
                "description": "Vault entry TTL in seconds (15-7200); task end also clears entries",
            },
            "write_mode": {
                "type": "string",
                "enum": ["block", "probe", "allow"],
                "default": "block",
                "description": (
                    "State-changing requests that carry a vault URL handle are gated: block returns "
                    "approval_required; probe sends only <=64 bytes text/plain; allow requires a "
                    "one-time approval_token issued by the human/UI approval API."
                ),
            },
            "approval_token": {
                "type": "string",
                "default": "",
                "description": "One-time token from POST /api/engagements/{id}/write-approvals",
            },
        },
        "required": [],
    }

    def is_installed(self) -> bool:
        return (
            importlib.util.find_spec("httpx") is not None
            or importlib.util.find_spec("httpx2") is not None
        )

    def _redact_headers(self, headers: dict[str, Any]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for k, v in headers.items():
            key = str(k)
            val = str(v)
            if key.lower() in _SENSITIVE_HEADERS:
                cleaned[key] = "<REDACTED_HEADER>"
            else:
                cleaned[key] = self.redact_text(val)
        return cleaned

    @staticmethod
    def _make_timeout(httpx_mod: Any, read_timeout: float) -> Any:
        rt = max(1.0, min(_READ_TIMEOUT_MAX, float(read_timeout)))
        return httpx_mod.Timeout(
            connect=min(_CONNECT_TIMEOUT_MAX, rt),
            read=rt,
            write=min(_WRITE_TIMEOUT_MAX, rt),
            pool=min(_POOL_TIMEOUT_MAX, rt),
        )

    def _build_client(self, *, timeout: float, follow_redirects: bool) -> Any:
        httpx_mod = load_httpx()
        return httpx_mod.AsyncClient(
            timeout=self._make_timeout(httpx_mod, timeout),
            follow_redirects=follow_redirects,
            trust_env=False,
            transport=httpx_mod.AsyncHTTPTransport(retries=0),
        )

    def _extract_external_js_urls(self, page_url: str, raw_html: str) -> list[str]:
        if not raw_html:
            return []
        found: list[str] = []
        for raw_src in extract_external_js_sources(raw_html):
            resolved = self.redact_text(urljoin(page_url, raw_src))
            if resolved and resolved not in found:
                found.append(resolved)
        return found

    def _normalize_requests(self, args: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
        base_url = str(args.get("url") or "").strip()
        base_method = str(args.get("method") or "GET").strip().upper()
        base_headers_raw = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        base_headers = {str(k): str(v) for k, v in base_headers_raw.items() if v is not None}
        base_body = str(args.get("body") or "")
        base_multipart = args.get("multipart") if isinstance(args.get("multipart"), dict) else None

        raw_list = args.get("requests")
        if not raw_list:
            specs = [
                {
                    "label": "baseline",
                    "url": base_url,
                    "method": base_method,
                    "headers": base_headers,
                    "body": base_body,
                    "multipart": base_multipart,
                }
            ]
        elif isinstance(raw_list, list):
            specs = []
            for idx, item in enumerate(raw_list[:_MAX_REQUESTS]):
                if not isinstance(item, dict):
                    return [], f"requests[{idx}] 必须为对象"
                merged_headers = dict(base_headers)
                item_headers = item.get("headers")
                if isinstance(item_headers, dict):
                    for hk, hv in item_headers.items():
                        hkey = str(hk)
                        if hv is None:
                            # 允许变体通过 null 显式剥离基线认证头
                            for existing_key in list(merged_headers):
                                if existing_key.lower() == hkey.lower():
                                    merged_headers.pop(existing_key, None)
                        else:
                            merged_headers[hkey] = str(hv)
                specs.append(
                    {
                        "label": str(item.get("label") or f"variant_{idx + 1}"),
                        "url": str(item.get("url") or base_url).strip(),
                        "method": str(item.get("method") or base_method).strip().upper(),
                        "headers": merged_headers,
                        "body": str(item["body"])
                        if "body" in item and item["body"] is not None
                        else base_body,
                        "multipart": (
                            item["multipart"]
                            if isinstance(item.get("multipart"), dict)
                            else base_multipart
                        ),
                    }
                )
        else:
            return [], "requests 必须为数组"

        for spec in specs:
            if not spec["url"].startswith(("http://", "https://")) and not has_handle(spec["url"]):
                return [], f"请求 `{spec['label']}` 的 URL 必须以 http:// 或 https:// 开头"
            if spec["method"] not in _ALLOWED_METHODS:
                return [], f"请求 `{spec['label']}` 的 HTTP 方法不受支持: {spec['method']}"
        return specs, None

    async def _execute_batch(
        self,
        specs: list[dict[str, Any]],
        *,
        concurrency: int,
        timeout: float,
        follow_redirects: bool,
        detected_js_pages: list[dict[str, Any]] | None = None,
        wall_timeout: float = _WALL_TIMEOUT_DEFAULT,
        max_response_bytes: int = _MAX_RESPONSE_BYTES,
        capture_raw: bool = False,
        transport: str = "httpx",
    ) -> list[dict[str, Any]]:
        if transport == "curl":
            if any(isinstance(s.get("multipart"), dict) for s in specs):
                # curl 分支没有 multipart 构造能力（需要落临时文件再 -F name=@file）；
                # 有上传体时强制走 httpx，避免静默降级成一个没有 body 的请求。
                transport = "httpx"
            else:
                return await self._execute_batch_curl(
                    specs,
                    concurrency=concurrency,
                    timeout=timeout,
                    follow_redirects=follow_redirects,
                    detected_js_pages=detected_js_pages,
                    wall_timeout=wall_timeout,
                    max_response_bytes=max_response_bytes,
                    capture_raw=capture_raw,
                )
        httpx_mod = load_httpx()
        sem = asyncio.Semaphore(concurrency)

        async def _send_one(client: Any, spec: dict[str, Any]) -> dict[str, Any]:
            started = time.perf_counter()

            async def _stream_request() -> dict[str, Any]:
                chunks = bytearray()
                truncated = False
                mp = _multipart_parts(spec)
                if mp is not None:
                    data, files = mp
                    # httpx 会自己生成 boundary；手工 Content-Type 会把它覆盖坏
                    send_headers = {
                        k: v for k, v in spec["headers"].items() if k.lower() != "content-type"
                    }
                    send_kwargs: dict[str, Any] = {"data": data, "files": files}
                else:
                    send_headers = spec["headers"]
                    send_kwargs = {
                        "content": spec["body"].encode("utf-8") if spec["body"] else None
                    }
                async with client.stream(
                    spec["method"],
                    spec["url"],
                    headers=send_headers,
                    **send_kwargs,
                ) as resp:
                    async for chunk in resp.aiter_bytes(chunk_size=_STREAM_CHUNK_SIZE):
                        remaining = max_response_bytes - len(chunks)
                        if remaining <= 0:
                            truncated = True
                            break
                        if len(chunk) > remaining:
                            chunks.extend(chunk[:remaining])
                            truncated = True
                            break
                        chunks.extend(chunk)
                    elapsed_ms = int((time.perf_counter() - started) * 1000)
                    raw_bytes = bytes(chunks)
                    encoding = resp.encoding or "utf-8"
                    raw_text = raw_bytes.decode(encoding, errors="replace")
                    body_hash = hashlib.sha256(raw_bytes).hexdigest()[:16]
                    redacted_body = self.redact_text(raw_text[: _MAX_BODY_PREVIEW * 4])[
                        :_MAX_BODY_PREVIEW
                    ]
                    page_url = str(resp.url)
                    if detected_js_pages is not None:
                        ext_scripts = self._extract_external_js_urls(page_url, raw_text)
                        if ext_scripts:
                            detected_js_pages.append(
                                {
                                    "url": self.redact_text(page_url),
                                    "scripts": ext_scripts,
                                }
                            )
                    item: dict[str, Any] = {
                        "label": spec["label"],
                        "url": page_url,
                        "method": spec["method"],
                        "status_code": resp.status_code,
                        "elapsed_ms": elapsed_ms,
                        "content_length": len(raw_bytes),
                        "body_sha256": body_hash,
                        "headers": self._redact_headers(dict(resp.headers.items())),
                        "body_preview": redacted_body,
                    }
                    if capture_raw:
                        item["_raw_body"] = raw_text[:max_response_bytes]
                        item["_raw_headers"] = {str(k): str(v) for k, v in resp.headers.items()}
                    if spec.get("_write_probe"):
                        item["write_probe"] = True
                    if truncated:
                        item["truncated"] = True
                    return item

            async with sem:
                try:
                    return await asyncio.wait_for(_stream_request(), timeout=wall_timeout)
                except (asyncio.TimeoutError, TimeoutError):
                    elapsed_ms = int((time.perf_counter() - started) * 1000)
                    return {
                        "label": spec["label"],
                        "url": spec["url"],
                        "method": spec["method"],
                        "status_code": 0,
                        "elapsed_ms": elapsed_ms,
                        "content_length": 0,
                        "body_sha256": "",
                        "headers": {},
                        "body_preview": "",
                        "timed_out": True,
                        "error": (
                            f"TimeoutError: 单次请求超过总耗时上限 ({wall_timeout:.1f}s)，"
                            "已强制熔断关闭连接"
                        ),
                    }
                except httpx_mod.HTTPError as exc:
                    elapsed_ms = int((time.perf_counter() - started) * 1000)
                    is_timeout = "timeout" in type(exc).__name__.lower()
                    err_item: dict[str, Any] = {
                        "label": spec["label"],
                        "url": spec["url"],
                        "method": spec["method"],
                        "status_code": 0,
                        "elapsed_ms": elapsed_ms,
                        "content_length": 0,
                        "body_sha256": "",
                        "headers": {},
                        "body_preview": "",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                    if is_timeout:
                        err_item["timed_out"] = True
                    return err_item

        async with self._build_client(timeout=timeout, follow_redirects=follow_redirects) as client:
            return list(await asyncio.gather(*(_send_one(client, spec) for spec in specs)))

    async def _execute_batch_curl(
        self,
        specs: list[dict[str, Any]],
        *,
        concurrency: int,
        timeout: float,
        follow_redirects: bool,
        detected_js_pages: list[dict[str, Any]] | None,
        wall_timeout: float,
        max_response_bytes: int,
        capture_raw: bool,
    ) -> list[dict[str, Any]]:
        """Same contract as ``_execute_batch`` but every request goes through curl.

        Used when the target sits behind an edge that rejects the Python TLS
        fingerprint (see ``_transport``); one subprocess per request, bounded by the
        semaphore and by curl's own ``--max-time``.
        """
        sem = asyncio.Semaphore(max(1, concurrency))

        async def _send(spec: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                item = await asyncio.to_thread(
                    curl_request,
                    spec["url"],
                    method=spec["method"],
                    headers=spec.get("headers") or {},
                    body=spec.get("body") or None,
                    timeout=min(timeout, wall_timeout),
                    follow_redirects=follow_redirects,
                    max_bytes=max_response_bytes,
                    redact=self.redact_text,
                )
            item["label"] = spec["label"]
            item.setdefault("url", spec["url"])
            if spec.get("_write_probe"):
                item["write_probe"] = True
            if detected_js_pages is not None and item.get("_raw_body"):
                ext = self._extract_external_js_urls(
                    item.get("final_url") or item["url"], item["_raw_body"]
                )
                if ext:
                    detected_js_pages.append({"url": self.redact_text(item["url"]), "scripts": ext})
            if not capture_raw:
                item.pop("_raw_body", None)
                item.pop("_raw_headers", None)
            return item

        return list(await asyncio.gather(*(_send(spec) for spec in specs)))

    @staticmethod
    def _json_key_paths(value: Any, prefix: str = "") -> set[str]:
        paths: set[str] = set()
        if isinstance(value, dict):
            for key, item in value.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                paths.add(path)
                paths.update(HttpReplayTool._json_key_paths(item, path))
        elif isinstance(value, list):
            for item in value[:20]:
                paths.update(HttpReplayTool._json_key_paths(item, f"{prefix}[]"))
        return paths

    def _json_key_diff(self, baseline: str, variant: str) -> dict[str, Any]:
        try:
            left = json.loads(baseline) if baseline.strip() else None
            right = json.loads(variant) if variant.strip() else None
        except (json.JSONDecodeError, TypeError):
            return {}
        if not isinstance(left, (dict, list)) or not isinstance(right, (dict, list)):
            return {}
        left_keys = self._json_key_paths(left)
        right_keys = self._json_key_paths(right)
        return {
            "added": sorted(right_keys - left_keys)[:50],
            "removed": sorted(left_keys - right_keys)[:50],
        }

    @staticmethod
    def _error_signature(text: str) -> str:
        low = str(text or "").lower()
        for token in (
            "access denied",
            "unauthorized",
            "forbidden",
            "exception",
            "error",
            "not found",
        ):
            if token in low:
                return token
        return ""

    def _compute_diffs(self, results: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if len(results) < 2:
            return []
        baseline = results[0]
        base_headers = {
            k.lower(): v
            for k, v in (baseline.get("headers") or {}).items()
            if k.lower() not in _VOLATILE_HEADERS
        }
        base_lines = (baseline.get("body_preview") or "").splitlines()
        diffs: list[dict[str, Any]] = []

        for variant in results[1:]:
            var_headers = {
                k.lower(): v
                for k, v in (variant.get("headers") or {}).items()
                if k.lower() not in _VOLATILE_HEADERS
            }
            headers_added = sorted(k for k in var_headers if k not in base_headers)
            headers_removed = sorted(k for k in base_headers if k not in var_headers)
            headers_changed = sorted(
                k for k in base_headers if k in var_headers and base_headers[k] != var_headers[k]
            )
            status_changed = baseline.get("status_code") != variant.get("status_code")
            body_changed = baseline.get("body_sha256") != variant.get("body_sha256")
            length_delta = int(variant.get("content_length", 0)) - int(
                baseline.get("content_length", 0)
            )
            var_lines = (variant.get("body_preview") or "").splitlines()
            unified = "\n".join(
                difflib.unified_diff(
                    base_lines,
                    var_lines,
                    fromfile=baseline["label"],
                    tofile=variant["label"],
                    lineterm="",
                )
            )
            significant = bool(status_changed or body_changed or headers_added or headers_removed)
            json_diff = self._json_key_diff(
                str(baseline.get("body_preview") or ""),
                str(variant.get("body_preview") or ""),
            )
            base_error = self._error_signature(str(baseline.get("body_preview") or ""))
            var_error = self._error_signature(str(variant.get("body_preview") or ""))
            noise_stripped = [
                token
                for token in ("timestamp", "request-id", "nonce", "csrf", "date")
                if token in str(variant.get("body_preview") or "").lower()
            ]
            diffs.append(
                {
                    "label": variant["label"],
                    "baseline_label": baseline["label"],
                    "status_changed": status_changed,
                    "baseline_status": baseline.get("status_code"),
                    "variant_status": variant.get("status_code"),
                    "length_delta": length_delta,
                    "body_changed": body_changed,
                    "headers_added": headers_added,
                    "headers_removed": headers_removed,
                    "headers_changed": headers_changed,
                    "json_keys_diff": json_diff,
                    "error_signature_changed": base_error != var_error,
                    "baseline_error_signature": base_error,
                    "variant_error_signature": var_error,
                    "baseline_elapsed_ms": baseline.get("elapsed_ms", 0),
                    "variant_elapsed_ms": variant.get("elapsed_ms", 0),
                    "elapsed_delta_ms": int(variant.get("elapsed_ms", 0) or 0)
                    - int(baseline.get("elapsed_ms", 0) or 0),
                    "noise_stripped": noise_stripped,
                    "body_diff_preview": self.redact_text(unified)[:_MAX_BODY_PREVIEW],
                    "significant_diff": significant,
                }
            )
        return diffs

    # ------------------------------------------------------------- OAST / export
    def _apply_oast_placeholder(
        self, specs: list[dict[str, Any]], tag: str, ctx: ToolContext
    ) -> dict[str, Any]:
        """把 ``{{OAST_URL}}`` 替换为 Interactsh 回调地址（无回显 SSRF/Webhook 观测）。"""
        from logspecter.platform.tools_ext.oast_observer import generate_callback_for_tool

        callback = generate_callback_for_tool(tag, ctx=ctx)
        if not callback:
            return {
                "status": "unavailable",
                "error": "未能获取 Interactsh 回调地址（interactsh-client 未安装或会话注册失败）",
            }
        callback_url = str(callback.get("callback_url") or "")
        replaced = 0
        for spec in specs:
            if "{{OAST_URL}}" in spec.get("url", ""):
                spec["url"] = spec["url"].replace("{{OAST_URL}}", callback_url)
                replaced += 1
            if spec.get("body") and "{{OAST_URL}}" in spec["body"]:
                spec["body"] = spec["body"].replace("{{OAST_URL}}", callback_url)
                replaced += 1
            headers = spec.get("headers") or {}
            if any("{{OAST_URL}}" in str(v) for v in headers.values()):
                spec["headers"] = {
                    k: str(v).replace("{{OAST_URL}}", callback_url) for k, v in headers.items()
                }
                replaced += 1
        return {
            "status": "success",
            "tag": tag,
            "callback_url": callback_url,
            "session_id": callback.get("session_id") or "",
            "correlation_token": callback.get("correlation_token") or "",
            "placeholders_replaced": replaced,
            "poll_hint": (
                "发起请求后调用 oast_observer(action=poll, session_id=...) 拉取异步回连记录，"
                "确认 SSRF/Webhook 是否真实触发。"
            ),
        }

    # ---------------------------------------------------- stateful vault layer
    @staticmethod
    def _in_scope(host: str, exact: set[str], roots: set[str]) -> bool:
        host = (host or "").lower()
        if not host:
            return False
        if host in exact:
            return True
        return any(host == root or host.endswith("." + root) for root in roots)

    def _engagement_scope(self, ctx: ToolContext) -> tuple[set[str], set[str]]:
        eng = ctx.db.get_engagement(ctx.engagement_id) if ctx.engagement_id else None
        targets = eng.get("target_paths") if isinstance(eng, dict) else []
        exact: set[str] = set()
        roots: set[str] = set()
        for raw in targets or []:
            text = str(raw or "").strip()
            if not text:
                continue
            if "://" in text:
                host = (urlparse(text).hostname or "").lower()
            else:
                host = text.split("/", 1)[0].split(":", 1)[0].strip().lower()
            if not host:
                continue
            exact.add(host)
            from logspecter.platform.db import normalize_root_domain

            root = (normalize_root_domain(text) or "").strip().lower()
            if root:
                roots.add(root)
        return exact, roots

    @staticmethod
    def _json_path_value(obj: Any, path: str) -> Any:
        current = obj
        raw = (path or "").strip()
        if raw.startswith("$"):
            raw = raw[1:]
        if raw.startswith("."):
            raw = raw[1:]
        if not raw:
            return None
        for part in raw.split("."):
            if not part:
                continue
            if isinstance(current, list):
                if not part.isdigit():
                    return None
                idx = int(part)
                if idx >= len(current):
                    return None
                current = current[idx]
            elif isinstance(current, dict):
                if part not in current:
                    return None
                current = current[part]
            else:
                return None
        return current

    def _capture_specs(self, raw: Any) -> list[dict[str, Any]]:
        if not raw:
            return []
        if isinstance(raw, str):
            if raw.strip().lower() == "auto":
                return [{"label": "auto", "from": "auto", "kind": "auto"}]
            return []
        items: list[dict[str, Any]] = []
        if isinstance(raw, dict):
            if raw.get("auto") is True:
                return [{"label": "auto", "from": "auto", "kind": "auto"}]
            for label, spec in raw.items():
                if label == "auto":
                    continue
                if isinstance(spec, str):
                    spec = {"from": "body_json", "path": spec}
                if not isinstance(spec, dict):
                    continue
                item = dict(spec)
                item.setdefault("label", str(label))
                items.append(item)
        elif isinstance(raw, list):
            for idx, spec in enumerate(raw):
                if isinstance(spec, dict):
                    item = dict(spec)
                    item.setdefault("label", f"value_{idx + 1}")
                    items.append(item)
        return items[:20]

    @staticmethod
    def _auto_capture_values(payload: Any, headers: dict[str, str]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        pattern = re.compile(
            r"(csrf|xsrf|upload[_\-]?token|signed[_\-]?url|presigned|upload[_\-]?url)", re.I
        )

        def walk(node: Any, prefix: str) -> None:
            if len(found) >= 8:
                return
            if isinstance(node, dict):
                for key, value in node.items():
                    key_text = str(key)
                    if isinstance(value, (dict, list)):
                        walk(value, f"{prefix}{key_text}.")
                    elif value is not None and pattern.search(key_text):
                        kind = (
                            "signed_url"
                            if re.search(r"url", key_text, re.I) and str(value).startswith("http")
                            else "csrf"
                            if re.search(r"csrf|xsrf", key_text, re.I)
                            else "token"
                        )
                        found.append(
                            {
                                "label": key_text,
                                "value": str(value),
                                "kind": kind,
                                "path": f"{prefix}{key_text}",
                            }
                        )
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    walk(item, f"{prefix}{idx}.")

        walk(payload, "")
        location = ""
        for key, value in headers.items():
            if str(key).lower() == "location":
                location = str(value)
                break
        if location.startswith(("http://", "https://")):
            found.append(
                {
                    "label": "location",
                    "value": location,
                    "kind": "signed_url" if "?" in location else "redirect_url",
                    "path": "headers.Location",
                }
            )
        return found

    def _extract_capture(
        self, spec: dict[str, Any], result: dict[str, Any]
    ) -> list[dict[str, Any]]:
        raw_body = str(result.get("_raw_body") or "")
        raw_headers = (
            result.get("_raw_headers") if isinstance(result.get("_raw_headers"), dict) else {}
        )
        source = str(spec.get("from") or "body_json").strip().lower()
        payload: Any = None
        if raw_body:
            try:
                payload = json.loads(raw_body)
            except ValueError:
                payload = None
        if source == "auto":
            return self._auto_capture_values(payload, raw_headers)
        value: Any = None
        if source in {"body_json", "json"}:
            value = self._json_path_value(payload, str(spec.get("path") or ""))
        elif source == "header":
            name = str(spec.get("name") or spec.get("path") or "").lower()
            for key, candidate in raw_headers.items():
                if str(key).lower() == name:
                    value = candidate
                    break
        elif source == "url":
            value = result.get("url")
        elif source == "regex":
            pattern = str(spec.get("pattern") or "")
            if pattern:
                try:
                    match = re.search(pattern, raw_body)
                except re.error:
                    match = None
                if match:
                    value = match.group(1) if match.groups() else match.group(0)
        if value is None or str(value).strip() == "":
            return []
        text = str(value).strip()
        kind = str(spec.get("kind") or "generic").strip().lower() or "generic"
        if kind == "auto":
            kind = "signed_url" if text.startswith("http") and "?" in text else "token"
        return [{"label": str(spec.get("label") or "value"), "value": text, "kind": kind}]

    def _capture_to_vault(
        self,
        engagement_id: str,
        capture_specs: list[dict[str, Any]],
        specs: list[dict[str, Any]],
        results: list[dict[str, Any]],
        ttl: float,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        handles: list[dict[str, Any]] = []
        warnings: list[str] = []
        for spec in capture_specs:
            label = str(spec.get("label") or "value")
            request_label = str(spec.get("request_label") or "").strip()
            target = None
            if request_label:
                target = next(
                    (r for r in results if str(r.get("label") or "") == request_label), None
                )
            if target is None:
                target = results[0] if results else None
            if target is None:
                continue
            extracted = self._extract_capture(spec, target)
            if not extracted:
                warnings.append(f"vault_capture: 未在响应中找到 {label} 对应的值")
                continue
            for idx, item in enumerate(extracted):
                value = str(item["value"])
                host = ""
                path = ""
                query_names: list[str] = []
                if value.startswith(("http://", "https://")):
                    parsed = urlparse(value)
                    host = (parsed.hostname or "").lower()
                    path = parsed.path
                    query_names = sorted({k for k in parsed.query.split("&") if k})
                    query_names = [q.split("=", 1)[0] for q in query_names][:20]
                actual_label = label if idx == 0 else f"{label}_{idx + 1}"
                public = VAULT.put(
                    engagement_id,
                    actual_label,
                    value,
                    kind=str(item.get("kind") or "generic"),
                    host=host,
                    path=path,
                    query_param_names=query_names,
                    ttl=ttl,
                    source_label=str(target.get("label") or ""),
                )
                if public is None:
                    warnings.append(f"vault_capture: {actual_label} 值过大或为空，已跳过")
                else:
                    handles.append(public)
        return handles, warnings

    def _prepare_stateful_requests(
        self,
        specs: list[dict[str, Any]],
        *,
        engagement_id: str,
        ctx: ToolContext,
        capture_specs: list[dict[str, Any]],
        write_mode: str,
        approval_token: str,
        run_args: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Scope check + vault interpolation + write gate. Returns error dict or None."""
        exact, roots = self._engagement_scope(ctx)
        needs_vault = bool(capture_specs)
        for spec in specs:
            combined = " ".join(
                [
                    str(spec.get("url") or ""),
                    str(spec.get("body") or ""),
                    " ".join(str(v) for v in (spec.get("headers") or {}).values()),
                ]
            )
            if has_handle(combined):
                needs_vault = True
        if not needs_vault:
            return None
        if not engagement_id:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error_code": "vault_requires_engagement",
                "error": "vault_capture / {{vault:...}} 必须绑定评估任务（engagement_id）使用",
            }
        if not exact and not roots:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error_code": "scope_missing",
                "error": "当前任务没有可用 Scope，拒绝代填凭证（fail-closed）",
            }

        for spec in specs:
            raw_url = str(spec.get("url") or "")
            url_handles = handles_in(raw_url)
            # 写操作闸门（仅针对携带 Vault URL 句柄的写请求）
            is_write = str(spec.get("method") or "GET").upper() in {"PUT", "PATCH", "DELETE"}
            if is_write and url_handles:
                approval_target = "{{vault:" + str(url_handles[0]) + "}}"
                if write_mode == "probe":
                    body = str(spec.get("body") or "")
                    if len(body.encode("utf-8")) > 64:
                        return {
                            "status": "error",
                            "tool": self.name,
                            "exit_code": 2,
                            "error_code": "write_probe_too_large",
                            "error": (
                                "write_mode=probe 只允许 <=64 字节的小体积探针；"
                                "如需真实写入请走人工审批（write_mode=allow + approval_token）"
                            ),
                        }
                    if not body:
                        spec["body"] = "probe"
                    spec["_write_probe"] = True
                elif write_mode == "allow":
                    ok, reason = APPROVALS.verify(
                        approval_token,
                        engagement_id=engagement_id,
                        method=str(spec.get("method") or "PUT"),
                        target=approval_target,
                    )
                    if not ok:
                        return self._approval_required(
                            engagement_id,
                            specs,
                            url_handles,
                            reason,
                            run_args=run_args,
                            conversation_id=ctx.conversation_id,
                        )
                else:
                    return self._approval_required(
                        engagement_id,
                        specs,
                        url_handles,
                        "write_mode=block：写操作需人工审批",
                        run_args=run_args,
                        conversation_id=ctx.conversation_id,
                    )

            used_entries: list[Any] = []
            scope_ok = False
            if has_handle(raw_url):
                final_url, used_url, err = VAULT.interpolate(engagement_id, raw_url)
                if err:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "exit_code": 2,
                        "error_code": "vault_unresolved",
                        "error": err,
                    }
                host = (urlparse(final_url).hostname or "").lower()
                scope_ok = self._in_scope(host, exact, roots)
                url_handle_ok = any(
                    entry.kind
                    in {"signed_url", "upload_url", "presigned_url", "redirect_url", "location"}
                    and entry.host == host
                    for entry in used_url
                )
                if not scope_ok and not url_handle_ok:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "exit_code": 2,
                        "error_code": "out_of_scope",
                        "error": (
                            f"代填后的目标 {host or '<invalid>'} 不在任务 Scope 内，"
                            "拒绝把凭证发送到外部域"
                        ),
                    }
                final_url, used_url, err = VAULT.interpolate(
                    engagement_id, raw_url, request_host=host
                )
                if err:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "exit_code": 2,
                        "error_code": "vault_host_mismatch",
                        "error": err,
                    }
                spec["url"] = final_url
                used_entries = list(used_url)
            else:
                host = (urlparse(raw_url).hostname or "").lower()
                scope_ok = self._in_scope(host, exact, roots)
                if (
                    capture_specs
                    or has_handle(str(spec.get("body") or ""))
                    or any(has_handle(str(v)) for v in (spec.get("headers") or {}).values())
                ) and not scope_ok:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "exit_code": 2,
                        "error_code": "out_of_scope",
                        "error": f"目标 {host or '<invalid>'} 不在任务 Scope 内，拒绝代填凭证",
                    }

            new_headers: dict[str, Any] = {}
            for key, value in (spec.get("headers") or {}).items():
                text = str(value)
                if has_handle(text):
                    replaced, used, header_err = VAULT.interpolate(
                        engagement_id, text, request_host=host, enforce_url_host=False
                    )
                    if header_err:
                        return {
                            "status": "error",
                            "tool": self.name,
                            "exit_code": 2,
                            "error_code": "vault_unresolved",
                            "error": header_err,
                        }
                    used_entries.extend(used)
                    new_headers[key] = replaced
                else:
                    new_headers[key] = value
            spec["headers"] = new_headers
            body = str(spec.get("body") or "")
            if has_handle(body):
                replaced, used, body_err = VAULT.interpolate(
                    engagement_id, body, request_host=host, enforce_url_host=False
                )
                if body_err:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "exit_code": 2,
                        "error_code": "vault_unresolved",
                        "error": body_err,
                    }
                used_entries.extend(used)
                spec["body"] = replaced
            if spec.get("_write_probe") and len(str(spec.get("body") or "").encode("utf-8")) > 64:
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error_code": "write_probe_too_large",
                    "error": "write_mode=probe 代填后的请求体超过 64 字节，已拒绝",
                }
            if not scope_ok and any(
                entry.kind
                not in {"signed_url", "upload_url", "presigned_url", "redirect_url", "location"}
                for entry in used_entries
            ):
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error_code": "out_of_scope",
                    "error": "外部存储 URL 请求中混入了非 URL 类型凭证，已拒绝",
                }
        return None

    def _build_resume_args(
        self, run_args: dict[str, Any] | None, spec: dict[str, Any]
    ) -> dict[str, Any]:
        base = {
            k: v
            for k, v in (run_args or {}).items()
            if k not in {"vault_capture", "approval_token"}
        }
        requests = base.get("requests")
        if isinstance(requests, list) and requests:
            label = str(spec.get("label") or "")
            chosen = next(
                (r for r in requests if isinstance(r, dict) and str(r.get("label") or "") == label),
                None,
            )
            base["requests"] = [
                dict(chosen)
                if isinstance(chosen, dict)
                else {
                    "label": label or "approved_write",
                    "url": spec.get("url"),
                    "method": spec.get("method"),
                    "headers": spec.get("headers") or {},
                    "body": spec.get("body") or "",
                }
            ]
        else:
            base.pop("requests", None)
            base["url"] = spec.get("url")
            base["method"] = spec.get("method")
            base["headers"] = spec.get("headers") or {}
            base["body"] = spec.get("body") or ""
        base["write_mode"] = "allow"
        return base

    def _approval_required(
        self,
        engagement_id: str,
        specs: list[dict[str, Any]],
        handles: list[str],
        reason: str,
        *,
        run_args: dict[str, Any] | None = None,
        conversation_id: str = "",
    ) -> dict[str, Any]:
        approvals: list[dict[str, Any]] = []
        for spec in specs:
            method = str(spec.get("method") or "GET").upper()
            if method not in {"PUT", "PATCH", "DELETE"}:
                continue
            spec_handles = handles_in(str(spec.get("url") or ""))
            if not spec_handles:
                continue
            handle = "{{vault:" + str(spec_handles[0]) + "}}"
            entry = VAULT.resolve(engagement_id, spec_handles[0])
            body_length = len(str(spec.get("body") or "").encode("utf-8"))
            if run_args is not None:
                pending = PENDING_WRITES.register(
                    engagement_id=engagement_id,
                    conversation_id=conversation_id,
                    method=method,
                    target=handle,
                    host=entry.host if entry else "",
                    path=entry.path if entry else "",
                    body_length=body_length,
                    resume_args=self._build_resume_args(run_args, spec),
                )
                approvals.append(
                    {
                        **pending,
                        "target": handle,
                        "conversation_id": conversation_id,
                    }
                )
            else:
                approvals.append(
                    {
                        "method": method,
                        "target": handle,
                        "body_length": body_length,
                    }
                )
        return {
            "status": "approval_required",
            "tool": self.name,
            "exit_code": 2,
            "approval_required": True,
            "reason": reason,
            "engagement_id": engagement_id,
            "approvals": approvals[:5],
            "how_to_approve": (
                "在聊天内联审批卡点击「放行一次」，或调用 "
                "POST /api/engagements/{id}/write-approvals/{approval_id}/execute；"
                "后端会用一次性 token 自动重放该请求。探针可用 write_mode=probe（<=64 字节）。"
            ),
        }

    def _build_exports(
        self,
        specs: list[dict[str, Any]],
        results: list[dict[str, Any]],
        args: dict[str, Any],
        ctx: ToolContext,
        export_format: str,
    ) -> dict[str, Any]:
        """生成 cURL 命令与 HAR 文件（供 Burp Suite / Caido 导入）。"""
        if export_format not in {"curl", "har", "both"}:
            return {}
        request_entries: list[dict[str, Any]] = []
        curl_commands: list[dict[str, Any]] = []
        for idx, spec in enumerate(specs):
            result = results[idx] if idx < len(results) else {}
            headers = self._redact_headers(spec.get("headers") or {})
            body = self.redact_text(str(spec.get("body") or ""))
            if export_format in {"curl", "both"}:
                curl_commands.append(
                    {
                        "label": spec.get("label") or f"request_{idx + 1}",
                        "method": spec.get("method") or "GET",
                        "url": self.redact_text(str(spec.get("url") or "")),
                        "command": build_curl(
                            str(spec.get("method") or "GET"),
                            self.redact_text(str(spec.get("url") or "")),
                            headers,
                            body or None,
                            follow_redirects=bool(args.get("follow_redirects", False)),
                        ),
                    }
                )
            if export_format in {"har", "both"}:
                resp_headers = (
                    result.get("headers") if isinstance(result.get("headers"), dict) else {}
                )
                mime = str(resp_headers.get("content-type") or "")
                request_entries.append(
                    build_har_entry(
                        method=str(spec.get("method") or "GET"),
                        url=self.redact_text(str(spec.get("url") or "")),
                        request_headers=headers,
                        request_body=body or None,
                        status_code=int(result.get("status_code") or 0),
                        response_headers=resp_headers,
                        response_body=str(result.get("body_preview") or ""),
                        mime_type=mime,
                        elapsed_ms=int(result.get("elapsed_ms") or 0),
                        comment=f"LogSpecter http_replay · {result.get('label') or spec.get('label') or ''}",
                    )
                )

        exported: dict[str, Any] = {"format": export_format}
        if curl_commands:
            exported["curl_commands"] = curl_commands
        if request_entries:
            stem = str(args.get("export_name") or "").strip()
            if not stem:
                host = str(urljoin(str(specs[0].get("url") or ""), "/")).split("//")[-1]
                host = re.sub(r"[^A-Za-z0-9._-]+", "-", host).strip("-") or "http_replay"
                stem = f"{host}-{int(time.time())}"
            har = build_har(
                request_entries,
                comment="LogSpecter http_replay export (redacted headers/bodies)",
            )
            path = write_har(Path(ctx.workspace_root) / "exports", stem, har)
            exported["har"] = har_summary(path, har)
        return exported

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        if not self.is_installed():
            return {
                "status": "unavailable",
                "tool": self.name,
                "exit_code": 127,
                "error": f"宿主机未检测到 Python 模块 `{self.python_module}`，安装建议: {self.install_hint}",
            }

        specs, err = self._normalize_requests(args)
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}

        policy = policy_for_engagement(ctx)
        blocked: list[dict[str, Any]] = []
        for spec in specs:
            reason = url_block_reason(policy, ctx.engagement_id, str(spec.get("url") or ""))
            if reason:
                blocked.append(
                    {
                        "label": spec.get("label"),
                        "url": self.redact_text(str(spec.get("url") or "")),
                        "method": spec.get("method"),
                        "reason": reason,
                    }
                )
        if blocked:
            return blocked_result(
                self.name,
                "目标被 EngagementPolicy 拦截，未发送任何请求",
                blocked=blocked[:10],
                engagement_id=ctx.engagement_id,
            )

        try:
            concurrency = max(1, min(20, int(args.get("concurrency", 5))))
        except (TypeError, ValueError):
            concurrency = 5
        raw_timeout_arg = args.get("timeout")
        try:
            timeout = max(
                1.0,
                min(
                    _READ_TIMEOUT_MAX,
                    float(raw_timeout_arg if raw_timeout_arg is not None else 15.0),
                ),
            )
        except (TypeError, ValueError):
            timeout = _READ_TIMEOUT_MAX
        raw_wall_arg = args.get("wall_timeout")
        if raw_wall_arg is not None and raw_wall_arg != "":
            try:
                wall_timeout = max(0.2, min(_WALL_TIMEOUT_MAX, float(raw_wall_arg)))
            except (TypeError, ValueError):
                wall_timeout = _WALL_TIMEOUT_DEFAULT
        elif raw_timeout_arg is not None and timeout < _READ_TIMEOUT_MAX:
            wall_timeout = max(0.2, min(_WALL_TIMEOUT_MAX, timeout))
        else:
            wall_timeout = _WALL_TIMEOUT_DEFAULT
        follow_redirects = bool(args.get("follow_redirects", False))
        compare_baseline = bool(args.get("compare_baseline", True))
        transport = transport_choice(str(args.get("transport") or "auto"))
        export_format = str(args.get("export_format") or "none").strip().lower()
        oast_tag = str(args.get("oast_tag") or "").strip()
        oast_info: dict[str, Any] = {}
        if oast_tag:
            oast_info = self._apply_oast_placeholder(specs, oast_tag, ctx)

        capture_specs = self._capture_specs(args.get("vault_capture"))
        try:
            vault_ttl = max(15.0, min(7200.0, float(args.get("vault_ttl", 900) or 900)))
        except (TypeError, ValueError):
            vault_ttl = 900.0
        write_mode = str(args.get("write_mode") or "block").strip().lower()
        if write_mode not in {"block", "probe", "allow"}:
            write_mode = "block"
        state_err = self._prepare_stateful_requests(
            specs,
            engagement_id=ctx.engagement_id,
            ctx=ctx,
            capture_specs=capture_specs,
            write_mode=write_mode,
            approval_token=str(args.get("approval_token") or "").strip(),
            run_args=args,
        )
        if state_err is not None:
            return state_err

        detected_js_pages: list[dict[str, Any]] = []
        results = asyncio.run(
            self._execute_batch(
                specs,
                concurrency=concurrency,
                timeout=timeout,
                follow_redirects=follow_redirects,
                detected_js_pages=detected_js_pages,
                wall_timeout=wall_timeout,
                capture_raw=bool(capture_specs),
                transport=transport,
            )
        )
        parked_events: list[dict[str, Any]] = []
        for item in results:
            observation = PARKED.observe_response(
                policy,
                ctx.engagement_id,
                str(item.get("url") or ""),
                int(item.get("status_code") or 0),
                item.get("headers") or {},
            )
            if observation.get("host_parked"):
                parked_events.append(observation)
                item["host_parked"] = True
                item["policy_reason"] = observation.get("policy_reason")
            elif observation.get("auth_wall_count"):
                item["auth_wall_count"] = observation["auth_wall_count"]
        vault_handles: list[dict[str, Any]] = []
        vault_warnings: list[str] = []
        if capture_specs:
            vault_handles, vault_warnings = self._capture_to_vault(
                ctx.engagement_id, capture_specs, specs, results, vault_ttl
            )
        for item in results:
            item.pop("_raw_body", None)
            item.pop("_raw_headers", None)

        diffs = self._compute_diffs(results) if compare_baseline else []
        findings_count = sum(1 for d in diffs if d["significant_diff"])
        has_any_success = any(r.get("status_code", 0) > 0 for r in results)
        all_timed_out = bool(results) and all(r.get("timed_out") for r in results)

        res: dict[str, Any] = {
            "status": "success" if has_any_success else "error",
            "tool": self.name,
            "exit_code": 0 if has_any_success else (124 if all_timed_out else 1),
            "requests_sent": len(results),
            "findings_count": findings_count,
            "responses": results,
            "diffs": diffs,
        }
        if oast_info:
            res["oast"] = oast_info
        if parked_events:
            res["host_parked"] = True
            res["parked_hosts"] = sorted(
                {str(e.get("parked_host") or "") for e in parked_events if e.get("parked_host")}
            )
            res["policy_note"] = (
                "host_parked=true (internal SSO / hard 401 wall); switch target, "
                "further requests to this host are blocked by policy"
            )
        if vault_handles:
            res["vault_handles"] = vault_handles
            res["vault_note"] = (
                "只返回句柄；后续请求可用 url/header/body 引用 {{vault:...}}，"
                "网关在 Scope 校验后代填，真实值不会进入模型/日志/报告。"
            )
        if vault_warnings:
            res["vault_warnings"] = vault_warnings
        if capture_specs:
            res["vault_capture"] = {
                "requested": len(capture_specs),
                "captured": len(vault_handles),
                "ttl_seconds": vault_ttl,
            }
        if export_format in {"curl", "har", "both"}:
            try:
                exports = self._build_exports(specs, results, args, ctx, export_format)
            except OSError as exc:
                exports = {"format": export_format, "error": f"{type(exc).__name__}: {exc}"}
            if exports:
                res["exports"] = exports
        if all_timed_out:
            res["timed_out"] = True
            res["error"] = str(results[0].get("error") or f"请求超时（>{wall_timeout:.1f}s）")
        if detected_js_pages:
            target_pages: list[str] = []
            unique_scripts: list[str] = []
            for entry in detected_js_pages:
                p_url = str(entry.get("url") or "").strip()
                if p_url and p_url not in target_pages:
                    target_pages.append(p_url)
                for s_url in entry.get("scripts") or []:
                    if s_url and s_url not in unique_scripts:
                        unique_scripts.append(s_url)
            res["next_tool_hints"] = [
                {
                    "tool": "js_api_extract",
                    "reason": "响应 HTML 中检测到外链 .js 脚本，请调用 js_api_extract 提取前端真实 API 路由、隐藏端点与硬编码配置。",
                    "targets": target_pages[:5],
                    "detected_scripts": unique_scripts[:10],
                }
            ]
        if ctx.engagement_id:
            res = VAULT.scrub_obj(ctx.engagement_id, res)
        return res
