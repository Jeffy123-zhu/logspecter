"""代理工作台（Burp Suite / Caido / mitmproxy）导出辅助：cURL 命令与 HAR 1.2。

设计约束：

- 仅做字符串/字典序列化，不发起网络请求、不访问数据库；
- 由调用方完成脱敏后再传入（HAR/cURL 中的认证头值统一由插件替换为占位符）；
- 输出可直接导入桌面代理工具的 Repeater / HTTP History。
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")

# cURL 中不宜直接落盘的认证类请求头（值由调用方脱敏）。
SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "proxy-authorization",
        "x-auth-token",
    }
)


def now_iso() -> str:
    """返回 HAR 所需的 ISO-8601 UTC 时间戳。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _shell_quote(value: str) -> str:
    """POSIX 单引号安全引用，便于直接粘贴到 bash/zsh。"""
    return "'" + str(value).replace("'", "'\\''") + "'"


def build_curl(
    method: str,
    url: str,
    headers: dict[str, Any] | None = None,
    body: str | None = None,
    *,
    insecure: bool = False,
    follow_redirects: bool = False,
    timeout: int | None = None,
) -> str:
    """生成标准单行 cURL 命令。"""
    method_upper = (method or "GET").strip().upper()
    parts = ["curl", "-i", "-sS", "-X", method_upper, _shell_quote(url)]
    for key, value in (headers or {}).items():
        if value is None:
            continue
        parts.extend(["-H", _shell_quote(f"{key}: {value}")])
    if follow_redirects:
        parts.append("-L")
    if insecure:
        parts.append("-k")
    if timeout:
        parts.extend(["--max-time", str(int(timeout))])
    if body:
        parts.extend(["--data-raw", _shell_quote(body)])
    return " ".join(parts)


def _har_headers(headers: dict[str, Any] | None) -> list[dict[str, str]]:
    return [{"name": str(k), "value": str(v)} for k, v in (headers or {}).items() if v is not None]


def _har_query(url: str) -> list[dict[str, str]]:
    try:
        return [
            {"name": k, "value": v}
            for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)
        ]
    except ValueError:
        return []


def build_har_entry(
    *,
    method: str,
    url: str,
    request_headers: dict[str, Any] | None = None,
    request_body: str | None = None,
    status_code: int = 0,
    response_headers: dict[str, Any] | None = None,
    response_body: str | None = None,
    mime_type: str = "",
    elapsed_ms: int = 0,
    started_at: str | None = None,
    comment: str = "",
) -> dict[str, Any]:
    """构造单条 HAR 1.2 entry（含 request/response/timings/cache）。"""
    req_body = request_body or ""
    resp_body = response_body or ""
    entry: dict[str, Any] = {
        "startedDateTime": started_at or now_iso(),
        "time": max(0, int(elapsed_ms)),
        "request": {
            "method": (method or "GET").strip().upper(),
            "url": url,
            "httpVersion": "HTTP/1.1",
            "headers": _har_headers(request_headers),
            "queryString": _har_query(url),
            "cookies": [],
            "headersSize": -1,
            "bodySize": len(req_body.encode("utf-8")) if req_body else 0,
        },
        "response": {
            "status": int(status_code or 0),
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "headers": _har_headers(response_headers),
            "cookies": [],
            "content": {
                "size": len(resp_body.encode("utf-8")) if resp_body else 0,
                "mimeType": mime_type or "application/octet-stream",
                "text": resp_body,
            },
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": len(resp_body.encode("utf-8")) if resp_body else 0,
        },
        "cache": {},
        "timings": {
            "blocked": -1,
            "dns": -1,
            "connect": -1,
            "send": 0,
            "wait": max(0, int(elapsed_ms)),
            "receive": 0,
            "ssl": -1,
        },
    }
    if req_body:
        entry["request"]["postData"] = {
            "mimeType": str(
                (request_headers or {}).get("content-type") or "application/octet-stream"
            ),
            "text": req_body,
        }
    if comment:
        entry["comment"] = comment
    return entry


def build_har(
    entries: list[dict[str, Any]],
    *,
    creator: str = "LogSpecter Platform",
    version: str = "1.2.0",
    comment: str = "",
) -> dict[str, Any]:
    """封装 HAR 1.2 文档结构。"""
    log: dict[str, Any] = {
        "version": "1.2",
        "creator": {"name": creator, "version": version},
        "entries": list(entries or []),
    }
    if comment:
        log["comment"] = comment
    return {"log": log}


def safe_stem(raw: str, fallback: str = "export") -> str:
    """生成安全的文件名主干（防止路径穿越）。"""
    cleaned = _SAFE_STEM_RE.sub("-", str(raw or "").strip()).strip("-._")
    return (cleaned or fallback)[:80]


def write_har(
    target_dir: Path,
    stem: str,
    har: dict[str, Any],
) -> Path:
    """将 HAR 写入 ``target_dir``（自动创建目录），返回写入路径。"""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{safe_stem(stem)}.har"
    path.write_text(json.dumps(har, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def har_summary(path: Path, har: dict[str, Any]) -> dict[str, Any]:
    """返回给 LLM 的 HAR 导出摘要（不内联整份文件）。"""
    entries = (har.get("log") or {}).get("entries") or []
    return {
        "path": str(path),
        "format": "HAR 1.2",
        "entries": len(entries),
        "bytes": path.stat().st_size if path.exists() else 0,
        "import_hint": "Burp Suite: Proxy > Import/Export > Import HAR；Caido: Replay > Import HAR",
    }
