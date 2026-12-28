"""Shared helpers for the Phase 1-3 probe plugins (offline-test friendly, stdlib-first)."""

from __future__ import annotations

import asyncio
import hashlib
import statistics
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

MAX_SAMPLE_BYTES = 131_072


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clamp_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return max(lo, min(hi, default))


def clamp_float(value: Any, default: float, lo: float, hi: float) -> float:
    try:
        return max(lo, min(hi, float(value)))
    except (TypeError, ValueError):
        return max(lo, min(hi, default))


def valid_http_url(url: str) -> bool:
    try:
        parsed = urlparse(str(url or "").strip())
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and bool(parsed.hostname)


def host_of(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlparse(text).hostname or "").lower().strip(".")
        except ValueError:
            return ""
    return text.split("/")[0].split("@")[-1].split(":")[0].lower().strip(".")


def root_domain(value: str) -> str:
    """Small suffix-aware eTLD+1 approximation (enough for candidate generation)."""
    host = host_of(value)
    if not host:
        return ""
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = [x for x in host.split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    two_part = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne"}
    if labels[-2] in two_part and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def sha16(data: bytes | str) -> str:
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()[:16]


def median(values: list[float]) -> float:
    return float(statistics.median(values)) if values else 0.0


async def read_bounded(response: Any, max_bytes: int = MAX_SAMPLE_BYTES) -> bytes:
    buf = bytearray()
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        remaining = max_bytes - len(buf)
        if remaining <= 0:
            break
        buf.extend(chunk[:remaining])
    return bytes(buf)


async def http_exchange(
    client: Any,
    method: str,
    url: str,
    *,
    headers: dict[str, Any] | None = None,
    content: str | bytes | None = None,
    timeout: float = 8.0,
    max_bytes: int = MAX_SAMPLE_BYTES,
) -> dict[str, Any]:
    """Bounded async request; never raises for network errors."""
    started = time.perf_counter()
    out: dict[str, Any] = {
        "ok": False,
        "status_code": 0,
        "headers": {},
        "text": "",
        "body_sha256": "",
        "length": 0,
        "elapsed_ms": 0,
        "error": "",
    }
    try:
        async with asyncio.timeout(max(0.2, float(timeout))):
            async with client.stream(
                str(method or "GET").upper(),
                url,
                headers=dict(headers or {}),
                content=content,
            ) as resp:
                raw = await read_bounded(resp, max_bytes)
                out.update(
                    {
                        "ok": True,
                        "status_code": int(resp.status_code),
                        "headers": {str(k).lower(): str(v) for k, v in resp.headers.items()},
                        "text": raw.decode("utf-8", errors="replace"),
                        "body_sha256": sha16(raw),
                        "length": len(raw),
                    }
                )
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
    out["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
    return out


def record_weak_signal(
    ctx: Any,
    *,
    tool: str,
    signal_type: str,
    location: str,
    summary: str,
    evidence: dict[str, Any],
    category: str = "weak_signal",
) -> dict[str, Any] | None:
    """Persist to the local weak-signal board when the call is bound to an engagement."""
    engagement_id = str(getattr(ctx, "engagement_id", "") or "")
    if not engagement_id:
        return None
    try:
        return ctx.db.upsert_weak_signal(
            engagement_id=engagement_id,
            signal_type=signal_type,
            category=category,
            source_tool=tool,
            location=location[:500],
            summary=summary[:1000],
            evidence=evidence,
        )
    except Exception:
        return None


def header_names(headers: dict[str, Any] | None) -> list[str]:
    return sorted({str(k).lower() for k in (headers or {}) if str(k).strip()})


def redact_headers_for_output(redactor: Any, headers: dict[str, Any] | None) -> dict[str, str]:
    """Keep only non-sensitive response headers; drop Set-Cookie / auth-like values."""
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        low = str(key).lower()
        if low in {"set-cookie", "authorization", "proxy-authorization", "x-api-key"}:
            out[low] = "<redacted>"
        elif low in {
            "server",
            "content-type",
            "location",
            "content-length",
            "allow",
            "www-authenticate",
        }:
            out[low] = redactor(str(value))[:300] if callable(redactor) else str(value)[:300]
    return out
