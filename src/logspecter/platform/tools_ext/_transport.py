"""Schannel-backed HTTP transport for host tools.

Akamai Bot Manager (and similar CDN bot filters) fingerprint the TLS ClientHello.
From the same source IP, Python's OpenSSL stack (httpx / urllib / requests) gets
``403 AkamaiGHost`` on *.gov edges while the OS Schannel stack behind ``curl.exe``
and .NET returns ``200`` for the identical URL and header set.  Tools that must see
those edges therefore take an optional ``transport="curl"`` and go through here.

Design constraints, same as the rest of ``tools_ext``: ``shell=False``, argv lists
only, bounded output, no shell interpolation of URLs or headers.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

_MAX_BODY_BYTES = 2_097_152
_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)


def curl_binary() -> str | None:
    """Resolve curl.exe (Schannel on Windows, OpenSSL elsewhere but still a distinct stack)."""
    return shutil.which("curl")


def _temp_root() -> Path:
    from logspecter.platform.tools_ext._config import temp_root

    return temp_root()


def curl_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, Any] | None = None,
    body: str | bytes | None = None,
    timeout: float = 15.0,
    follow_redirects: bool = True,
    max_bytes: int = _MAX_BODY_BYTES,
    redact: Any = None,
) -> dict[str, Any]:
    """Execute one HTTP request through curl and return an http_replay-shaped record."""
    started = time.perf_counter()
    record: dict[str, Any] = {
        "url": url,
        "method": str(method or "GET").upper(),
        "status_code": 0,
        "elapsed_ms": 0,
        "content_length": 0,
        "body_sha256": "",
        "headers": {},
        "body_preview": "",
        "transport": "curl",
    }
    curl = curl_binary()
    if curl is None:
        record["error"] = "curl not installed"
        return record

    clean_headers = {str(k): str(v) for k, v in (headers or {}).items() if k and v is not None}
    clean_headers.setdefault("User-Agent", _DEFAULT_UA)

    with tempfile.TemporaryDirectory(prefix="curl-", dir=str(_temp_root())) as tmp:
        body_path = Path(tmp) / "body"
        head_path = Path(tmp) / "headers"
        argv = [
            curl,
            "-sS",
            "-X",
            record["method"],
            "--max-time",
            f"{max(1.0, float(timeout)):.1f}",
            "--max-filesize",
            str(int(max_bytes)),
            "-D",
            str(head_path),
            "-o",
            str(body_path),
            "-w",
            "%{http_code}|%{url_effective}|%{size_download}",
        ]
        if follow_redirects:
            argv.extend(["-L", "--max-redirs", "5"])
        for key, value in clean_headers.items():
            argv.extend(["-H", f"{key}: {value}"])
        if body is not None:
            payload = body.encode("utf-8") if isinstance(body, str) else bytes(body)
            data_path = Path(tmp) / "req.bin"
            data_path.write_bytes(payload)
            argv.extend(["--data-binary", f"@{data_path}"])
        argv.append(url)

        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout + 5,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            record["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
            record["timed_out"] = True
            record["error"] = f"TimeoutError: curl exceeded {timeout:.1f}s"
            return record
        except OSError as exc:
            record["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
            record["error"] = f"{type(exc).__name__}: {exc}"
            return record

        record["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
        parts = (proc.stdout or "").strip().split("|")
        if len(parts) >= 3:
            try:
                record["status_code"] = int(parts[0] or 0)
            except ValueError:
                record["status_code"] = 0
            record["final_url"] = parts[1]
            try:
                record["content_length"] = int(parts[2] or 0)
            except ValueError:
                record["content_length"] = 0
        if proc.returncode != 0 and not record["status_code"]:
            record["error"] = (proc.stderr or "").strip()[:300]

        if head_path.is_file():
            raw_headers = head_path.read_text(encoding="utf-8", errors="replace").splitlines()
            parsed: dict[str, str] = {}
            for line in raw_headers:
                if line.startswith("HTTP/") or ":" not in line:
                    continue
                key, _, value = line.partition(":")
                parsed[key.strip().lower()] = value.strip()
            record["headers"] = parsed

        if body_path.is_file():
            raw = body_path.read_bytes()[:max_bytes]
            record["body_sha256"] = hashlib.sha256(raw).hexdigest()[:16]
            text = raw.decode("utf-8", errors="replace")
            preview = redact(text[:8000]) if callable(redact) else text[:2000]
            record["body_preview"] = preview[:2000]
            record["_raw_body"] = text
            record["_raw_headers"] = dict(record["headers"])

    return record


def transport_choice(requested: str, *, has_httpx: bool = True) -> str:
    """Resolve ``auto`` to a concrete transport.

    ``auto`` prefers httpx (cheaper, streaming, keeps existing behaviour) unless the
    environment asks for curl via ``LOGSPECTER_HTTP_TRANSPORT=curl``; callers that
    know the target sits behind a TLS-fingerprinting edge pass ``curl`` explicitly.
    """
    value = str(requested or "auto").strip().lower()
    if value in {"curl", "httpx"}:
        return value
    env = os.environ.get("LOGSPECTER_HTTP_TRANSPORT", "").strip().lower()
    if env in {"curl", "httpx"}:
        return env
    if not has_httpx and curl_binary():
        return "curl"
    return "httpx" if has_httpx else ("curl" if curl_binary() else "httpx")
