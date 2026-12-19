"""In-memory variable vault for multi-step, stateful HTTP testing.

Design goals
------------
- **Secrets never leave the process**: captured tokens / signed URLs are stored only in
  this process's memory, scoped by engagement, with a short TTL. Nothing is written to
  SQLite, logs, tool previews or LLM messages.
- **Models see opaque handles**: a captured value is represented as
  ``{{vault:csrf_01}}`` plus redacted metadata (host, path, query parameter names,
  expiry) so the model can reason about ownership/lifetime without seeing the value.
- **Interpolation happens right before send**: tools resolve handles after an explicit
  scope check, never earlier.
- **One vault per process** (single-user desktop app); entries are isolated per
  engagement and purged lazily by TTL or at engagement completion.

This module intentionally has no dependency on ``tools.py``/``http_replay.py`` so it can
be unit-tested in isolation.
"""

from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

HANDLE_PREFIX = "{{vault:"
HANDLE_SUFFIX = "}}"
_HANDLE_RE = re.compile(r"\{\{vault:([A-Za-z0-9_.-]{1,64})\}\}")
_LABEL_RE = re.compile(r"[^a-z0-9_-]+")
_URL_KINDS = {"signed_url", "upload_url", "presigned_url", "redirect_url", "location"}
_MAX_VALUE_BYTES = 16 * 1024
_MAX_ENTRIES_PER_ENGAGEMENT = 120
_DEFAULT_TTL = 900.0


def _utc_ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe_label(label: str) -> str:
    cleaned = _LABEL_RE.sub("_", (label or "value").strip().lower()).strip("_")
    return (cleaned or "value")[:40]


def has_handle(text: str) -> bool:
    return bool(text) and HANDLE_PREFIX in text


def handles_in(text: str) -> list[str]:
    if not text:
        return []
    return [m.group(1) for m in _HANDLE_RE.finditer(text)]


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _query_names(url: str) -> list[str]:
    try:
        return sorted(parse_qs(urlparse(url).query, keep_blank_values=True))
    except ValueError:
        return []


def _expires_at(url: str, ttl: float) -> float:
    """Best-effort expiry for signed URLs; falls back to the vault TTL."""
    now = time.time()
    try:
        query = parse_qs(urlparse(url).query)
    except ValueError:
        return now + ttl
    raw = (query.get("X-Amz-Expires") or query.get("x-amz-expires") or [""])[0]
    if raw.isdigit():
        return now + min(int(raw), int(ttl) * 4)
    raw_exp = (query.get("Expires") or query.get("expires") or [""])[0]
    if raw_exp.isdigit():
        candidate = float(raw_exp)
        if candidate > now:
            return candidate
    raw_sig_exp = (query.get("sig_exp") or [""])[0]
    if raw_sig_exp.isdigit():
        return now + int(raw_sig_exp)
    return now + ttl


@dataclass
class VaultEntry:
    handle: str
    label: str
    kind: str
    value: str
    engagement_id: str
    host: str = ""
    path: str = ""
    query_param_names: tuple[str, ...] = ()
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + _DEFAULT_TTL)
    source_label: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        """Metadata safe to show to the LLM / logs (never includes the value)."""
        return {
            "handle": f"{HANDLE_PREFIX}{self.handle}{HANDLE_SUFFIX}",
            "label": self.label,
            "kind": self.kind,
            "host": self.host,
            "path": self.path,
            "query_param_names": list(self.query_param_names)[:20],
            "expires_at": _utc_ts()
            if not self.expires_at
            else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.expires_at)),
            "source": self.source_label,
            "url_bound": self.kind in _URL_KINDS,
        }


class SecretVault:
    """Thread-safe, engagement-scoped in-memory secret store."""

    def __init__(self, *, default_ttl: float = _DEFAULT_TTL) -> None:
        self.default_ttl = max(30.0, float(default_ttl))
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, VaultEntry]] = {}
        self._seq = 0

    # ------------------------------------------------------------------ write
    def put(
        self,
        engagement_id: str,
        label: str,
        value: str,
        *,
        kind: str = "generic",
        host: str = "",
        path: str = "",
        query_param_names: list[str] | None = None,
        ttl: float | None = None,
        source_label: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Store a value and return public handle metadata. ``None`` = rejected/empty."""
        if not engagement_id or value is None:
            return None
        text = str(value)
        if not text or len(text.encode("utf-8")) > _MAX_VALUE_BYTES:
            return None
        clean_kind = (kind or "generic").strip().lower()[:40] or "generic"
        ttl_value = self.default_ttl if ttl is None else max(15.0, min(7200.0, float(ttl)))
        label_clean = _safe_label(label)
        with self._lock:
            self._purge_locked(engagement_id)
            bucket = self._entries.setdefault(engagement_id, {})
            if len(bucket) >= _MAX_ENTRIES_PER_ENGAGEMENT:
                # Drop the oldest entries rather than growing unbounded.
                oldest = sorted(bucket.values(), key=lambda e: e.created_at)[:20]
                for entry in oldest:
                    bucket.pop(entry.handle, None)
            seq = self._seq + 1
            handle = f"{label_clean}_{seq:02d}"
            while handle in bucket:
                seq += 1
                handle = f"{label_clean}_{seq:02d}"
            self._seq = seq
            entry = VaultEntry(
                handle=handle,
                label=label_clean,
                kind=clean_kind,
                value=text,
                engagement_id=engagement_id,
                host=(host or _host_of(text)).lower(),
                path=path or (urlparse(text).path if "://" in text else ""),
                query_param_names=tuple(query_param_names or _query_names(text))[:20],
                expires_at=_expires_at(text, ttl_value)
                if clean_kind in _URL_KINDS
                else time.time() + ttl_value,
                source_label=source_label[:80],
                metadata=dict(metadata or {}),
            )
            bucket[handle] = entry
            return entry.public()

    # ------------------------------------------------------------------- read
    def resolve(self, engagement_id: str, handle: str) -> VaultEntry | None:
        token = handle
        if token.startswith(HANDLE_PREFIX):
            token = token[len(HANDLE_PREFIX) :]
        if token.endswith(HANDLE_SUFFIX):
            token = token[: -len(HANDLE_SUFFIX)]
        with self._lock:
            self._purge_locked(engagement_id)
            return self._entries.get(engagement_id, {}).get(token)

    def list_handles(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._lock:
            self._purge_locked(engagement_id)
            return [entry.public() for entry in self._entries.get(engagement_id, {}).values()]

    def interpolate(
        self,
        engagement_id: str,
        text: str,
        *,
        request_host: str = "",
        enforce_url_host: bool = True,
    ) -> tuple[str, list[VaultEntry], str | None]:
        """Replace handles with real values. Returns (text, used_entries, error).

        ``enforce_url_host`` should be True only when the text is used as the request URL;
        URL values placed in headers/body are data, not the destination.
        """
        if not text or HANDLE_PREFIX not in text:
            return text, [], None
        used: list[VaultEntry] = []
        missing: list[str] = []
        url_bound: list[VaultEntry] = []

        def _replace(match: re.Match[str]) -> str:
            entry = self.resolve(engagement_id, match.group(1))
            if entry is None:
                missing.append(match.group(0))
                return match.group(0)
            if entry.expires_at and entry.expires_at <= time.time():
                missing.append(match.group(0))
                return match.group(0)
            if entry.kind in _URL_KINDS and request_host and enforce_url_host:
                host = _host_of(entry.value)
                if host and host != request_host.lower():
                    url_bound.append(entry)
            used.append(entry)
            return entry.value

        result = _HANDLE_RE.sub(_replace, text)
        if missing:
            return (
                result,
                used,
                "存在无法解析或已过期的 vault 句柄: " + ", ".join(sorted(set(missing))[:5]),
            )
        if url_bound:
            return (
                result,
                used,
                "URL 类型句柄只能用于其捕获时的目标主机: "
                + ", ".join(sorted({e.host for e in url_bound})[:5]),
            )
        return result, used, None

    def scrub_text(self, engagement_id: str, text: str) -> str:
        """Replace any known secret value with its handle (longest first)."""
        if not text:
            return text
        with self._lock:
            entries = sorted(
                self._entries.get(engagement_id, {}).values(),
                key=lambda e: len(e.value),
                reverse=True,
            )
        cleaned = text
        for entry in entries:
            if entry.value and entry.value in cleaned:
                cleaned = cleaned.replace(
                    entry.value, f"{HANDLE_PREFIX}{entry.handle}{HANDLE_SUFFIX}"
                )
        return cleaned

    def scrub_obj(self, engagement_id: str, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(engagement_id, obj)
        if isinstance(obj, dict):
            return {k: self.scrub_obj(engagement_id, v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.scrub_obj(engagement_id, item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.scrub_obj(engagement_id, item) for item in obj)
        return obj

    # ----------------------------------------------------------------- delete
    def revoke(self, engagement_id: str, handle: str) -> bool:
        token = handle
        if token.startswith(HANDLE_PREFIX):
            token = token[len(HANDLE_PREFIX) :]
        if token.endswith(HANDLE_SUFFIX):
            token = token[: -len(HANDLE_SUFFIX)]
        with self._lock:
            bucket = self._entries.get(engagement_id, {})
            return bucket.pop(token, None) is not None

    def clear(self, engagement_id: str) -> int:
        with self._lock:
            bucket = self._entries.pop(engagement_id, {})
            return len(bucket)

    def stats(self, engagement_id: str) -> dict[str, Any]:
        with self._lock:
            self._purge_locked(engagement_id)
            bucket = self._entries.get(engagement_id, {})
            return {
                "entries": len(bucket),
                "kinds": sorted({e.kind for e in bucket.values()}),
                "oldest": min((e.created_at for e in bucket.values()), default=0),
            }

    # -------------------------------------------------------------- internals
    def _purge_locked(self, engagement_id: str) -> None:
        bucket = self._entries.get(engagement_id)
        if not bucket:
            return
        now = time.time()
        expired = [h for h, e in bucket.items() if e.expires_at and e.expires_at <= now]
        for handle in expired:
            bucket.pop(handle, None)
        if not bucket:
            self._entries.pop(engagement_id, None)


VAULT = SecretVault()


# ---------------------------------------------------------------------------
# One-time write approvals (human-in-the-loop for state-changing requests)
# ---------------------------------------------------------------------------


@dataclass
class WriteApproval:
    token: str
    engagement_id: str
    method: str
    target: str
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 300.0)
    used: bool = False


class WriteApprovalStore:
    """Short-lived one-time tokens bound to (engagement, method, target)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._items: dict[str, WriteApproval] = {}

    @staticmethod
    def _target_key(target: str) -> str:
        parsed = urlparse(target or "")
        if parsed.scheme and parsed.hostname:
            return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        return (target or "").strip()

    def issue(
        self,
        *,
        engagement_id: str,
        method: str,
        target: str,
        ttl: float = 300.0,
    ) -> dict[str, Any]:
        token = secrets.token_urlsafe(24)
        record = WriteApproval(
            token=token,
            engagement_id=engagement_id,
            method=(method or "PUT").upper(),
            target=self._target_key(target),
            expires_at=time.time() + max(30.0, min(1800.0, float(ttl))),
        )
        with self._lock:
            self._purge_locked()
            self._items[token] = record
        return {
            "approval_token": token,
            "method": record.method,
            "target": record.target,
            "expires_in": int(record.expires_at - time.time()),
            "one_time": True,
        }

    def verify(
        self, token: str, *, engagement_id: str, method: str, target: str
    ) -> tuple[bool, str]:
        if not token:
            return False, "缺少 approval_token"
        with self._lock:
            self._purge_locked()
            record = self._items.get(token)
            if record is None:
                return False, "approval_token 无效或已过期"
            if record.engagement_id != engagement_id:
                return False, "approval_token 与当前任务不匹配"
            if record.method != (method or "").upper():
                return False, "approval_token 与请求方法不匹配"
            if record.target != self._target_key(target):
                return False, "approval_token 与目标 URL 不匹配"
            if record.used:
                return False, "approval_token 已被使用（一次性）"
            record.used = True
            return True, ""

    def _purge_locked(self) -> None:
        now = time.time()
        for token in [t for t, r in self._items.items() if r.expires_at <= now]:
            self._items.pop(token, None)


APPROVALS = WriteApprovalStore()


# ---------------------------------------------------------------------------
# Pending blocked write requests (for inline UI approval / one-click resume)
# ---------------------------------------------------------------------------


@dataclass
class PendingWrite:
    approval_id: str
    engagement_id: str
    conversation_id: str
    method: str
    target: str
    host: str = ""
    path: str = ""
    body_length: int = 0
    resume_args: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 600.0)
    status: str = "pending"

    def public(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "engagement_id": self.engagement_id,
            "conversation_id": self.conversation_id,
            "method": self.method,
            "handle": self.target,
            "host": self.host,
            "path": self.path,
            "body_length": self.body_length,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.created_at)),
            "expires_in": max(0, int(self.expires_at - time.time())),
            "status": self.status,
        }


class PendingWriteStore:
    """In-memory queue of blocked state-changing requests awaiting human approval."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._items: dict[str, PendingWrite] = {}

    def register(
        self,
        *,
        engagement_id: str,
        conversation_id: str,
        method: str,
        target: str,
        host: str,
        path: str,
        body_length: int,
        resume_args: dict[str, Any],
        ttl: float = 600.0,
    ) -> dict[str, Any]:
        approval_id = f"wa-{secrets.token_hex(6)}"
        record = PendingWrite(
            approval_id=approval_id,
            engagement_id=engagement_id,
            conversation_id=conversation_id,
            method=(method or "PUT").upper(),
            target=target,
            host=host,
            path=path,
            body_length=max(0, int(body_length)),
            resume_args=dict(resume_args),
            expires_at=time.time() + max(60.0, min(1800.0, float(ttl))),
        )
        with self._lock:
            self._purge_locked()
            self._items[approval_id] = record
        return record.public()

    def get(self, approval_id: str) -> PendingWrite | None:
        with self._lock:
            self._purge_locked()
            record = self._items.get(approval_id)
            if record is None or record.status != "pending":
                return None
            return record

    def list(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._lock:
            self._purge_locked()
            rows = [
                r.public()
                for r in self._items.values()
                if r.engagement_id == engagement_id and r.status == "pending"
            ]
        rows.sort(key=lambda r: r.get("expires_in", 0))
        return rows

    def consume(self, approval_id: str) -> PendingWrite | None:
        with self._lock:
            record = self._items.get(approval_id)
            if record is None or record.status != "pending":
                return None
            record.status = "consumed"
            return record

    def reject(self, approval_id: str) -> bool:
        with self._lock:
            record = self._items.get(approval_id)
            if record is None or record.status != "pending":
                return False
            record.status = "rejected"
            return True

    def _purge_locked(self) -> None:
        now = time.time()
        for key in [k for k, r in self._items.items() if r.expires_at <= now]:
            self._items.pop(key, None)


PENDING_WRITES = PendingWriteStore()
