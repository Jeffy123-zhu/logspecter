"""Isolated Dual-Account Session Vault, Burp XML/HAR Parser & Semantic Diff Engine.

Designed for authorized BOLA / IDOR / cross-tenant authorization auditing:
- Keeps Account A / Account B credentials strictly in local vault storage (never echoed to LLM).
- Parses native Burp Suite XML exports (Base64 raw HTTP), HAR 1.2 captures, and live Playwright
  browser traffic (optionally chained through Burp's 127.0.0.1:8080 proxy).
- Automatically extracts private identity canaries (JWT sub/email/tenant, emails, UUIDs, object IDs)
  for zero-false-positive cross-tenant leak verification.
- Provides structural JSON semantic diffing with volatile-field stripping.
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

_STATIC_EXTS = frozenset(
    {
        ".js",
        ".mjs",
        ".css",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".map",
        ".mp4",
        ".mp3",
        ".pdf",
    }
)
_AUTH_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "x-auth-token",
        "x-access-token",
        "x-api-key",
        "x-csrf-token",
        "x-xsrf-token",
        "x-tenant-id",
        "x-org-id",
        "x-session-id",
    }
)
_SKIP_REPLAY_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "accept-encoding",
        "transfer-encoding",
        "upgrade-insecure-requests",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-fetch-user",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
    }
)
_VOLATILE_KEYS = frozenset(
    {
        "timestamp",
        "ts",
        "time",
        "created_at",
        "updated_at",
        "last_seen",
        "date",
        "request_id",
        "requestid",
        "req_id",
        "trace_id",
        "traceid",
        "correlation_id",
        "span_id",
        "nonce",
        "csrf",
        "csrf_token",
        "xsrf_token",
        "etag",
        "expires_at",
        "expires_in",
        "exp",
        "iat",
        "jti",
        "server_time",
        "latency_ms",
        "duration_ms",
    }
)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]{2,64}@[a-zA-Z0-9.-]{2,64}\.[a-zA-Z]{2,12}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_NUM_SEG_RE = re.compile(r"^\d{2,18}$")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b")
_OBJECT_ID_KEY_RE = re.compile(
    r"(^|_|-)(id|uid|uuid|user_id|account_id|order_id|invoice_id|file_id|doc_id|tenant_id|org_id|member_id|project_id|ticket_id)$",
    re.IGNORECASE,
)


def is_burp_proxy_listening(
    host: str = "127.0.0.1", port: int = 8080, timeout: float = 0.35
) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def find_burp_executable() -> str | None:
    """Locate local Burp Suite executable or JAR without modifying host state."""
    env_path = os.environ.get("BURP_EXECUTABLE", "").strip()
    if env_path and Path(env_path).exists():
        return env_path

    candidates: list[Path] = []
    local_app = os.environ.get("LOCALAPPDATA", "")
    prog_files = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    user_home = Path.home()

    for base in (
        Path(local_app) / "Programs" / "BurpSuite" if local_app else Path(),
        Path(prog_files) / "BurpSuite",
        Path(prog_files) / "BurpSuitePro",
        Path(prog_files) / "BurpSuiteCommunity",
        Path(local_app) / "Programs" / "BurpSuitePro" if local_app else Path(),
        Path(local_app) / "Programs" / "BurpSuiteCommunity" if local_app else Path(),
        user_home / "BurpSuite",
        user_home / "BurpSuitePro",
        user_home / "BurpSuiteCommunity",
    ):
        if not str(base) or not base.exists():
            continue
        for exe_name in (
            "BurpSuite.exe",
            "BurpSuitePro.exe",
            "BurpSuiteCommunity.exe",
            "burpsuite_pro.jar",
            "burpsuite_community.jar",
        ):
            p = base / exe_name
            if p.exists():
                candidates.append(p)
    return str(candidates[0]) if candidates else None


def normalize_route_template(url: str) -> tuple[str, list[dict[str, str]]]:
    """Normalize concrete URL into route template + extracted object IDs.

    Example:
      https://api.example.com/v1/orders/1042/items/550e8400-e29b-41d4-a716-446655440000
      -> ("/v1/orders/{num_id}/items/{uuid}", [{"loc": "path", "value": "1042"}, ...])
    """
    parsed = urlparse(url)
    segs = [s for s in parsed.path.split("/") if s]
    norm_segs: list[str] = []
    object_ids: list[dict[str, str]] = []
    for idx, seg in enumerate(segs):
        if _UUID_RE.fullmatch(seg):
            norm_segs.append("{uuid}")
            object_ids.append({"loc": f"path[{idx}]", "type": "uuid", "value": seg})
        elif _NUM_SEG_RE.fullmatch(seg):
            norm_segs.append("{num_id}")
            object_ids.append({"loc": f"path[{idx}]", "type": "num_id", "value": seg})
        else:
            norm_segs.append(seg)

    for k, vals in parse_qs(parsed.query, keep_blank_values=False).items():
        for v in vals[:2]:
            if _OBJECT_ID_KEY_RE.search(k) or _UUID_RE.fullmatch(v) or _NUM_SEG_RE.fullmatch(v):
                object_ids.append({"loc": f"query:{k}", "type": "param", "value": v})

    template = "/" + "/".join(norm_segs) if norm_segs else "/"
    return template, object_ids


def decode_jwt_claims_unverified(token_text: str) -> dict[str, Any]:
    """Decode JWT payload claims solely to identify account owner canaries (sub/email/tenant)."""
    m = _JWT_RE.search(token_text or "")
    if not m:
        return {}
    parts = m.group(0).split(".")
    if len(parts) < 2:
        return {}
    payload_b64 = parts[1]
    pad = "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + pad)
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def extract_private_canaries(
    headers: dict[str, str],
    requests: list[dict[str, Any]],
    explicit_canaries: list[str] | None = None,
) -> list[str]:
    """Extract account-specific identity markers (emails, JWT sub/tenant, unique IDs)."""
    canaries: set[str] = set()
    for c in explicit_canaries or []:
        c_clean = str(c or "").strip()
        if len(c_clean) >= 3:
            canaries.add(c_clean)

    # 1. Decode JWT claims in Authorization or Cookie headers
    for k, v in (headers or {}).items():
        if k.lower() in _AUTH_HEADER_NAMES:
            claims = decode_jwt_claims_unverified(str(v))
            for ck in (
                "sub",
                "email",
                "username",
                "preferred_username",
                "user_id",
                "uid",
                "tenant_id",
                "org_id",
                "account_id",
            ):
                val = claims.get(ck)
                if val is not None:
                    s = str(val).strip()
                    if len(s) >= 3:
                        canaries.add(s)

    # 2. Scan captured response previews & request URLs for emails and UUIDs
    for req in requests[:120]:
        body_text = str(req.get("response_sample") or "")
        for em in _EMAIL_RE.findall(body_text):
            canaries.add(em.lower())
        for u in _UUID_RE.findall(str(req.get("url") or "")):
            canaries.add(u.lower())
        for oid in req.get("object_ids") or []:
            val = str(oid.get("value") or "").strip()
            if len(val) >= 4:
                canaries.add(val)

    return sorted(canaries)[:80]


def strip_volatile_json(obj: Any, *, depth: int = 0) -> Any:
    """Recursively remove volatile metadata fields so structural semantic diff stays noise-free."""
    if depth > 8:
        return "<depth_limit>"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).strip().lower() in _VOLATILE_KEYS:
                continue
            out[str(k)] = strip_volatile_json(v, depth=depth + 1)
        return out
    if isinstance(obj, list):
        return [strip_volatile_json(item, depth=depth + 1) for item in obj[:50]]
    return obj


def _flatten_json_paths(
    obj: Any, prefix: str = "", out: dict[str, str] | None = None
) -> dict[str, str]:
    if out is None:
        out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            _flatten_json_paths(v, key, out)
    elif isinstance(obj, list):
        out[f"{prefix}[]#len"] = str(len(obj))
        for idx, item in enumerate(obj[:10]):
            _flatten_json_paths(item, f"{prefix}[{idx}]", out)
    else:
        out[prefix or "$"] = str(obj)[:120]
    return out


def semantic_response_diff(
    body_a: str,
    body_b: str,
    *,
    owner_only_canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Compare Owner (Account A) baseline response vs Cross-Tenant (Account B) response.

    Returns:
      - leaked_canaries: Account A's exclusive private identifiers found verbatim in Account B's body
      - key_jaccard: structural JSON key overlap [0.0, 1.0]
      - value_similarity: fraction of shared JSON leaf paths with identical values [0.0, 1.0]
      - exact_data_match: True if volatile-stripped JSON bodies are identical
    """
    leaked: list[str] = []
    b_lower = (body_b or "").lower()
    for canary in owner_only_canaries or []:
        c_low = canary.lower()
        if len(c_low) >= 4 and c_low in b_lower:
            leaked.append(canary)

    try:
        ja = strip_volatile_json(json.loads(body_a))
        jb = strip_volatile_json(json.loads(body_b))
        is_json = True
    except Exception:
        ja, jb, is_json = None, None, False

    if is_json:
        flat_a = _flatten_json_paths(ja)
        flat_b = _flatten_json_paths(jb)
        keys_a, keys_b = set(flat_a), set(flat_b)
        union = keys_a | keys_b
        inter = keys_a & keys_b
        key_jaccard = round(len(inter) / len(union), 3) if union else 1.0
        same_vals = sum(1 for k in inter if flat_a[k] == flat_b[k])
        val_sim = round(same_vals / len(inter), 3) if inter else 0.0
        exact_match = (ja == jb) and bool(flat_a)
        return {
            "is_json": True,
            "leaked_canaries": leaked[:15],
            "key_jaccard": key_jaccard,
            "value_similarity": val_sim,
            "exact_data_match": exact_match,
            "shared_keys_count": len(inter),
            "owner_keys_count": len(keys_a),
        }

    # Non-JSON fallback: normalized whitespace token Jaccard
    toks_a = set(re.findall(r"[a-zA-Z0-9_@.-]{3,}", (body_a or "").lower())[:400])
    toks_b = set(re.findall(r"[a-zA-Z0-9_@.-]{3,}", b_lower)[:400])
    union = toks_a | toks_b
    inter = toks_a & toks_b
    sim = round(len(inter) / len(union), 3) if union else 0.0
    return {
        "is_json": False,
        "leaked_canaries": leaked[:15],
        "key_jaccard": sim,
        "value_similarity": sim,
        "exact_data_match": (body_a.strip() == body_b.strip() and len(body_a.strip()) > 32),
        "shared_keys_count": len(inter),
        "owner_keys_count": len(toks_a),
    }


def _is_static_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in _STATIC_EXTS)


def parse_burp_xml_or_har(file_path: Path, *, max_entries: int = 200) -> dict[str, Any]:
    """Parse native Burp Suite XML export OR HAR 1.2 JSON file into normalized requests + auth headers."""
    raw_text = file_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw_text:
        return {"format": "empty", "headers": {}, "requests": []}

    if raw_text.startswith("{"):
        return _parse_har(raw_text, max_entries=max_entries)
    if raw_text.startswith("<"):
        return _parse_burp_xml(raw_text, max_entries=max_entries)
    raise ValueError(
        "Unsupported capture format: expected Burp Suite XML (<items>) or HAR 1.2 JSON"
    )


def _parse_har(raw_text: str, *, max_entries: int) -> dict[str, Any]:
    data = json.loads(raw_text)
    entries = (data.get("log") or {}).get("entries") or []
    merged_auth_headers: dict[str, str] = {}
    requests: list[dict[str, Any]] = []
    seen_routes: set[tuple[str, str]] = set()

    for entry in entries:
        if len(requests) >= max_entries:
            break
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "").strip()
        method = str(req.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")) or _is_static_url(url):
            continue

        hdrs: dict[str, str] = {}
        for h in req.get("headers") or []:
            name = str(h.get("name") or "").strip()
            val = str(h.get("value") or "").strip()
            if not name or name.startswith(":") or name.lower() in _SKIP_REPLAY_HEADERS:
                continue
            hdrs[name] = val
            if name.lower() in _AUTH_HEADER_NAMES and val:
                merged_auth_headers[name] = val

        post_data = req.get("postData") or {}
        body_text = str(post_data.get("text") or "")[:8192]
        resp_content = str((resp.get("content") or {}).get("text") or "")[:4096]
        template, obj_ids = normalize_route_template(url)
        route_key = (method, f"{urlparse(url).netloc}{template}")
        if route_key in seen_routes and not obj_ids:
            continue
        seen_routes.add(route_key)
        requests.append(
            {
                "method": method,
                "url": url,
                "route_template": template,
                "object_ids": obj_ids,
                "headers": {k: v for k, v in hdrs.items() if k.lower() not in _AUTH_HEADER_NAMES},
                "body": body_text,
                "baseline_status": int(resp.get("status") or 0),
                "response_sample": resp_content,
            }
        )
    return {"format": "har", "headers": merged_auth_headers, "requests": requests}


def _parse_raw_http_request(raw_bytes: bytes) -> tuple[str, dict[str, str], str]:
    text = raw_bytes.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    if not body and "\n\n" in text:
        head, _, body = text.partition("\n\n")
    lines = head.splitlines()
    if not lines:
        return "GET", {}, ""
    method = lines[0].split(" ", 1)[0].strip().upper() or "GET"
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip()
        if k and k.lower() not in _SKIP_REPLAY_HEADERS:
            hdrs[k] = v
    return method, hdrs, body[:8192]


def _parse_burp_xml(raw_text: str, *, max_entries: int) -> dict[str, Any]:
    root = ET.fromstring(raw_text)
    merged_auth_headers: dict[str, str] = {}
    requests: list[dict[str, Any]] = []
    seen_routes: set[tuple[str, str]] = set()

    for item in root.findall(".//item"):
        if len(requests) >= max_entries:
            break
        url = (item.findtext("url") or "").strip()
        if not url.startswith(("http://", "https://")) or _is_static_url(url):
            continue

        req_el = item.find("request")
        method = (item.findtext("method") or "GET").strip().upper()
        hdrs: dict[str, str] = {}
        body_text = ""
        if req_el is not None and (req_el.text or "").strip():
            raw_req = (
                base64.b64decode(req_el.text.strip())
                if req_el.attrib.get("base64", "").lower() == "true"
                else req_el.text.encode("utf-8", errors="replace")
            )
            method, hdrs, body_text = _parse_raw_http_request(raw_req)

        for k, v in hdrs.items():
            if k.lower() in _AUTH_HEADER_NAMES and v:
                merged_auth_headers[k] = v

        resp_el = item.find("response")
        resp_sample = ""
        if resp_el is not None and (resp_el.text or "").strip():
            raw_resp = (
                base64.b64decode(resp_el.text.strip())
                if resp_el.attrib.get("base64", "").lower() == "true"
                else resp_el.text.encode("utf-8", errors="replace")
            )
            resp_text = raw_resp.decode("utf-8", errors="replace")
            _, _, resp_body = resp_text.partition("\r\n\r\n")
            resp_sample = (resp_body or resp_text)[:4096]

        status_raw = (item.findtext("status") or "0").strip()
        baseline_status = int(status_raw) if status_raw.isdigit() else 0
        template, obj_ids = normalize_route_template(url)
        route_key = (method, f"{urlparse(url).netloc}{template}")
        if route_key in seen_routes and not obj_ids:
            continue
        seen_routes.add(route_key)
        requests.append(
            {
                "method": method,
                "url": url,
                "route_template": template,
                "object_ids": obj_ids,
                "headers": {k: v for k, v in hdrs.items() if k.lower() not in _AUTH_HEADER_NAMES},
                "body": body_text,
                "baseline_status": baseline_status,
                "response_sample": resp_sample,
            }
        )
    return {"format": "burp_xml", "headers": merged_auth_headers, "requests": requests}


class DualAccountVault:
    """Local isolated storage for Account A / Account B sessions, headers, and captured APIs.

    Credential values stay strictly in this local vault file and are NEVER returned to the LLM.
    """

    def __init__(self, vault_dir: Path, scope_key: str = "default") -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        safe_key = re.sub(r"[^a-zA-Z0-9_.-]+", "_", scope_key or "default")[:64]
        self.path = self.vault_dir / f"dual_vault_{safe_key}.json"

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"account_a": self._empty_role(), "account_b": self._empty_role()}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("account_a", self._empty_role())
                data.setdefault("account_b", self._empty_role())
                return data
        except Exception:
            pass
        return {"account_a": self._empty_role(), "account_b": self._empty_role()}

    @staticmethod
    def _empty_role() -> dict[str, Any]:
        return {"label": "", "headers": {}, "canaries": [], "requests": []}

    def save(self, data: dict[str, Any]) -> None:
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def upsert_role(
        self,
        role: str,
        *,
        label: str = "",
        headers: dict[str, str] | None = None,
        requests: list[dict[str, Any]] | None = None,
        explicit_canaries: list[str] | None = None,
        replace_requests: bool = False,
    ) -> dict[str, Any]:
        if role not in ("account_a", "account_b"):
            raise ValueError("role must be 'account_a' or 'account_b'")
        data = self.load()
        slot = data.setdefault(role, self._empty_role())
        if label:
            slot["label"] = label
        if headers:
            # A new login replaces the previous credential set. Header names are
            # case-insensitive (Cookie/cookie are the same header), so never keep
            # both spellings or stale auth tokens from an earlier identity.
            merged: dict[str, str] = {}
            for k, v in headers.items():
                key, value = str(k).strip(), str(v).strip()
                if not key or not value:
                    continue
                for old_key in [name for name in merged if name.lower() == key.lower()]:
                    del merged[old_key]
                merged[key] = value
            slot["headers"] = merged
        if requests is not None:
            if replace_requests:
                slot["requests"] = list(requests)[:200]
            else:
                existing = list(slot.get("requests") or [])
                seen = {(r.get("method"), r.get("url")) for r in existing}
                for r in requests:
                    k = (r.get("method"), r.get("url"))
                    if k not in seen:
                        existing.append(r)
                        seen.add(k)
                slot["requests"] = existing[:200]
        slot["canaries"] = extract_private_canaries(
            slot.get("headers") or {},
            slot.get("requests") or [],
            explicit_canaries=list(explicit_canaries or []),
        )
        self.save(data)
        return self.redacted_summary(data)

    def redacted_summary(self, data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Safe summary for LLM / UI: header NAMES only, zero secret values."""
        state = data if data is not None else self.load()
        out: dict[str, Any] = {}
        for role in ("account_a", "account_b"):
            slot = state.get(role) or self._empty_role()
            reqs = list(slot.get("requests") or [])
            with_ids = sum(1 for r in reqs if r.get("object_ids"))
            out[role] = {
                "configured": bool(slot.get("headers")),
                "label": slot.get("label") or role,
                "auth_header_names": sorted((slot.get("headers") or {}).keys()),
                "captured_endpoints": len(reqs),
                "endpoints_with_object_ids": with_ids,
                "canaries_count": len(slot.get("canaries") or []),
            }
        out["burp_proxy_8080_listening"] = is_burp_proxy_listening()
        out["burp_executable"] = find_burp_executable() or ""
        return out
