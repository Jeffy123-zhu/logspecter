"""Lightweight engagement policy gate.

This module intentionally stays small: it is *not* a workflow engine.  It only
answers deterministic questions used by three choke points:

1. outbound request / asset selection (http_replay, param_probe, list_assets)
2. response-side internal SSO / hard 401 parking
3. report_finding / Critic / git_clone_repo admission

Policies are persisted on the engagement as JSON and can be loaded from
``profiles/<program>.json``.
"""

from __future__ import annotations

import contextlib
import fnmatch
import ipaddress
import json
import re
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_PROFILE_DIR = Path(__file__).with_name("profiles")
_PROFILE_NAME_RE = re.compile(r"^[a-z0-9_]{1,60}$")


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


#: 目标框里常被写成人话，例如 "apple.com (public-facing Apple-owned web services)"。
#: 匹配器只认裸主机名，所以先把说明尾巴切掉，否则整串既不等于域名也匹配不上通配符，
#: 目标会静默地掉出 scope（表现为工具返回 blocked_by_policy）。
_DESCRIPTION_CUT_RE = re.compile(r"[\s(\[<{]")


def _strip_description(value: str) -> str:
    """切掉第一个空白或开括号之后的人类说明文字。

    必须先 ``strip()`` 再切：否则 "  https://x/path" 这种带前导空格的写法会在第一个
    空白处被切成空串。
    """
    text = str(value or "").strip()
    return _DESCRIPTION_CUT_RE.split(text, 1)[0].strip()


def _split_targets(value: str) -> list[str]:
    """把一条 target 拆成若干条目：先按逗号/分号切，再各自去掉说明尾巴。"""
    out: list[str] = []
    for part in re.split(r"[,;]+", str(value or "")):
        cleaned = _strip_description(part)
        if cleaned:
            out.append(cleaned)
    return out


def normalize_host(value: str) -> str:
    text = _strip_description(str(value or "")).lower()
    if not text:
        return ""
    if "://" in text:
        text = urlparse(text).hostname or ""
    elif text.startswith("//"):
        text = urlparse("http:" + text).hostname or ""
    else:
        with contextlib.suppress(ValueError):
            text = urlparse("//" + text).hostname or text
    text = text.split("/")[0].split("@")[-1].split(":")[0].strip(".")
    return text.lower()


def path_of(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return "/"
    if "://" in text or text.startswith("//"):
        try:
            return urlparse(text).path or "/"
        except ValueError:
            return "/"
    return text.split("?", 1)[0].split("#", 1)[0] or "/"


def _host_matches(pattern: str, host: str) -> bool:
    pat = _strip_description(str(pattern or "")).lower().rstrip(".")
    target = normalize_host(host)
    if not pat or not target:
        return False
    if pat.startswith("*."):
        suffix = pat[2:]
        return target == suffix or target.endswith("." + suffix)
    return fnmatch.fnmatch(target, pat)


def host_in_scope(host: str, target_paths: list[str] | tuple[str, ...]) -> bool:
    candidate = normalize_host(host)
    if not candidate:
        return False
    if candidate in {"127.0.0.1", "localhost", "::1"}:
        return True
    for target in target_paths or []:
        for raw in _split_targets(target):
            if not raw:
                continue
            # local paths / CIDRs are not live-host mappings
            if raw.startswith("/") or raw.startswith(".") or "\\" in raw:
                continue
            if "/" in raw and not raw.startswith(("http://", "https://")):
                with contextlib.suppress(ValueError):
                    network = ipaddress.ip_network(raw, strict=False)
                    if ipaddress.ip_address(candidate) in network:
                        return True
                continue
            if raw.startswith(("http://", "https://", "//")):
                base = normalize_host(raw)
                if base and (candidate == base or candidate.endswith("." + base)):
                    return True
                continue
            if "*" in raw:
                if _host_matches(raw, candidate):
                    return True
                continue
            try:
                ipaddress.ip_address(candidate)
                if candidate == normalize_host(raw):
                    return True
                continue
            except ValueError:
                pass
            base = normalize_host(raw)
            if base and (candidate == base or candidate.endswith("." + base)):
                return True
    return False


@dataclass
class EngagementPolicy:
    program: str = ""
    auth_mode: str = "unauthenticated_only"
    exclude_hosts: list[str] = field(default_factory=list)
    oos_endpoints: list[str] = field(default_factory=list)
    oos_categories: list[str] = field(default_factory=list)
    internal_sso_markers: list[str] = field(default_factory=list)
    max_consecutive_401_per_host: int = 4
    whitebox_require_live_host_mapping: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> EngagementPolicy:
        data = raw if isinstance(raw, dict) else {}
        try:
            max_401 = int(data.get("max_consecutive_401_per_host", 4))
        except (TypeError, ValueError):
            max_401 = 4
        return cls(
            program=str(data.get("program") or "")[:80],
            auth_mode=str(data.get("auth_mode") or "unauthenticated_only")[:40],
            exclude_hosts=_as_list(data.get("exclude_hosts")),
            oos_endpoints=_as_list(data.get("oos_endpoints")),
            oos_categories=[c.lower() for c in _as_list(data.get("oos_categories"))],
            internal_sso_markers=[m.lower() for m in _as_list(data.get("internal_sso_markers"))],
            max_consecutive_401_per_host=max(1, min(20, max_401)),
            whitebox_require_live_host_mapping=bool(
                data.get("whitebox_require_live_host_mapping", False)
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def enabled(self) -> bool:
        return bool(
            self.program
            or self.exclude_hosts
            or self.oos_endpoints
            or self.oos_categories
            or self.whitebox_require_live_host_mapping
        )

    def host_excluded(self, host: str) -> bool:
        target = normalize_host(host)
        return any(_host_matches(pattern, target) for pattern in self.exclude_hosts)

    def path_oos(self, path: str) -> bool:
        candidate = path_of(path).rstrip("/") or "/"
        for raw in self.oos_endpoints:
            pattern = path_of(raw).rstrip("/") or "/"
            if candidate == pattern or candidate.startswith(pattern + "/"):
                return True
        return False

    def category_oos(self, *values: str) -> bool:
        haystack = " ".join(str(v or "").lower().replace("-", "_") for v in values)
        for category in self.oos_categories:
            normalized = category.replace("-", "_").strip()
            if normalized and normalized in haystack:
                return True
        return False

    def internal_sso(self, location: str) -> bool:
        low = str(location or "").lower()
        return bool(low) and any(marker in low for marker in self.internal_sso_markers)

    def finding_policy_reason(self, location: str, *categories: str) -> str:
        if self.path_oos(location):
            return f"OOS endpoint: {path_of(location)}"
        if self.category_oos(*categories):
            return "OOS category (DoS/rate-limit/headers/version/dir-listing)"
        return ""


class RuntimePolicyStore:
    """Per-engagement in-memory parked hosts and 401/403 wall counters."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._parked: dict[str, dict[str, str]] = {}
        self._auth_hits: dict[tuple[str, str], set[str]] = {}

    def is_parked(self, engagement_id: str, host: str) -> bool:
        with self._lock:
            return normalize_host(host) in self._parked.get(engagement_id, {})

    def parked_hosts(self, engagement_id: str) -> dict[str, str]:
        with self._lock:
            return dict(self._parked.get(engagement_id, {}))

    def park(self, engagement_id: str, host: str, reason: str) -> None:
        target = normalize_host(host)
        if not engagement_id or not target:
            return
        with self._lock:
            self._parked.setdefault(engagement_id, {})[target] = reason[:240]

    def clear(self, engagement_id: str) -> None:
        with self._lock:
            self._parked.pop(engagement_id, None)
            for key in [k for k in self._auth_hits if k[0] == engagement_id]:
                self._auth_hits.pop(key, None)

    def observe_response(
        self,
        policy: EngagementPolicy,
        engagement_id: str,
        url: str,
        status_code: int,
        headers: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Park a host on internal-SSO redirect or repeated 401/403 walls."""
        if not engagement_id or not policy.enabled or policy.auth_mode != "unauthenticated_only":
            return {}
        host = normalize_host(url)
        if not host:
            return {}
        headers = headers or {}
        location = ""
        for key, value in headers.items():
            if str(key).lower() == "location":
                location = str(value)
                break
        if policy.internal_sso(location):
            self.park(engagement_id, host, "internal SSO redirect")
            return {
                "host_parked": True,
                "parked_host": host,
                "policy_reason": "internal SSO redirect",
            }
        if int(status_code or 0) not in {401, 403}:
            return {}
        path = path_of(url)
        with self._lock:
            hits = self._auth_hits.setdefault((engagement_id, host), set())
            hits.add(path)
            count = len(hits)
        if count >= policy.max_consecutive_401_per_host:
            self.park(engagement_id, host, f"hard 401/403 wall ({count} endpoints)")
            return {
                "host_parked": True,
                "parked_host": host,
                "policy_reason": f"hard 401/403 wall ({count} endpoints)",
            }
        return {"auth_wall_count": count}


PARKED = RuntimePolicyStore()


def load_profile(name: str) -> dict[str, Any]:
    clean = str(name or "").strip().lower()
    if not _PROFILE_NAME_RE.match(clean):
        raise ValueError(f"非法 policy profile: {name!r}")
    path = _PROFILE_DIR / f"{clean}.json"
    if not path.is_file():
        available = sorted(p.stem for p in _PROFILE_DIR.glob("*.json"))
        raise ValueError(f"未找到 policy profile: {clean}; available={available}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"policy profile 必须是 JSON object: {path}")
    return data


def build_policy(profile: str = "", overrides: dict[str, Any] | None = None) -> EngagementPolicy:
    data: dict[str, Any] = {}
    if profile:
        data.update(load_profile(profile))
    if isinstance(overrides, dict):
        data.update(overrides)
    return EngagementPolicy.from_dict(data)


def policy_for_engagement(ctx: Any) -> EngagementPolicy:
    return policy_for_engagement_id(
        getattr(ctx, "db", None), str(getattr(ctx, "engagement_id", "") or "")
    )


def policy_for_engagement_id(db: Any, engagement_id: str) -> EngagementPolicy:
    if not engagement_id or db is None:
        return EngagementPolicy()
    try:
        eng = db.get_engagement(engagement_id)
    except Exception:
        return EngagementPolicy()
    if not eng:
        return EngagementPolicy()
    return EngagementPolicy.from_dict(eng.get("policy") if isinstance(eng, dict) else None)


def url_block_reason(policy: EngagementPolicy, engagement_id: str, url: str) -> str:
    if not policy.enabled:
        return ""
    host = normalize_host(url)
    if host and policy.host_excluded(host):
        return f"excluded host: {host}"
    if host and PARKED.is_parked(engagement_id, host):
        return f"host parked: {host}"
    if policy.path_oos(url):
        return f"OOS endpoint: {path_of(url)}"
    return ""


def asset_policy_blocked(policy: EngagementPolicy, engagement_id: str, value: str) -> str:
    host = normalize_host(value)
    if host and policy.host_excluded(host):
        return f"excluded host: {host}"
    if host and PARKED.is_parked(engagement_id, host):
        return f"host parked: {host}"
    return ""


def blocked_result(tool: str, reason: str, **extra: Any) -> dict[str, Any]:
    return {
        "status": "blocked_by_policy",
        "tool": tool,
        "exit_code": 3,
        "blocked_by_policy": True,
        "reason": reason,
        **extra,
    }


_SCOPE_TOOL_ARGS: dict[str, tuple[str, ...]] = {
    "http_replay": ("url", "requests"),
    "param_probe": ("url",),
    "asset_discover": ("domain",),
    "url_harvest": ("target",),
    "browser_inspect": ("url", "target"),
    "browser_capture": ("url", "target"),
    "js_api_extract": ("target", "url"),
    "js_bundle_diff": ("url", "target"),
    "schema_parse": ("url", "openapi_url", "graphql_url"),
    "auth_matrix": ("url", "base_url", "endpoints"),
    "nuclei_targeted": ("target",),
    "nmap_scan": ("target",),
    "cloud_bucket_enum": ("domain",),
    "passive_asset_intel": ("domain", "ip"),
    "dual_account_bola": ("start_url",),
    "browser_interact": ("url",),
    "subdomain_takeover_check": ("hosts", "host"),
    "race_condition_probe": ("url",),
    "ws_probe": ("url",),
    "injection_diff_probe": ("url",),
    "dom_xss_taint_probe": ("url",),
}


def _scope_values(tool: str, args: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for key in _SCOPE_TOOL_ARGS.get(tool, ()):
        raw = args.get(key)
        if isinstance(raw, str) and raw.strip():
            values.append(raw.strip())
        elif isinstance(raw, list):
            for item in raw:
                if isinstance(item, str) and item.strip():
                    values.append(item.strip())
                elif isinstance(item, dict):
                    for sub in ("url", "target", "endpoint"):
                        if str(item.get(sub) or "").strip():
                            values.append(str(item[sub]).strip())
                            break
    return values


def tool_scope_reason(tool: str, args: dict[str, Any], ctx: Any) -> str:
    """Fail-closed guard against cross-engagement/cross-scope tool calls."""
    engagement_id = str(getattr(ctx, "engagement_id", "") or "")
    db = getattr(ctx, "db", None)
    if not engagement_id or db is None:
        return ""
    if tool not in _SCOPE_TOOL_ARGS:
        return ""
    try:
        eng = db.get_engagement(engagement_id)
    except Exception:
        return ""
    if not eng:
        return ""
    targets = list(eng.get("target_paths") or [])
    if not targets:
        return ""
    for value in _scope_values(tool, args):
        if "{{vault:" in value or "{{" in value:
            # opaque handles are validated by the Vault's own scope/host binding
            continue
        if value.startswith(("/", ".")) or "\\" in value:
            continue
        host = normalize_host(value)
        if not host:
            continue
        if not host_in_scope(host, targets):
            return f"target outside current task scope: {host}"
    return ""
