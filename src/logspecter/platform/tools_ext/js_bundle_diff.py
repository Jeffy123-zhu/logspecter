"""前端 JS Bundle 格式化快照与增量 Diff 监控插件（js_bundle_diff）。

定期或按需拉取目标前端 JS Bundle（或本地 JS 构建产物）：
1. 通过内置零依赖 JS 格式化器（Beautify）规范化缩进换行并落盘至 ``workspace/js_snapshots/``；
2. 提取三类高价值前端变更面：API 路由、请求参数名、内部权限/角色字段；
3. 剥离构建 Hash 对齐历史快照（``js_bundle_snapshots``）执行集合增量对比与行级 Diff，
   输出新增路由、未公开参数与新增权限/角色字段的增量报告。
"""

from __future__ import annotations

import difflib
import hashlib
import importlib.util
import re
import uuid
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urljoin, urlparse, urlunparse

from logspecter.platform.db import normalize_root_domain
from logspecter.platform.tools import BaseTool, ToolContext, redact_text_with_logspecter
from logspecter.platform.tools_ext.http_replay import _EXTERNAL_JS_RE, load_httpx
from logspecter.platform.tools_ext.js_api_extract import extract_endpoints_from_js

_HASH_SEGMENT_RE = re.compile(r"([.-])([0-9a-f]{6,32}|[A-Za-z0-9_-]{8,16})(?=\.(?:m?js)$)", re.I)
_QUERY_PARAM_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{1,40})=")
_OBJ_BLOCK_PARAM_RE = re.compile(
    r"\b(?:params|query|data|payload|headers|body)\s*:\s*\{([^{}]{1,600})\}",
    re.DOTALL,
)
_JSON_STRINGIFY_BLOCK_RE = re.compile(
    r"JSON\.stringify\s*\(\s*\{([^{}]{1,600})\}",
    re.DOTALL,
)
_OBJ_KEY_RE = re.compile(
    r"""(?:^|[,{]\s*)(?:["']([A-Za-z_][A-Za-z0-9_.-]{1,40})["']|([A-Za-z_][A-Za-z0-9_]{1,40}))\s*:"""
)
_APPEND_PARAM_RE = re.compile(
    r"""(?:formData|searchParams|urlParams|params)\.(?:append|set)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_.-]{1,40})["']""",
    re.IGNORECASE,
)

_ROLE_CONST_RE = re.compile(
    r"""["']((?:ROLE|PERM|SCOPE|AUTH|PRIV)_[A-Z0-9_]{2,40}|(?:super_?admin|admin|internal_?staff|moderator|operator|auditor|owner))["']""",
    re.IGNORECASE,
)
_ROLE_FLAG_RE = re.compile(
    r"\b(is_?[A-Z][A-Za-z0-9_]{2,30}|can_?[A-Z][A-Za-z0-9_]{2,30}|has(?:Permission|Role|Scope|Access)\s*\(\s*[\"'][^\"']{1,60}[\"']\))",
)
_ROLE_ARRAY_RE = re.compile(
    r"\b(?:roles?|permissions?|scopes?|privileges?|authorities)\s*:\s*\[([^\]]{1,400})\]",
    re.IGNORECASE,
)
_QUOTED_TOKEN_RE = re.compile(r"""["']([A-Za-z0-9_.:-]{2,50})["']""")

_MAX_REMOTE_BYTES = 1_572_864
_STREAM_CHUNK_SIZE = 16384
_MAX_DIFF_CHARS = 3000


def normalize_bundle_identity(raw_url: str) -> str:
    """规范化 JS 产物标识：剥离构建指纹 Hash，使不同发布版本的同名 Bundle 可以跨周期对齐。"""
    val = (raw_url or "").strip()
    if "://" not in val:
        return _HASH_SEGMENT_RE.sub(r"\1<hash>", val)
    parsed = urlparse(val)
    norm_path = _HASH_SEGMENT_RE.sub(r"\1<hash>", parsed.path)
    return urlunparse(parsed._replace(path=norm_path, query="", fragment=""))


def beautify_js(raw_js: str, *, max_chars: int = 800_000) -> str:
    """零依赖轻量 JS 格式化器：在保留字符串字面量的前提下按语句与括号缩进换行。"""
    text = (raw_js or "")[:max_chars]
    if not text:
        return ""

    out: list[str] = []
    indent = 0
    in_quote: str | None = None
    escaped = False
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if in_quote is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch in ('"', "'", "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "{":
            indent = min(12, indent + 1)
            out.append("{\n" + ("  " * indent))
            i += 1
            continue
        if ch == "}":
            indent = max(0, indent - 1)
            out.append("\n" + ("  " * indent) + "}")
            if i + 1 < n and text[i + 1] not in (";", ",", ")", "]", "\n", "\r"):
                out.append("\n" + ("  " * indent))
            i += 1
            continue
        if ch == ";":
            out.append(";\n" + ("  " * indent))
            i += 1
            continue
        if ch == "\r":
            i += 1
            continue
        if ch == "\n":
            out.append("\n" + ("  " * indent))
            i += 1
            continue

        out.append(ch)
        i += 1

    cleaned_lines = [line.rstrip() for line in "".join(out).splitlines() if line.strip()]
    return "\n".join(cleaned_lines)


def extract_js_surface(js_text: str, *, source_label: str) -> dict[str, list[str]]:
    """从格式化后的 JS 中提取 API 路由、请求参数名与内部权限/角色字段。"""
    ep_entries = extract_endpoints_from_js(
        js_text, source_label=source_label, include_external_urls=False
    )
    routes = sorted(
        {
            redact_text_with_logspecter(str(e.get("endpoint") or "").strip())
            for e in ep_entries
            if e.get("endpoint")
        }
    )

    params_set: set[str] = set()
    for m in _QUERY_PARAM_RE.finditer(js_text):
        params_set.add(m.group(1))
    for block_re in (_OBJ_BLOCK_PARAM_RE, _JSON_STRINGIFY_BLOCK_RE):
        for bm in block_re.finditer(js_text):
            for km in _OBJ_KEY_RE.finditer(bm.group(1)):
                key = km.group(1) or km.group(2)
                if key:
                    params_set.add(key)
    for m in _APPEND_PARAM_RE.finditer(js_text):
        params_set.add(m.group(1))

    roles_set: set[str] = set()
    for m in _ROLE_CONST_RE.finditer(js_text):
        roles_set.add(m.group(1))
    for m in _ROLE_FLAG_RE.finditer(js_text):
        roles_set.add(re.sub(r"\s+", "", m.group(1)))
    for m in _ROLE_ARRAY_RE.finditer(js_text):
        for qm in _QUOTED_TOKEN_RE.finditer(m.group(1)):
            roles_set.add(qm.group(1))

    return {
        "routes": routes[:300],
        "params": sorted(redact_text_with_logspecter(p) for p in params_set)[:200],
        "roles": sorted(redact_text_with_logspecter(r) for r in roles_set)[:150],
    }


class JsBundleDiffTool(BaseTool):
    name = "js_bundle_diff"
    category = "sast"
    description = (
        "Fetch and beautify frontend JS bundles into workspace snapshots, extract API routes, request "
        "parameter names, and internal role/permission identifiers, and diff against the latest stored "
        "snapshot (`js_bundle_snapshots`) to surface newly exposed routes, parameters, and privilege fields."
    )
    description_zh = (
        "前端 JS Bundle 增量比对插件：拉取并格式化 JS 产物落盘快照，专项提取新增上线的 API 路由、"
        "新增请求参数名及新暴露的内部权限/角色字段，输出增量变更报告。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 65
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "default": "",
                "description": "Remote http(s):// JS bundle URL or HTML page URL referencing .js bundles",
            },
            "target_path": {
                "type": "string",
                "default": "",
                "description": "Optional local .js file path for offline snapshot comparison",
            },
            "bundle_identity": {
                "type": "string",
                "default": "",
                "description": "Optional explicit logical bundle key for snapshot alignment",
            },
            "root_domain": {
                "type": "string",
                "default": "",
                "description": "Optional root domain override for snapshot grouping",
            },
            "max_bundles": {
                "type": "integer",
                "default": 5,
                "description": "Maximum number of JS bundles to process when given an HTML page (1-15)",
            },
            "timeout": {
                "type": "number",
                "default": 15,
                "description": "Per-request read timeout in seconds (3-20)",
            },
        },
        "required": [],
    }

    def is_installed(self) -> bool:
        return (
            importlib.util.find_spec("httpx") is not None
            or importlib.util.find_spec("httpx2") is not None
        )

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        rt = max(3.0, min(20.0, float(timeout)))
        return httpx_mod.Client(
            timeout=httpx_mod.Timeout(connect=min(6.0, rt), read=rt, write=8.0, pool=6.0),
            follow_redirects=True,
            trust_env=False,
            transport=httpx_mod.HTTPTransport(retries=0),
        )

    @staticmethod
    def _stream_get(client: Any, target_url: str) -> tuple[int, str, str]:
        chunks: list[bytes] = []
        total = 0
        with client.stream(
            "GET",
            target_url,
            headers={"User-Agent": "LogSpecter-JsBundleDiff/1.0"},
        ) as resp:
            ctype = str(resp.headers.get("content-type") or "").lower()
            for chunk in resp.iter_bytes(chunk_size=_STREAM_CHUNK_SIZE):
                if not chunk:
                    continue
                take = min(len(chunk), _MAX_REMOTE_BYTES - total)
                if take > 0:
                    chunks.append(chunk[:take])
                    total += take
                if total >= _MAX_REMOTE_BYTES:
                    break
            return int(resp.status_code), ctype, b"".join(chunks).decode("utf-8", errors="replace")

    def _process_single_bundle(
        self,
        *,
        raw_url: str,
        bundle_id: str,
        raw_js: str,
        root_domain: str,
        ctx: ToolContext,
    ) -> dict[str, Any]:
        beautified = beautify_js(raw_js)
        content_sha = hashlib.sha256(beautified.encode("utf-8", errors="replace")).hexdigest()

        snapshots_dir = ctx.workspace_root / "js_snapshots"
        snapshots_dir.mkdir(parents=True, exist_ok=True)
        snap_file = snapshots_dir / f"{uuid.uuid4().hex[:12]}.js"
        snap_file.write_text(beautified, encoding="utf-8")

        surface = extract_js_surface(beautified, source_label=bundle_id)
        routes = surface["routes"]
        params = surface["params"]
        roles = surface["roles"]

        prev = (
            ctx.db.get_latest_js_bundle_snapshot(bundle_id, root_domain=root_domain)
            if getattr(ctx, "db", None) is not None
            else None
        )
        is_baseline = prev is None

        if prev is not None:
            prev_routes = set(prev.get("routes") or [])
            prev_params = set(prev.get("params") or [])
            prev_roles = set(prev.get("roles") or [])
            new_routes = sorted(set(routes) - prev_routes)
            removed_routes = sorted(prev_routes - set(routes))
            new_params = sorted(set(params) - prev_params)
            new_roles = sorted(set(roles) - prev_roles)

            diff_preview = ""
            prev_path_str = str(prev.get("beautified_path") or "")
            if prev_path_str and Path(prev_path_str).is_file():
                prev_lines = (
                    Path(prev_path_str).read_text(encoding="utf-8", errors="replace").splitlines()
                )
                cur_lines = beautified.splitlines()
                diff_lines = list(
                    difflib.unified_diff(
                        prev_lines[:1500],
                        cur_lines[:1500],
                        fromfile=f"prev:{prev.get('id', '')}",
                        tofile=f"curr:{snap_file.name}",
                        n=2,
                        lineterm="",
                    )
                )
                diff_preview = self.redact_text("\n".join(diff_lines))[:_MAX_DIFF_CHARS]
        else:
            new_routes = list(routes)
            removed_routes = []
            new_params = list(params)
            new_roles = list(roles)
            diff_preview = ""

        diff_summary = {
            "is_baseline": is_baseline,
            "previous_snapshot_id": prev.get("id", "") if prev else "",
            "unchanged_content": bool(prev and prev.get("content_sha256") == content_sha),
            "new_routes": new_routes,
            "removed_routes": removed_routes,
            "new_params": new_params,
            "new_roles": new_roles,
        }

        saved_id = ""
        if getattr(ctx, "db", None) is not None:
            saved = ctx.db.save_js_bundle_snapshot(
                engagement_id=ctx.engagement_id,
                root_domain=root_domain,
                bundle_url=bundle_id,
                raw_url=raw_url,
                content_sha256=content_sha,
                beautified_path=str(snap_file),
                routes=routes,
                params=params,
                roles=roles,
                diff_summary=diff_summary,
            )
            saved_id = str(saved["id"])

        return {
            "snapshot_id": saved_id,
            "bundle_identity": bundle_id,
            "raw_url": self.redact_text(raw_url),
            "beautified_path": str(snap_file),
            "content_sha256": content_sha[:16],
            "is_baseline": is_baseline,
            "unchanged_content": diff_summary["unchanged_content"],
            "routes_count": len(routes),
            "params_count": len(params),
            "roles_count": len(roles),
            "new_routes": new_routes,
            "removed_routes": removed_routes,
            "new_params": new_params,
            "new_roles": new_roles,
            "diff_preview": diff_preview,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw_url = str(args.get("url") or "").strip()
        raw_path = str(args.get("target_path") or "").strip()
        if not raw_url and not raw_path:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "url 或 target_path 至少需提供一项",
            }

        explicit_identity = str(args.get("bundle_identity") or "").strip()
        root_domain = (
            normalize_root_domain(str(args.get("root_domain") or "").strip() or raw_url)
            or "workspace"
        )
        try:
            max_bundles = max(1, min(15, int(args.get("max_bundles", 5))))
        except (TypeError, ValueError):
            max_bundles = 5
        try:
            timeout = max(3.0, min(20.0, float(args.get("timeout", 15.0))))
        except (TypeError, ValueError):
            timeout = 15.0

        bundle_inputs: list[tuple[str, str, str]] = []  # (raw_url, bundle_identity, js_text)
        if raw_path:
            local_file = ctx.resolve_target(raw_path)
            if not local_file.is_file():
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error": f"文件不存在: {local_file}",
                }
            js_text = local_file.read_text(encoding="utf-8", errors="replace")
            b_id = explicit_identity or normalize_bundle_identity(local_file.name)
            bundle_inputs.append((str(local_file), b_id, js_text))
        else:
            parsed = urlparse(raw_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error": f"非法 url: {raw_url}",
                }
            if not self.is_installed():
                return {
                    "status": "unavailable",
                    "tool": self.name,
                    "exit_code": 127,
                    "error": f"宿主机未安装 `httpx`，安装建议: {self.install_hint}",
                }
            with self._build_client(timeout=timeout) as client:
                status, ctype, body = self._stream_get(client, raw_url)
                if status >= 400 or not body:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "exit_code": 1,
                        "error": f"拉取 {raw_url} 失败 (HTTP {status})",
                    }
                is_html = (
                    "html" in ctype
                    or "<html" in body[:500].lower()
                    or "<script" in body[:1500].lower()
                )
                if is_html and not parsed.path.lower().endswith((".js", ".mjs")):
                    script_urls: list[str] = []
                    for m in _EXTERNAL_JS_RE.finditer(body):
                        src = m.group(1).strip()
                        if not src or src.startswith("data:"):
                            continue
                        abs_js = urljoin(raw_url, src)
                        if abs_js not in script_urls:
                            script_urls.append(abs_js)
                    for js_u in script_urls[:max_bundles]:
                        try:
                            s_code, _, s_body = self._stream_get(client, js_u)
                            if s_code < 400 and s_body.strip():
                                b_id = explicit_identity or normalize_bundle_identity(js_u)
                                bundle_inputs.append((js_u, b_id, s_body))
                        except Exception:
                            continue
                else:
                    b_id = explicit_identity or normalize_bundle_identity(raw_url)
                    bundle_inputs.append((raw_url, b_id, body))

        if not bundle_inputs:
            return {
                "status": "success",
                "tool": self.name,
                "exit_code": 0,
                "root_domain": root_domain,
                "bundles_processed": 0,
                "has_changes": False,
                "reports": [],
                "totals": {"new_routes_count": 0, "new_params_count": 0, "new_roles_count": 0},
                "findings_count": 0,
            }

        reports: list[dict[str, Any]] = []
        total_new_routes = 0
        total_new_params = 0
        total_new_roles = 0
        has_incremental_changes = False

        for r_url, b_id, js_txt in bundle_inputs:
            rep = self._process_single_bundle(
                raw_url=r_url,
                bundle_id=b_id,
                raw_js=js_txt,
                root_domain=root_domain,
                ctx=ctx,
            )
            reports.append(rep)
            if not rep["is_baseline"] and (
                rep["new_routes"] or rep["new_params"] or rep["new_roles"]
            ):
                has_incremental_changes = True
            total_new_routes += len(rep["new_routes"])
            total_new_params += len(rep["new_params"])
            total_new_roles += len(rep["new_roles"])

        findings_count = total_new_routes + total_new_params + total_new_roles
        res: dict[str, Any] = {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "root_domain": root_domain,
            "bundles_processed": len(reports),
            "has_changes": has_incremental_changes,
            "reports": reports,
            "totals": {
                "new_routes_count": total_new_routes,
                "new_params_count": total_new_params,
                "new_roles_count": total_new_roles,
            },
            "findings_count": findings_count,
        }
        if total_new_routes > 0:
            res["next_tool_hints"] = [
                {
                    "tool": "arch_radar",
                    "reason": (
                        "js_bundle_diff 提取出前端新增 API 路由/参数/权限字段，建议调用 arch_radar "
                        "对新增入口执行架构边界分类并沉淀至弱信号表。"
                    ),
                }
            ]
        return res
