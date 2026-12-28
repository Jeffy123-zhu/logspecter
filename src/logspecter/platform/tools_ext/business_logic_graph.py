"""基于协议与行为确定性特征的业务流状态图谱插件（零硬编码多语言词典）。

构图依据严格来自 HTTP 协议与行为信号，不依赖任何英文/法文/拼音 URL 关键词猜测：
- 节点特征：HTTP 方法（写操作 vs 只读）、认证上下文（anon / authenticated role）、
  协议强信号（multipart/form-data 上传、Content-Disposition 附件下载、Set-Cookie / CSRF 变更、201/204/302 状态变更）、
  可选 semantic_stage（仅在调用方或 Agent 显式提供时保留，工具层不臆测）。
- 转移边：优先从真实 Referer 关系与请求时间序（timestamp / 序列顺序）构建真实调用链。
- 异常检测：匿名写/状态变更、匿名文件传输、同端点跨角色（anon 与已登录均 2xx）越权重叠。
"""

from __future__ import annotations

import re
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.tools import BaseTool, ToolContext

_ANON_REALMS = frozenset({"", "anon", "anonymous", "public", "default", "unauthenticated"})
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DOWNLOAD_MIMES = ("application/octet-stream", "application/zip", "application/pdf", "text/csv")


def _parse_method_path(raw: str) -> tuple[str, str]:
    text = str(raw or "").strip()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)[ \t]+(\S.*)$", text, re.IGNORECASE)
    if m:
        method, rest = m.group(1).upper(), m.group(2).strip()
    else:
        method, rest = "GET", text
    if "://" in rest:
        parsed = urlparse(rest)
        path = parsed.path or "/"
        if parsed.query:
            # 保留非 REST RPC 动作参数（如 ?cmd=102 / ?action=...），去掉纯值噪声
            rpc_keys = [
                kv
                for kv in parsed.query.split("&")
                if kv.split("=", 1)[0].lower() in {"cmd", "action", "op", "method", "func"}
            ]
            if rpc_keys:
                path = f"{path}?{'&'.join(rpc_keys)}"
    else:
        base, _, qs = rest.partition("?")
        path = base or "/"
        if qs:
            rpc_keys = [
                kv
                for kv in qs.split("&")
                if kv.split("=", 1)[0].lower() in {"cmd", "action", "op", "method", "func"}
            ]
            if rpc_keys:
                path = f"{path}?{'&'.join(rpc_keys)}"
    return method, path


def _extract_behavioral_tags(item: dict[str, Any], method: str) -> list[str]:
    tags: list[str] = []
    tags.append("write_op" if method in _WRITE_METHODS else "read_op")

    req_ct = str(item.get("content_type") or item.get("request_content_type") or "").lower()
    resp_ct = str(item.get("response_content_type") or item.get("mime_type") or "").lower()
    resp_cd = str(item.get("content_disposition") or "").lower()
    status_code = int(item.get("status_code") or 0)

    if "multipart/form-data" in req_ct:
        tags.append("multipart_upload")
    if "attachment" in resp_cd or any(m in resp_ct for m in _DOWNLOAD_MIMES):
        tags.append("file_download")
    if bool(item.get("sets_cookie")) or bool(item.get("has_csrf")) or status_code in {201, 204}:
        tags.append("state_mutation")
    if method in _WRITE_METHODS and status_code in {302, 303, 307}:
        tags.append("post_redirect")
    return tags


def build_behavioral_flow_graph(events: list[dict[str, Any]]) -> dict[str, Any]:
    """基于真实 HTTP 协议特征、Referer 与时间序构建确定性业务流图谱。"""
    nodes: list[dict[str, Any]] = []
    node_by_key: dict[str, dict[str, Any]] = {}
    roles_seen: set[str] = set()
    # (method, path) -> dict[role, list[status_code]]
    endpoint_roles: dict[str, dict[str, list[int]]] = {}
    ordered_keys: list[tuple[str, str]] = []  # (role, node_key)

    for idx, item in enumerate(events):
        raw_loc = str(
            item.get("endpoint") or item.get("location") or item.get("path") or ""
        ).strip()
        if not raw_loc:
            continue
        parsed_method, path = _parse_method_path(raw_loc)
        method = str(item.get("method") or "").strip().upper() or parsed_method
        role = str(item.get("role") or item.get("auth_realm") or "anon").strip().lower() or "anon"
        status_code = int(item.get("status_code") or 0)
        referer = str(item.get("referer") or "").strip()
        semantic_stage = str(item.get("semantic_stage") or "").strip()
        tags = _extract_behavioral_tags(item, method)

        roles_seen.add(role)
        ep_id = f"{method} {path}"
        node_key = f"{role}|{ep_id}"
        endpoint_roles.setdefault(ep_id, {}).setdefault(role, []).append(status_code)

        if node_key not in node_by_key:
            rec: dict[str, Any] = {
                "id": node_key,
                "method": method,
                "path": path,
                "role": role,
                "status_code": status_code,
                "signals": tags,
                "seq": idx,
            }
            if semantic_stage:
                rec["semantic_stage"] = semantic_stage
            node_by_key[node_key] = rec
            nodes.append(rec)
        else:
            existing = node_by_key[node_key]
            for t in tags:
                if t not in existing["signals"]:
                    existing["signals"].append(t)

        ordered_keys.append((role, node_key))

        # 显式 Referer 边
        if referer:
            _, ref_path = _parse_method_path(referer)
            ref_match = next(
                (n["id"] for n in nodes if n["role"] == role and n["path"] == ref_path),
                f"{role}|GET {ref_path}",
            )
            node_by_key[node_key].setdefault("_referers", []).append(ref_match)

    # 构建转移边：Referer 强边 + 同角色真实时间序边
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_edge(src: str, dst: str, kind: str) -> None:
        if src == dst:
            return
        k = (src, dst, kind)
        if k not in seen_edges:
            seen_edges.add(k)
            edges.append({"from": src, "to": dst, "kind": kind})

    for n in nodes:
        for ref_src in n.pop("_referers", []):
            _add_edge(ref_src, n["id"], "referer")

    last_by_role: dict[str, str] = {}
    for role, nkey in ordered_keys:
        prev = last_by_role.get(role)
        if prev and prev != nkey:
            _add_edge(prev, nkey, "sequence")
        last_by_role[role] = nkey

    # 确定性协议/行为异常检测
    anomalies: list[dict[str, Any]] = []
    for n in nodes:
        is_anon = n["role"] in _ANON_REALMS
        sigs = set(n["signals"])
        ep = f"{n['method']} {n['path']}"

        if is_anon and ("multipart_upload" in sigs or "file_download" in sigs):
            anomalies.append(
                {
                    "type": "unauthenticated_file_transfer",
                    "severity": "high" if "multipart_upload" in sigs else "medium",
                    "endpoint": ep,
                    "role": n["role"],
                    "signals": sorted(sigs),
                }
            )
        elif is_anon and ("write_op" in sigs or "state_mutation" in sigs):
            anomalies.append(
                {
                    "type": "anon_write_or_state_mutation",
                    "severity": "medium",
                    "endpoint": ep,
                    "role": n["role"],
                    "signals": sorted(sigs),
                }
            )

    for ep, role_map in endpoint_roles.items():
        anon_ok = any(
            any(200 <= sc < 300 for sc in codes)
            for r, codes in role_map.items()
            if r in _ANON_REALMS
        )
        auth_ok = any(
            any(200 <= sc < 300 for sc in codes)
            for r, codes in role_map.items()
            if r not in _ANON_REALMS
        )
        if anon_ok and auth_ok:
            anomalies.append(
                {
                    "type": "cross_role_2xx_overlap",
                    "severity": "high",
                    "endpoint": ep,
                    "roles": sorted(role_map),
                    "signals": ["anon_2xx", "auth_2xx"],
                }
            )

    return {
        "node_count": len(nodes),
        "edge_count": len(edges),
        "roles": sorted(roles_seen),
        "nodes": nodes[:50],
        "edges": edges[:80],
        "anomalies": anomalies[:30],
    }


class BusinessLogicGraphTool(BaseTool):
    name: ClassVar[str] = "business_logic_graph"
    category: ClassVar[str] = "evidence"
    description: ClassVar[str] = (
        "基于 HTTP 协议与行为确定性特征的业务流图谱工具（零语言/词典假设）。"
        "从弱信号或显式事件序列中提取真实 Referer/时间序转移边、写操作、multipart 上传、Content-Disposition 下载、"
        "状态码/Cookie/CSRF 变更与跨角色 2xx 重叠，并支持将节点持久化到 exploration 图谱。"
    )
    description_zh: ClassVar[str] = (
        "基于 HTTP 协议特征（上传/下载/状态变更/Referer/时间序/角色差异）构建业务流图谱，不依赖 URL 英文词典。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "engagement_id": {
                "type": "string",
                "default": "",
                "description": "评估任务 ID（自动从 weak_signals 提取带协议证据的请求序列）",
            },
            "events": {
                "type": "array",
                "items": {"type": "object"},
                "default": [],
                "description": (
                    "显式有序请求事件列表，每项支持 method, endpoint, role, status_code, "
                    "content_type, response_content_type, content_disposition, referer, sets_cookie, has_csrf, semantic_stage(可选)"
                ),
            },
            "persist_to_graph": {
                "type": "boolean",
                "default": True,
                "description": "是否将业务流节点与边写入 exploration 图谱",
            },
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        engagement_id = str(args.get("engagement_id") or "").strip()
        collected: list[dict[str, Any]] = [
            e for e in (args.get("events") or args.get("endpoints") or []) if isinstance(e, dict)
        ]

        if engagement_id and ctx.db is not None:
            try:
                signals = ctx.db.list_weak_signals(engagement_id=engagement_id, limit=200)
                for sig in reversed(signals):
                    loc = str(sig.get("location") or "").strip()
                    if not loc:
                        continue
                    ev = sig.get("evidence") if isinstance(sig.get("evidence"), dict) else {}
                    collected.append(
                        {
                            "endpoint": loc,
                            "method": ev.get("method") or "",
                            "role": str(sig.get("auth_realm") or "anon"),
                            "status_code": ev.get("status_code") or 0,
                            "response_content_type": ev.get("mime_type") or "",
                            "content_type": ev.get("content_type") or "",
                            "content_disposition": ev.get("content_disposition") or "",
                            "referer": ev.get("referer") or "",
                            "sets_cookie": bool(ev.get("sets_cookie")),
                            "has_csrf": bool(ev.get("has_csrf")),
                        }
                    )
            except Exception:
                pass

        if not collected:
            return {
                "status": "error",
                "tool": self.name,
                "error": "未提供 events 且指定任务暂无可构图的弱信号。",
            }

        graph = build_behavioral_flow_graph(collected)

        if bool(args.get("persist_to_graph", True)) and engagement_id and ctx.db is not None:
            try:
                for n in graph["nodes"][:30]:
                    ctx.db.upsert_graph_node(
                        engagement_id,
                        "exploration",
                        f"flow:{n['id']}",
                        node_type="behavioral_flow",
                        label=f"{n['role']}:{n['method']} {n['path']}"[:48],
                        status="active",
                        metadata={"signals": n["signals"], "status_code": n["status_code"]},
                    )
                for ed in graph["edges"][:50]:
                    ctx.db.add_graph_edge(
                        engagement_id,
                        "exploration",
                        f"flow:{ed['from']}",
                        f"flow:{ed['to']}",
                        label=ed["kind"],
                    )
            except Exception:
                pass

        return {
            "status": "success",
            "tool": self.name,
            "engagement_id": engagement_id,
            **graph,
        }

    def is_installed(self) -> bool:
        return True
