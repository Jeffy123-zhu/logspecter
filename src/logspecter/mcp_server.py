"""LogSpecter 零依赖 stdio MCP Server（JSON-RPC 2.0）。

让 Claude Code / Cursor / Antigravity / 任意 MCP 客户端直接调用 LogSpecter：
- ``scan_text``：扫描文本、LLM 对话记录或配置片段中的泄露凭据（默认脱敏返回）
- ``scan_path``：流式扫描本地日志文件或目录
- ``redact_text``：对发往 LLM 或外发的日志/文本执行一键凭据脱敏
- ``query_specterql``：执行 SpecterQL 查询分析日志或报告
- ``blast_radius``：对 CloudTrail / K8s Audit 日志执行跨日志爆炸半径推演

用法：``logspecter mcp``（通过标准输入/输出通信，零网络外联）。
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from typing import Any, TextIO

from logspecter import __version__, engine, ingest
from logspecter import redact as redact_mod
from logspecter.blast_radius import analyze_blast_radius, load_audit_events
from logspecter.rules import RuleSet, load_ruleset
from logspecter.scanner import Scanner, ScanOptions
from logspecter.specterql import SpecterQLError, evaluate, parse

__all__ = [
    "MCP_PROTOCOL_VERSION",
    "PLATFORM_TOOLS_SCHEMA",
    "TOOLS_SCHEMA",
    "MCPServer",
    "serve_stdio",
]

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "scan_text",
        "description": (
            "Scan a text snippet, AI agent transcript, or log excerpt for leaked secrets "
            "using LogSpecter's regex + Shannon entropy + cloud schema engine. "
            "Secrets are always masked in output."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw text or JSONL snippet to scan."},
                "decode_base64": {
                    "type": "boolean",
                    "default": False,
                    "description": "Decode single-layer base64 payloads before scanning.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "redact_text",
        "description": (
            "Mask/redact all detected secrets in text before sending to an LLM, "
            "saving transcripts, or sharing logs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text to redact."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "scan_path",
        "description": "Stream-scan a local log file or directory with flat ~35 MiB memory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local file or directory path."},
                "limit": {
                    "type": "integer",
                    "default": 50,
                    "description": "Maximum number of finding groups to return.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "query_specterql",
        "description": (
            "Execute a SpecterQL query over a local log path (e.g. "
            "'FIND findings WHERE severity >= \"high\" | GROUP BY rule_id | LIMIT 10')."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "SpecterQL query string."},
                "path": {"type": "string", "description": "Local log file or directory path."},
            },
            "required": ["query", "path"],
        },
    },
    {
        "name": "blast_radius",
        "description": (
            "Correlate leaked credentials against AWS CloudTrail / Kubernetes Audit / "
            "GCP Cloud Logging / Azure Activity Log events within a time window to compute "
            "a 0-100 risk grade and timeline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Audit log file or directory path."},
                "window_seconds": {
                    "type": "integer",
                    "default": 86400,
                    "description": "Post-leak correlation window in seconds (default 86400 = 24h).",
                },
            },
            "required": ["path"],
        },
    },
]

PLATFORM_TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "review_evidence",
        "description": (
            "Run LogSpecter's deterministic Critic & EvidenceStep contract validator over a "
            "hypothesis and its evidence_chain (zero network, zero LLM)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "hypothesis": {
                    "type": "object",
                    "description": (
                        "Hypothesis object containing status, hypothesis_type, confidence, "
                        "location, and evidence_chain."
                    ),
                },
            },
            "required": ["hypothesis"],
        },
    },
    {
        "name": "check_scope_policy",
        "description": (
            "Check whether a candidate URL or host is permitted under an EngagementPolicy "
            "(named profile or inline excluded_hosts / target_paths)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Candidate URL or hostname to evaluate."},
                "profile": {
                    "type": "string",
                    "default": "",
                    "description": "Optional built-in policy profile name (e.g. nasa_vdp, dhs_vdp).",
                },
                "excluded_hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional inline excluded host patterns.",
                },
                "target_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional in-scope target domains/hosts.",
                },
            },
            "required": ["url"],
        },
    },
]


def _platform_tools_env_enabled() -> bool:
    return os.environ.get("LOGSPECTER_MCP_PLATFORM_TOOLS", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


class MCPServer:
    """无状态/低内存 JSON-RPC 2.0 MCP 请求处理器。"""

    def __init__(
        self,
        ruleset: RuleSet | None = None,
        *,
        enable_platform_tools: bool | None = None,
    ) -> None:
        self._ruleset = ruleset or load_ruleset()
        self._platform_tools = (
            _platform_tools_env_enabled()
            if enable_platform_tools is None
            else bool(enable_platform_tools)
        )
        self._tools_schema: list[dict[str, Any]] = list(TOOLS_SCHEMA)
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "scan_text": self._tool_scan_text,
            "redact_text": self._tool_redact_text,
            "scan_path": self._tool_scan_path,
            "query_specterql": self._tool_query_specterql,
            "blast_radius": self._tool_blast_radius,
        }
        if self._platform_tools:
            self._tools_schema.extend(PLATFORM_TOOLS_SCHEMA)
            self._handlers["review_evidence"] = self._tool_review_evidence
            self._handlers["check_scope_policy"] = self._tool_check_scope_policy

    # ------------------------------------------------------------------ 工具实现

    def _tool_scan_text(self, args: dict[str, Any]) -> dict[str, Any]:
        text = str(args.get("text", ""))
        decode_b64 = bool(args.get("decode_base64", False))
        scanner = Scanner(self._ruleset, ScanOptions(decode_base64=decode_b64))
        chunk = scanner.scan_chunk(text.encode("utf-8"), source="<mcp-text>", base_offset=0)
        groups = engine.group_findings(chunk.findings)
        return {
            "findings_count": len(groups),
            "findings": [g.to_dict(include_secret=False) for g in groups],
        }

    def _tool_redact_text(self, args: dict[str, Any]) -> dict[str, Any]:
        text = str(args.get("text", ""))
        scanner = Scanner(self._ruleset, ScanOptions())
        chunk = scanner.scan_chunk(text.encode("utf-8"), source="<mcp-redact>", base_offset=0)
        secrets = sorted({f.secret for f in chunk.findings if f.secret}, key=len, reverse=True)
        redacted_text = text
        for secret in secrets:
            redacted_text = redact_mod.mask_line(redacted_text, secret)
        return {
            "redacted_count": len(secrets),
            "redacted_text": redacted_text,
        }

    def _tool_scan_path(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(args.get("path", "")).strip()
        if not raw_path:
            raise ValueError("path is required")
        limit = max(1, min(500, int(args.get("limit", 50) or 50)))
        sources = ingest.resolve_inputs([raw_path])
        cfg = engine.ScanConfig(ruleset=self._ruleset, options=ScanOptions())
        res = engine.scan(sources, cfg, workers=1)
        return {
            "sources": res.sources,
            "findings_count": len(res.groups),
            "by_severity": res.count_by_severity(),
            "findings": [g.to_dict(include_secret=False) for g in res.groups[:limit]],
            "errors": res.errors,
        }

    def _tool_query_specterql(self, args: dict[str, Any]) -> dict[str, Any]:
        query_str = str(args.get("query", "")).strip()
        raw_path = str(args.get("path", "")).strip()
        if not query_str or not raw_path:
            raise ValueError("query and path are required")
        ast = parse(query_str)
        sources = ingest.resolve_inputs([raw_path])
        cfg = engine.ScanConfig(ruleset=self._ruleset, options=ScanOptions())
        res = engine.scan(sources, cfg, workers=1)
        rows = evaluate(ast, res.groups)
        return {"query": query_str, "count": len(rows), "results": rows}

    def _tool_blast_radius(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(args.get("path", "")).strip()
        if not raw_path:
            raise ValueError("path is required")
        window_s = max(60, int(args.get("window_seconds", 86400) or 86400))
        sources = ingest.resolve_inputs([raw_path])
        cfg = engine.ScanConfig(ruleset=self._ruleset, options=ScanOptions())
        res = engine.scan(sources, cfg, workers=1)
        events = load_audit_events(sources)
        rep = analyze_blast_radius(res.groups, events, window_seconds=window_s)
        return rep.to_dict()

    def _tool_review_evidence(self, args: dict[str, Any]) -> dict[str, Any]:
        from logspecter.platform.critic import deterministic_review
        from logspecter.platform.evidence_schema import normalize_evidence_step

        hyp = args.get("hypothesis")
        if not isinstance(hyp, dict):
            raise ValueError("hypothesis object is required")
        decision = deterministic_review(hyp)
        raw_chain = hyp.get("evidence_chain") or []
        normalized_steps = [
            normalize_evidence_step(s).to_dict() for s in raw_chain if isinstance(s, dict)
        ]
        return {
            **decision.to_dict(),
            "normalized_evidence_chain": normalized_steps,
        }

    def _tool_check_scope_policy(self, args: dict[str, Any]) -> dict[str, Any]:
        from logspecter.platform.policy import (
            EngagementPolicy,
            host_in_scope,
            load_profile,
            normalize_host,
            url_block_reason,
        )

        url = str(args.get("url") or "").strip()
        if not url:
            raise ValueError("url is required")
        profile_name = str(args.get("profile") or "").strip()
        policy_dict: dict[str, Any] = load_profile(profile_name) if profile_name else {}
        excluded = args.get("excluded_hosts")
        if isinstance(excluded, list) and excluded:
            policy_dict = {
                **policy_dict,
                "enabled": True,
                "excluded_hosts": [*list(policy_dict.get("excluded_hosts") or []), *excluded],
            }
        elif profile_name:
            policy_dict.setdefault("enabled", True)
        policy = EngagementPolicy.from_dict(policy_dict)
        host = normalize_host(url)
        reason = url_block_reason(policy, "", url)
        target_paths = args.get("target_paths")
        if (
            not reason
            and host
            and isinstance(target_paths, list)
            and target_paths
            and not host_in_scope(host, [str(t) for t in target_paths])
        ):
            reason = f"out_of_scope_host: {host}"
        return {
            "url": url,
            "normalized_host": host,
            "allowed": not bool(reason),
            "block_reason": reason,
        }

    # ------------------------------------------------------------------ JSON-RPC 2.0 分发

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """处理单条 JSON-RPC 2.0 请求；通知类消息返回 ``None``。"""
        req_id = message.get("id")
        method = message.get("method", "")
        params = message.get("params") or {}

        # 通知（无 id）无需响应
        if req_id is None and str(method).startswith("notifications/"):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "logspecter", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self._tools_schema}}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            handler = self._handlers.get(tool_name)
            if handler is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }
            try:
                payload = handler(tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": False,
                    },
                }
            except (ValueError, FileNotFoundError, SpecterQLError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def serve_stdio(
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    ruleset: RuleSet | None = None,
    enable_platform_tools: bool | None = None,
) -> None:
    """启动行分隔 JSON-RPC 2.0 stdio MCP 服务循环。"""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    server = MCPServer(ruleset=ruleset, enable_platform_tools=enable_platform_tools)

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
            out_stream.flush()
            continue

        if not isinstance(msg, dict):
            continue
        response = server.handle_message(msg)
        if response is not None:
            out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
            out_stream.flush()
