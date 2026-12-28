"""跨轮 Finding 规范化指纹去重与回归对比插件（NEW / PERSISTENT / RESOLVED / REGRESSED）。"""

from __future__ import annotations

import hashlib
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.tools import BaseTool, ToolContext

_ACTIVE_VERDICTS = frozenset({"CONFIRMED_VULN", "CONFIRMED_SECRET", "NEEDS_REVIEW", "PENDING"})
_INACTIVE_VERDICTS = frozenset({"FALSE_POSITIVE", "RECON_NOTE"})


def normalize_finding_key(finding: dict[str, Any]) -> tuple[str, str]:
    """生成跨轮稳定指纹：(sha256_16, 可读规范化键 host|path|rule|param)。"""
    raw_source = str(finding.get("source") or "").strip()
    host = ""
    path = raw_source
    if "://" in raw_source:
        parsed = urlparse(raw_source)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
    else:
        path = raw_source.replace("\\", "/")

    rule = (
        str(finding.get("rule_id") or finding.get("finding_type") or finding.get("rule_name") or "")
        .strip()
        .lower()
    )
    param = str(finding.get("json_path") or "").strip().lower()
    readable = f"{host}|{path}|{rule}|{param}"
    digest = hashlib.sha256(readable.encode("utf-8")).hexdigest()[:16]
    return digest, readable


def _is_active_finding(finding: dict[str, Any]) -> bool:
    verdict = str(finding.get("verdict") or "PENDING").upper()
    if verdict in _INACTIVE_VERDICTS:
        return False
    return verdict in _ACTIVE_VERDICTS or bool(verdict)


def _collapse_by_fingerprint(
    findings: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], int]:
    """按规范化指纹折叠同一任务内的重复 Finding，优先保留更高严重度/已确认记录。"""
    sev_rank = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}
    indexed: dict[str, dict[str, Any]] = {}
    duplicates = 0

    for item in findings:
        fp, readable = normalize_finding_key(item)
        enriched = {
            "norm_fp": fp,
            "norm_key": readable,
            "id": item.get("id", ""),
            "rule_id": item.get("rule_id", ""),
            "rule_name": item.get("rule_name", ""),
            "severity": str(item.get("severity") or "info").lower(),
            "verdict": str(item.get("verdict") or "PENDING").upper(),
            "source": item.get("source", ""),
            "line": item.get("line", 0),
            "json_path": item.get("json_path", ""),
            "active": _is_active_finding(item),
            "occurrences": 1,
        }
        prev = indexed.get(fp)
        if prev is None:
            indexed[fp] = enriched
        else:
            duplicates += 1
            prev["occurrences"] += 1
            # 若新记录更活跃或更严重则更新代表项
            better_active = enriched["active"] and not prev["active"]
            better_sev = sev_rank.get(enriched["severity"], 9) < sev_rank.get(prev["severity"], 9)
            if better_active or (enriched["active"] == prev["active"] and better_sev):
                enriched["occurrences"] = prev["occurrences"]
                indexed[fp] = enriched
    return indexed, duplicates


class FindingRegressionDiffTool(BaseTool):
    name: ClassVar[str] = "finding_regression_diff"
    category: ClassVar[str] = "evidence"
    description: ClassVar[str] = (
        "跨轮 Finding 规范化指纹去重与回归对比工具。"
        "action=diff 对比 baseline_engagement_id 与 current_engagement_id，按 host|path|rule|param 指纹输出 "
        "NEW（新增）/ PERSISTENT（持续存在）/ RESOLVED（已修复）/ REGRESSED（复发回归）差异表；"
        "action=dedup 对单个 engagement_id 做指纹去重统计。"
    )
    description_zh: ClassVar[str] = (
        "跨轮 Finding 指纹去重与回归对比（NEW/PERSISTENT/RESOLVED/REGRESSED），消除重复告警噪音。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["diff", "dedup"],
                "default": "diff",
                "description": "diff=跨任务回归对比；dedup=单任务指纹去重统计",
            },
            "baseline_engagement_id": {
                "type": "string",
                "default": "",
                "description": "基线任务 ID（action=diff 时必填）",
            },
            "current_engagement_id": {
                "type": "string",
                "default": "",
                "description": "当前任务 ID（action=diff 或 dedup 时必填）",
            },
            "limit": {
                "type": "integer",
                "default": 50,
                "description": "每类差异最多返回条数（1-200）",
            },
        },
        "required": ["action", "current_engagement_id"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        action = str(args.get("action") or "diff").strip().lower()
        curr_id = str(args.get("current_engagement_id") or "").strip()
        base_id = str(args.get("baseline_engagement_id") or "").strip()
        limit = max(1, min(200, int(args.get("limit") or 50)))

        if not curr_id:
            return {
                "status": "error",
                "tool": self.name,
                "error": "current_engagement_id 不能为空。",
            }

        curr_raw = ctx.db.list_findings(curr_id)
        curr_map, curr_dups = _collapse_by_fingerprint(curr_raw)

        if action == "dedup":
            return {
                "status": "success",
                "tool": self.name,
                "action": "dedup",
                "engagement_id": curr_id,
                "raw_count": len(curr_raw),
                "unique_count": len(curr_map),
                "duplicates_collapsed": curr_dups,
                "items": list(curr_map.values())[:limit],
            }

        if action != "diff":
            return {"status": "error", "tool": self.name, "error": f"未知 action: {action}"}
        if not base_id:
            return {
                "status": "error",
                "tool": self.name,
                "error": "action=diff 需要 baseline_engagement_id。",
            }

        base_raw = ctx.db.list_findings(base_id)
        base_map, base_dups = _collapse_by_fingerprint(base_raw)

        new_items: list[dict[str, Any]] = []
        persistent_items: list[dict[str, Any]] = []
        resolved_items: list[dict[str, Any]] = []
        regressed_items: list[dict[str, Any]] = []

        all_fps = sorted(set(base_map) | set(curr_map))
        for fp in all_fps:
            b = base_map.get(fp)
            c = curr_map.get(fp)
            if b is None and c is not None:
                if c["active"]:
                    new_items.append(c)
            elif b is not None and c is None:
                if b["active"]:
                    resolved_items.append(b)
            elif b is not None and c is not None:
                if b["active"] and c["active"]:
                    persistent_items.append({**c, "baseline_verdict": b["verdict"]})
                elif b["active"] and not c["active"]:
                    resolved_items.append({**c, "baseline_verdict": b["verdict"]})
                elif not b["active"] and c["active"]:
                    regressed_items.append({**c, "baseline_verdict": b["verdict"]})

        return {
            "status": "success",
            "tool": self.name,
            "action": "diff",
            "baseline_engagement_id": base_id,
            "current_engagement_id": curr_id,
            "counts": {
                "baseline_unique": len(base_map),
                "baseline_duplicates_collapsed": base_dups,
                "current_unique": len(curr_map),
                "current_duplicates_collapsed": curr_dups,
                "new": len(new_items),
                "persistent": len(persistent_items),
                "resolved": len(resolved_items),
                "regressed": len(regressed_items),
            },
            "new": new_items[:limit],
            "persistent": persistent_items[:limit],
            "resolved": resolved_items[:limit],
            "regressed": regressed_items[:limit],
        }

    def is_installed(self) -> bool:
        return True
