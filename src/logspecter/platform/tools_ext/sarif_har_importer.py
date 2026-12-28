"""标准 SARIF 2.1.0 与 HAR 1.2 外部结果脱敏导入插件。

将外部静态分析（Semgrep/Trivy/CodeQL 等 SARIF 2.1.0）或代理抓包（Burp/Caido 导出的 HAR 1.2）
经过 ``redact_secrets_in_text`` 自动脱敏后，标准化入库至 LogSpecter 的 ``findings`` 或 ``weak_signals``。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.sanitizer import redact_secrets_in_text
from logspecter.platform.tools import BaseTool, ToolContext

_SARIF_LEVEL_TO_SEV = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}


def _resolve_workspace_file(raw_path: str, workspace_root: Path) -> Path:
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        candidate = (workspace_root / candidate).resolve()
    else:
        candidate = candidate.resolve()
    ws = workspace_root.resolve()
    try:
        candidate.relative_to(ws)
    except ValueError as exc:
        raise ValueError(f"仅允许导入工作区 ({ws}) 内的文件，拒绝路径: {candidate}") from exc
    if not candidate.is_file():
        raise FileNotFoundError(f"文件不存在: {candidate}")
    return candidate


def _import_sarif(
    data: dict[str, Any],
    *,
    engagement_id: str,
    db: Any,
    max_items: int,
) -> dict[str, Any]:
    existing_fps = {str(f.get("fingerprint") or "") for f in db.list_findings(engagement_id)}
    imported = 0
    skipped = 0
    total_parsed = 0
    by_severity: dict[str, int] = {}

    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or "sarif").strip()
        rules_meta: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_meta[str(rule["id"])] = rule

        for res in run.get("results") or []:
            if total_parsed >= max_items:
                break
            if not isinstance(res, dict):
                continue
            total_parsed += 1
            rule_id = str(res.get("ruleId") or "sarif.rule").strip()
            rule_info = rules_meta.get(rule_id) or {}
            rule_name = str(
                (rule_info.get("shortDescription") or {}).get("text")
                or rule_info.get("name")
                or rule_id
            )[:120]

            level = str(res.get("level") or "warning").lower()
            props = res.get("properties") or {}
            raw_sev = str(props.get("severity") or _SARIF_LEVEL_TO_SEV.get(level, "medium")).lower()
            severity = (
                raw_sev if raw_sev in {"critical", "high", "medium", "low", "info"} else "medium"
            )

            locs = res.get("locations") or []
            phys = (
                (locs[0].get("physicalLocation") or {})
                if locs and isinstance(locs[0], dict)
                else {}
            )
            uri = str((phys.get("artifactLocation") or {}).get("uri") or "unknown")
            region = phys.get("region") or {}
            line = int(region.get("startLine") or 1)
            snippet = str((region.get("snippet") or {}).get("text") or "")

            msg_text = str((res.get("message") or {}).get("text") or rule_name)
            redacted_msg = redact_secrets_in_text(msg_text)[:600]
            redacted_snippet = redact_secrets_in_text(snippet)[:800]

            fp_seed = f"sarif:{tool_name}:{rule_id}:{uri}:{line}"
            fp = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:20]
            if fp in existing_fps:
                skipped += 1
                continue
            existing_fps.add(fp)

            db.insert_finding(
                {
                    "engagement_id": engagement_id,
                    "fingerprint": fp,
                    "rule_id": f"sarif:{rule_id}",
                    "rule_name": f"[{tool_name}] {rule_name}",
                    "severity": severity,
                    "confidence": "medium",
                    "confidence_score": 0.7,
                    "source": uri,
                    "line": line,
                    "secret_masked": "[SARIF-IMPORT]",
                    "context_summary": redacted_msg,
                    "sanitized_context": redacted_snippet or redacted_msg,
                    "verdict": "NEEDS_REVIEW",
                    "triage_engine": f"sarif:{tool_name}",
                    "finding_type": "sarif_import",
                }
            )
            imported += 1
            by_severity[severity] = by_severity.get(severity, 0) + 1

    return {
        "format": "sarif",
        "total_parsed": total_parsed,
        "imported": imported,
        "skipped_duplicates": skipped,
        "by_severity": by_severity,
    }


def _import_har(
    data: dict[str, Any],
    *,
    engagement_id: str,
    db: Any,
    max_items: int,
) -> dict[str, Any]:
    entries = (data.get("log") or {}).get("entries") or []
    imported = 0
    skipped = 0
    seen_endpoints: set[str] = set()
    domains: set[str] = set()

    for entry in entries[:max_items]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url") or "").strip()
        if not url:
            continue
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        endpoint_key = f"{method} {host}{path}"
        if endpoint_key in seen_endpoints:
            skipped += 1
            continue
        seen_endpoints.add(endpoint_key)
        if host:
            domains.add(host)

        status_code = int(resp.get("status") or 0)
        mime = str((resp.get("content") or {}).get("mimeType") or "")[:80]
        raw_summary = f"{method} {host}{path} -> HTTP {status_code} ({mime or 'unknown'})"
        safe_summary = redact_secrets_in_text(raw_summary)[:400]

        query_keys = sorted(
            {
                str(q.get("name") or "")
                for q in (req.get("queryString") or [])
                if isinstance(q, dict) and q.get("name")
            }
        )[:20]

        db.upsert_weak_signal(
            engagement_id=engagement_id,
            root_domain=host or "workspace",
            signal_type="har_endpoint",
            category="weak_signal",
            source_tool="sarif_har_importer",
            location=f"{method} {host}{path}",
            summary=safe_summary,
            evidence={
                "method": method,
                "host": host,
                "path": path,
                "status_code": status_code,
                "mime_type": mime,
                "query_params": query_keys,
            },
        )
        imported += 1

    return {
        "format": "har",
        "total_parsed": min(len(entries), max_items),
        "imported": imported,
        "skipped_duplicates": skipped,
        "unique_domains": sorted(domains)[:30],
    }


class SarifHarImporterTool(BaseTool):
    name: ClassVar[str] = "sarif_har_importer"
    category: ClassVar[str] = "evidence"
    description: ClassVar[str] = (
        "标准 SARIF 2.1.0 / HAR 1.2 外部结果脱敏导入工具。"
        "自动识别工作区内的 SARIF（Semgrep/Trivy/CodeQL 等）或 HAR（Burp/Caido 抓包）文件，"
        "执行密钥脱敏后标准化入库到 findings（SARIF）或 weak_signals（HAR），自动去重。"
    )
    description_zh: ClassVar[str] = (
        "导入工作区内的 SARIF 2.1.0 或 HAR 1.2 文件，自动脱敏并去重入库至 findings / weak_signals。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "file_path": {
                "type": "string",
                "description": "工作区内的 .sarif / .har / .json 文件相对或绝对路径",
            },
            "engagement_id": {
                "type": "string",
                "description": "目标评估任务 ID（导入结果将挂载到该任务）",
            },
            "format": {
                "type": "string",
                "enum": ["auto", "sarif", "har"],
                "default": "auto",
                "description": "文件格式：auto 自动识别 / sarif / har",
            },
            "max_items": {
                "type": "integer",
                "default": 200,
                "description": "单次最多导入条数（1-1000）",
            },
        },
        "required": ["file_path", "engagement_id"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw_path = str(args.get("file_path") or "").strip()
        engagement_id = str(args.get("engagement_id") or "").strip()
        fmt = str(args.get("format") or "auto").strip().lower()
        max_items = max(1, min(1000, int(args.get("max_items") or 200)))

        if not raw_path or not engagement_id:
            return {
                "status": "error",
                "tool": self.name,
                "error": "file_path 与 engagement_id 均为必填。",
            }

        try:
            target = _resolve_workspace_file(raw_path, ctx.workspace_root)
            data = json.loads(target.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(data, dict):
                return {
                    "status": "error",
                    "tool": self.name,
                    "error": "文件内容不是合法 JSON 对象。",
                }

            detected = fmt
            if detected == "auto":
                if "runs" in data:
                    detected = "sarif"
                elif "log" in data and isinstance(data["log"], dict) and "entries" in data["log"]:
                    detected = "har"
                else:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "error": "无法自动识别为 SARIF 2.1.0 或 HAR 1.2 格式。",
                    }

            if detected == "sarif":
                stats = _import_sarif(
                    data, engagement_id=engagement_id, db=ctx.db, max_items=max_items
                )
            elif detected == "har":
                stats = _import_har(
                    data, engagement_id=engagement_id, db=ctx.db, max_items=max_items
                )
            else:
                return {"status": "error", "tool": self.name, "error": f"不支持的格式: {detected}"}

            return {
                "status": "success",
                "tool": self.name,
                "file": str(target.name),
                "engagement_id": engagement_id,
                **stats,
            }
        except Exception as exc:
            return {"status": "error", "tool": self.name, "error": f"{type(exc).__name__}: {exc}"}

    def is_installed(self) -> bool:
        return True
