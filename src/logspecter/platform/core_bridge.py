"""Core -> Platform 单向被动导入管线（带 EngagementPolicy Scope 闸门）。

将核心流式扫描引擎（:class:`logspecter.engine.ScanResult`）与跨日志爆炸半径引擎
（:class:`logspecter.blast_radius.BlastRadiusReport`）的产出沉淀到 Platform SQLite
黑板（``weak_signals`` / ``hypotheses``）：

安全不变量（代码级强制）：
1. **默认被动**：只写数据库状态，绝不发起任何网络请求，也不自动触发 ``http_replay`` /
   ``auth_matrix`` 等主动探测工具；
2. **Scope 闸门**：凡是从日志上下文提取出的 URL/主机，一律先过
   :func:`logspecter.platform.policy.url_block_reason`；越界资产只做 ``dismissed``
   被动记录（标注 ``scope_status="out_of_scope"``），绝不晋升为待验证假设；
3. **默认脱敏**：只持久化 ``secret_masked`` 与 ``fingerprint``，绝不写入明文密钥。
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

from logspecter.blast_radius.models import BlastAssessment, BlastRadiusReport
from logspecter.engine import ScanResult
from logspecter.findings import FindingGroup
from logspecter.platform.db import PlatformDB
from logspecter.platform.policy import (
    EngagementPolicy,
    host_in_scope,
    normalize_host,
    policy_for_engagement_id,
    url_block_reason,
)

__all__ = [
    "BridgeImportSummary",
    "ingest_blast_radius_passive",
    "ingest_core_json_passive",
    "ingest_scan_result_passive",
]

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_SEVERITY_CONFIDENCE: dict[str, int] = {
    "critical": 75,
    "high": 65,
    "medium": 50,
    "low": 35,
    "info": 20,
}


@dataclass(slots=True)
class BridgeImportSummary:
    """一次 Core -> Platform 被动导入的统计回执。"""

    engagement_id: str
    signals_imported: int = 0
    signals_out_of_scope: int = 0
    hypotheses_created: int = 0
    hypotheses_skipped_out_of_scope: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_candidate_url(cloud_context: dict[str, Any], matched_context: str = "") -> str:
    """从云上下文或匹配片段里提取候选目标 URL/主机（若存在）。"""
    for key in ("resource", "service", "url", "host"):
        val = str(cloud_context.get(key) or "").strip()
        if val.startswith(("http://", "https://")):
            return val
    m = _URL_RE.search(matched_context or "")
    if m:
        return m.group(0)
    return ""


def _engagement_scope_targets(db: PlatformDB, engagement_id: str) -> list[str]:
    eng = db.get_engagement(engagement_id)
    if not isinstance(eng, dict):
        return []
    targets = eng.get("target_paths")
    if not isinstance(targets, list):
        return []
    return [str(t) for t in targets if normalize_host(str(t)) and "." in normalize_host(str(t))]


def _check_scope(
    policy: EngagementPolicy,
    engagement_id: str,
    candidate_url: str,
    scope_targets: list[str] | None = None,
) -> tuple[bool, str, str]:
    """返回 ``(in_scope, root_domain, block_reason)``。"""
    if not candidate_url:
        return True, "", ""
    host = normalize_host(candidate_url)
    reason = url_block_reason(policy, engagement_id, candidate_url)
    if reason:
        return False, host, reason
    if host and scope_targets and not host_in_scope(host, scope_targets):
        return False, host, f"out_of_scope_host: {host}"
    return True, host, ""


def ingest_scan_result_passive(
    db: PlatformDB,
    engagement_id: str,
    scan_result: ScanResult | Iterable[FindingGroup],
    *,
    create_hypotheses: bool = False,
) -> BridgeImportSummary:
    """将 ``logspecter scan`` 的命中分组被动沉淀到 ``weak_signals``（及可选 ``open`` 假设）。"""
    groups = scan_result.groups if isinstance(scan_result, ScanResult) else list(scan_result)
    policy = policy_for_engagement_id(db, engagement_id)
    scope_targets = _engagement_scope_targets(db, engagement_id)
    summary = BridgeImportSummary(engagement_id=engagement_id)

    for grp in groups:
        f = grp.representative
        ctx = dict(f.cloud_context or {})
        candidate_url = _extract_candidate_url(ctx, f.matched_context)
        in_scope, host, block_reason = _check_scope(
            policy, engagement_id, candidate_url, scope_targets
        )

        location = candidate_url or f"{f.source}:{f.line}"
        signal_status = "open" if in_scope else "dismissed"
        signal_evidence: dict[str, Any] = {
            "rule_id": f.rule_id,
            "rule_name": f.rule_name,
            "severity": f.severity.value,
            "secret_masked": f.secret_masked,
            "fingerprint": grp.fingerprint,
            "occurrences": grp.occurrences,
            "source": f.source,
            "line": f.line,
            "json_path": f.json_path,
            "cloud_context": ctx,
            "passive_only": True,
            "scope_status": "in_scope" if in_scope else "out_of_scope",
            "scope_block_reason": block_reason,
        }
        sig = db.upsert_weak_signal(
            engagement_id=engagement_id,
            root_domain=host,
            signal_type="leaked_credential",
            category="weak_signal",
            source_tool="logspecter_core_scan",
            location=location,
            summary=(
                f"[{f.severity.value.upper()}] {f.rule_id} ({f.secret_masked}) "
                f"x{grp.occurrences} @ {f.context_summary() or location}"
            ),
            evidence=signal_evidence,
            status=signal_status,
        )
        summary.signals_imported += 1
        if not in_scope:
            summary.signals_out_of_scope += 1
            if create_hypotheses:
                summary.hypotheses_skipped_out_of_scope += 1
            continue

        if create_hypotheses:
            db.upsert_hypothesis(
                engagement_id=engagement_id,
                root_domain=host,
                hypothesis_type="config_exposure",
                title=f"Leaked {f.rule_name} ({f.rule_id}) in log stream",
                location=location,
                source_tool="logspecter_core_scan",
                linked_signal_ids=[sig["id"]],
                verification_plan=[
                    "Confirm credential scope & owner in cloud IAM / audit logs",
                    "Run logspecter blast-radius over surrounding audit window",
                    "Rotate credential if active (requires human approval)",
                ],
                owner_agent="CORE_BRIDGE",
                status="open",
                confidence=_SEVERITY_CONFIDENCE.get(f.severity.value, 40),
            )
            summary.hypotheses_created += 1

    return summary


def ingest_blast_radius_passive(
    db: PlatformDB,
    engagement_id: str,
    report: BlastRadiusReport,
    *,
    create_hypotheses: bool = True,
    min_risk_score: int = 40,
) -> BridgeImportSummary:
    """将 ``logspecter blast-radius`` 的评估结果被动沉淀到 Platform 黑板。"""
    policy = policy_for_engagement_id(db, engagement_id)
    scope_targets = _engagement_scope_targets(db, engagement_id)
    summary = BridgeImportSummary(engagement_id=engagement_id)

    for assessment in report.assessments:
        _ingest_single_assessment(
            db,
            engagement_id,
            policy,
            assessment,
            scope_targets=scope_targets,
            summary=summary,
            create_hypotheses=create_hypotheses,
            min_risk_score=min_risk_score,
        )
    return summary


def _ingest_single_assessment(
    db: PlatformDB,
    engagement_id: str,
    policy: EngagementPolicy,
    a: BlastAssessment,
    *,
    scope_targets: list[str],
    summary: BridgeImportSummary,
    create_hypotheses: bool,
    min_risk_score: int,
) -> None:
    candidate_url = ""
    for ev in a.timeline:
        if ev.resource.startswith(("http://", "https://")):
            candidate_url = ev.resource
            break
    in_scope, host, block_reason = _check_scope(policy, engagement_id, candidate_url, scope_targets)
    location = candidate_url or f"{a.leak_source}:{a.leak_line}"

    sig = db.upsert_weak_signal(
        engagement_id=engagement_id,
        root_domain=host,
        signal_type="blast_radius_chain",
        category="arch_boundary" if a.timeline else "weak_signal",
        source_tool="logspecter_blast_radius",
        location=location,
        summary=(
            f"[BLAST {a.risk_grade.value.upper()} {a.risk_score}/100] {a.rule_id} "
            f"({a.secret_masked}) -> {len(a.timeline)} correlated audit events"
        ),
        evidence={
            "fingerprint": a.fingerprint,
            "rule_id": a.rule_id,
            "secret_masked": a.secret_masked,
            "risk_score": a.risk_score,
            "risk_grade": a.risk_grade.value,
            "evidence": list(a.evidence),
            "affected_accounts": list(a.affected_accounts),
            "affected_regions": list(a.affected_regions),
            "anomalous_ips": list(a.anomalous_ips),
            "timeline_count": len(a.timeline),
            "passive_only": True,
            "scope_status": "in_scope" if in_scope else "out_of_scope",
            "scope_block_reason": block_reason,
        },
        status="open" if in_scope else "dismissed",
    )
    summary.signals_imported += 1
    if not in_scope:
        summary.signals_out_of_scope += 1
        if create_hypotheses and a.risk_score >= min_risk_score:
            summary.hypotheses_skipped_out_of_scope += 1
        return

    if create_hypotheses and a.risk_score >= min_risk_score:
        db.upsert_hypothesis(
            engagement_id=engagement_id,
            root_domain=host,
            hypothesis_type="authz_boundary",
            title=(
                f"Post-leak blast radius ({a.risk_score}/100, {a.risk_grade.value}) for {a.rule_id}"
            ),
            location=location,
            source_tool="logspecter_blast_radius",
            linked_signal_ids=[sig["id"]],
            verification_plan=[
                "Audit correlated CloudTrail/K8s/GCP/Azure timeline events",
                "Verify whether anomalous source IPs belong to authorized automation",
                "Revoke leaked credential and review downstream IAM/RBAC changes",
            ],
            owner_agent="CORE_BRIDGE",
            status="open",
            confidence=min(90, max(50, a.risk_score)),
        )
        summary.hypotheses_created += 1


def ingest_core_json_passive(
    db: PlatformDB,
    engagement_id: str,
    payload: dict[str, Any],
    *,
    create_hypotheses: bool = False,
    min_risk_score: int = 40,
) -> BridgeImportSummary:
    """将 ``logspecter scan -f json`` 或 ``blast-radius -f json`` 报告被动导入黑板。

    明文 ``secret`` 字段（若报告包含 ``--show-secrets``）在入库前会被直接丢弃，绝不落库。
    """
    policy = policy_for_engagement_id(db, engagement_id)
    scope_targets = _engagement_scope_targets(db, engagement_id)
    summary = BridgeImportSummary(engagement_id=engagement_id)

    findings = payload.get("findings")
    if isinstance(findings, list):
        for item in findings:
            if not isinstance(item, dict):
                continue
            ctx = item.get("cloud_context") or item.get("cloud") or {}
            if not isinstance(ctx, dict):
                ctx = {}
            matched_ctx = str(item.get("matched_context") or "")
            candidate_url = _extract_candidate_url(ctx, matched_ctx)
            in_scope, host, block_reason = _check_scope(
                policy, engagement_id, candidate_url, scope_targets
            )
            source = str(item.get("source") or "scan.json")
            line = int(item.get("line") or 0)
            location = candidate_url or f"{source}:{line}"
            rule_id = str(item.get("rule_id") or "unknown")
            rule_name = str(item.get("rule_name") or rule_id)
            severity = str(item.get("severity") or "medium").lower()
            secret_masked = str(item.get("secret_masked") or "***")
            occurrences = int(item.get("occurrences") or 1)
            fingerprint = str(item.get("fingerprint") or "")

            sig = db.upsert_weak_signal(
                engagement_id=engagement_id,
                root_domain=host,
                signal_type="leaked_credential",
                category="weak_signal",
                source_tool="logspecter_core_scan",
                location=location,
                summary=f"[{severity.upper()}] {rule_id} ({secret_masked}) x{occurrences} @ {location}",
                evidence={
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "severity": severity,
                    "secret_masked": secret_masked,
                    "fingerprint": fingerprint,
                    "occurrences": occurrences,
                    "source": source,
                    "line": line,
                    "json_path": str(item.get("json_path") or ""),
                    "cloud_context": ctx,
                    "passive_only": True,
                    "scope_status": "in_scope" if in_scope else "out_of_scope",
                    "scope_block_reason": block_reason,
                },
                status="open" if in_scope else "dismissed",
            )
            summary.signals_imported += 1
            if not in_scope:
                summary.signals_out_of_scope += 1
                if create_hypotheses:
                    summary.hypotheses_skipped_out_of_scope += 1
                continue
            if create_hypotheses:
                db.upsert_hypothesis(
                    engagement_id=engagement_id,
                    root_domain=host,
                    hypothesis_type="config_exposure",
                    title=f"Leaked {rule_name} ({rule_id}) in log stream",
                    location=location,
                    source_tool="logspecter_core_scan",
                    linked_signal_ids=[sig["id"]],
                    verification_plan=[
                        "Confirm credential scope & owner in cloud IAM / audit logs",
                        "Run logspecter blast-radius over surrounding audit window",
                        "Rotate credential if active (requires human approval)",
                    ],
                    owner_agent="CORE_BRIDGE",
                    status="open",
                    confidence=_SEVERITY_CONFIDENCE.get(severity, 40),
                )
                summary.hypotheses_created += 1

    assessments = payload.get("assessments")
    if isinstance(assessments, list):
        for item in assessments:
            if not isinstance(item, dict):
                continue
            timeline = item.get("timeline") or []
            candidate_url = ""
            if isinstance(timeline, list):
                for ev in timeline:
                    res = str(ev.get("resource") or "") if isinstance(ev, dict) else ""
                    if res.startswith(("http://", "https://")):
                        candidate_url = res
                        break
            in_scope, host, block_reason = _check_scope(
                policy, engagement_id, candidate_url, scope_targets
            )
            source = str(item.get("leak_source") or "blast.json")
            line = int(item.get("leak_line") or 0)
            location = candidate_url or f"{source}:{line}"
            risk_score = int(item.get("risk_score") or 0)
            risk_grade = str(item.get("risk_grade") or "low").lower()
            rule_id = str(item.get("rule_id") or "unknown")
            secret_masked = str(item.get("secret_masked") or "***")

            sig = db.upsert_weak_signal(
                engagement_id=engagement_id,
                root_domain=host,
                signal_type="blast_radius_chain",
                category="arch_boundary" if timeline else "weak_signal",
                source_tool="logspecter_blast_radius",
                location=location,
                summary=(
                    f"[BLAST {risk_grade.upper()} {risk_score}/100] {rule_id} "
                    f"({secret_masked}) -> {len(timeline) if isinstance(timeline, list) else 0} correlated audit events"
                ),
                evidence={
                    "fingerprint": str(item.get("fingerprint") or ""),
                    "rule_id": rule_id,
                    "secret_masked": secret_masked,
                    "risk_score": risk_score,
                    "risk_grade": risk_grade,
                    "evidence": list(item.get("evidence") or []),
                    "affected_accounts": list(item.get("affected_accounts") or []),
                    "affected_regions": list(item.get("affected_regions") or []),
                    "anomalous_ips": list(item.get("anomalous_ips") or []),
                    "timeline_count": len(timeline) if isinstance(timeline, list) else 0,
                    "passive_only": True,
                    "scope_status": "in_scope" if in_scope else "out_of_scope",
                    "scope_block_reason": block_reason,
                },
                status="open" if in_scope else "dismissed",
            )
            summary.signals_imported += 1
            if not in_scope:
                summary.signals_out_of_scope += 1
                if create_hypotheses and risk_score >= min_risk_score:
                    summary.hypotheses_skipped_out_of_scope += 1
                continue
            if create_hypotheses and risk_score >= min_risk_score:
                db.upsert_hypothesis(
                    engagement_id=engagement_id,
                    root_domain=host,
                    hypothesis_type="authz_boundary",
                    title=f"Post-leak blast radius ({risk_score}/100, {risk_grade}) for {rule_id}",
                    location=location,
                    source_tool="logspecter_blast_radius",
                    linked_signal_ids=[sig["id"]],
                    verification_plan=[
                        "Audit correlated CloudTrail/K8s/GCP/Azure timeline events",
                        "Verify whether anomalous source IPs belong to authorized automation",
                        "Revoke leaked credential and review downstream IAM/RBAC changes",
                    ],
                    owner_agent="CORE_BRIDGE",
                    status="open",
                    confidence=min(90, max(50, risk_score)),
                )
                summary.hypotheses_created += 1

    return summary
