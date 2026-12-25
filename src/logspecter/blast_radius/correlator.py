"""跨日志关联引擎：将泄露凭据与 CloudTrail / K8s Audit 后续活动拼装为因果时间线。"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

from logspecter import cloud, ingest, structured
from logspecter.blast_radius.models import (
    AuditEvent,
    BlastAssessment,
    BlastRadiusReport,
    TimelineEvent,
)
from logspecter.blast_radius.scorer import classify_event_signal, score_blast_radius
from logspecter.findings import Finding, FindingGroup

__all__ = [
    "DEFAULT_WINDOW_SECONDS",
    "analyze_blast_radius",
    "load_audit_events",
    "make_specterql_blast_hook",
    "parse_iso_timestamp",
]

DEFAULT_WINDOW_SECONDS = 24 * 3600
SUPPORTED_AUDIT_SCHEMAS = frozenset(
    {
        "aws-cloudtrail",
        "kubernetes-audit",
        "gcp-cloud-logging",
        "azure-activity-log",
    }
)
_AWS_AKID_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AZURE_SUB_RE = re.compile(r"/subscriptions/([^/]+)", re.IGNORECASE)
_LOOPBACK_IPS = frozenset({"127.0.0.1", "::1", "localhost"})


def parse_iso_timestamp(raw: str | None) -> datetime | None:
    """解析常见云审计 ISO-8601 时间戳为 UTC aware datetime。"""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_k8s_namespace(record: Mapping[str, Any]) -> str:
    obj_ref = record.get("objectRef")
    if isinstance(obj_ref, Mapping):
        ns = obj_ref.get("namespace")
        if isinstance(ns, str) and ns.strip():
            return ns.strip()
    return ""


def _extract_aws_access_key_id(record: Mapping[str, Any]) -> str:
    identity = record.get("userIdentity")
    if isinstance(identity, Mapping):
        akid = identity.get("accessKeyId")
        if isinstance(akid, str) and akid.strip():
            return akid.strip()
    return ""


def _extract_azure_subscription(record: Mapping[str, Any]) -> str:
    sub = record.get("subscriptionId")
    if isinstance(sub, str) and sub.strip():
        return sub.strip()
    rid = record.get("resourceId")
    if isinstance(rid, str):
        m = _AZURE_SUB_RE.search(rid)
        if m:
            return m.group(1)
    return ""


def parse_audit_record(
    record: Mapping[str, Any], *, source: str = "", line: int = 0
) -> AuditEvent | None:
    """将单条 CloudTrail / K8s / GCP / Azure 审计 JSON 记录转为 :class:`AuditEvent`。"""
    ctx = cloud.extract_context(record)
    schema = ctx.get("schema", "")
    if schema not in SUPPORTED_AUDIT_SCHEMAS:
        return None
    ts_raw = ctx.get("timestamp", "")
    account = ctx.get("account", "")
    if not account and schema == "azure-activity-log":
        account = _extract_azure_subscription(record)
    return AuditEvent(
        schema=schema,
        timestamp=parse_iso_timestamp(ts_raw),
        timestamp_raw=ts_raw,
        actor=ctx.get("actor", ""),
        action=ctx.get("action", ""),
        resource=ctx.get("resource", ""),
        service=ctx.get("service", ""),
        region=ctx.get("region", ""),
        source_ip=ctx.get("source_ip", ""),
        account=account,
        namespace=_extract_k8s_namespace(record) if schema == "kubernetes-audit" else "",
        outcome=ctx.get("outcome", ""),
        access_key_id=_extract_aws_access_key_id(record) if schema == "aws-cloudtrail" else "",
        source=source,
        line=line,
    )


def load_audit_events(paths: Sequence[str], *, max_events: int = 200_000) -> list[AuditEvent]:
    """流式读取日志文件并抽取所有 CloudTrail / K8s Audit 审计事件。"""
    events: list[AuditEvent] = []
    for src in paths:
        handle = ingest.open_binary(src)
        try:
            for line_no, raw_line in enumerate(handle, start=1):
                parsed = structured.try_parse(raw_line)
                if not isinstance(parsed, dict):
                    continue
                ev = parse_audit_record(parsed, source=src, line=line_no)
                if ev is not None:
                    events.append(ev)
                    if max_events > 0 and len(events) >= max_events:
                        return events
        finally:
            handle.close()
    return events


def _extract_finding_fields(item: Finding | FindingGroup | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(item, FindingGroup):
        f = item.representative
        return {
            "fingerprint": item.fingerprint,
            "rule_id": f.rule_id,
            "rule_name": f.rule_name,
            "secret": f.secret,
            "secret_masked": f.secret_masked,
            "severity": f.severity.value,
            "source": f.source,
            "line": f.line,
            "cloud_context": dict(f.cloud_context),
        }
    if isinstance(item, Finding):
        return {
            "fingerprint": item.fingerprint,
            "rule_id": item.rule_id,
            "rule_name": item.rule_name,
            "secret": item.secret,
            "secret_masked": item.secret_masked,
            "severity": item.severity.value,
            "source": item.source,
            "line": item.line,
            "cloud_context": dict(item.cloud_context),
        }
    ctx = item.get("cloud_context") or item.get("cloud") or {}
    return {
        "fingerprint": str(item.get("fingerprint", "")),
        "rule_id": str(item.get("rule_id", "")),
        "rule_name": str(item.get("rule_name", item.get("rule_id", ""))),
        "secret": str(item.get("secret", "")),
        "secret_masked": str(item.get("secret_masked", "")),
        "severity": str(item.get("severity", "medium")),
        "source": str(item.get("source", "")),
        "line": int(item.get("line", 0) or 0),
        "cloud_context": dict(ctx) if isinstance(ctx, Mapping) else {},
    }


def _match_correlation(
    *,
    leaked_akids: set[str],
    leak_actor_l: str,
    leak_ip: str,
    ev: AuditEvent,
) -> str | None:
    if ev.access_key_id and ev.access_key_id in leaked_akids:
        return f"access_key_id:{ev.access_key_id}"
    if leak_actor_l and ev.actor and ev.actor.lower() == leak_actor_l:
        return f"actor:{ev.actor}"
    if leak_ip and leak_ip not in _LOOPBACK_IPS and ev.source_ip and ev.source_ip == leak_ip:
        return f"source_ip:{leak_ip}"
    return None


def analyze_blast_radius(
    items: Iterable[Finding | FindingGroup | Mapping[str, Any]],
    events: Sequence[AuditEvent],
    *,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> BlastRadiusReport:
    """对每条泄露命中执行跨日志时间窗关联与爆炸半径风险评分。"""
    window = timedelta(seconds=max(1, window_seconds))
    assessments: list[BlastAssessment] = []

    for item in items:
        info = _extract_finding_fields(item)
        ctx: dict[str, str] = info["cloud_context"]
        leak_ts_raw = str(ctx.get("timestamp", ""))
        leak_dt = parse_iso_timestamp(leak_ts_raw)
        leak_actor = str(ctx.get("actor", ""))
        leak_actor_l = leak_actor.lower()
        leak_ip = str(ctx.get("source_ip", ""))

        leaked_akids = set(_AWS_AKID_RE.findall(info["secret"]))

        matched: list[tuple[AuditEvent, str, str]] = []
        for ev in events:
            # 跳过与泄露日志完全同一文件同一行的自身记录
            if ev.source == info["source"] and ev.line == info["line"] and ev.line > 0:
                continue
            if (
                leak_dt is not None
                and ev.timestamp is not None
                and (ev.timestamp < leak_dt or ev.timestamp > leak_dt + window)
            ):
                continue
            reason = _match_correlation(
                leaked_akids=leaked_akids,
                leak_actor_l=leak_actor_l,
                leak_ip=leak_ip,
                ev=ev,
            )
            if reason is not None:
                sig = classify_event_signal(ev)
                matched.append((ev, reason, sig))

        # 按时间戳升序排列因果链
        matched.sort(key=lambda t: (t[0].timestamp_raw, t[0].source, t[0].line))

        risk_score, risk_grade, evidence = score_blast_radius(
            severity=info["severity"],
            rule_id=info["rule_id"],
            leak_actor=leak_actor,
            leak_ip=leak_ip,
            correlated=matched,
        )

        timeline = [
            TimelineEvent(
                timestamp=ev.timestamp_raw,
                schema=ev.schema,
                actor=ev.actor,
                action=ev.action,
                resource=ev.resource,
                region=ev.region,
                source_ip=ev.source_ip,
                account=ev.account,
                namespace=ev.namespace,
                outcome=ev.outcome,
                source=ev.source,
                line=ev.line,
                correlation_reason=reason,
                signal_category=sig,
            )
            for ev, reason, sig in matched
        ]

        accounts = tuple(sorted({ev.account for ev, _, _ in matched if ev.account}))
        regions = tuple(sorted({ev.region for ev, _, _ in matched if ev.region}))
        namespaces = tuple(sorted({ev.namespace for ev, _, _ in matched if ev.namespace}))
        anomalous_ips = tuple(
            sorted(
                {
                    ev.source_ip
                    for ev, _, _ in matched
                    if ev.source_ip and leak_ip and ev.source_ip != leak_ip
                }
            )
        )

        assessments.append(
            BlastAssessment(
                fingerprint=info["fingerprint"],
                rule_id=info["rule_id"],
                rule_name=info["rule_name"],
                secret_masked=info["secret_masked"],
                severity=info["severity"],
                leak_source=info["source"],
                leak_line=info["line"],
                leak_timestamp=leak_ts_raw,
                leak_actor=leak_actor,
                leak_ip=leak_ip,
                risk_score=risk_score,
                risk_grade=risk_grade,
                evidence=evidence,
                timeline=timeline,
                affected_accounts=accounts,
                affected_regions=regions,
                affected_namespaces=namespaces,
                anomalous_ips=anomalous_ips,
            )
        )

    assessments.sort(key=lambda a: (-a.risk_score, a.rule_id, a.fingerprint))
    return BlastRadiusReport(
        window_seconds=window_seconds,
        assessments=assessments,
        total_events_scanned=len(events),
    )


def make_specterql_blast_hook(events: Sequence[AuditEvent]):
    """构建可注入 SpecterQL ``| BLAST_RADIUS`` 阶段的实时关联回调。"""

    def _hook(rows: list[dict[str, Any]], window_seconds: int) -> list[dict[str, Any]]:
        report = analyze_blast_radius(rows, events, window_seconds=window_seconds)
        by_fp = report.by_fingerprint()
        enriched: list[dict[str, Any]] = []
        for row in rows:
            fp = str(row.get("fingerprint", ""))
            assessment = by_fp.get(fp)
            if assessment is not None:
                enriched.append(
                    {
                        **row,
                        "blast_risk_score": assessment.risk_score,
                        "blast_risk_grade": assessment.risk_grade.value,
                        "blast_correlated_events": len(assessment.timeline),
                        "blast_evidence": list(assessment.evidence),
                    }
                )
            else:
                enriched.append(row)
        return enriched

    return _hook
