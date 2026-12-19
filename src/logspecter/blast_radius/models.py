"""跨日志凭证泄露爆炸半径推演的数据模型。"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

__all__ = [
    "AuditEvent",
    "BlastAssessment",
    "BlastRadiusReport",
    "RiskGrade",
    "TimelineEvent",
]


class RiskGrade(str, enum.Enum):
    """爆炸半径确定性风险分级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @classmethod
    def from_score(cls, score: int) -> RiskGrade:
        if score >= 80:
            return cls.CRITICAL
        if score >= 55:
            return cls.HIGH
        if score >= 30:
            return cls.MEDIUM
        return cls.LOW


@dataclass(slots=True, frozen=True)
class AuditEvent:
    """从 CloudTrail / K8s Audit 日志解析出的标准化审计事件。"""

    schema: str
    timestamp: datetime | None
    timestamp_raw: str
    actor: str
    action: str
    resource: str = ""
    service: str = ""
    region: str = ""
    source_ip: str = ""
    account: str = ""
    namespace: str = ""
    outcome: str = ""
    access_key_id: str = ""
    source: str = ""
    line: int = 0


@dataclass(slots=True, frozen=True)
class TimelineEvent:
    """关联到某次凭证泄露后的单条因果时间线事件。"""

    timestamp: str
    schema: str
    actor: str
    action: str
    resource: str
    region: str
    source_ip: str
    account: str
    namespace: str
    outcome: str
    source: str
    line: int
    correlation_reason: str
    signal_category: str = ""  # "priv_esc" | "data_access" | "lateral" | ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "schema": self.schema,
            "actor": self.actor,
            "action": self.action,
            "resource": self.resource,
            "region": self.region,
            "source_ip": self.source_ip,
            "account": self.account,
            "namespace": self.namespace,
            "outcome": self.outcome,
            "source": self.source,
            "line": self.line,
            "correlation_reason": self.correlation_reason,
            "signal_category": self.signal_category,
        }


@dataclass(slots=True)
class BlastAssessment:
    """单条泄露凭证的爆炸半径评估结果。"""

    fingerprint: str
    rule_id: str
    rule_name: str
    secret_masked: str
    severity: str
    leak_source: str
    leak_line: int
    leak_timestamp: str
    leak_actor: str
    leak_ip: str
    risk_score: int
    risk_grade: RiskGrade
    evidence: tuple[str, ...] = ()
    timeline: list[TimelineEvent] = field(default_factory=list)
    affected_accounts: tuple[str, ...] = ()
    affected_regions: tuple[str, ...] = ()
    affected_namespaces: tuple[str, ...] = ()
    anomalous_ips: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "secret_masked": self.secret_masked,
            "severity": self.severity,
            "leak_source": self.leak_source,
            "leak_line": self.leak_line,
            "leak_timestamp": self.leak_timestamp,
            "leak_actor": self.leak_actor,
            "leak_ip": self.leak_ip,
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade.value,
            "correlated_events": len(self.timeline),
            "affected_accounts": list(self.affected_accounts),
            "affected_regions": list(self.affected_regions),
            "affected_namespaces": list(self.affected_namespaces),
            "anomalous_ips": list(self.anomalous_ips),
            "evidence": list(self.evidence),
            "timeline": [ev.to_dict() for ev in self.timeline],
        }


@dataclass(slots=True)
class BlastRadiusReport:
    """完整爆炸半径推演报告。"""

    window_seconds: int
    assessments: list[BlastAssessment] = field(default_factory=list)
    total_events_scanned: int = 0

    def by_fingerprint(self) -> dict[str, BlastAssessment]:
        return {a.fingerprint: a for a in self.assessments}

    def count_by_grade(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.assessments:
            key = item.risk_grade.value
            counts[key] = counts.get(key, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_seconds": self.window_seconds,
            "total_events_scanned": self.total_events_scanned,
            "summary": {
                "assessments": len(self.assessments),
                "by_grade": self.count_by_grade(),
            },
            "assessments": [a.to_dict() for a in self.assessments],
        }
