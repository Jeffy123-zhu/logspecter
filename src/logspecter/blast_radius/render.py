"""爆炸半径报告渲染：JSON / Markdown 事件简报 / SARIF relatedLocations 映射。"""

from __future__ import annotations

import json
from typing import Any

from logspecter.blast_radius.models import BlastAssessment, BlastRadiusReport

__all__ = [
    "build_sarif_related_locations",
    "to_json",
    "to_markdown",
]


def to_json(report: BlastRadiusReport, *, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False)


def to_markdown(report: BlastRadiusReport) -> str:
    """渲染适合安全响应工单与 PR 评论的 Markdown 爆炸半径事件简报。"""
    lines = [
        "# LogSpecter Blast-Radius Assessment",
        "",
        f"- Correlation window: `{report.window_seconds}s`",
        f"- Audit events scanned: `{report.total_events_scanned}`",
        f"- Assessed leaks: `{len(report.assessments)}`",
        "",
    ]
    if not report.assessments:
        lines.append("No credential leaks assessed.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Risk | Score | Rule | Leak Actor | Correlated Events | Evidence |",
            "| :--- | ---: | :--- | :--- | ---: | :--- |",
        ]
    )
    for a in report.assessments:
        ev_str = "; ".join(a.evidence)
        actor = a.leak_actor or "-"
        lines.append(
            f"| {a.risk_grade.value.upper()} | {a.risk_score} | `{a.rule_id}` | {actor} | "
            f"{len(a.timeline)} | {ev_str} |"
        )

    for a in report.assessments:
        if not a.timeline:
            continue
        lines.extend(
            [
                "",
                f"## `{a.rule_id}` ({a.secret_masked}) — Risk {a.risk_grade.value.upper()} ({a.risk_score}/100)",
                f"- Leak location: `{a.leak_source}:{a.leak_line}`",
                "",
                "| Timestamp | Schema | Actor | Action | Resource | Signal | Reason |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for ev in a.timeline[:25]:
            lines.append(
                f"| {ev.timestamp or '-'} | {ev.schema} | {ev.actor or '-'} | "
                f"`{ev.action or '-'}` | {ev.resource or '-'} | {ev.signal_category or '-'} | "
                f"{ev.correlation_reason} |"
            )

    return "\n".join(lines) + "\n"


def build_sarif_related_locations(assessment: BlastAssessment) -> list[dict[str, Any]]:
    """将爆炸半径时间线映射为 SARIF 2.1.0 ``relatedLocations`` 数组。"""
    locations: list[dict[str, Any]] = []
    for idx, ev in enumerate(assessment.timeline[:20], start=1):
        uri = (ev.source or assessment.leak_source or "unknown").replace("\\", "/")
        msg = f"[{ev.schema}] {ev.actor or 'unknown'} -> {ev.action or 'event'}"
        if ev.signal_category:
            msg += f" ({ev.signal_category})"
        locations.append(
            {
                "id": idx,
                "message": {"text": msg},
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(1, ev.line)},
                },
            }
        )
    return locations
