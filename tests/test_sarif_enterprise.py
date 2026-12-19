"""Phase 3 测试：企业级 SARIF 2.1.0 契约校验（GitHub Code Scanning 兼容）。"""

from __future__ import annotations

import json

from logspecter import engine, report
from logspecter.blast_radius import (
    AuditEvent,
    analyze_blast_radius,
    parse_iso_timestamp,
)
from logspecter.findings import Confidence, Finding, FindingGroup, Severity


def test_enterprise_sarif_2_1_0_schema_and_blast_enrichment() -> None:
    akid = "AKIA" + "Z8X7C6V5B4N3M2K1"
    finding = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Access Key ID",
        severity=Severity.CRITICAL,
        secret=akid,
        source="logs\\cloudtrail.jsonl",
        line=42,
        byte_offset=4096,
        column=15,
        json_path="requestParameters.token",
        cloud_context={
            "schema": "aws-cloudtrail",
            "actor": "AWS IAM User (ops)",
            "source_ip": "10.0.0.1",
            "timestamp": "2026-12-18T10:00:00Z",
        },
        entropy=4.8,
        normalized_entropy=0.92,
        charset="alnum",
        evidence=("entropy=4.80",),
        confidence=Confidence.HIGH,
        confidence_score=0.95,
        tags=("aws", "iam"),
    )
    grp = FindingGroup(representative=finding, occurrences=3)
    scan_res = engine.ScanResult(groups=[grp], sources=[finding.source])

    audit_ev = AuditEvent(
        schema="aws-cloudtrail",
        timestamp=parse_iso_timestamp("2026-12-18T10:05:00Z"),
        timestamp_raw="2026-12-18T10:05:00Z",
        actor="AWS IAM User (ops)",
        action="AssumeRole",
        region="us-east-1",
        source_ip="198.51.100.88",
        account="999988887777",
        access_key_id=akid,
        source="logs\\cloudtrail.jsonl",
        line=88,
    )
    blast_rep = analyze_blast_radius([grp], [audit_ev], window_seconds=3600)

    raw_sarif = report.to_sarif(scan_res, include_secret=False, blast_report=blast_rep)
    # 严禁泄露明文密钥
    assert akid not in raw_sarif

    doc = json.loads(raw_sarif)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]

    # 规则元数据满足 GitHub Code Scanning 要求
    rule_meta = run["tool"]["driver"]["rules"][0]
    assert rule_meta["id"] == "aws-access-key-id"
    assert rule_meta["helpUri"].startswith("https://")
    assert "markdown" in rule_meta["help"]
    assert rule_meta["properties"]["security-severity"] == "9.5"
    assert rule_meta["properties"]["precision"] == "very-high"
    assert "security" in rule_meta["properties"]["tags"]

    # 结果元数据含稳定指纹、正斜杠 URI、爆炸半径与关联位置
    res_item = run["results"][0]
    assert res_item["partialFingerprints"]["logspecterFingerprint/v1"] == grp.fingerprint
    assert res_item["partialFingerprints"]["primaryLocationLineHash"] == f"{grp.fingerprint}:42"
    uri = res_item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "\\" not in uri and uri == "logs/cloudtrail.jsonl"
    assert res_item["properties"]["blastRadius"]["riskGrade"] in ("high", "critical")
    assert len(res_item["relatedLocations"]) == 1
    assert res_item["relatedLocations"][0]["physicalLocation"]["region"]["startLine"] == 88
