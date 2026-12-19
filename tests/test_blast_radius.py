"""Phase 3 测试：跨日志凭证泄露爆炸半径推演（CloudTrail + K8s Audit + CLI + SpecterQL）。"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from logspecter.blast_radius import (
    RiskGrade,
    analyze_blast_radius,
    load_audit_events,
    make_specterql_blast_hook,
    to_json,
    to_markdown,
)
from logspecter.cli import app
from logspecter.findings import Confidence, Finding, FindingGroup, Severity
from logspecter.specterql import evaluate

runner = CliRunner()


def _write_cloudtrail_scenario(tmp_path: Path) -> tuple[Path, str]:
    akid = "AKIA" + "Q9W4E7R2T8Y5U3P6"
    log_path = tmp_path / "cloudtrail.jsonl"
    events = [
        # Line 1: 泄露发生点（t0 = 10:00:00Z）
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-18T10:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutObject",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "10.1.2.3",
            "recipientAccountId": "111122223333",
            "userIdentity": {"type": "IAMUser", "userName": "alice", "accessKeyId": akid},
            "requestParameters": {"note": f"leaked key {akid}"},
        },
        # Line 2: 泄露前事件（09:00:00Z），应被时间窗排除
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-18T09:00:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "10.1.2.3",
            "recipientAccountId": "111122223333",
            "userIdentity": {"type": "IAMUser", "userName": "alice", "accessKeyId": akid},
        },
        # Line 3: 泄露后 15 分钟，新 IP 提权 AssumeRole（us-west-2）
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-18T10:15:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "AssumeRole",
            "awsRegion": "us-west-2",
            "sourceIPAddress": "198.51.100.42",
            "recipientAccountId": "444455556666",
            "userIdentity": {"type": "IAMUser", "userName": "alice", "accessKeyId": akid},
        },
        # Line 4: 泄露后 30 分钟，读取 SecretsManager
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-18T10:30:00Z",
            "eventSource": "secretsmanager.amazonaws.com",
            "eventName": "GetSecretValue",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.42",
            "recipientAccountId": "444455556666",
            "userIdentity": {"type": "IAMUser", "userName": "alice", "accessKeyId": akid},
        },
        # Line 5: 超出 2h 时间窗（15:00:00Z），应被 2h 窗口排除
        {
            "eventVersion": "1.08",
            "eventTime": "2026-12-18T15:00:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachUserPolicy",
            "awsRegion": "eu-west-1",
            "sourceIPAddress": "203.0.113.9",
            "recipientAccountId": "444455556666",
            "userIdentity": {"type": "IAMUser", "userName": "alice", "accessKeyId": akid},
        },
    ]
    log_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return log_path, akid


def test_cloudtrail_blast_radius_correlation_and_scoring(tmp_path: Path) -> None:
    log_path, akid = _write_cloudtrail_scenario(tmp_path)
    events = load_audit_events([str(log_path)])
    assert len(events) == 5

    leak = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Access Key ID",
        severity=Severity.CRITICAL,
        secret=akid,
        source=str(log_path),
        line=1,
        byte_offset=0,
        cloud_context={
            "schema": "aws-cloudtrail",
            "actor": "AWS IAM User (alice)",
            "source_ip": "10.1.2.3",
            "timestamp": "2026-12-18T10:00:00Z",
        },
        confidence=Confidence.HIGH,
        confidence_score=0.95,
    )
    report = analyze_blast_radius([FindingGroup(representative=leak)], events, window_seconds=7200)
    assert len(report.assessments) == 1
    a = report.assessments[0]
    # 仅包含 Line 3 (AssumeRole) 和 Line 4 (GetSecretValue)
    assert len(a.timeline) == 2
    assert [ev.action for ev in a.timeline] == ["AssumeRole", "GetSecretValue"]
    assert a.risk_grade is RiskGrade.CRITICAL
    assert a.risk_score >= 70
    assert "198.51.100.42" in a.anomalous_ips
    assert "us-west-2" in a.affected_regions

    md = to_markdown(report)
    assert "LogSpecter Blast-Radius Assessment" in md
    assert "AssumeRole" in md
    assert json.loads(to_json(report))["summary"]["assessments"] == 1


def test_k8s_audit_blast_radius_and_specterql_hook(tmp_path: Path) -> None:
    k8s_log = tmp_path / "k8s-audit.jsonl"
    records = [
        {
            "kind": "Event",
            "apiVersion": "audit.k8s.io/v1",
            "requestReceivedTimestamp": "2026-12-18T12:05:00Z",
            "verb": "create",
            "user": {"username": "system:serviceaccount:prod:deployer"},
            "sourceIPs": ["192.0.2.77"],
            "objectRef": {
                "resource": "clusterrolebindings",
                "namespace": "prod",
                "name": "pwn-admin",
            },
        },
        {
            "kind": "Event",
            "apiVersion": "audit.k8s.io/v1",
            "requestReceivedTimestamp": "2026-12-18T12:08:00Z",
            "verb": "list",
            "user": {"username": "system:serviceaccount:prod:deployer"},
            "sourceIPs": ["192.0.2.77"],
            "objectRef": {
                "resource": "secrets",
                "namespace": "kube-system",
            },
        },
    ]
    k8s_log.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    events = load_audit_events([str(k8s_log)])
    assert len(events) == 2

    leak = Finding(
        rule_id="jwt-compact-token",
        rule_name="JWT Token",
        severity=Severity.HIGH,
        secret="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJkZXBsb3llciJ9.sig9x8y7z6w5v4u3t2s1",
        source="app.log",
        line=12,
        byte_offset=200,
        cloud_context={
            "schema": "kubernetes-audit",
            "actor": events[0].actor,
            "source_ip": "10.0.0.5",
            "timestamp": "2026-12-18T12:00:00Z",
        },
        confidence=Confidence.HIGH,
        confidence_score=0.90,
    )
    hook = make_specterql_blast_hook(events)
    rows = evaluate(
        "FIND groups | BLAST_RADIUS WINDOW 1h",
        [FindingGroup(representative=leak)],
        blast_radius_hook=hook,
    )
    assert len(rows) == 1
    assert rows[0]["blast_correlated_events"] == 2
    assert rows[0]["blast_risk_grade"] in ("high", "critical")
    assert rows[0]["blast_risk_score"] >= 55


def test_cli_blast_radius_json_md_and_sarif(tmp_path: Path) -> None:
    log_path, _akid = _write_cloudtrail_scenario(tmp_path)

    res_json = runner.invoke(
        app,
        ["blast-radius", str(log_path), "--window", "2h", "-f", "json", "-j", "1"],
    )
    assert res_json.exit_code == 0
    data = json.loads(res_json.output)
    assert data["summary"]["assessments"] >= 1

    res_md = runner.invoke(
        app,
        ["blast-radius", str(log_path), "--window", "2h", "-f", "md", "-j", "1"],
    )
    assert res_md.exit_code == 0
    assert "# LogSpecter Blast-Radius Assessment" in res_md.output

    res_sarif = runner.invoke(
        app,
        ["blast-radius", str(log_path), "--window", "2h", "-f", "sarif", "-j", "1"],
    )
    assert res_sarif.exit_code == 0
    sarif_doc = json.loads(res_sarif.output)
    assert sarif_doc["version"] == "2.1.0"
    assert sarif_doc["runs"][0]["results"][0]["relatedLocations"]
