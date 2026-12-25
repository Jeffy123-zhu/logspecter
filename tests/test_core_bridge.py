"""Core -> Platform 单向被动导入与 Policy Scope 闸门测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from logspecter.blast_radius.models import (
    BlastAssessment,
    BlastRadiusReport,
    RiskGrade,
    TimelineEvent,
)
from logspecter.findings import Confidence, Finding, FindingGroup, Severity
from logspecter.platform.core_bridge import (
    ingest_blast_radius_passive,
    ingest_scan_result_passive,
)
from logspecter.platform.db import PlatformDB


def test_passive_scan_import_respects_policy_scope_and_redacts_secret(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "bridge.db")
    try:
        eng = db.create_engagement(
            name="Scoped",
            objective="test bridge",
            target_paths=["inscope.example"],
            policy={
                "enabled": True,
                "excluded_hosts": ["thirdparty.saas.example"],
            },
        )

        raw_secret = "AKIA" + "Z9X8C7V6B5N4M3K2"
        in_scope_finding = Finding(
            rule_id="aws-access-key-id",
            rule_name="AWS Access Key ID",
            severity=Severity.CRITICAL,
            secret=raw_secret,
            source="app.jsonl",
            line=10,
            byte_offset=100,
            matched_context="calling https://api.inscope.example/v1/export",
            cloud_context={"schema": "aws-cloudtrail", "actor": "AWS IAM User (alice)"},
            confidence=Confidence.HIGH,
            confidence_score=0.95,
        )
        out_of_scope_finding = Finding(
            rule_id="aws-access-key-id",
            rule_name="AWS Access Key ID",
            severity=Severity.CRITICAL,
            secret=raw_secret,
            source="app.jsonl",
            line=20,
            byte_offset=200,
            matched_context="webhook https://thirdparty.saas.example/hook",
            cloud_context={"schema": "aws-cloudtrail", "actor": "AWS IAM User (bob)"},
            confidence=Confidence.HIGH,
            confidence_score=0.95,
        )

        summary = ingest_scan_result_passive(
            db,
            eng["id"],
            [
                FindingGroup(representative=in_scope_finding),
                FindingGroup(representative=out_of_scope_finding),
            ],
            create_hypotheses=True,
        )
        assert summary.signals_imported == 2
        assert summary.signals_out_of_scope == 1
        assert summary.hypotheses_created == 1
        assert summary.hypotheses_skipped_out_of_scope == 1

        signals = db.list_weak_signals(engagement_id=eng["id"], status="ALL")
        assert len(signals) == 2
        # 明文密钥绝不能落库
        for s in signals:
            assert raw_secret not in str(s)
            assert s["evidence"]["passive_only"] is True

        hyps = db.list_hypotheses(engagement_id=eng["id"])
        assert len(hyps) == 1
        assert hyps[0]["status"] == "open"
        assert "inscope.example" in hyps[0]["location"]
    finally:
        db.close()


def test_passive_blast_radius_import_creates_open_hypothesis(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "blast_bridge.db")
    try:
        eng = db.create_engagement(name="Blast", objective="test", target_paths=["logs/"])
        assessment = BlastAssessment(
            fingerprint="fp-1234",
            rule_id="gcp-service-account-key",
            rule_name="GCP Service Account Key",
            secret_masked="gcp-...9999",
            severity="critical",
            leak_source="gcp.jsonl",
            leak_line=1,
            leak_timestamp="2026-12-18T14:00:00Z",
            leak_actor="GCP Principal (ci@prod.iam.gserviceaccount.com)",
            leak_ip="10.0.0.5",
            risk_score=84,
            risk_grade=RiskGrade.CRITICAL,
            evidence=("priv-esc:CreateServiceAccountKey(+28)", "anomalous-source-ip:1(+4)"),
            timeline=[
                TimelineEvent(
                    timestamp="2026-12-18T14:05:00Z",
                    schema="gcp-cloud-logging",
                    actor="GCP Principal (ci@prod.iam.gserviceaccount.com)",
                    action="google.iam.admin.v1.CreateServiceAccountKey",
                    resource="projects/prod/serviceAccounts/ci",
                    region="us-central1",
                    source_ip="198.51.100.88",
                    account="prod",
                    namespace="",
                    outcome="",
                    source="gcp.jsonl",
                    line=2,
                    correlation_reason="actor:ci",
                    signal_category="priv_esc",
                )
            ],
            affected_accounts=("prod",),
            affected_regions=("us-central1",),
            affected_namespaces=(),
            anomalous_ips=("198.51.100.88",),
        )
        report = BlastRadiusReport(
            window_seconds=3600, assessments=[assessment], total_events_scanned=10
        )
        summary = ingest_blast_radius_passive(db, eng["id"], report, create_hypotheses=True)
        assert summary.signals_imported == 1
        assert summary.hypotheses_created == 1

        hyps = db.list_hypotheses(engagement_id=eng["id"])
        assert len(hyps) == 1
        assert hyps[0]["status"] == "open"
        assert hyps[0]["hypothesis_type"] == "authz_boundary"
    finally:
        db.close()


def test_rest_ingest_core_endpoint_redacts_and_gates_scope(tmp_path: Path, monkeypatch) -> None:
    pytest.importorskip("starlette")
    pytest.importorskip("httpx")
    from starlette.testclient import TestClient

    try:
        from logspecter.platform.server import create_app
    except ImportError as exc:
        pytest.skip(f"optional platform server dependency unavailable: {exc}")

    monkeypatch.setenv("LOGSPECTER_PLATFORM_TOKEN", "test-token-bridge")
    db_path = tmp_path / "rest_bridge.db"
    app = create_app(db_path=str(db_path))
    headers = {"Authorization": "Bearer test-token-bridge"}

    with TestClient(app) as client:
        # 创建带 scope 的 engagement
        db = PlatformDB(db_path)
        try:
            eng = db.create_engagement(
                name="REST Bridge",
                objective="test",
                target_paths=["inscope.example"],
                policy={"enabled": True, "excluded_hosts": ["blocked.example"]},
            )
            eng_id = eng["id"]
        finally:
            db.close()

        raw_secret = "AKIA" + "Q1W2E3R4T5Y6U7I8"
        resp = client.post(
            f"/api/engagements/{eng_id}/ingest-core",
            headers=headers,
            json={
                "create_hypotheses": True,
                "report": {
                    "findings": [
                        {
                            "rule_id": "aws-access-key-id",
                            "rule_name": "AWS Access Key ID",
                            "severity": "critical",
                            "secret": raw_secret,
                            "secret_masked": "AKIA...U7I8",
                            "fingerprint": "fp-in",
                            "source": "ct.jsonl",
                            "line": 5,
                            "matched_context": "https://api.inscope.example/v1/keys",
                        },
                        {
                            "rule_id": "aws-access-key-id",
                            "rule_name": "AWS Access Key ID",
                            "severity": "critical",
                            "secret": raw_secret,
                            "secret_masked": "AKIA...U7I8",
                            "fingerprint": "fp-out",
                            "source": "ct.jsonl",
                            "line": 9,
                            "matched_context": "https://blocked.example/hook",
                        },
                    ]
                },
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["signals_imported"] == 2
        assert data["signals_out_of_scope"] == 1
        assert data["hypotheses_created"] == 1
        assert data["hypotheses_skipped_out_of_scope"] == 1

        hyps = client.get(f"/api/engagements/{eng_id}/hypotheses", headers=headers).json()
        assert hyps["total"] == 1
        assert raw_secret not in str(hyps)
