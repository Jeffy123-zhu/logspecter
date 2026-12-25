"""EvidenceStep 契约与 Critic 裁决回归测试。"""

from __future__ import annotations

from logspecter.platform.critic import deterministic_review
from logspecter.platform.evidence_schema import (
    EvidenceStep,
    normalize_evidence_step,
    validate_evidence_step,
)


def _hyp(hyp_type: str, step: dict, *, status: str = "verifying", confidence: int = 80) -> dict:
    return {
        "id": "hyp-1",
        "status": status,
        "hypothesis_type": hyp_type,
        "confidence": confidence,
        "location": "https://api.example.com/v1/admin",
        "evidence_chain": [step],
    }


def test_canonical_evidence_step_satisfies_critic() -> None:
    step = EvidenceStep(
        agent="verify",
        action="authz_check",
        tool="auth_matrix",
        summary="anonymous 200 vs protected 401",
        proof_type="authz_differential",
        verdict="anonymous_accessible",
        strong=True,
        data={"status_anon": 200, "status_ctrl": 401},
    )
    assert validate_evidence_step(step) == []
    decision = deterministic_review(_hyp("authz_boundary", step.to_dict()))
    assert decision.verdict == "approved", decision


def test_legacy_auth_matrix_and_http_replay_keys_normalize_cleanly() -> None:
    # 回归：auth_matrix case_studies 嵌套 verdict
    step1 = {
        "tool": "auth_matrix",
        "action": "matrix",
        "data": {"case_studies": {"verdict": "identity_differential"}},
    }
    norm1 = normalize_evidence_step(step1)
    assert norm1.strong is True
    assert norm1.proof_type == "authz_differential"
    assert deterministic_review(_hyp("authz_boundary", step1)).verdict == "approved"

    # 回归：http_replay 叙述式 differential_proof
    step2 = {
        "tool": "http_replay",
        "action": "replay",
        "data": {"differential_proof": "anonymous 200 vs 401 on control route"},
    }
    norm2 = normalize_evidence_step(step2)
    assert norm2.strong is True
    assert norm2.proof_type == "authz_differential"
    assert deterministic_review(_hyp("authz_boundary", step2)).verdict == "approved"

    # 回归：protected 属于正常鉴权，绝不能通过
    step_protected = {
        "tool": "auth_matrix",
        "action": "matrix",
        "data": {"verdict": "protected"},
    }
    assert normalize_evidence_step(step_protected).strong is False
    assert deterministic_review(_hyp("authz_boundary", step_protected)).verdict == "rejected"


def test_oast_and_weak_only_contract_enforcement() -> None:
    oast_zero = {"tool": "oast_observer", "data": {"interactions_count": 0}}
    assert deterministic_review(_hyp("oast_callback", oast_zero)).verdict == "rejected"

    oast_hit = {"tool": "oast_observer", "data": {"interactions_count": 1}}
    assert deterministic_review(_hyp("oast_callback", oast_hit)).verdict == "approved"

    weak_http = {"tool": "http_replay", "data": {"status_code": 200}}
    assert deterministic_review(_hyp("other", weak_http)).verdict == "rejected"


def test_validate_evidence_step_catches_bad_fields() -> None:
    errs = validate_evidence_step({"proof_type": "made_up", "strong": "yes", "data": []})
    assert len(errs) == 4


def test_db_update_hypothesis_normalizes_evidence_at_write_boundary(tmp_path) -> None:
    from logspecter.platform.db import PlatformDB

    db = PlatformDB(tmp_path / "write_boundary.db")
    try:
        eng = db.create_engagement(name="Contract", objective="test", target_paths=["a.example"])
        hyp = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="authz_boundary",
            title="Admin endpoint exposed",
            location="https://a.example/admin",
            confidence=70,
        )
        updated = db.update_hypothesis(
            hyp["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "replay",
                "tool": "http_replay",
                "data": {"differential_proof": "anonymous 200 vs 401"},
            },
        )
        assert updated is not None
        step = updated["evidence_chain"][0]
        assert step["proof_type"] == "authz_differential"
        assert step["strong"] is True
        assert step["seq"] == 1
    finally:
        db.close()
