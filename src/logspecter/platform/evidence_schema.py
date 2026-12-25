"""强类型证据步骤契约（EvidenceStep）：统一工具输出与 Critic 裁决器之间的数据边界。

设计目标：
- 零外部依赖（仅用标准库 ``dataclasses`` / ``typing``），不给核心包引入额外依赖；
- 生产者（``auth_matrix`` / ``http_replay`` / ``oast_observer`` / ``schema_parse`` /
  ``git_diff`` / ``core_bridge`` 等）可以直接构造 :class:`EvidenceStep` 并通过
  :meth:`EvidenceStep.to_dict` 写入 ``hypotheses.evidence_chain``；
- 消费者（:mod:`logspecter.platform.critic`）只面对规范化后的 :class:`EvidenceStep`，
  同时 :func:`normalize_evidence_step` 兼容历史遗留字典格式，避免键名漂移导致静默漏判。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

__all__ = [
    "AUTHZ_PROOF_VERDICTS",
    "EvidenceStep",
    "ProofType",
    "normalize_evidence_step",
    "validate_evidence_step",
]

ProofType = Literal[
    "none",
    "authz_differential",
    "oast_callback",
    "repro_diff",
    "schema_contract",
    "patch_regression",
    "credential_leak",
]

VALID_PROOF_TYPES: frozenset[str] = frozenset(
    {
        "none",
        "authz_differential",
        "oast_callback",
        "repro_diff",
        "schema_contract",
        "patch_regression",
        "credential_leak",
    }
)

# 只有这些“差异结论”才算证明越权/暴露；protected/auth_required 属于正常鉴权。
AUTHZ_PROOF_VERDICTS: frozenset[str] = frozenset(
    {
        "anonymous_accessible",
        "identity_differential",
        "inverted_access",
    }
)


@dataclass(slots=True)
class EvidenceStep:
    """单条规范化证据链步骤。"""

    agent: str = ""
    action: str = ""
    tool: str = ""
    summary: str = ""
    proof_type: ProofType = "none"
    verdict: str = ""
    strong: bool = False
    data: dict[str, Any] = field(default_factory=dict)
    ts: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        if not payload["ts"]:
            payload.pop("ts", None)
        return payload

    def satisfies(self, hypothesis_type: str = "other") -> bool:
        """判断当前证据步骤是否满足指定假设类型的强证据要求。"""
        if not self.strong or self.proof_type == "none":
            return False
        if hypothesis_type == "authz_boundary":
            return self.proof_type == "authz_differential"
        if hypothesis_type == "oast_callback":
            return self.proof_type == "oast_callback"
        if hypothesis_type == "schema_contract":
            return self.proof_type == "schema_contract"
        if hypothesis_type == "patch_regression":
            return self.proof_type == "patch_regression"
        return self.proof_type in {
            "authz_differential",
            "oast_callback",
            "repro_diff",
            "schema_contract",
            "patch_regression",
            "credential_leak",
        }


def _detect_authz_proof(data: Mapping[str, Any]) -> tuple[bool, str]:
    """从 auth_matrix / http_replay 字典中提取鉴权异常差异结论。"""
    verdict = str(data.get("verdict") or "").strip().lower()
    if verdict in AUTHZ_PROOF_VERDICTS:
        return True, verdict
    try:
        if int(data.get("sensitive_count") or 0) > 0:
            return True, verdict or "sensitive_exposed"
    except (TypeError, ValueError):
        pass

    for flag in (
        "authz_differential",
        "identity_differential",
        "anonymous_accessible",
        "inverted_access",
        "authorization_bypassed",
    ):
        value = data.get(flag)
        if value is True:
            return True, flag
        if isinstance(value, str) and value.strip():
            text = value.strip().lower()
            if text in AUTHZ_PROOF_VERDICTS:
                return True, text
            if any(k in text for k in ("anonymous", "differential", "401", "403")):
                return True, flag

    for text_key in ("differential_proof", "authz_proof", "proof"):
        text = str(data.get(text_key) or "").lower()
        if (
            text
            and ("anonymous" in text or "differential" in text)
            and ("vs" in text or "401" in text or "403" in text)
        ):
            return True, text_key

    for key in ("case_studies", "control_route", "result", "results", "matrix"):
        nested = data.get(key)
        if isinstance(nested, Mapping):
            n_verdict = str(nested.get("verdict") or "").strip().lower()
            if n_verdict in AUTHZ_PROOF_VERDICTS:
                return True, n_verdict
            try:
                if int(nested.get("sensitive_count") or 0) > 0:
                    return True, n_verdict or "sensitive_exposed"
            except (TypeError, ValueError):
                pass

    matrix = data.get("permission_matrix")
    if isinstance(matrix, list):
        for row in matrix:
            if not isinstance(row, Mapping):
                continue
            r_verdict = str(row.get("verdict") or "").strip().lower()
            if r_verdict in AUTHZ_PROOF_VERDICTS:
                return True, r_verdict
            try:
                if int(row.get("sensitive_count") or 0) > 0:
                    return True, r_verdict or "sensitive_exposed"
            except (TypeError, ValueError):
                pass

    return False, verdict


def _detect_oast_proof(data: Mapping[str, Any]) -> bool:
    try:
        if int(data.get("interactions_count") or 0) >= 1:
            return True
    except (TypeError, ValueError):
        pass
    interactions = data.get("interactions")
    return isinstance(interactions, list) and len(interactions) >= 1


def _detect_repro_proof(data: Mapping[str, Any]) -> bool:
    if data.get("status_diff") or data.get("body_diff") or data.get("reproduced"):
        return True
    diff = data.get("diff")
    if isinstance(diff, Mapping) and diff.get("significant_diff"):
        return True
    try:
        if abs(int(data.get("length_delta") or 0)) >= 32:
            return True
    except (TypeError, ValueError):
        pass
    reproduction = data.get("reproduction")
    if isinstance(reproduction, Mapping):
        return bool(reproduction.get("request") and reproduction.get("response"))
    return bool(data.get("poc") or data.get("contract_diff") or data.get("regression"))


def _infer_proof(data: Mapping[str, Any]) -> tuple[ProofType, str, bool]:
    """根据结构化 ``data`` 推导规范的 ``(proof_type, verdict, strong)``。"""
    if not data:
        return "none", "", False

    is_authz, authz_verdict = _detect_authz_proof(data)
    if is_authz:
        return "authz_differential", authz_verdict, True

    if _detect_oast_proof(data):
        return "oast_callback", "oast_received", True

    if data.get("contract_diff") or data.get("unexpected_fields"):
        return "schema_contract", "contract_drift", True

    if data.get("regression") or data.get("patch_proof"):
        return "patch_regression", "regression_confirmed", True

    if _detect_repro_proof(data):
        return "repro_diff", "reproduced", True

    return "none", authz_verdict, False


def normalize_evidence_step(raw: Mapping[str, Any] | EvidenceStep) -> EvidenceStep:
    """将任意工具输出或已结构化步骤归一化为 :class:`EvidenceStep`。"""
    if isinstance(raw, EvidenceStep):
        return raw

    data_obj = raw.get("data")
    data: dict[str, Any] = dict(data_obj) if isinstance(data_obj, Mapping) else {}

    explicit_type = str(raw.get("proof_type") or "").strip().lower()
    explicit_verdict = str(raw.get("verdict") or "").strip().lower()
    has_explicit_strong = "strong" in raw and isinstance(raw.get("strong"), bool)

    if explicit_type in VALID_PROOF_TYPES and explicit_type != "none":
        proof_type: ProofType = explicit_type  # type: ignore[assignment]
        strong = bool(raw.get("strong")) if has_explicit_strong else True
        verdict = explicit_verdict or str(data.get("verdict") or "").strip().lower()
    else:
        proof_type, inferred_verdict, strong = _infer_proof(data)
        verdict = explicit_verdict or inferred_verdict

    return EvidenceStep(
        agent=str(raw.get("agent") or ""),
        action=str(raw.get("action") or ""),
        tool=str(raw.get("tool") or ""),
        summary=str(raw.get("summary") or ""),
        proof_type=proof_type,
        verdict=verdict,
        strong=strong,
        data=data,
        ts=str(raw.get("ts") or ""),
    )


def validate_evidence_step(step: Mapping[str, Any] | EvidenceStep) -> list[str]:
    """轻量契约校验，返回违规说明列表（空列表表示符合契约）。"""
    errors: list[str] = []
    if isinstance(step, EvidenceStep):
        raw = step.to_dict()
    elif isinstance(step, Mapping):
        raw = dict(step)
    else:
        return ["evidence step must be a Mapping or EvidenceStep"]

    proof_type = raw.get("proof_type")
    if proof_type is not None and str(proof_type) not in VALID_PROOF_TYPES:
        errors.append(f"invalid proof_type: {proof_type!r}")
    if "strong" in raw and not isinstance(raw["strong"], bool):
        errors.append("field 'strong' must be a bool")
    if "data" in raw and not isinstance(raw["data"], Mapping):
        errors.append("field 'data' must be a dict/Mapping")
    if not str(raw.get("tool") or "").strip() and not str(raw.get("action") or "").strip():
        errors.append("at least one of 'tool' or 'action' must be non-empty")
    return errors
