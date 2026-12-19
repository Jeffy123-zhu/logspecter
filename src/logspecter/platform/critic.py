"""独立复核（Critic）层：对假设证据链做对抗式复核，阻断“自问自答”式确认。

两层设计：

1. **确定性红线**（``deterministic_review``）：纯代码规则，不依赖 LLM，永远生效；
2. **LLM 对抗复核**（``Critic.review``）：在确定性通过后，再让独立模型从“反方”视角
   检查证据链是否足以支撑 ``confirmed_vuln``。

红线（任一不满足即不批准）：

- 假设必须已经进入 ``verifying`` 阶段且证据链非空；
- 必须存在“强证据步骤”（复现请求/响应差异、鉴权矩阵比对、带外回连、补丁回归、
  Schema 契约差异等），仅有“HTTP 200 / 公开文档存在 / 某工具跑过”不算；
- ``authz_boundary`` 必须有身份维度的比对步骤（anonymous vs authenticated）；
- ``oast_callback`` 必须有实际交互记录（``interactions_count >= 1``）；
- 置信度 >= 50，且必须能定位到具体 location。

复核只写 ``critic_verdict`` / ``critic_reason``，是否把假设置为 ``confirmed`` 由
Supervisor 在批准后执行，避免复核者与被复核者身份重叠。
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from logspecter.platform.db import PlatformDB

# 只有这些“差异结论”才算证明越权/暴露；protected/auth_required 属于正常鉴权。
_PROOF_VERDICTS = {"anonymous_accessible", "identity_differential", "inverted_access"}


@dataclass
class CriticDecision:
    verdict: str = "needs_human"
    reason: str = ""
    missing: list[str] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)
    engine: str = "deterministic"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _data(step: dict[str, Any]) -> dict[str, Any]:
    value = step.get("data")
    return value if isinstance(value, dict) else {}


def _permission_proof(data: dict[str, Any]) -> bool:
    """auth_matrix / http_replay 必须给出"异常差异"结论，而非仅仅跑过一个矩阵。

    注意：**生产方和消费者的键名曾经对不上**。`auth_matrix` 实际写的是
    ``anonymous_accessible`` / ``identity_differential`` / ``case_studies.verdict``，
    `http_replay` 写的是 ``authz_differential`` / ``differential_proof``，而这里原来
    只认 ``verdict`` / ``sensitive_count`` / ``permission_matrix`` —— 于是完整复现过、
    还带 8 组匿名 200 / 受保护 401 对照的假设，被判成 ``strong_steps=0``，
    critic 用"只有 HTTP 200 弱信号"驳回了三次。补充识别这些实际键名。
    """
    if str(data.get("verdict") or "").strip().lower() in _PROOF_VERDICTS:
        return True
    if int(data.get("sensitive_count") or 0) > 0:
        return True

    # http_replay 的对照结论
    for flag in (
        "authz_differential",
        "identity_differential",
        "anonymous_accessible",
        "inverted_access",
        "authorization_bypassed",
    ):
        value = data.get(flag)
        if value is True:
            return True
        if isinstance(value, str) and value.strip():
            text = value.strip().lower()
            if text in _PROOF_VERDICTS:
                return True
            # 叙述式断言（例如 identity_differential: "anonymous vs forged_bearer ..."）
            if any(k in text for k in ("anonymous", "differential", "401", "403")):
                return True
    for text_key in ("differential_proof", "authz_proof", "proof"):
        text = str(data.get(text_key) or "").lower()
        if (
            text
            and ("anonymous" in text or "differential" in text)
            and ("vs" in text or "401" in text or "403" in text)
        ):
            return True

    # 一层嵌套：auth_matrix 把逐 URL 的判定放在子对象里
    for key in ("case_studies", "control_route", "result", "results", "matrix"):
        nested = data.get(key)
        if isinstance(nested, dict):
            if str(nested.get("verdict") or "").strip().lower() in _PROOF_VERDICTS:
                return True
            if int(nested.get("sensitive_count") or 0) > 0:
                return True

    matrix = data.get("permission_matrix")
    if isinstance(matrix, list):
        for row in matrix:
            if not isinstance(row, dict):
                continue
            if str(row.get("verdict") or "").strip().lower() in _PROOF_VERDICTS:
                return True
            if int(row.get("sensitive_count") or 0) > 0:
                return True
    return False


def _oast_proof(data: dict[str, Any]) -> bool:
    """带外证据必须真的收到交互；0 条交互不算。"""
    if int(data.get("interactions_count") or 0) >= 1:
        return True
    interactions = data.get("interactions")
    return isinstance(interactions, list) and len(interactions) >= 1


def _repro_proof(data: dict[str, Any]) -> bool:
    """复现类证据必须包含状态/响应体/长度差异或完整 request-response 对。"""
    if data.get("status_diff") or data.get("body_diff") or data.get("reproduced"):
        return True
    diff = data.get("diff")
    if isinstance(diff, dict) and diff.get("significant_diff"):
        return True
    try:
        if abs(int(data.get("length_delta") or 0)) >= 32:
            return True
    except (TypeError, ValueError):
        pass
    reproduction = data.get("reproduction")
    if isinstance(reproduction, dict):
        return bool(reproduction.get("request") and reproduction.get("response"))
    return bool(data.get("poc") or data.get("contract_diff") or data.get("regression"))


def _step_is_strong(step: dict[str, Any], hypothesis_type: str = "other") -> bool:
    """强证据必须由 ``data`` 里的结构化事实支撑，``action`` 名称本身不算。"""
    data = _data(step)
    if not data:
        return False
    if hypothesis_type == "authz_boundary":
        return _permission_proof(data)
    if hypothesis_type == "oast_callback":
        return _oast_proof(data)
    if hypothesis_type == "schema_contract":
        return bool(data.get("contract_diff") or data.get("unexpected_fields"))
    if hypothesis_type == "patch_regression":
        return bool(data.get("regression") or data.get("patch_proof"))
    return bool(_repro_proof(data) or _permission_proof(data) or _oast_proof(data))


def deterministic_review(hypothesis: dict[str, Any]) -> CriticDecision:
    """纯代码红线复核（无网络、无 LLM）。"""
    checks: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str = "") -> bool:
        checks.append({"check": name, "passed": passed, "detail": detail})
        return passed

    missing: list[str] = []
    status = str(hypothesis.get("status") or "open")
    chain = [s for s in (hypothesis.get("evidence_chain") or []) if isinstance(s, dict)]
    hyp_type = str(hypothesis.get("hypothesis_type") or "other")
    confidence = int(hypothesis.get("confidence") or 0)

    ok_status = record(
        "status_advanced",
        status in {"verifying", "confirmed"},
        f"status={status}",
    )
    if not ok_status:
        missing.append("假设尚未进入 verifying 阶段")

    ok_chain = record("evidence_chain_present", bool(chain), f"steps={len(chain)}")
    if not ok_chain:
        missing.append("证据链为空")

    strong_steps = [s for s in chain if _step_is_strong(s, hyp_type)]
    ok_strong = record("strong_evidence", bool(strong_steps), f"strong_steps={len(strong_steps)}")
    if not ok_strong:
        missing.append("缺少复现/差异比对/回连等强证据步骤（仅有工具跑过或 HTTP 200 不算）")

    only_weak = bool(chain) and not strong_steps
    if only_weak:
        record(
            "not_weak_only",
            False,
            "证据链仅包含弱信号（HTTP 200/公开文档/通用指纹）",
        )
        missing.append("禁止仅凭 HTTP 200 或公开文档确认漏洞")
    else:
        record("not_weak_only", True)

    if hyp_type == "authz_boundary":
        authz_steps = [s for s in chain if _permission_proof(_data(s))]
        ok_authz = record(
            "authz_differential",
            bool(authz_steps),
            f"authz_proof_steps={len(authz_steps)}",
        )
        if not ok_authz:
            missing.append(
                "访问控制类假设必须提供 identity_differential/anonymous_accessible/"
                "inverted_access 等异常差异结论（protected 不算）"
            )

    if hyp_type == "oast_callback":
        oast_steps = [s for s in chain if _oast_proof(_data(s))]
        ok_oast = record(
            "oast_interaction", bool(oast_steps), f"oast_proof_steps={len(oast_steps)}"
        )
        if not ok_oast:
            missing.append("带外类假设必须提供实际回连交互记录（interactions_count >= 1）")

    ok_conf = record("confidence_threshold", confidence >= 50, f"confidence={confidence}")
    if not ok_conf:
        missing.append("置信度不足 50")

    ok_loc = record(
        "location_specific",
        bool(str(hypothesis.get("location") or "").strip()),
        "location required",
    )
    if not ok_loc:
        missing.append("缺少可定位的具体 URL/路径/文件位置")

    hard_fail = any(c["check"] == "not_weak_only" and not c["passed"] for c in checks)
    approved = all(c["passed"] for c in checks)
    if approved:
        verdict = "approved"
        reason = (
            f"证据链满足强证据要求（{len(strong_steps)} 个强证据步骤），"
            "且未触发 HTTP 200/公开文档降噪红线。"
        )
    elif hard_fail:
        verdict = "rejected"
        reason = "证据链仅含弱信号（HTTP 200/公开文档/通用指纹），不足以确认漏洞。"
    else:
        verdict = "needs_human"
        reason = "证据链存在缺口：" + "；".join(missing[:4])
    return CriticDecision(verdict=verdict, reason=reason, missing=missing, checks=checks)


def _extract_json(text: str) -> dict[str, Any] | None:
    raw = (text or "").strip()
    if not raw:
        return None
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if not match:
        return None
    try:
        obj = json.loads(match.group(0))
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


class Critic:
    """独立复核器：确定性红线 + 可选 LLM 对抗复核。"""

    def __init__(self, db: PlatformDB, llm: Any = None) -> None:
        self.db = db
        self.llm = llm

    async def review(self, hypothesis: dict[str, Any]) -> CriticDecision:
        from logspecter.platform.policy import policy_for_engagement_id

        policy_reason = policy_for_engagement_id(
            self.db, str(hypothesis.get("engagement_id") or "")
        ).finding_policy_reason(
            str(hypothesis.get("location") or ""),
            str(hypothesis.get("hypothesis_type") or ""),
            str(hypothesis.get("title") or ""),
        )
        if policy_reason:
            return CriticDecision(
                verdict="rejected",
                reason=f"EngagementPolicy: {policy_reason}",
                checks=[{"check": "engagement_policy", "passed": False}],
                engine="policy",
            )
        decision = deterministic_review(hypothesis)
        if decision.verdict != "approved" or self.llm is None:
            return decision
        if not bool(getattr(self.llm, "enabled", False)):
            return decision
        llm_decision = await self._llm_review(hypothesis)
        if llm_decision is None:
            return decision
        llm_decision.checks = [*decision.checks, *llm_decision.checks]
        if llm_decision.verdict != "approved":
            llm_decision.engine = "deterministic+llm"
            return llm_decision
        decision.engine = "deterministic+llm"
        return decision

    async def _llm_review(self, hypothesis: dict[str, Any]) -> CriticDecision | None:
        prompt = (
            "You are an independent adversarial security reviewer. You did NOT collect this "
            "evidence; your job is to reject unproven claims.\n"
            "Return STRICT JSON only: "
            '{"verdict":"approved|rejected|needs_human","reason":"...","missing":["..."]}\n'
            "Approve ONLY when the evidence chain proves a concrete, reproducible impact "
            "(non-public data exposure, unauthorized state change, valid credential, or "
            "verified out-of-band callback). HTTP 200, public docs, banners and tool runs alone "
            "are NOT proof.\n\n"
            f"Hypothesis:\n{json.dumps(hypothesis, ensure_ascii=False)[:12000]}"
        )
        messages = [
            {
                "role": "system",
                "content": "You are a strict, evidence-driven security reviewer. Output JSON only.",
            },
            {"role": "user", "content": prompt},
        ]
        try:
            resp = await self.llm.chat_with_tools(messages, tools=[], conversation_id="")
        except Exception:
            return None
        content = ""
        try:
            content = str(resp.choices[0].message.content or "")
        except (AttributeError, IndexError):
            return None
        obj = _extract_json(content)
        if obj is None:
            return None
        verdict = str(obj.get("verdict") or "").strip().lower()
        if verdict not in {"approved", "rejected", "needs_human"}:
            return None
        missing = obj.get("missing")
        return CriticDecision(
            verdict=verdict,
            reason=str(obj.get("reason") or "")[:2000],
            missing=[str(m) for m in missing][:10] if isinstance(missing, list) else [],
            checks=[{"check": "llm_adversarial_review", "passed": verdict == "approved"}],
            engine="llm",
        )

    def apply(self, hypothesis_id: str, decision: CriticDecision) -> dict[str, Any] | None:
        """把复核结论写回假设；未通过时同步降级为 ``needs_human``。"""
        status = None if decision.verdict == "approved" else "needs_human"
        return self.db.update_hypothesis(
            hypothesis_id,
            status=status,
            critic_verdict=decision.verdict,
            critic_reason=decision.reason,
            evidence={
                "agent": "CRITIC",
                "action": "critic_review",
                "tool": "critic",
                "summary": decision.reason[:500],
                "data": {
                    "verdict": decision.verdict,
                    "missing": decision.missing,
                    "engine": decision.engine,
                },
            },
        )
