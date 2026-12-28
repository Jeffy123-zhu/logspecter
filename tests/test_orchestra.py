"""多 Agent 协作、假设黑板与独立 Critic 的离线单元测试。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from starlette.testclient import TestClient

from logspecter.platform.critic import Critic, deterministic_review
from logspecter.platform.db import PlatformDB
from logspecter.platform.orchestra import (
    WebAuditSupervisor,
    WorkerAgent,
)
from logspecter.platform.server import create_app
from logspecter.platform.tools import ToolRunner


def _usage(inp: int = 10, out: int = 5) -> SimpleNamespace:
    return SimpleNamespace(prompt_tokens=inp, completion_tokens=out)


def _tc(name: str, args: dict[str, Any], call_id: str = "call_1") -> SimpleNamespace:
    return SimpleNamespace(
        id=call_id,
        type="function",
        function=SimpleNamespace(name=name, arguments=json.dumps(args)),
    )


def _resp(
    content: str | None = None, calls: list[SimpleNamespace] | None = None
) -> SimpleNamespace:
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content, tool_calls=calls or []))],
        usage=_usage(),
    )


class ScriptedLLM:
    """按脚本返回 chat_with_tools 响应的假 LLM。"""

    def __init__(self, script: list[Any]) -> None:
        self.script = list(script)
        self.calls = 0
        self.enabled = True
        self.last_route = "TEST"

    async def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]],
        conversation_id: str = "",
    ) -> Any:
        index = min(self.calls, len(self.script) - 1)
        self.calls += 1
        return self.script[index]


def _db(tmp_path: Path, name: str = "orchestra.db") -> PlatformDB:
    return PlatformDB(tmp_path / name)


def test_hypothesis_db_lifecycle_and_critic_gate(tmp_path: Path) -> None:
    db = _db(tmp_path)
    try:
        eng = db.create_engagement(name="Hyp", objective="test", target_paths=["https://a.example"])
        hyp = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="authz_boundary",
            title="Anonymous can read /api/admin",
            location="https://a.example/api/admin",
            verification_plan=["auth_matrix anonymous vs user"],
            confidence=60,
        )
        assert hyp["status"] == "open"
        # 未经 Critic 批准不允许 confirmed
        try:
            db.update_hypothesis(hyp["id"], status="confirmed")
            raise AssertionError("should have raised")
        except ValueError as exc:
            assert "Critic" in str(exc)
        ev = db.update_hypothesis(
            hyp["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "authz_diff",
                "tool": "auth_matrix",
                "summary": "anonymous 200 vs user 403",
                "data": {"permission_matrix": [{"verdict": "identity_differential"}]},
            },
        )
        assert ev is not None and ev["status"] == "verifying"
        assert len(ev["evidence_chain"]) == 1
        decision = deterministic_review(ev)
        assert decision.verdict == "approved", decision
        db.update_hypothesis(hyp["id"], critic_verdict="approved", status="confirmed")
        stats = db.hypothesis_stats(eng["id"])
        assert stats["by_status"]["confirmed"] == 1
        # 弱证据必须被拒绝
        weak = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="config_exposure",
            title="Swagger exists",
            location="https://a.example/swagger.json",
            confidence=90,
        )
        weak = db.update_hypothesis(
            weak["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "tool_output",
                "tool": "http_replay",
                "summary": "HTTP 200 on public swagger",
                "data": {"status_code": 200},
            },
        )
        assert weak is not None and deterministic_review(weak).verdict == "rejected"
    finally:
        db.close()


def test_worker_agent_enforces_tool_allowlist_and_records_run(tmp_path: Path) -> None:
    db = _db(tmp_path, "worker.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(name="W", objective="t", target_paths=["https://a.example"])
        llm = ScriptedLLM(
            [
                _resp(calls=[_tc("report_finding", {"task_id": eng["id"]})]),
                _resp(calls=[_tc("list_weak_signals", {"task_id": eng["id"]})]),
                _resp(content="done"),
            ]
        )
        worker = WorkerAgent(
            "verify",
            db=db,
            tool_runner=runner,
            llm=llm,
            allowed_tools=("list_weak_signals",),
            system_prompt="test worker",
            max_steps=4,
        )
        res = asyncio.run(worker.run("do it", engagement_id=eng["id"], phase="verify"))
        assert res["status"] == "completed"
        assert res["tool_calls"][0]["tool"] == "report_finding"
        assert res["tool_calls"][0]["status"] == "error"
        assert res["tool_calls"][1]["tool"] == "list_weak_signals"
        assert res["tool_calls"][1]["status"] == "success"
        runs = db.list_agent_runs(engagement_id=eng["id"])
        assert runs and runs[0]["agent_name"] == "verify"
        assert runs[0]["status"] == "completed"
        # 白名单外工具不得产生 finding
        assert db.list_findings(engagement_id=eng["id"]) == []
    finally:
        runner.shutdown()
        db.close()


class _StubWorker:
    def __init__(self, role: str, db: PlatformDB, engagement_id: str) -> None:
        self.role = role
        self.db = db
        self.engagement_id = engagement_id

    async def run(self, task: str, *, engagement_id: str, phase: str = "") -> dict[str, Any]:
        if self.role == "boundary":
            self.db.upsert_hypothesis(
                engagement_id=engagement_id,
                hypothesis_type="authz_boundary",
                title="Anonymous can read admin API",
                location="https://app.example.com/api/admin",
                verification_plan=["auth_matrix anon vs user"],
                confidence=65,
                owner_agent="boundary",
            )
            weak = self.db.upsert_hypothesis(
                engagement_id=engagement_id,
                hypothesis_type="config_exposure",
                title="Swagger exposed",
                location="https://app.example.com/swagger.json",
                confidence=40,
                owner_agent="boundary",
            )
            return {
                "agent": "boundary",
                "status": "completed",
                "summary": "created 2 hypotheses",
                "tool_calls": [],
                "tool_calls_count": 2,
                "weak_hypothesis_id": weak["id"],
            }
        if self.role == "verify":
            for hyp in self.db.list_hypotheses(engagement_id=engagement_id, status="open"):
                if hyp["hypothesis_type"] == "authz_boundary":
                    self.db.update_hypothesis(
                        hyp["id"],
                        status="verifying",
                        confidence=80,
                        evidence={
                            "agent": "verify",
                            "action": "authz_diff",
                            "tool": "auth_matrix",
                            "summary": "anonymous 200 (admin data), authenticated 403",
                            "data": {
                                "permission_matrix": [{"verdict": "identity_differential"}],
                                "identities": ["anon", "user"],
                            },
                        },
                    )
                else:
                    self.db.update_hypothesis(
                        hyp["id"],
                        status="verifying",
                        evidence={
                            "agent": "verify",
                            "action": "tool_output",
                            "tool": "http_replay",
                            "summary": "public docs page returns 200",
                            "data": {"status_code": 200},
                        },
                    )
            return {
                "agent": "verify",
                "status": "completed",
                "summary": "verified",
                "tool_calls": [],
                "tool_calls_count": 1,
            }
        return {
            "agent": self.role,
            "status": "completed",
            "summary": f"{self.role} ok",
            "tool_calls": [],
            "tool_calls_count": 0,
        }


def test_supervisor_parallel_workers_critic_and_handoff(tmp_path: Path) -> None:
    db = _db(tmp_path, "supervisor.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(
            name="Web audit",
            objective="multi-agent",
            target_paths=["https://app.example.com", str(tmp_path / "repo")],
        )
        db.upsert_weak_signal(
            engagement_id=eng["id"],
            signal_type="boundary_webhook_fetch",
            category="arch_boundary",
            location="https://app.example.com/api/webhooks",
            summary="webhook fetch boundary",
        )
        supervisor = WebAuditSupervisor(
            db, runner, llm=ScriptedLLM([_resp(content="unused")]), critic=Critic(db, None)
        )
        supervisor._worker = lambda role, llm: _StubWorker(role, db, eng["id"])  # type: ignore[assignment]
        result = asyncio.run(supervisor.run(eng["id"]))
        assert result["status"] == "success", result
        assert set(result["workers"]) >= {"recon", "code_audit", "boundary"}
        statuses = {h["hypothesis_type"]: h["status"] for h in result["hypotheses"]}
        assert statuses["authz_boundary"] == "confirmed"
        assert statuses["config_exposure"] == "needs_human"
        assert db.hypothesis_stats(eng["id"])["by_status"]["confirmed"] == 1
        stored = db.get_engagement(eng["id"])
        assert stored is not None and stored["status"] == "completed"
        handoff = Path(result["handoff_path"])
        assert handoff.is_file()
        package = json.loads(handoff.read_text(encoding="utf-8"))
        assert package["format"] == "logspecter.handoff/v1"
        assert package["summary"]["hypotheses_pending"] == 1
        assert any(h["hypothesis_type"] == "config_exposure" for h in package["pending_hypotheses"])
    finally:
        runner.shutdown()
        db.close()


def test_report_finding_requires_critic_approved_hypothesis(tmp_path: Path) -> None:
    db = _db(tmp_path, "gate.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(name="Gate", objective="t", target_paths=["https://a.example"])
        hyp = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="authz_boundary",
            title="IDOR",
            location="https://a.example/api/users/2",
            confidence=70,
        )
        base_args = {
            "task_id": eng["id"],
            "rule_id": "idor-user",
            "severity": "high",
            "finding_type": "confirmed_vuln",
            "verdict": "CONFIRMED_VULN",
            "title": "IDOR user profile",
            "location": "https://a.example/api/users/2",
            "evidence": "anonymous request returned another user's email",
            "hypothesis_id": hyp["id"],
        }
        rejected = asyncio.run(runner.execute("report_finding", base_args))
        assert rejected["status"] == "error"
        assert "Critic" in rejected["error"]

        db.update_hypothesis(
            hyp["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "authz_diff",
                "tool": "auth_matrix",
                "summary": "anon vs user differential",
                "data": {"permission_matrix": [{"verdict": "identity_differential"}]},
            },
        )
        db.update_hypothesis(hyp["id"], critic_verdict="approved", status="confirmed")
        accepted = asyncio.run(runner.execute("report_finding", base_args))
        assert accepted["status"] == "success"
        updated = db.get_hypothesis(hyp["id"])
        assert updated is not None
        assert any(step.get("action") == "evidence_captured" for step in updated["evidence_chain"])
    finally:
        runner.shutdown()
        db.close()


def test_update_hypothesis_tool_cannot_self_approve(tmp_path: Path) -> None:
    db = _db(tmp_path, "selfapprove.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(name="Self", objective="t", target_paths=["https://a.example"])
        hyp = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="authz_boundary",
            title="self approve attempt",
            location="https://a.example/api/admin",
            confidence=99,
        )
        res = asyncio.run(
            runner.execute(
                "update_hypothesis",
                {
                    "hypothesis_id": hyp["id"],
                    "status": "confirmed",
                    "critic_verdict": "approved",
                    "critic_reason": "trust me",
                },
                engagement_id=eng["id"],
            )
        )
        assert res["status"] == "error"
        assert "Critic" in res["error"]
        stored = db.get_hypothesis(hyp["id"])
        assert stored is not None
        assert stored["status"] != "confirmed"
        assert stored["critic_verdict"] == ""
        # 工具 schema 不再暴露 critic_verdict，防止模型自批
        assert (
            "critic_verdict"
            not in runner.registry.get("update_hypothesis").parameters["properties"]
        )
    finally:
        runner.shutdown()
        db.close()


def test_report_finding_confirmed_vuln_without_hypothesis_id_is_gated(tmp_path: Path) -> None:
    db = _db(tmp_path, "nogate.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(name="Gate2", objective="t", target_paths=["https://a.example"])
        args = {
            "task_id": eng["id"],
            "rule_id": "idor-user",
            "severity": "high",
            "finding_type": "confirmed_vuln",
            "verdict": "CONFIRMED_VULN",
            "title": "IDOR user profile",
            "location": "https://a.example/api/users/2",
            "evidence": "anonymous request returned another user's email",
        }
        blocked = asyncio.run(runner.execute("report_finding", args, engagement_id=eng["id"]))
        assert blocked["status"] == "error"
        assert "Critic" in blocked["error"]
        assert db.list_findings(eng["id"]) == []

        hyp = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="authz_boundary",
            title="IDOR user profile",
            location="https://a.example/api/users/2",
            confidence=80,
        )
        db.update_hypothesis(
            hyp["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "authz_diff",
                "tool": "auth_matrix",
                "summary": "anonymous vs user differential",
                "data": {"permission_matrix": [{"verdict": "identity_differential"}]},
            },
        )
        db.update_hypothesis(hyp["id"], critic_verdict="approved", status="confirmed")
        # 不传 hypothesis_id：按 location 自动关联已批准假设
        auto = asyncio.run(runner.execute("report_finding", args, engagement_id=eng["id"]))
        assert auto["status"] == "success"
        linked = db.get_hypothesis(hyp["id"])
        assert linked is not None
        assert any(step.get("action") == "evidence_captured" for step in linked["evidence_chain"])
    finally:
        runner.shutdown()
        db.close()


def test_critic_requires_structured_proof_not_action_names(tmp_path: Path) -> None:
    db = _db(tmp_path, "proof.db")
    try:
        eng = db.create_engagement(name="Proof", objective="t", target_paths=[])
        authz = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="authz_boundary",
            title="fake matrix",
            location="https://a.example/api/x",
            confidence=90,
        )
        authz = db.update_hypothesis(
            authz["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "permission_matrix",
                "tool": "auth_matrix",
                "summary": "all protected",
                "data": {"permission_matrix": [{"verdict": "protected"}]},
            },
        )
        assert authz is not None
        decision = deterministic_review(authz)
        assert decision.verdict in {"rejected", "needs_human"}
        assert decision.verdict != "approved"

        oast = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="oast_callback",
            title="no interaction",
            location="https://a.example/webhook",
            confidence=90,
        )
        oast = db.update_hypothesis(
            oast["id"],
            status="verifying",
            evidence={
                "agent": "verify",
                "action": "oast_callback",
                "tool": "oast_observer",
                "summary": "callback url generated, zero hits",
                "data": {"interactions_count": 0},
            },
        )
        assert oast is not None
        decision2 = deterministic_review(oast)
        assert decision2.verdict != "approved"
        assert any("回连" in m for m in decision2.missing)

        # 真正的差异结论才能通过
        authz = db.update_hypothesis(
            authz["id"],
            evidence={
                "agent": "verify",
                "action": "authz_diff",
                "tool": "auth_matrix",
                "summary": "anonymous 200 vs user 403",
                "data": {"permission_matrix": [{"verdict": "identity_differential"}]},
            },
        )
        assert authz is not None
        assert deterministic_review(authz).verdict == "approved"
    finally:
        db.close()


class _ReworkVerifyStub:
    """第一轮只给 protected（会被驳回），补证轮给 identity_differential。"""

    def __init__(self, db: PlatformDB, target_id: str) -> None:
        self.db = db
        self.target_id = target_id

    async def run(self, task: str, *, engagement_id: str, phase: str = "") -> dict[str, Any]:
        hyp_id = phase.split(":", 1)[-1]
        if hyp_id != self.target_id:
            return {
                "agent": "verify",
                "status": "completed",
                "summary": "no-op for unrelated hypothesis",
                "tool_calls": [],
                "tool_calls_count": 0,
            }
        if phase.startswith("rework:"):
            self.db.update_hypothesis(
                hyp_id,
                status="verifying",
                confidence=85,
                evidence={
                    "agent": "verify",
                    "action": "authz_diff",
                    "tool": "auth_matrix",
                    "summary": "targeted rework: anonymous 200 vs user 403",
                    "data": {"permission_matrix": [{"verdict": "identity_differential"}]},
                },
            )
        else:
            self.db.update_hypothesis(
                hyp_id,
                status="verifying",
                evidence={
                    "agent": "verify",
                    "action": "permission_matrix",
                    "tool": "auth_matrix",
                    "summary": "first pass: all protected",
                    "data": {"permission_matrix": [{"verdict": "protected"}]},
                },
            )
        return {
            "agent": "verify",
            "status": "completed",
            "summary": "verify done",
            "tool_calls": [],
            "tool_calls_count": 1,
        }


def test_supervisor_targeted_rework_and_finding_sync(tmp_path: Path) -> None:
    db = _db(tmp_path, "rework.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(
            name="Rework", objective="t", target_paths=["https://app.example.com"]
        )
        hyp = db.upsert_hypothesis(
            engagement_id=eng["id"],
            hypothesis_type="authz_boundary",
            title="admin read",
            location="https://app.example.com/api/admin",
            confidence=70,
        )
        supervisor = WebAuditSupervisor(
            db, runner, llm=ScriptedLLM([_resp(content="unused")]), critic=Critic(db, None)
        )

        def _worker(role: str, llm: Any):
            if role == "boundary":
                return _StubWorker("boundary", db, eng["id"])  # 不再重复建假设
            if role == "verify":
                return _ReworkVerifyStub(db, hyp["id"])
            return _StubWorker(role, db, eng["id"])

        supervisor._worker = _worker  # type: ignore[assignment]
        result = asyncio.run(supervisor.run(eng["id"]))
        assert result["status"] == "success", result
        assert result["reworked"] >= 1
        stored = db.get_hypothesis(hyp["id"])
        assert stored is not None and stored["status"] == "confirmed"
        # 两轮 Critic，各写一条 critic_review（不重复）
        critic_steps = [s for s in stored["evidence_chain"] if s.get("action") == "critic_review"]
        assert len(critic_steps) == 2
        findings = db.list_findings(eng["id"])
        assert len(findings) == 1
        assert findings[0]["verdict"] == "CONFIRMED_VULN"
        assert findings[0]["rule_id"].startswith("hypothesis-authz_boundary-")
        assert result["findings_synced"] == 1
    finally:
        runner.shutdown()
        db.close()


class _ParallelStub:
    active = 0
    max_active = 0

    def __init__(self, db: PlatformDB) -> None:
        self.db = db

    async def run(self, task: str, *, engagement_id: str, phase: str = "") -> dict[str, Any]:
        if not phase.startswith("verify:"):
            return {
                "agent": "verify",
                "status": "completed",
                "summary": "noop",
                "tool_calls": [],
                "tool_calls_count": 0,
            }
        type(self).active += 1
        type(self).max_active = max(type(self).max_active, type(self).active)
        await asyncio.sleep(0.05)
        type(self).active -= 1
        return {
            "agent": "verify",
            "status": "completed",
            "summary": "parallel verify",
            "tool_calls": [],
            "tool_calls_count": 0,
        }


def test_supervisor_verifies_hypotheses_in_parallel(tmp_path: Path) -> None:
    db = _db(tmp_path, "parallel.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(
            name="Parallel", objective="t", target_paths=["https://app.example.com"]
        )
        for i in range(3):
            db.upsert_hypothesis(
                engagement_id=eng["id"],
                hypothesis_type="authz_boundary",
                title=f"hyp {i}",
                location=f"https://app.example.com/api/{i}",
                confidence=50,
            )
        supervisor = WebAuditSupervisor(
            db, runner, llm=ScriptedLLM([_resp(content="unused")]), critic=Critic(db, None)
        )

        def _worker(role: str, llm: Any):
            if role == "verify":
                return _ParallelStub(db)
            return _StubWorker(role, db, eng["id"])

        supervisor._worker = _worker  # type: ignore[assignment]
        asyncio.run(supervisor.run(eng["id"]))
        assert _ParallelStub.max_active >= 2
    finally:
        runner.shutdown()
        db.close()


def test_worker_deterministic_fallback_without_llm(tmp_path: Path) -> None:
    db = _db(tmp_path, "fallback.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(name="FB", objective="t", target_paths=["https://a.example"])
        db.upsert_weak_signal(
            engagement_id=eng["id"],
            signal_type="cors_wildcard",
            location="https://a.example/api/x",
            summary="wildcard cors",
        )
        llm = ScriptedLLM([_resp(content="unused")])
        llm.enabled = False
        worker = WorkerAgent(
            "boundary",
            db=db,
            tool_runner=runner,
            llm=llm,
            allowed_tools=("create_hypothesis",),
            system_prompt="boundary",
            max_steps=2,
        )
        res = asyncio.run(worker.run("seed hypotheses", engagement_id=eng["id"], phase="boundary"))
        assert res["status"] == "degraded"
        assert res["tool_calls"] and res["tool_calls"][0]["tool"] == "db.upsert_hypothesis"
        assert db.list_hypotheses(engagement_id=eng["id"])
        runs = db.list_agent_runs(engagement_id=eng["id"])
        assert runs and runs[0]["status"] == "completed"
    finally:
        runner.shutdown()
        db.close()


def test_orchestra_http_endpoints(tmp_path: Path) -> None:
    app = create_app(tmp_path / "api.db")
    with TestClient(app) as client:
        db = app.state.db
        eng = db.create_engagement(
            name="API orchestra",
            objective="test endpoints",
            target_paths=["https://app.example.com"],
        )
        eid = eng["id"]
        accepted = client.post(f"/api/engagements/{eid}/orchestrate")
        assert accepted.status_code == 202
        assert accepted.json()["status"] == "accepted"

        db.upsert_hypothesis(
            engagement_id=eid,
            hypothesis_type="authz_boundary",
            title="open hyp",
            location="https://app.example.com/api/x",
            confidence=30,
        )
        hyps = client.get(f"/api/engagements/{eid}/hypotheses").json()
        assert hyps["total"] == 1
        assert hyps["stats"]["by_status"]["open"] == 1
        handoff = client.get(f"/api/engagements/{eid}/handoff").json()
        assert handoff["format"] == "logspecter.handoff/v1"
        runs = client.get(f"/api/engagements/{eid}/agent-runs").json()
        assert "runs" in runs
