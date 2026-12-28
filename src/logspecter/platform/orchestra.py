"""多 Agent 协作审计引擎：Supervisor + 专职 Worker + 独立 Critic + 共享假设黑板。

与 ``agents.py``（日志扫描的 Planner/Scanner/Context/Triage 线性流水线）不同，本模块
负责 **Web / API / 代码审计** 的协作编排：

.. code-block:: text

    Supervisor(plan / dispatch / handoff)
      ├─ ReconWorker      ─┐ 并行：只挂载侦察类工具
      ├─ CodeAuditWorker  ─┘
      ├─ BoundaryWorker     基于侦察/代码结果，把架构边界沉降为 hypotheses
      ├─ VerifyWorker       逐个假设做单点复现，向 hypotheses.evidence_chain 追加证据
      └─ CriticAgent        独立读取证据链（不参与取证），按红线批准/驳回

关键设计：

- **上下文隔离**：每个 Worker 只拿到 4–7 个工具的 Schema 与自己的任务描述，不再把全部
  37 个工具塞进同一个窗口；
- **共享黑板**：Worker 之间不靠 Prompt 传话，而是通过 SQLite ``hypotheses`` /
  ``weak_signals`` / ``agent_runs`` 交换结构化状态，轮次耗尽也不会断链；
- **代码级准入**：``hypotheses.status=confirmed`` 需要 ``critic_verdict=approved``；
  ``report_finding(hypothesis_id=...)`` 会校验该前置条件；
- **人工接力**：无法自动闭环的假设会连同弱信号、架构边界、JS 增量与补丁片段打包成
  ``handoff`` JSON，供人工复核。
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from logspecter.platform.critic import Critic, CriticDecision
from logspecter.platform.db import PlatformDB
from logspecter.platform.event_bus import EventBus
from logspecter.platform.llm_client import LLMClient
from logspecter.platform.tools import ToolRunner

_MAX_TOOL_RESULT_CHARS = 6000
_DEFAULT_MAX_STEPS = 6
_MAX_VERIFY_HYPOTHESES = 6

WORKER_SPECS: dict[str, dict[str, Any]] = {
    "recon": {
        "tools": (
            "asset_discover",
            "url_harvest",
            "browser_inspect",
            "js_api_extract",
            "js_bundle_diff",
            "schema_parse",
            "list_assets",
        ),
        "prompt": (
            "You are RECON WORKER, a black-box reconnaissance specialist. Only use the tools "
            "provided. Enumerate the authorized scope, prioritize non-production edge assets, "
            "harvest historical URLs/parameters, capture SPA XHR routes, extract JS/.map routes "
            "and, when API docs are found, parse the OpenAPI/GraphQL contract with schema_parse. "
            "Do NOT claim vulnerabilities; report factual inventory, technology stack, auth "
            "mechanisms, and candidate attack surfaces. Set deep_mode=true on asset_discover when "
            "extra coverage is needed. For large roots, keep max_dns_hosts high so dnsx filters dead "
            "domains first, then page live hosts with probe_from_inventory=true and max_hosts=1000. "
            "Use list_assets to page the full persisted inventory and inspect the long tail instead of "
            "relying only on the 50/100 displayed items. Finish with a compact structured summary."
        ),
    },
    "code_audit": {
        "tools": (
            "git_clone_repo",
            "git_diff",
            "semgrep_scan",
            "trivy_scan",
            "trufflehog_scan",
            "list_workspace_files",
            "read_workspace_file",
            "code_route_map",
            "code_symbol_trace",
        ),
        "prompt": (
            "You are CODE AUDIT WORKER. Inspect the provided local repositories/paths only. "
            "Run semgrep/trivy/trufflehog/git_diff where relevant, then read the hit files and "
            "surrounding lines to rule out fixtures and false positives. Report concrete code "
            "facts: auth checks, path routing, deserialization, parsers, dependency versions and "
            "security-relevant patch deltas. Use code_route_map to list routes and "
            "anonymous candidates, and code_symbol_trace to inspect every caller/parameter "
            "before claiming a parser or auth boundary. Do NOT confirm vulnerabilities; produce hypotheses."
        ),
    },
    "boundary": {
        "tools": (
            "arch_radar",
            "param_probe",
            "schema_parse",
            "list_weak_signals",
            "record_weak_signal",
            "list_findings",
            "create_hypothesis",
            "list_hypotheses",
            "read_workspace_file",
        ),
        "prompt": (
            "You are BOUNDARY WORKER, an architecture-boundary analyst. Turn recon/code findings "
            "into structured weak signals (record_weak_signal) and verifiable hypotheses "
            "(create_hypothesis). Types: authz_boundary, parser_boundary, config_exposure, "
            "patch_regression, oast_callback, schema_contract. Each hypothesis MUST include a "
            "concrete location, a verification_plan with 1-4 single-point steps, and links to "
            "related weak signal ids. NEVER mark anything confirmed here."
        ),
    },
    "verify": {
        "tools": (
            "http_replay",
            "auth_matrix",
            "nuclei_targeted",
            "oast_observer",
            "read_workspace_file",
            "update_hypothesis",
            "list_hypotheses",
        ),
        "prompt": (
            "You are VERIFY WORKER. For the assigned hypothesis, execute ONLY low-frequency, "
            "single-point verification: http_replay for auth/IDOR differential checks, auth_matrix "
            "for identity-vs-endpoint permission matrices, nuclei_targeted with explicit tags, "
            "oast_observer for blind SSRF/webhook callbacks. After each step append objective "
            "evidence to the hypothesis via update_hypothesis(evidence={agent, action, tool, "
            "summary, data}) and set status=verifying. Do NOT set status=confirmed; an independent "
            "Critic decides that. If impact cannot be proven, explain the negative evidence."
        ),
    },
}

_ENGINE_MAP = {
    "agent_recon": ("recon", "boundary", "verify"),
    "web_audit": ("recon", "boundary", "verify"),
    "api_audit": ("recon", "boundary", "verify"),
    "repo_audit": ("code_audit", "boundary", "verify"),
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _truncate(text: str, limit: int = _MAX_TOOL_RESULT_CHARS) -> str:
    return text if len(text) <= limit else text[:limit] + "\n...[truncated]"


def _is_url(target: str) -> bool:
    return target.startswith(("http://", "https://"))


class WorkerAgent:
    """专职子 Agent：固定工具白名单 + 独立上下文 + 结构化工具结果。"""

    def __init__(
        self,
        name: str,
        *,
        db: PlatformDB,
        tool_runner: ToolRunner,
        llm: LLMClient,
        allowed_tools: tuple[str, ...],
        system_prompt: str,
        max_steps: int = _DEFAULT_MAX_STEPS,
    ) -> None:
        self.name = name
        self.db = db
        self.tool_runner = tool_runner
        self.llm = llm
        self.allowed_tools = tuple(allowed_tools)
        self.system_prompt = system_prompt
        self.max_steps = max(1, min(12, int(max_steps)))
        self.last_tokens = {"input": 0, "output": 0}

    def _openai_tools(self) -> list[dict[str, Any]]:
        available = []
        for tool in self.tool_runner.registry.list_tools():
            if tool.name in self.allowed_tools:
                available.append(tool.to_openai_tool())
        return available

    async def run(
        self,
        task: str,
        *,
        engagement_id: str,
        phase: str = "",
    ) -> dict[str, Any]:
        run = self.db.start_agent_run(
            engagement_id=engagement_id, agent_name=self.name, phase=phase
        )
        started = time.perf_counter()
        executed: list[dict[str, Any]] = []
        summary = ""
        error = ""
        tokens_in = 0
        tokens_out = 0
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": task},
        ]
        tools = self._openai_tools()
        allow = {t["function"]["name"] for t in tools}
        degraded = False
        try:
            if not bool(getattr(self.llm, "enabled", False)):
                degraded = True
                executed.extend(await self._deterministic_fallback(task, engagement_id))
                summary = (
                    "LLM 未配置：已执行确定性回退（见 tool_calls）；"
                    "所有确认类结论仍需独立 Critic 复核。"
                )
            else:
                for _step in range(self.max_steps):
                    try:
                        resp = await self.llm.chat_with_tools(
                            messages, tools=tools, conversation_id=""
                        )
                    except Exception as llm_exc:
                        if not executed:
                            degraded = True
                            executed.extend(await self._deterministic_fallback(task, engagement_id))
                            summary = (
                                f"LLM 调用失败（{type(llm_exc).__name__}），已执行确定性回退；"
                                "所有确认类结论仍需独立 Critic 复核。"
                            )
                            break
                        raise
                    usage = getattr(resp, "usage", None)
                    tokens_in += int(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0
                    tokens_out += int(getattr(usage, "completion_tokens", 0) or 0) if usage else 0
                    msg = resp.choices[0].message
                    tool_calls = getattr(msg, "tool_calls", None) or []
                    content_text = str(msg.content or "").strip()
                    if content_text:
                        summary = content_text

                    if not tool_calls:
                        break
                    messages.append(
                        {
                            "role": "assistant",
                            "content": content_text or None,
                            "tool_calls": [
                                {
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.function.name,
                                        "arguments": tc.function.arguments,
                                    },
                                }
                                for tc in tool_calls
                            ],
                        }
                    )
                    for tc in tool_calls:
                        name = tc.function.name
                        args = self._parse_args(tc.function.arguments)
                        if name not in allow:
                            result: dict[str, Any] = {
                                "status": "error",
                                "error": (
                                    f"工具 `{name}` 不在 {self.name} 的白名单内；"
                                    f"允许: {', '.join(sorted(allow))}"
                                ),
                            }
                        else:
                            result = await self.tool_runner.execute(
                                name,
                                args,
                                engagement_id=engagement_id,
                                source="agent",
                            )
                        executed.append(
                            {
                                "tool": name,
                                "args": args,
                                "status": str(result.get("status") or "success"),
                            }
                        )
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.id,
                                "content": _truncate(json.dumps(result, ensure_ascii=False)),
                            }
                        )
            status = "degraded" if degraded else "completed"
        except asyncio.CancelledError:
            status = "failed"
            error = "cancelled"
            raise
        except Exception as exc:
            status = "failed"
            error = f"{type(exc).__name__}: {exc}"
        finally:
            self.last_tokens = {"input": tokens_in, "output": tokens_out}
            self.db.finish_agent_run(
                run["id"],
                status="failed" if status == "failed" else "completed",
                summary=(summary or error)[:4000],
                input_tokens=tokens_in,
                output_tokens=tokens_out,
            )
        return {
            "agent": self.name,
            "phase": phase,
            "status": status,
            "summary": summary,
            "error": error,
            "tool_calls": executed,
            "tool_calls_count": len(executed),
            "duration_ms": int((time.perf_counter() - started) * 1000),
            "tokens": self.last_tokens,
            "run_id": run["id"],
        }

    async def _deterministic_fallback(self, task: str, engagement_id: str) -> list[dict[str, Any]]:
        """无 LLM 时的最小确定性回退：只做安全、低成本的本地/只读动作。"""
        executed: list[dict[str, Any]] = []

        async def _call(name: str, args: dict[str, Any]) -> None:
            result = await self.tool_runner.execute(
                name, args, engagement_id=engagement_id, source="agent"
            )
            executed.append(
                {
                    "tool": name,
                    "args": args,
                    "status": str(result.get("status") or "success"),
                }
            )

        if self.name == "boundary":
            signals = self.db.list_weak_signals(engagement_id=engagement_id, status="open", limit=5)
            for sig in signals:
                self.db.upsert_hypothesis(
                    engagement_id=engagement_id,
                    root_domain=sig["root_domain"],
                    auth_realm=sig["auth_realm"],
                    hypothesis_type=(
                        "authz_boundary"
                        if sig["signal_type"] in {"open_redirect", "cors_wildcard", "cookie_scope"}
                        else "other"
                    ),
                    title=f"Verify {sig['signal_type']} @ {sig['location']}",
                    location=sig["location"],
                    source_tool="deterministic_fallback",
                    linked_signal_ids=[sig["id"]],
                    verification_plan=["single-point replay with/without credentials"],
                    owner_agent="boundary",
                    confidence=40,
                )
                executed.append(
                    {
                        "tool": "db.upsert_hypothesis",
                        "args": {"signal_id": sig["id"]},
                        "status": "success",
                    }
                )
            return executed

        if self.name == "recon":
            urls = re.findall(r"https?://[^\s,;\"']+", task)
            for url in urls[:1]:
                await _call(
                    "url_harvest",
                    {"target": url, "max_urls": 100, "timeout": 30},
                )
            return executed

        if self.name == "code_audit":
            await _call("list_workspace_files", {"limit": 100})
            return executed

        # verify：无 LLM 时不做盲打，直接标记人工复核（保留证据链可追溯）
        hypotheses = self.db.list_hypotheses(engagement_id=engagement_id, status="open", limit=1)
        for hyp in hypotheses:
            self.db.update_hypothesis(
                hyp["id"],
                status="needs_human",
                critic_reason=(
                    "LLM 不可用：确定性回退无法完成单点验证，需人工复核或恢复模型后重跑 VerifyWorker"
                ),
                evidence={
                    "agent": self.name,
                    "action": "fallback_manual_required",
                    "tool": "deterministic_fallback",
                    "summary": "LLM unavailable; verification deferred to human review",
                    "data": {"reason": "llm_unavailable"},
                },
            )
            executed.append(
                {
                    "tool": "update_hypothesis",
                    "args": {"hypothesis_id": hyp["id"], "status": "needs_human"},
                    "status": "success",
                }
            )
        return executed

    @staticmethod
    def _parse_args(raw: str | None) -> dict[str, Any]:
        try:
            parsed = json.loads(raw or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except (ValueError, TypeError):
            return {}


class WebAuditSupervisor:
    """Web/API/代码审计的总控 Agent。"""

    def __init__(
        self,
        db: PlatformDB,
        tool_runner: ToolRunner,
        *,
        bus: EventBus | None = None,
        llm: LLMClient | None = None,
        critic: Critic | None = None,
        max_verify_hypotheses: int = _MAX_VERIFY_HYPOTHESES,
        max_worker_steps: int = _DEFAULT_MAX_STEPS,
        prescreen: bool = False,
        prescreen_top_n: int = 8,
    ) -> None:
        self.db = db
        self.tool_runner = tool_runner
        self.bus = bus
        self._llm = llm
        self.critic = critic
        self.max_verify_hypotheses = max(1, min(20, int(max_verify_hypotheses)))
        self.max_worker_steps = max(1, min(12, int(max_worker_steps)))
        # Deterministic no-LLM prefilter. Disabled for direct/library construction;
        # the server enables it for live spawn_multi_agent_audit runs.
        self.prescreen = bool(prescreen)
        self.prescreen_top_n = max(1, min(30, int(prescreen_top_n)))

    # ------------------------------------------------------------------ utils
    def _build_llm(self) -> LLMClient:
        if self._llm is not None:
            return self._llm
        cfg = self.db.get_active_llm_config()
        return LLMClient.from_config(cfg, db=self.db)

    def _get_critic(self, llm: LLMClient) -> Critic:
        if self.critic is not None:
            return self.critic
        self.critic = Critic(self.db, llm)
        return self.critic

    def _worker(self, role: str, llm: LLMClient) -> WorkerAgent:
        spec = WORKER_SPECS[role]
        return WorkerAgent(
            role,
            db=self.db,
            tool_runner=self.tool_runner,
            llm=llm,
            allowed_tools=tuple(spec["tools"]),
            system_prompt=str(spec["prompt"]),
            max_steps=self.max_worker_steps,
        )

    async def _emit(
        self,
        engagement_id: str,
        event_type: str,
        actor: str,
        message: str,
        payload: dict[str, Any] | None = None,
    ) -> None:
        if self.bus is not None:
            await self.bus.publish(engagement_id, event_type, actor, message, payload)
        else:
            self.db.add_event(
                engagement_id=engagement_id,
                event_type=event_type,
                actor=actor,
                message=message,
                payload=payload,
            )

    def _plan(self, eng: dict[str, Any], urls: list[str], local_paths: list[str]) -> dict[str, Any]:
        """确定性计划（Supervisor 的默认规划；不依赖 LLM 也可执行）。"""
        engine = str(eng.get("triage_engine") or "agent_recon")
        phases: list[dict[str, Any]] = []
        if urls:
            phases.append(
                {
                    "phase": "recon",
                    "agent": "recon",
                    "parallel_group": 1,
                    "task": (
                        f"Scope URLs: {', '.join(urls[:8])}. Enumerate assets, harvest URLs/params, "
                        "extract JS routes, and parse any discovered API schema. Return a compact "
                        "inventory with technologies, auth mechanisms and candidate boundaries."
                    ),
                }
            )
        if local_paths:
            phases.append(
                {
                    "phase": "code_audit",
                    "agent": "code_audit",
                    "parallel_group": 1,
                    "task": (
                        f"Local targets: {', '.join(local_paths[:8])}. Inspect repos for auth "
                        "checks, routing, deserialization, parser bugs and dependency issues; "
                        "read hit files to rule out fixtures."
                    ),
                }
            )
        phases.append(
            {
                "phase": "boundary",
                "agent": "boundary",
                "parallel_group": 2,
                "task": (
                    "Using the recon/code results and existing weak signals, identify architecture "
                    "boundaries and create verifiable hypotheses (one per concrete endpoint/flow). "
                    "Use param_probe(deep_scan=true) and schema_parse when useful."
                ),
            }
        )
        phases.append({"phase": "verify", "agent": "verify", "parallel_group": 3, "task": ""})
        return {
            "engine": engine,
            "urls": urls,
            "local_paths": local_paths,
            "phases": phases,
        }

    async def _prescreen(self, engagement_id: str, targets: list[str]) -> dict[str, Any]:
        """Phase 0: deterministic, no-LLM batch prefilter.

        Runs cloud bucket enumeration, dangling-CNAME takeover checks, finding retests and
        explicitly tagged Nuclei checks concurrently, persists signals in the local DB, then
        returns ONLY the top-N high-value hits for downstream LLM workers. Raw low-value
        results never enter any LLM prompt.
        """
        from logspecter.platform.tools_ext._config import get_section, load_toolchain_config
        from logspecter.platform.tools_ext._probe_common import host_of, root_domain

        started = time.perf_counter()
        cfg = load_toolchain_config()
        sec = get_section(cfg, "prescreen")
        if sec.get("enabled", True) is False:
            return {
                "enabled": False,
                "reason": "prescreen.enabled=false",
                "top_hits": [],
                "hits_total": 0,
            }
        max_roots = max(1, min(10, int(sec.get("max_cloud_roots", 2) or 2)))
        max_hosts = max(1, min(100, int(sec.get("max_hosts", 30) or 30)))
        max_nuclei_targets = max(0, min(10, int(sec.get("max_nuclei_targets", 3) or 0)))
        tags = str(
            os.environ.get("LOGSPECTER_PRESCREEN_NUCLEI_TAGS", "") or sec.get("nuclei_tags") or ""
        ).strip()
        cloud_budget = max(4, min(80, int(sec.get("cloud_max_candidates", 24) or 24)))

        roots: list[str] = []
        hosts: list[str] = []
        scanned_targets: list[str] = []
        for raw in targets:
            text = str(raw or "").strip()
            if not text or text.startswith(("/", ".")) or "\\" in text:
                continue
            host = host_of(text)
            if not host or "." not in host:
                continue
            scanned_targets.append(text)
            rd = root_domain(host)
            if rd and rd not in roots:
                roots.append(rd)
            if host not in hosts:
                hosts.append(host)
        # Reuse already enumerated hosts so re-runs also prefilter newly discovered edge assets.
        with contextlib.suppress(Exception):
            inv = self.db.list_inventory_assets(engagement_id=engagement_id, limit=200)
            inv_rows = (
                inv
                if isinstance(inv, list)
                else (inv.get("items", []) if isinstance(inv, dict) else [])
            )
            for row in inv_rows:
                if not isinstance(row, dict):
                    continue
                val = str(row.get("value") or row.get("host") or row.get("url") or "").strip()
                h = host_of(val)
                if h and "." in h and h not in hosts:
                    hosts.append(h)

        jobs: list[tuple[str, str, Any]] = []

        async def run_tool(tool: str, args: dict[str, Any], timeout: float) -> dict[str, Any]:
            try:
                return await self.tool_runner.execute(
                    tool,
                    args,
                    engagement_id=engagement_id,
                    source="prescreen",
                    timeout_seconds=timeout,
                )
            except Exception as exc:
                return {
                    "status": "error",
                    "tool": tool,
                    "error": f"{type(exc).__name__}: {str(exc)[:160]}",
                }

        for rd in roots[:max_roots]:
            jobs.append(
                (
                    "cloud_bucket_enum",
                    rd,
                    run_tool(
                        "cloud_bucket_enum",
                        {
                            "domain": rd,
                            "max_candidates": cloud_budget,
                            "concurrency": 4,
                            "timeout": 5.0,
                        },
                        45.0,
                    ),
                )
            )
        if hosts:
            jobs.append(
                (
                    "subdomain_takeover_check",
                    f"{len(hosts[:max_hosts])} hosts",
                    run_tool(
                        "subdomain_takeover_check",
                        {"hosts": hosts[:max_hosts], "timeout": 6.0},
                        60.0,
                    ),
                )
            )
        with contextlib.suppress(Exception):
            if self.db.list_findings(engagement_id):
                jobs.append(
                    (
                        "retest_findings",
                        "existing findings",
                        run_tool(
                            "retest_findings",
                            {
                                "task_id": engagement_id,
                                "max_findings": max(
                                    1, min(20, int(sec.get("retest_max_findings", 10) or 10))
                                ),
                            },
                            50.0,
                        ),
                    )
                )
        if tags and max_nuclei_targets > 0:
            for target in scanned_targets[:max_nuclei_targets]:
                jobs.append(
                    (
                        "nuclei_targeted",
                        target,
                        run_tool(
                            "nuclei_targeted", {"target": target, "tags": tags, "timeout": 45}, 60.0
                        ),
                    )
                )

        if not jobs:
            return {
                "enabled": True,
                "executed": [],
                "top_hits": [],
                "hits_total": 0,
                "errors": [],
                "skipped": ["no eligible targets"],
            }
        settled = await asyncio.gather(*(job for _, _, job in jobs), return_exceptions=True)
        hits: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        executed: list[str] = []
        sev_score = {"critical": 100, "high": 92, "medium": 78, "low": 60, "info": 20}
        for (tool, target, _), res in zip(jobs, settled, strict=False):
            if isinstance(res, Exception):
                errors.append(
                    {"tool": tool, "target": target, "error": f"{type(res).__name__}: {res}"}
                )
                continue
            if not isinstance(res, dict) or str(res.get("status")) not in {"success"}:
                errors.append(
                    {
                        "tool": tool,
                        "target": target,
                        "error": str(
                            (res or {}).get("error") or (res or {}).get("status") or "failed"
                        )[:200],
                    }
                )
                continue
            executed.append(tool)
            if tool == "cloud_bucket_enum":
                for row in res.get("public_buckets") or []:
                    hits.append(
                        {
                            "score": 82,
                            "severity": "high",
                            "tool": tool,
                            "target": target,
                            "kind": "cloud_public_bucket",
                            "location": row.get("url", ""),
                            "summary": f"Public {row.get('provider')} bucket {row.get('bucket')}"
                            + (f"/{row.get('container')}" if row.get("container") else ""),
                            "evidence": {
                                "sample_keys": row.get("sample_keys", [])[:3],
                                "http_status": row.get("http_status", 0),
                            },
                        }
                    )
            elif tool == "subdomain_takeover_check":
                for row in res.get("vulnerable") or []:
                    hits.append(
                        {
                            "score": 100,
                            "severity": "high",
                            "tool": tool,
                            "target": target,
                            "kind": "subdomain_takeover",
                            "location": f"https://{row.get('host')}/",
                            "summary": f"{row.get('host')} -> {row.get('cname')} ({row.get('provider')} unclaimed)",
                            "evidence": {"matched_fingerprint": row.get("matched_fingerprint", "")},
                        }
                    )
            elif tool == "retest_findings":
                for row in res.get("results") or []:
                    if row.get("status") in {"STILL_VULNERABLE", "REGRESSED", "REPRODUCED"}:
                        hits.append(
                            {
                                "score": 90,
                                "severity": "high",
                                "tool": tool,
                                "target": target,
                                "kind": f"retest_{str(row.get('status')).lower()}",
                                "location": row.get("url", ""),
                                "summary": f"{row.get('status')}: {row.get('title', '')}",
                                "evidence": {
                                    "finding_id": row.get("finding_id", ""),
                                    "previous_verdict": row.get("previous_verdict", ""),
                                },
                            }
                        )
            elif tool == "nuclei_targeted":
                for cand in (res.get("candidates") or [])[:30]:
                    if not isinstance(cand, dict):
                        continue
                    sev = str(cand.get("severity") or "info").lower()
                    loc = str(
                        cand.get("matched_at") or cand.get("host") or cand.get("location") or target
                    )
                    title = str(
                        cand.get("name")
                        or cand.get("template_id")
                        or cand.get("template")
                        or "nuclei candidate"
                    )
                    ev = {
                        "template_id": cand.get("template_id") or cand.get("template"),
                        "severity": sev,
                        "tags": cand.get("tags", [])[:8]
                        if isinstance(cand.get("tags"), list)
                        else cand.get("tags", ""),
                    }
                    hits.append(
                        {
                            "score": sev_score.get(sev, 50),
                            "severity": sev,
                            "tool": tool,
                            "target": target,
                            "kind": "nuclei_candidate",
                            "location": loc,
                            "summary": title[:200],
                            "evidence": ev,
                        }
                    )
                    with contextlib.suppress(Exception):
                        self.db.upsert_weak_signal(
                            engagement_id=engagement_id,
                            signal_type="nuclei_candidate",
                            category="weak_signal",
                            source_tool="prescreen",
                            location=loc[:500],
                            summary=f"[{sev}] {title}"[:1000],
                            evidence=ev,
                        )
        hits.sort(key=lambda h: (-int(h.get("score") or 0), str(h.get("location") or "")))
        top_n = max(1, min(30, int(sec.get("top_n", self.prescreen_top_n) or self.prescreen_top_n)))
        top = hits[: min(self.prescreen_top_n, top_n)]
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        out = {
            "enabled": True,
            "executed": executed,
            "jobs": len(jobs),
            "hits_total": len(hits),
            "top_hits": top,
            "errors": errors,
            "elapsed_ms": elapsed_ms,
            "nuclei_tags": tags,
        }
        with contextlib.suppress(Exception):
            await self._emit(
                engagement_id,
                "prescreen_done",
                "PRESCREEN",
                f"无 LLM 预筛完成：{len(jobs)} 个确定性任务，命中 {len(hits)} 条，送 LLM Top {len(top)}",
                {
                    "executed": executed,
                    "hits_total": len(hits),
                    "top_hit_kinds": [h.get("kind") for h in top],
                    "errors": len(errors),
                    "elapsed_ms": elapsed_ms,
                },
            )
        return out

    # ------------------------------------------------------------------- main
    async def run(self, engagement_id: str) -> dict[str, Any]:
        eng = self.db.get_engagement(engagement_id)
        if eng is None:
            return {"status": "error", "error": f"unknown engagement: {engagement_id}"}
        llm = self._build_llm()
        critic = self._get_critic(llm)
        targets = [str(t) for t in (eng.get("target_paths") or [])]
        urls = [t for t in targets if _is_url(t)]
        local_paths = [t for t in targets if not _is_url(t)]
        plan = self._plan(eng, urls, local_paths)

        self.db.update_engagement(engagement_id, status="running")
        await self._emit(
            engagement_id,
            "orchestrator_start",
            "SUPERVISOR",
            f"多 Agent 审计启动：{len(urls)} 个 URL / {len(local_paths)} 个本地目标",
            {"plan": plan, "llm_enabled": bool(getattr(llm, "enabled", False))},
        )

        prescreen_result: dict[str, Any] = {"enabled": False, "top_hits": []}
        if self.prescreen:
            prescreen_result = await self._prescreen(engagement_id, targets)

        worker_results: dict[str, Any] = {}
        try:
            # Phase 1+2: Recon 与 CodeAudit 并行（各自独立上下文）
            parallel_tasks: list[tuple[str, Any]] = []
            if urls:
                parallel_tasks.append(
                    (
                        "recon",
                        self._worker("recon", llm).run(
                            plan["phases"][0]["task"], engagement_id=engagement_id, phase="recon"
                        ),
                    )
                )
            code_phase = next((p for p in plan["phases"] if p["phase"] == "code_audit"), None)
            if local_paths and code_phase is not None:
                parallel_tasks.append(
                    (
                        "code_audit",
                        self._worker("code_audit", llm).run(
                            code_phase["task"], engagement_id=engagement_id, phase="code_audit"
                        ),
                    )
                )
            if parallel_tasks:
                await self._emit(
                    engagement_id,
                    "worker_start",
                    "SUPERVISOR",
                    f"并行派发 {', '.join(name for name, _ in parallel_tasks)} Worker",
                    {"agents": [name for name, _ in parallel_tasks]},
                )
                settled = await asyncio.gather(
                    *(t for _, t in parallel_tasks), return_exceptions=True
                )
                for (name, _), res in zip(parallel_tasks, settled, strict=False):
                    if isinstance(res, Exception):
                        worker_results[name] = {
                            "agent": name,
                            "status": "failed",
                            "error": f"{type(res).__name__}: {res}",
                            "summary": "",
                            "tool_calls": [],
                        }
                    else:
                        worker_results[name] = res
                for name, res in worker_results.items():
                    await self._emit(
                        engagement_id,
                        "worker_done",
                        str(res.get("agent") or name).upper(),
                        f"{name} 完成（工具调用 {res.get('tool_calls_count', 0)} 次）",
                        {"result": res},
                    )

            # Phase 3: Boundary Worker -> hypotheses
            eng_now = self.db.get_engagement(engagement_id) or {}
            if str(eng_now.get("status") or "").lower() in {"completed", "failed", "cancelled"}:
                await self._emit(
                    engagement_id,
                    "supervisor_stopped",
                    "SUPERVISOR",
                    f"父任务状态已变为 {eng_now.get('status')}，终止后续 Boundary/Verify Worker 以防后台继续消耗 Token",
                    {"status": eng_now.get("status")},
                )
                return {
                    "status": str(eng_now.get("status") or "completed"),
                    "engagement_id": engagement_id,
                    "stopped_early": True,
                    "worker_results": worker_results,
                }
            prescreen_note = ""
            if prescreen_result.get("enabled"):
                prescreen_note = (
                    "Deterministic no-LLM prescreen (Top "
                    + str(len(prescreen_result.get("top_hits") or []))
                    + " high-value hits only; raw low-value results stay local):\n"
                    + json.dumps(prescreen_result.get("top_hits") or [], ensure_ascii=False)[:6000]
                    + "\n\n"
                )
            boundary_task = (
                prescreen_note
                + "Recon summary:\n"
                + json.dumps(
                    {k: v.get("summary") for k, v in worker_results.items()},
                    ensure_ascii=False,
                )[:6000]
                + "\n\n"
                + plan["phases"][-2]["task"]
            )
            boundary = await self._worker("boundary", llm).run(
                boundary_task, engagement_id=engagement_id, phase="boundary"
            )
            worker_results["boundary"] = boundary
            await self._emit(
                engagement_id,
                "worker_done",
                "BOUNDARY",
                f"边界分析完成（工具调用 {boundary.get('tool_calls_count', 0)} 次）",
                {"result": boundary},
            )

            hypotheses = self.db.list_hypotheses(engagement_id=engagement_id, status="ALL")
            if not hypotheses:
                hypotheses = self._seed_hypotheses_from_signals(engagement_id)

            # Phase 4: Verify Worker（并发 2，互不干扰的假设）
            eng_now2 = self.db.get_engagement(engagement_id) or {}
            if str(eng_now2.get("status") or "").lower() in {"completed", "failed", "cancelled"}:
                await self._emit(
                    engagement_id,
                    "supervisor_stopped",
                    "SUPERVISOR",
                    f"父任务状态已变为 {eng_now2.get('status')}，跳过 Verify Worker 防止后台继续烧 Token",
                    {"status": eng_now2.get("status")},
                )
                return {
                    "status": str(eng_now2.get("status") or "completed"),
                    "engagement_id": engagement_id,
                    "stopped_early": True,
                    "worker_results": worker_results,
                }
            verify_sem = asyncio.Semaphore(2)

            async def _verify_one(hyp: dict[str, Any]) -> dict[str, Any] | None:
                if hyp["status"] in {"confirmed", "ruled_out"}:
                    return None
                task = (
                    "Verify this hypothesis with single-point evidence:\n"
                    + json.dumps(hyp, ensure_ascii=False)[:8000]
                    + "\nAppend objective evidence via update_hypothesis and set "
                    "status=verifying; never set confirmed. For authz use auth_matrix and copy "
                    "its verdict/permission_matrix; for blind issues use oast_observer and copy "
                    "interactions_count."
                )
                async with verify_sem:
                    res = await self._worker("verify", llm).run(
                        task, engagement_id=engagement_id, phase=f"verify:{hyp['id']}"
                    )
                latest = self.db.get_hypothesis(hyp["id"])
                if latest is not None and latest["status"] == "open":
                    latest = self.db.update_hypothesis(
                        hyp["id"], status="verifying", owner_agent="verify"
                    )
                await self._emit(
                    engagement_id,
                    "hypothesis_progress",
                    "VERIFY",
                    f"假设 {hyp['id']} 复核推进：{latest['status'] if latest else 'unknown'}",
                    {"hypothesis": latest, "result": res},
                )
                return res

            verify_targets = [
                h
                for h in hypotheses[: self.max_verify_hypotheses]
                if h["status"] not in {"confirmed", "ruled_out"}
            ]
            settled = await asyncio.gather(
                *(_verify_one(h) for h in verify_targets), return_exceptions=True
            )
            verified_runs: list[dict[str, Any]] = []
            for res in settled:
                if isinstance(res, Exception):
                    verified_runs.append(
                        {
                            "agent": "verify",
                            "status": "failed",
                            "error": f"{type(res).__name__}: {res}",
                        }
                    )
                elif res is not None:
                    verified_runs.append(res)

            # Phase 5: 独立 Critic + 最多 1 轮“驳回 → 定向补证”回环
            decided = await self._run_critic(engagement_id, critic)
            reworked = await self._targeted_rework(engagement_id, critic, llm)
            if reworked:
                decided = self.db.list_hypotheses(engagement_id=engagement_id, status="ALL")
            synced_findings = self._sync_confirmed_findings(engagement_id, decided)
            stats = self.db.hypothesis_stats(engagement_id)

            # Phase 6: Handoff package + engagement summary
            package = build_handoff_package(self.db, engagement_id)
            package_path = self._write_handoff(engagement_id, package)
            confirmed = sum(1 for h in decided if h.get("status") == "confirmed")
            needs_human = sum(1 for h in decided if h.get("status") == "needs_human")
            summary = (
                f"多 Agent 审计完成：{len(decided)} 条假设，确认 {confirmed} 条，"
                f"待人工复核 {needs_human} 条；定向补证 {reworked} 条；"
                f"自动同步 findings {len(synced_findings)} 条；"
                f"Worker 运行 {len(worker_results) + len(verified_runs)} 次。"
            )
            self.db.update_engagement(
                engagement_id,
                status="completed",
                summary=summary,
                stats={
                    "hypotheses": stats,
                    "findings_synced": len(synced_findings),
                    "rework_rounds": 1 if reworked else 0,
                    "worker_results": {
                        k: {
                            "status": v.get("status"),
                            "tool_calls_count": v.get("tool_calls_count", 0),
                        }
                        for k, v in worker_results.items()
                    },
                    "handoff_path": str(package_path) if package_path else "",
                    "orchestrator": "web_audit_supervisor",
                },
                completed_at=_utc_now(),
            )
            await self._emit(
                engagement_id,
                "engagement_complete",
                "SUPERVISOR",
                summary,
                {"stats": stats, "handoff_path": str(package_path) if package_path else ""},
            )
            return {
                "status": "success",
                "engagement_id": engagement_id,
                "plan": plan,
                "workers": worker_results,
                "verify_runs": verified_runs,
                "hypotheses": decided,
                "stats": stats,
                "findings_synced": len(synced_findings),
                "reworked": reworked,
                "handoff_path": str(package_path) if package_path else "",
                "summary": summary,
                "prescreen": prescreen_result,
            }
        except asyncio.CancelledError:
            self.db.update_engagement(engagement_id, status="failed", error="cancelled")
            raise
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            self.db.update_engagement(engagement_id, status="failed", error=err)
            await self._emit(
                engagement_id,
                "engagement_failed",
                "SYSTEM",
                f"多 Agent 审计失败：{err}",
                {"error": err},
            )
            return {"status": "error", "engagement_id": engagement_id, "error": err}

    def _seed_hypotheses_from_signals(self, engagement_id: str) -> list[dict[str, Any]]:
        """当 Boundary Worker 未创建假设时，用现有弱信号沉降出初始假设。"""
        signals = self.db.list_weak_signals(engagement_id=engagement_id, status="open", limit=20)
        for sig in signals:
            self.db.upsert_hypothesis(
                engagement_id=engagement_id,
                root_domain=sig["root_domain"],
                auth_realm=sig["auth_realm"],
                hypothesis_type=(
                    "authz_boundary"
                    if sig["signal_type"] in {"open_redirect", "cors_wildcard", "cookie_scope"}
                    else "other"
                ),
                title=f"Verify {sig['signal_type']} @ {sig['location']}",
                location=sig["location"],
                source_tool="boundary_seed",
                linked_signal_ids=[sig["id"]],
                verification_plan=["single-point replay with/without credentials"],
                owner_agent="supervisor",
            )
        return self.db.list_hypotheses(engagement_id=engagement_id, status="ALL")

    async def _run_critic(self, engagement_id: str, critic: Critic) -> list[dict[str, Any]]:
        decided: list[dict[str, Any]] = []
        for hyp in self.db.list_hypotheses(engagement_id=engagement_id, status="ALL"):
            if hyp["status"] in {"ruled_out", "open"}:
                decided.append(hyp)
                continue
            decision: CriticDecision = await critic.review(hyp)
            # Critic.apply 负责写入 critic_verdict 并追加唯一一条 critic_review 证据
            updated = critic.apply(hyp["id"], decision)
            if decision.verdict == "approved" and updated is not None:
                updated = self.db.update_hypothesis(
                    hyp["id"],
                    status="confirmed",
                    confidence=max(int(hyp.get("confidence") or 0), 80),
                    evidence={
                        "agent": "SUPERVISOR",
                        "action": "verified",
                        "tool": "critic",
                        "summary": "Critic approved evidence chain; hypothesis confirmed",
                        "data": {"critic_verdict": decision.verdict},
                    },
                )
                if updated is not None:
                    self._sync_confirmed_finding(updated)
            elif updated is not None:
                # 不再重复追加 critic_review 证据（apply 已写入 missing 详情）
                updated = self.db.update_hypothesis(hyp["id"], status="needs_human")
            if updated is not None:
                decided.append(updated)
                await self._emit(
                    engagement_id,
                    "hypothesis_reviewed",
                    "CRITIC",
                    f"{hyp['id']} -> {updated['status']} ({decision.verdict})",
                    {"hypothesis": updated, "decision": decision.to_dict()},
                )
        return decided

    @staticmethod
    def _critic_missing(hyp: dict[str, Any]) -> list[str]:
        for step in reversed(hyp.get("evidence_chain") or []):
            if not isinstance(step, dict) or step.get("action") != "critic_review":
                continue
            data = step.get("data") if isinstance(step.get("data"), dict) else {}
            missing = data.get("missing")
            if isinstance(missing, list) and missing:
                return [str(m) for m in missing][:6]
            return []
        return []

    async def _targeted_rework(self, engagement_id: str, critic: Critic, llm: LLMClient) -> int:
        """Critic 驳回后把 ``missing`` 定向回传给 VerifyWorker，最多补证 1 轮。"""
        candidates: list[tuple[dict[str, Any], list[str]]] = []
        for hyp in self.db.list_hypotheses(
            engagement_id=engagement_id, status="needs_human", limit=20
        ):
            missing = self._critic_missing(hyp)
            if missing:
                candidates.append((hyp, missing))
        reworked = 0
        for hyp, missing in candidates[:3]:
            task = (
                "The independent Critic rejected this hypothesis. Perform ONE targeted "
                "re-verification round, only to fill the missing evidence. Do not re-run "
                "checks that already passed and never set confirmed.\n"
                "Missing evidence:\n- "
                + "\n- ".join(missing)
                + "\n\nHypothesis:\n"
                + json.dumps(hyp, ensure_ascii=False)[:8000]
            )
            res = await self._worker("verify", llm).run(
                task, engagement_id=engagement_id, phase=f"rework:{hyp['id']}"
            )
            latest = self.db.get_hypothesis(hyp["id"])
            if latest is None:
                continue
            decision = await critic.review(latest)
            updated = critic.apply(hyp["id"], decision)
            if decision.verdict == "approved" and updated is not None:
                updated = self.db.update_hypothesis(
                    hyp["id"],
                    status="confirmed",
                    confidence=max(int(latest.get("confidence") or 0), 80),
                    evidence={
                        "agent": "SUPERVISOR",
                        "action": "verified",
                        "tool": "critic",
                        "summary": "Targeted rework satisfied Critic; hypothesis confirmed",
                        "data": {"critic_verdict": decision.verdict, "rework": True},
                    },
                )
                if updated is not None:
                    self._sync_confirmed_finding(updated)
            reworked += 1
            await self._emit(
                engagement_id,
                "hypothesis_reworked",
                "CRITIC",
                f"{hyp['id']} 定向补证 1 轮 → {decision.verdict}",
                {"hypothesis": updated or latest, "result": res, "missing": missing},
            )
        return reworked

    def _sync_confirmed_findings(
        self, engagement_id: str, hypotheses: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        synced: list[dict[str, Any]] = []
        for hyp in hypotheses:
            if hyp.get("status") != "confirmed":
                continue
            row = self._sync_confirmed_finding(hyp)
            if row is not None:
                synced.append(row)
        return synced

    def _sync_confirmed_finding(self, hyp: dict[str, Any]) -> dict[str, Any] | None:
        """把 Critic 批准的 confirmed 假设同步为 finding，使 UI / SARIF / Markdown 可见。"""
        engagement_id = str(hyp.get("engagement_id") or "")
        if not engagement_id:
            return None
        fingerprint = hashlib.sha256(f"hypothesis:{hyp['id']}".encode()).hexdigest()[:16]
        existing = self.db.list_findings(engagement_id)
        for item in existing:
            if str(item.get("fingerprint") or "") == fingerprint:
                return item
        severity_map = {
            "authz_boundary": "high",
            "oast_callback": "high",
            "patch_regression": "high",
            "schema_contract": "medium",
            "config_exposure": "medium",
            "parser_boundary": "high",
            "business_logic": "medium",
            "other": "medium",
        }
        severity = severity_map.get(str(hyp.get("hypothesis_type")), "medium")
        confidence = int(hyp.get("confidence") or 0)
        summaries = [
            str(step.get("summary") or "")
            for step in (hyp.get("evidence_chain") or [])
            if isinstance(step, dict) and step.get("summary")
        ][-6:]
        try:
            row = self.db.insert_finding(
                {
                    "engagement_id": engagement_id,
                    "fingerprint": fingerprint,
                    "rule_id": f"hypothesis-{hyp.get('hypothesis_type')}-{hyp['id']}",
                    "rule_name": str(hyp.get("title") or "Critic-approved hypothesis"),
                    "severity": severity,
                    "confidence": "high" if confidence >= 80 else "medium",
                    "confidence_score": 0.9 if confidence >= 80 else 0.7,
                    "source": str(hyp.get("location") or "workspace"),
                    "line": 1,
                    "secret_masked": "<critic-approved>",
                    "context_summary": str(hyp.get("title") or "")[:300],
                    "sanitized_context": " | ".join(summaries)[:900],
                    "verdict": "CONFIRMED_VULN",
                    "ai_confidence": 90,
                    "ai_reasoning": (
                        f"Independent Critic approved hypothesis {hyp['id']} "
                        f"({hyp.get('hypothesis_type')}); {hyp.get('critic_reason') or ''}"[:900]
                    ),
                    "remediation": "Review the linked evidence chain and remediate the exposed boundary.",
                    "triage_engine": "critic",
                    "finding_type": "confirmed_vuln",
                    "evidence": summaries,
                }
            )
        except Exception:
            return None
        return row

    def _write_handoff(self, engagement_id: str, package: dict[str, Any]) -> Path | None:
        try:
            root = Path(self.tool_runner.workspace_root) / "handoff"
            root.mkdir(parents=True, exist_ok=True)
            path = root / f"{engagement_id}.json"
            path.write_text(json.dumps(package, ensure_ascii=False, indent=2), encoding="utf-8")
            return path
        except OSError:
            return None


def build_handoff_package(db: PlatformDB, engagement_id: str) -> dict[str, Any]:
    """生成人工复核接力包（弱信号 + 架构边界 + 假设 + 增量/补丁摘要）。"""
    eng = db.get_engagement(engagement_id) or {}
    hypotheses = db.list_hypotheses(engagement_id=engagement_id, status="ALL")
    pending = [h for h in hypotheses if h["status"] in {"open", "verifying", "needs_human"}]
    signals = db.list_weak_signals(engagement_id=engagement_id, status="ALL", limit=200)
    boundaries = [s for s in signals if s.get("category") == "arch_boundary"]
    js_snapshots = db.list_js_bundle_snapshots(engagement_id=engagement_id, limit=20)
    patch_audits = db.list_patch_audits(engagement_id=engagement_id, limit=20)
    runs = db.list_agent_runs(engagement_id=engagement_id, limit=50)
    recommended = [
        {
            "hypothesis_id": h["id"],
            "location": h["location"],
            "type": h["hypothesis_type"],
            "status": h["status"],
            "missing": (h.get("critic_reason") or "")[:300],
        }
        for h in pending
    ]
    return {
        "format": "logspecter.handoff/v1",
        "generated_at": _utc_now(),
        "engagement": {
            "id": eng.get("id"),
            "name": eng.get("name"),
            "objective": eng.get("objective"),
            "targets": eng.get("target_paths") or [],
        },
        "summary": {
            "hypotheses_total": len(hypotheses),
            "hypotheses_pending": len(pending),
            "weak_signals": len(signals),
            "arch_boundaries": len(boundaries),
            "agent_runs": len(runs),
        },
        "pending_hypotheses": pending,
        "weak_signals": signals,
        "arch_boundaries": boundaries,
        "js_snapshots": [
            {
                "bundle_url": s.get("bundle_url"),
                "diff_summary": s.get("diff_summary"),
                "routes": s.get("routes", [])[:50],
            }
            for s in js_snapshots
        ],
        "patch_audits": [
            {
                "component_name": p.get("component_name"),
                "is_security_fix": p.get("is_security_fix"),
                "llm_summary": p.get("llm_summary"),
                "matched_assets": p.get("matched_assets", []),
            }
            for p in patch_audits
        ],
        "agent_runs": runs,
        "recommended_actions": recommended,
    }
