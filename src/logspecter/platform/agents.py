"""ARTEX 风格的多智能体编排与双图引擎（Planner + Workers + Dual-Graph）。

双图结构：
- **Asset / Schema Graph**：描述日志源、JSON 路径/云上下文、命中规则与凭据实体的结构拓扑。
- **Exploration / Reasoning Graph**：记录 Planner 目标拆解、Context 观察事实（环境/关联/注入拦截）
  以及 Triage 最终研判节点与推理边。
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from logspecter import engine, ingest
from logspecter.findings import FindingGroup
from logspecter.platform.db import PlatformDB
from logspecter.platform.event_bus import EventBus
from logspecter.platform.llm_client import LLMClient, heuristic_triage
from logspecter.platform.sanitizer import sanitize_context
from logspecter.rules import load_ruleset
from logspecter.scanner import ScanOptions

_MAX_CONTEXT_READ_BYTES = 1536


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_context_snippet(source: str, byte_offset: int, matched_context: str) -> str:
    """只读取命中字节偏移附近的小窗口（~1.5 KiB），绝不把大文件读进内存。"""
    if source == ingest.STDIN_SENTINEL:
        return matched_context
    path = Path(source)
    if not path.is_file():
        return matched_context
    # 压缩文件不直接 seek；优先使用扫描器已抽取的 matched_context
    if ingest.classify(source) is not ingest.SourceKind.SEEKABLE:
        return matched_context

    try:
        size = path.stat().st_size
        start = max(0, byte_offset - 256)
        length = min(_MAX_CONTEXT_READ_BYTES, max(0, size - start))
        if length <= 0:
            return matched_context
        with open(path, "rb") as handle:
            handle.seek(start)
            raw = handle.read(length)
        text = raw.decode("utf-8", errors="replace")
        return text if text.strip() else matched_context
    except OSError:
        return matched_context


def _short_name(source: str) -> str:
    return Path(source).name if source != ingest.STDIN_SENTINEL else "<stdin>"


class Orchestrator:
    """协调 Planner、ScannerWorker、ContextWorker 与 TriageWorker 的异步编排器。"""

    def __init__(self, db: PlatformDB, bus: EventBus) -> None:
        self.db = db
        self.bus = bus

    def _build_llm_client(self) -> LLMClient:
        cfg = self.db.get_active_llm_config()
        return LLMClient.from_config(cfg, db=self.db)

    async def _emit_node(
        self,
        engagement_id: str,
        graph_type: str,
        node_key: str,
        *,
        node_type: str,
        label: str,
        status: str = "active",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        node = self.db.upsert_graph_node(
            engagement_id,
            graph_type,
            node_key,
            node_type=node_type,
            label=label,
            status=status,
            metadata=metadata,
        )
        await self.bus.publish(
            engagement_id,
            "graph_update",
            "SYSTEM",
            f"节点更新 [{graph_type}]: {label}",
            {"kind": "node", **node},
        )

    async def _emit_edge(
        self,
        engagement_id: str,
        graph_type: str,
        source_key: str,
        target_key: str,
        *,
        label: str = "",
    ) -> None:
        self.db.add_graph_edge(
            engagement_id,
            graph_type,
            source_key,
            target_key,
            label=label,
        )
        await self.bus.publish(
            engagement_id,
            "graph_update",
            "SYSTEM",
            f"连边更新 [{graph_type}]: {source_key} -> {target_key}",
            {
                "kind": "edge",
                "graph_type": graph_type,
                "source": source_key,
                "target": target_key,
                "label": label,
            },
        )

    async def run_engagement(self, engagement_id: str) -> None:
        """执行完整扫描 + 双图建模 + 智能研判流水线。"""
        eng = self.db.get_engagement(engagement_id)
        if eng is None:
            return

        llm = self._build_llm_client()
        active_cfg = self.db.get_active_llm_config()
        max_ai_findings = max(1, int(active_cfg.get("max_ai_findings", 50)))
        engine_mode = "openai" if llm.enabled else "heuristic"

        self.db.update_engagement(
            engagement_id,
            status="running",
            triage_engine=engine_mode,
        )

        try:
            # ----------------------------------------------------------
            # Phase 1: Planner 目标拆解
            # ----------------------------------------------------------
            await self.bus.publish(
                engagement_id,
                "worker_start",
                "PLANNER",
                f"启动任务编排，研判引擎={engine_mode}（model={llm.model if llm.enabled else 'heuristic-fallback'}）",
                {"engine": engine_mode},
            )
            objective = eng["objective"]
            target_paths: list[str] = eng["target_paths"]

            await self._emit_node(
                engagement_id,
                "exploration",
                "goal:root",
                node_type="goal",
                label=f"审计目标: {objective[:48]}",
                status="active",
                metadata={"objective": objective, "targets": target_paths},
            )

            plan_data = await llm.plan_objective(
                objective, target_paths, engagement_id=engagement_id
            )
            subgoals: list[str] = plan_data["subgoals"]
            await self.bus.publish(
                engagement_id,
                "agent_thought",
                "PLANNER",
                plan_data["focus_summary"],
                {"subgoals": subgoals, "engine": plan_data["engine"]},
            )
            for idx, sg in enumerate(subgoals, start=1):
                sg_key = f"subgoal:{idx}"
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    sg_key,
                    node_type="subgoal",
                    label=sg[:56],
                    status="pending",
                    metadata={"detail": sg},
                )
                await self._emit_edge(
                    engagement_id,
                    "exploration",
                    "goal:root",
                    sg_key,
                    label=f"step_{idx}",
                )

            # ----------------------------------------------------------
            # Phase 2: ScannerWorker 确定性流式扫描 -> Asset Graph
            # ----------------------------------------------------------
            if len(subgoals) >= 1:
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    "subgoal:1",
                    node_type="subgoal",
                    label=subgoals[0][:56],
                    status="active",
                )
            await self.bus.publish(
                engagement_id,
                "worker_start",
                "SCANNER",
                f"ScannerWorker 开始展开并扫描 {len(target_paths)} 个输入目标...",
            )

            resolved = await asyncio.to_thread(
                ingest.resolve_inputs, target_paths, follow_all=True
            )
            ruleset = await asyncio.to_thread(load_ruleset)
            scan_config = engine.ScanConfig(
                ruleset=ruleset,
                options=ScanOptions(decode_base64=True),
            )
            # 在服务进程内使用 workers=1，避免 Windows uvicorn 下子进程反复 spawn 开销
            scan_result = await asyncio.to_thread(
                engine.scan, resolved, scan_config, workers=1
            )

            stats_dict = scan_result.stats.as_dict()
            await self.bus.publish(
                engagement_id,
                "worker_done",
                "SCANNER",
                (
                    f"扫描完成：{len(resolved)} 个文件 / {scan_result.stats.lines:,} 行 / "
                    f"发现 {len(scan_result.groups)} 条唯一候选凭据（共 {scan_result.total_occurrences} 次命中）"
                ),
                {"stats": stats_dict},
            )
            if len(subgoals) >= 1:
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    "subgoal:1",
                    node_type="subgoal",
                    label=subgoals[0][:56],
                    status="done",
                )

            # 为每个扫描文件建立 Asset Graph 根节点
            for src in resolved:
                src_key = f"source:{src}"
                await self._emit_node(
                    engagement_id,
                    "asset",
                    src_key,
                    node_type="source",
                    label=_short_name(src),
                    status="scanned",
                    metadata={"path": src},
                )

            # ----------------------------------------------------------
            # Phase 3: ContextWorker 上下文抽取 + 脱敏 + 注入防御 + 抑制匹配
            # ----------------------------------------------------------
            if len(subgoals) >= 2:
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    "subgoal:2",
                    node_type="subgoal",
                    label=subgoals[1][:56],
                    status="active",
                )
            await self.bus.publish(
                engagement_id,
                "worker_start",
                "CONTEXT",
                "ContextWorker 正在提取脱敏上下文、检测 Prompt Injection 并匹配历史抑制规则...",
            )

            prepared_findings: list[tuple[dict[str, Any], str]] = []
            suppressed_count = 0
            injection_count = 0

            for group in scan_result.groups:
                finding_row, wrapped_ctx = await self._ingest_group(
                    engagement_id, group
                )
                if finding_row["suppressed_by_rule_id"]:
                    suppressed_count += 1
                if finding_row["injection_detected"]:
                    injection_count += 1
                prepared_findings.append((finding_row, wrapped_ctx))

            await self.bus.publish(
                engagement_id,
                "worker_done",
                "CONTEXT",
                (
                    f"上下文建模完成：预抑制 {suppressed_count} 条历史误报，"
                    f"拦截 {injection_count} 条日志 Prompt Injection 企图"
                ),
                {"suppressed": suppressed_count, "injections": injection_count},
            )
            if len(subgoals) >= 2:
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    "subgoal:2",
                    node_type="subgoal",
                    label=subgoals[1][:56],
                    status="done",
                )

            # ----------------------------------------------------------
            # Phase 4: TriageWorker 语义研判 + 降噪闭环
            # ----------------------------------------------------------
            if len(subgoals) >= 3:
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    "subgoal:3",
                    node_type="subgoal",
                    label=subgoals[2][:56],
                    status="active",
                )
            await self.bus.publish(
                engagement_id,
                "worker_start",
                "TRIAGE",
                f"TriageWorker 启动智能研判（待研判 {len(prepared_findings) - suppressed_count} 条）...",
            )

            sem = asyncio.Semaphore(4)
            ai_budget = {"remaining": max_ai_findings}

            async def _triage_one(item: tuple[dict[str, Any], str]) -> None:
                row, wrapped_ctx = item
                if row["verdict"] == "FALSE_POSITIVE" and row["suppressed_by_rule_id"]:
                    return
                async with sem:
                    if llm.enabled and ai_budget["remaining"] > 0:
                        ai_budget["remaining"] -= 1
                        decision = await llm.triage_finding(row, wrapped_ctx)
                    else:
                        decision = heuristic_triage(row)

                updated = self.db.update_finding(
                    row["id"],
                    verdict=decision.verdict,
                    ai_confidence=decision.confidence,
                    ai_reasoning=decision.reasoning,
                    remediation=decision.remediation,
                    triage_engine=decision.engine,
                )
                assert updated is not None
                await self.bus.publish(
                    engagement_id,
                    "finding_triaged",
                    "TRIAGE",
                    (
                        f"[{decision.verdict} · {decision.confidence}% · {decision.engine}] "
                        f"{row['rule_id']} @ {_short_name(row['source'])}:{row['line']}"
                    ),
                    {"finding": updated},
                )

                # 更新双图状态
                status_map = {
                    "CONFIRMED_SECRET": ("verified", "confirmed"),
                    "FALSE_POSITIVE": ("dismissed", "false_positive"),
                    "NEEDS_REVIEW": ("review", "needs_review"),
                }
                exp_type, node_status = status_map[decision.verdict]
                decision_key = f"decision:{row['id']}"
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    decision_key,
                    node_type=exp_type,
                    label=f"{decision.verdict}: {row['rule_id']} ({decision.confidence}%)",
                    status=node_status,
                    metadata={
                        "finding_id": row["id"],
                        "confidence": decision.confidence,
                        "reasoning": decision.reasoning,
                        "engine": decision.engine,
                    },
                )
                fact_key = f"fact:{row['id']}"
                await self._emit_edge(
                    engagement_id,
                    "exploration",
                    fact_key,
                    decision_key,
                    label="triaged_as",
                )
                await self._emit_node(
                    engagement_id,
                    "asset",
                    f"finding:{row['id']}",
                    node_type="finding",
                    label=f"{row['rule_id']} · {row['secret_masked']}",
                    status=node_status,
                    metadata={
                        "finding_id": row["id"],
                        "verdict": decision.verdict,
                        "severity": row["severity"],
                        "occurrences": row["occurrences"],
                    },
                )

            await asyncio.gather(*(_triage_one(item) for item in prepared_findings))

            if len(subgoals) >= 3:
                await self._emit_node(
                    engagement_id,
                    "exploration",
                    "subgoal:3",
                    node_type="subgoal",
                    label=subgoals[2][:56],
                    status="done",
                )

            # ----------------------------------------------------------
            # Phase 5: Planner 汇总与收尾
            # ----------------------------------------------------------
            all_findings = self.db.list_findings(engagement_id)
            total = len(all_findings)
            confirmed = sum(1 for f in all_findings if f["verdict"] == "CONFIRMED_SECRET")
            fp_count = sum(1 for f in all_findings if f["verdict"] == "FALSE_POSITIVE")
            review_count = sum(1 for f in all_findings if f["verdict"] == "NEEDS_REVIEW")
            fp_reduction = round((fp_count / total) * 100, 1) if total > 0 else 0.0

            summary_text = (
                f"共发现 {total} 条唯一候选凭据：确认真实泄露 {confirmed} 条，"
                f"智能过滤误报 {fp_count} 条（降噪率 {fp_reduction}%），待人工复核 {review_count} 条。"
            )
            stats_dict["triage"] = {
                "total_candidates": total,
                "confirmed": confirmed,
                "false_positive": fp_count,
                "needs_review": review_count,
                "fp_reduction_pct": fp_reduction,
                "suppressed_by_rule": suppressed_count,
                "injections_blocked": injection_count,
                "engine": engine_mode,
            }

            await self._emit_node(
                engagement_id,
                "exploration",
                "goal:root",
                node_type="goal",
                label=f"审计完成: {confirmed} 真实泄露 / {fp_count} 误报已过滤",
                status="done",
                metadata=stats_dict["triage"],
            )
            self.db.update_engagement(
                engagement_id,
                status="completed",
                summary=summary_text,
                stats=stats_dict,
                completed_at=_utc_now(),
            )
            await self.bus.publish(
                engagement_id,
                "engagement_complete",
                "PLANNER",
                summary_text,
                {"stats": stats_dict},
            )
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            self.db.update_engagement(engagement_id, status="failed", error=err)
            await self.bus.publish(
                engagement_id,
                "engagement_failed",
                "SYSTEM",
                f"任务执行失败：{err}",
                {"error": err},
            )

    async def _ingest_group(
        self, engagement_id: str, group: FindingGroup
    ) -> tuple[dict[str, Any], str]:
        """将单条 FindingGroup 写入 DB，构建 Asset Graph 链路与 Exploration 事实节点。"""
        rep = group.representative
        raw_ctx = _read_context_snippet(rep.source, rep.byte_offset, rep.matched_context)
        sanitized = sanitize_context(
            raw_ctx,
            primary_secret=rep.secret,
            source=rep.source,
            json_path=rep.json_path or "",
        )

        sup_rule = self.db.match_suppression(
            fingerprint=group.fingerprint,
            rule_id=rep.rule_id,
            json_path=rep.json_path or "",
        )

        initial_verdict = "FALSE_POSITIVE" if sup_rule else "PENDING"
        finding_data: dict[str, Any] = {
            "engagement_id": engagement_id,
            "fingerprint": group.fingerprint,
            "rule_id": rep.rule_id,
            "rule_name": rep.rule_name,
            "severity": rep.severity.value,
            "confidence": rep.confidence.value,
            "confidence_score": round(rep.confidence_score, 4),
            "source": rep.source,
            "line": rep.line,
            "column_num": rep.column,
            "byte_offset": rep.byte_offset,
            "json_path": rep.json_path or "",
            "secret_masked": rep.secret_masked,
            "secret_length": len(rep.secret),
            "entropy": round(rep.entropy, 4),
            "normalized_entropy": round(rep.normalized_entropy, 4),
            "charset": rep.charset,
            "occurrences": group.occurrences,
            "evidence": list(rep.evidence),
            "cloud_context": dict(rep.cloud_context),
            "context_summary": rep.context_summary(),
            "sanitized_context": sanitized.sanitized_context,
            "env_hint": sanitized.env_hint,
            "injection_detected": sanitized.injection_detected,
            "injection_indicators": sanitized.injection_indicators,
            "verdict": initial_verdict,
            "ai_confidence": 99 if sup_rule else 0,
            "ai_reasoning": (
                f"命中持久化误报抑制规则 {sup_rule['id']}（{sup_rule['reason'] or '历史误报'}），已自动过滤。"
                if sup_rule
                else ""
            ),
            "remediation": "无需处理（已由团队抑制规则自动过滤）。" if sup_rule else "",
            "triage_engine": "suppression" if sup_rule else "pending",
            "suppressed_by_rule_id": sup_rule["id"] if sup_rule else "",
        }
        row = self.db.insert_finding(finding_data)
        await self.bus.publish(
            engagement_id,
            "finding_created",
            "SCANNER",
            f"入库候选 {rep.rule_id} ({rep.severity.value}) @ {_short_name(rep.source)}:{rep.line}",
            {"finding": row},
        )

        # Asset Graph: Source -> Path -> Rule -> Finding
        src_key = f"source:{rep.source}"
        path_label = rep.json_path or f"line:{rep.line}"
        path_key = f"path:{rep.source}:{path_label}"
        rule_key = f"rule:{rep.rule_id}"
        fnd_key = f"finding:{row['id']}"

        await self._emit_node(
            engagement_id,
            "asset",
            path_key,
            node_type="schema_path",
            label=path_label,
            status="active",
            metadata={"cloud_context": dict(rep.cloud_context), "line": rep.line},
        )
        await self._emit_node(
            engagement_id,
            "asset",
            rule_key,
            node_type="rule",
            label=f"{rep.rule_id} ({rep.severity.value})",
            status="active",
            metadata={"severity": rep.severity.value, "rule_name": rep.rule_name},
        )
        await self._emit_node(
            engagement_id,
            "asset",
            fnd_key,
            node_type="finding",
            label=f"{rep.rule_id} · {rep.secret_masked}",
            status="false_positive" if sup_rule else "pending",
            metadata={"finding_id": row["id"], "occurrences": group.occurrences},
        )
        await self._emit_edge(engagement_id, "asset", src_key, path_key, label="contains_path")
        await self._emit_edge(engagement_id, "asset", path_key, rule_key, label="matched_rule")
        await self._emit_edge(engagement_id, "asset", rule_key, fnd_key, label="emits")

        # Exploration Graph: Subgoal 2 -> Observed Fact (+ Prompt Injection Warning if any)
        fact_key = f"fact:{row['id']}"
        fact_label = (
            f"Fact: {rep.rule_id} | env={sanitized.env_hint} | "
            f"H={rep.entropy:.2f} | x{group.occurrences}"
        )
        await self._emit_node(
            engagement_id,
            "exploration",
            fact_key,
            node_type="fact",
            label=fact_label,
            status="done",
            metadata={
                "finding_id": row["id"],
                "env_hint": sanitized.env_hint,
                "injection_detected": sanitized.injection_detected,
                "cloud_context": dict(rep.cloud_context),
            },
        )
        await self._emit_edge(
            engagement_id,
            "exploration",
            "subgoal:2",
            fact_key,
            label="observed",
        )

        if sanitized.injection_detected:
            inj_key = f"security:{row['id']}"
            await self._emit_node(
                engagement_id,
                "exploration",
                inj_key,
                node_type="security_alert",
                label=f"拦截 Prompt Injection ({', '.join(sanitized.injection_indicators)})",
                status="alert",
                metadata={"indicators": sanitized.injection_indicators},
            )
            await self._emit_edge(
                engagement_id,
                "exploration",
                fact_key,
                inj_key,
                label="injection_blocked",
            )
            await self.bus.publish(
                engagement_id,
                "agent_thought",
                "SECURITY",
                (
                    f"检测到日志嵌入型 Prompt Injection（{', '.join(sanitized.injection_indicators)}）"
                    f"@ {_short_name(rep.source)}:{rep.line}，已隔离至 <UNTRUSTED_LOG_DATA>"
                ),
                {"finding_id": row["id"], "indicators": sanitized.injection_indicators},
            )

        if sup_rule:
            dec_key = f"decision:{row['id']}"
            await self._emit_node(
                engagement_id,
                "exploration",
                dec_key,
                node_type="dismissed",
                label=f"SUPPRESSED: {rep.rule_id}",
                status="false_positive",
                metadata={"suppression_id": sup_rule["id"]},
            )
            await self._emit_edge(
                engagement_id,
                "exploration",
                fact_key,
                dec_key,
                label="suppressed_by_rule",
            )

        return row, sanitized.wrapped_for_llm
