"""Dual-Model Supervised Auto-Pilot Orchestrator (Director x Executor).

Architecture:
- Executor (ChatAgent -> DeepSeek-Flash for tool execution): runs all 58 security tools
  with prefix-stable caching and zero content-filter interruptions.
- Director (Primary high-intelligence LLM, e.g. Gemini-4-Neon, tools=None): inspects
  each round's factual report + objective DB progress deltas, critiques gaps, decides
  whether to continue or stop, and issues the next precise directive automatically.
- Hard engineering brakes:
  1. Max rounds cap (default 4, hard ceiling 6).
  2. Cumulative token budget brake (default 250,000 tokens).
  3. Objective stall brake (2 consecutive rounds with zero new assets/findings/hypotheses/signals).
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

from logspecter.platform.chat_agent import ChatAgent
from logspecter.platform.db import PlatformDB

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)
_JSON_OBJ_RE = re.compile(r"\{.*\}", re.DOTALL)


@dataclass(frozen=True)
class AutoPilotConfig:
    max_rounds: int = 4
    token_budget: int = 250_000
    max_stalled_rounds: int = 2

    @classmethod
    def from_payload(cls, payload: dict[str, Any] | None) -> AutoPilotConfig:
        raw = payload or {}
        try:
            mr = int(raw.get("max_rounds", 4))
        except (TypeError, ValueError):
            mr = 4
        try:
            tb = int(raw.get("token_budget", 250_000))
        except (TypeError, ValueError):
            tb = 250_000
        try:
            ms = int(raw.get("max_stalled_rounds", 2))
        except (TypeError, ValueError):
            ms = 2
        return cls(
            max_rounds=max(1, min(6, mr)),
            token_budget=max(30_000, min(1_000_000, tb)),
            max_stalled_rounds=max(1, min(4, ms)),
        )


@dataclass(frozen=True)
class DirectorDecision:
    action: str  # "continue" | "stop"
    reason: str
    critique: str
    next_instruction: str
    plain_summary: str


def parse_director_decision(raw_text: str) -> DirectorDecision:
    """Parse strict JSON decision from Director LLM with safe fallback."""
    text = str(raw_text or "").strip()
    obj: dict[str, Any] | None = None

    m_fence = _JSON_FENCE_RE.search(text)
    if m_fence:
        try:
            parsed = json.loads(m_fence.group(1))
            if isinstance(parsed, dict):
                obj = parsed
        except json.JSONDecodeError:
            obj = None

    if obj is None:
        m_obj = _JSON_OBJ_RE.search(text)
        if m_obj:
            try:
                parsed = json.loads(m_obj.group(0))
                if isinstance(parsed, dict):
                    obj = parsed
            except json.JSONDecodeError:
                obj = None

    if obj is None:
        return DirectorDecision(
            action="stop",
            reason="指挥官未返回结构化继续指令，已安全收口。",
            critique="",
            next_instruction="",
            plain_summary=text[:600] if text else "本轮托管已安全结束。",
        )

    action = str(obj.get("action") or "stop").strip().lower()
    if action not in {"continue", "stop"}:
        action = "stop"
    next_instr = str(obj.get("next_instruction") or "").strip()
    if action == "continue" and not next_instr:
        action = "stop"
    return DirectorDecision(
        action=action,
        reason=str(obj.get("reason") or "").strip()[:300],
        critique=str(obj.get("critique") or "").strip()[:400],
        next_instruction=next_instr[:1200],
        plain_summary=str(obj.get("plain_summary") or "").strip()[:800],
    )


class AutoPilotOrchestrator:
    """Runs bounded multi-round Executor -> Director supervision loops."""

    def __init__(self, db: PlatformDB, chat_agent: ChatAgent) -> None:
        self.db = db
        self.chat_agent = chat_agent

    def _capture_snapshot(self, conversation_id: str) -> dict[str, int]:
        conv = self.db.get_conversation(conversation_id) or {}
        tid = str(conv.get("active_task_id") or "").strip()
        if not tid:
            try:
                recent = self.db.list_engagements()
                if recent:
                    tid = str(recent[0].get("id") or "")
            except Exception:
                tid = ""
        if not tid:
            return {
                "assets": 0,
                "findings": 0,
                "hypotheses": 0,
                "confirmed": 0,
                "ruled_out": 0,
                "weak_signals": 0,
            }
        try:
            assets = int(self.db.count_inventory_assets(engagement_id=tid))
        except Exception:
            assets = 0
        try:
            findings = len(self.db.list_findings(tid))
        except Exception:
            findings = 0
        try:
            hyps = self.db.list_hypotheses(engagement_id=tid)
        except Exception:
            hyps = []
        try:
            signals = len(self.db.list_weak_signals(engagement_id=tid))
        except Exception:
            signals = 0
        confirmed = sum(1 for h in hyps if str(h.get("status") or "").lower() == "confirmed")
        ruled_out = sum(1 for h in hyps if str(h.get("status") or "").lower() == "ruled_out")
        return {
            "assets": assets,
            "findings": findings,
            "hypotheses": len(hyps),
            "confirmed": confirmed,
            "ruled_out": ruled_out,
            "weak_signals": signals,
        }

    @staticmethod
    def _snapshot_delta(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
        return {k: int(after.get(k, 0)) - int(before.get(k, 0)) for k in after}

    @staticmethod
    def _has_real_progress(delta: dict[str, int]) -> bool:
        return any(
            int(delta.get(k, 0)) > 0
            for k in ("assets", "findings", "hypotheses", "confirmed", "ruled_out", "weak_signals")
        )

    def _build_director_fallback_llm(self) -> Any | None:
        """查找高智商兜底模型（优先 deepseek-v4-pro / deepseek-reasoner），供 Gemini 主模型风控或异常时无缝接棒。"""
        try:
            profiles = self.db.list_llm_profiles()
        except Exception:
            return None
        preferred = None
        for p in profiles:
            m = str(p.get("model") or "").lower()
            if "deepseek" in m and ("pro" in m or "reasoner" in m):
                preferred = p
                break
        if preferred is None:
            return None
        try:
            full = self.db.get_llm_profile(preferred["id"], include_secret=True)
            if not full or not full.get("api_key"):
                return None
            from logspecter.platform.llm_client import LLMClient

            return LLMClient(
                api_key=str(full["api_key"]),
                base_url=str(full["base_url"]),
                model=str(full["model"]),
                db=self.db,
                proxy_url=str(full.get("proxy_url") or ""),
                api_format=str(full.get("provider_type") or "openai"),
                use_gateway=False,
            )
        except Exception:
            return None

    async def _consult_director(
        self,
        *,
        conversation_id: str,
        original_goal: str,
        round_idx: int,
        max_rounds: int,
        total_tokens: int,
        token_budget: int,
        snapshot_after: dict[str, int],
        delta: dict[str, int],
        executor_report: str,
    ) -> tuple[DirectorDecision, int, int]:
        llm = self.chat_agent._build_llm()
        if not llm.enabled:
            return (
                DirectorDecision(
                    action="stop",
                    reason="未配置可用大模型，停止自动接力。",
                    critique="",
                    next_instruction="",
                    plain_summary="请先在设置中配置大模型 API。",
                ),
                0,
                0,
            )

        sys_prompt = (
            "You are the Senior Security Director supervising an autonomous Executor Agent in LogSpecter.\n"
            "Your job:\n"
            "1. Review the Executor's factual report and objective DB progress delta.\n"
            "2. Critique any blind spots (e.g. missed long-tail assets, unverified needs_human leads, "
            "   repeated 429 retries on a blocked endpoint, or untested BOLA/JS/code-audit angles).\n"
            '3. Decide whether another round is high-ROI (`action: "continue"`) or whether we should stop '
            '   (`action: "stop"` when all high-value angles are covered, blocked by WAF/auth_mode, or budget is low).\n'
            "4. Write `plain_summary` in simple everyday Chinese for a non-technical user.\n"
            "5. Output STRICTLY a single JSON object with keys: "
            "action ('continue'|'stop'), reason, critique, next_instruction, plain_summary."
        )
        user_payload = (
            f"Operator Goal: {original_goal[:500]}\n"
            f"Round: {round_idx}/{max_rounds} | Tokens used: {total_tokens:,}/{token_budget:,}\n"
            f"DB Snapshot After Round {round_idx}: {json.dumps(snapshot_after, ensure_ascii=False)}\n"
            f"Objective Progress Delta: {json.dumps(delta, ensure_ascii=False)}\n\n"
            f"Executor Report:\n{executor_report[:3000]}"
        )
        director_msgs = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_payload},
        ]
        in_t, out_t = 0, 0
        raw_text = ""
        try:
            resp = await llm.chat_with_tools(
                director_msgs,
                tools=None,
                conversation_id=conversation_id,
                force_fallback=False,
            )
            usage = getattr(resp, "usage", None)
            in_t += int(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0
            out_t += int(getattr(usage, "completion_tokens", 0) or 0) if usage else 0
            raw_text = str(getattr(resp.choices[0].message, "content", "") or "").strip()
        except Exception:
            raw_text = ""

        # 主指挥官（如 Gemini-4-Neon）撞风控/返回空/异常时，自动切 DeepSeek Pro 高智商兜底
        if not raw_text:
            fb_llm = self._build_director_fallback_llm()
            if fb_llm is not None:
                try:
                    resp_fb = await fb_llm.chat_with_tools(
                        director_msgs,
                        tools=None,
                        conversation_id=conversation_id,
                    )
                    usage_fb = getattr(resp_fb, "usage", None)
                    in_t += int(getattr(usage_fb, "prompt_tokens", 0) or 0) if usage_fb else 0
                    out_t += int(getattr(usage_fb, "completion_tokens", 0) or 0) if usage_fb else 0
                    raw_text = str(getattr(resp_fb.choices[0].message, "content", "") or "").strip()
                except Exception:
                    raw_text = ""

        if not raw_text:
            return (
                DirectorDecision(
                    action="stop",
                    reason="指挥官主备模型均未返回有效决策，安全收口。",
                    critique="",
                    next_instruction="",
                    plain_summary="执行手已完成当前轮次，指挥官因网络波动提前收口，已有结果均已入库。",
                ),
                in_t,
                out_t,
            )
        return parse_director_decision(raw_text), in_t, out_t

    async def run_stream(
        self,
        conversation_id: str,
        initial_goal: str,
        config: AutoPilotConfig | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Execute up to config.max_rounds of Executor -> Director supervised relay."""
        cfg = config or AutoPilotConfig()
        goal = str(initial_goal or "").strip() or (
            "对当前已授权任务执行全自动深度审计：先摸清资产与高价值线索，再逐项复核与自动验收，"
            "最后用大白话汇报战果。"
        )
        current_instruction = goal
        total_tokens = 0
        stalled_rounds = 0
        stop_reason = ""
        last_plain_summary = ""
        last_summary_round = 0
        last_round_reply = ""
        last_done_ev: dict[str, Any] | None = None
        rounds_completed = 0

        for round_idx in range(1, cfg.max_rounds + 1):
            rounds_completed = round_idx
            snap_before = self._capture_snapshot(conversation_id)
            yield {
                "type": "autopilot_round",
                "round": round_idx,
                "max_rounds": cfg.max_rounds,
                "phase": "executor",
                "text": f"AI 托管接力 · 第 {round_idx}/{cfg.max_rounds} 轮 · 执行手推进中...",
            }

            round_reply = ""
            round_tokens = 0
            async for ev in self.chat_agent.handle_turn_stream(
                conversation_id, current_instruction
            ):
                etype = ev.get("type")
                if etype == "assistant_message":
                    msg = ev.get("message") or {}
                    round_reply = str(msg.get("content") or round_reply)
                    yield ev
                elif etype == "done":
                    last_done_ev = ev
                    u = ev.get("usage") or {}
                    round_tokens = int(u.get("turn_input_tokens") or 0) + int(
                        u.get("turn_output_tokens") or 0
                    )
                    # Hold final 'done' until autopilot finishes all rounds
                else:
                    yield ev

            total_tokens += round_tokens
            if round_reply:
                last_round_reply = round_reply
            snap_after = self._capture_snapshot(conversation_id)
            delta = self._snapshot_delta(snap_before, snap_after)
            if self._has_real_progress(delta):
                stalled_rounds = 0
            else:
                stalled_rounds += 1

            # Hard brakes checked before consulting Director for another round
            if total_tokens >= cfg.token_budget:
                stop_reason = f"已达托管 Token 预算上限（{total_tokens:,} / {cfg.token_budget:,}），自动刹车收口。"
                break
            if stalled_rounds >= cfg.max_stalled_rounds:
                stop_reason = f"连续 {stalled_rounds} 轮无新增资产/线索/发现，判定当前路径已收敛，自动收兵省费用。"
                break
            if round_idx >= cfg.max_rounds:
                stop_reason = f"已完成预定的 {cfg.max_rounds} 轮托管接力。"
                break

            yield {
                "type": "status",
                "phase": "thinking",
                "text": f"AI 托管接力 · 第 {round_idx}/{cfg.max_rounds} 轮 · 指挥官（Gemini）正在审查战果并决定下一步...",
            }
            decision, d_in, d_out = await self._consult_director(
                conversation_id=conversation_id,
                original_goal=goal,
                round_idx=round_idx,
                max_rounds=cfg.max_rounds,
                total_tokens=total_tokens,
                token_budget=cfg.token_budget,
                snapshot_after=snap_after,
                delta=delta,
                executor_report=round_reply,
            )
            total_tokens += d_in + d_out
            if decision.plain_summary:
                last_plain_summary = decision.plain_summary
                last_summary_round = round_idx

            yield {
                "type": "autopilot_director",
                "round": round_idx,
                "action": decision.action,
                "reason": decision.reason,
                "critique": decision.critique,
                "next_instruction": decision.next_instruction,
                "plain_summary": decision.plain_summary,
                "delta": delta,
            }

            if decision.action != "continue":
                stop_reason = decision.reason or "指挥官判定本阶段已可收口。"
                break

            # Persist concise Director relay note so user sees the dual-AI handoff clearly
            handoff_md = (
                f"**[指挥官复核 · 第 {round_idx} 轮 → 接力第 {round_idx + 1} 轮]**\n"
                f"- **人话进展**：{decision.plain_summary or decision.reason}\n"
                f"- **挑刺纠偏**：{decision.critique or '按当前高价值线索继续深挖'}\n"
                f"- **下达给执行手的新指令**：`{decision.next_instruction[:220]}`"
            )
            handoff_msg = self.db.add_message(
                conversation_id,
                role="assistant",
                content=handoff_md,
                route="PRIMARY",
            )
            yield {"type": "assistant_message", "message": handoff_msg}
            current_instruction = decision.next_instruction

        # Persist final executive wrap-up message
        final_snap = self._capture_snapshot(conversation_id)
        summary_lines = [
            f"### AI 托管全自动总战报（共完成 {rounds_completed} 轮接力）",
            f"- **停止原因**：{stop_reason or '已完成全部托管轮次'}",
            f"- **当前库内战果**：已确认漏洞 **{final_snap['confirmed']}** 条（Findings 共 {final_snap['findings']} 条）· 资产 **{final_snap['assets']}** 个 · 假设 **{final_snap['hypotheses']}** 条（已排除 {final_snap['ruled_out']} 条）· 弱信号 **{final_snap['weak_signals']}** 条",
            f"- **本轮托管累计消耗**：约 `{total_tokens:,}` tokens（预算上限 `{cfg.token_budget:,}`）",
        ]
        if last_plain_summary and last_summary_round == rounds_completed:
            summary_lines.append(f"- **指挥官大白话结论**：{last_plain_summary}")
        elif last_plain_summary and last_summary_round > 0:
            summary_lines.append(
                f"- **第 {last_summary_round} 轮指挥官阶段结论**（第 {rounds_completed} 轮因触发刹车未再次调用指挥官）：{last_plain_summary}"
            )
        elif last_round_reply:
            summary_lines.append(f"- **末轮执行手要点**：{last_round_reply.splitlines()[0][:240]}")
        summary_msg = self.db.add_message(
            conversation_id,
            role="assistant",
            content="\n".join(summary_lines),
            route="PRIMARY",
        )
        yield {"type": "assistant_message", "message": summary_msg}

        conv_now = self.db.get_conversation(conversation_id) or {}
        if last_done_ev is not None:
            done_payload = dict(last_done_ev)
            done_payload["conversation"] = conv_now
            done_payload["autopilot"] = {
                "rounds_completed": rounds_completed,
                "total_tokens": total_tokens,
                "stop_reason": stop_reason,
                "snapshot": final_snap,
            }
            yield done_payload
        else:
            yield {
                "type": "done",
                "conversation": conv_now,
                "active_task": self.chat_agent._get_active_task_for_conv(conversation_id),
                "usage": {
                    "turns": conv_now.get("turns", 0),
                    "input_tokens": conv_now.get("input_tokens", 0),
                    "output_tokens": conv_now.get("output_tokens", 0),
                },
                "route": "PRIMARY",
                "autopilot": {
                    "rounds_completed": rounds_completed,
                    "total_tokens": total_tokens,
                    "stop_reason": stop_reason,
                    "snapshot": final_snap,
                },
            }
