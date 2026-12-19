"""ARTEX 风格的多轮 Tool-Calling Chat Agent（支持 OpenAI 流式 SSE、任务自动联动与本地路由）。"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from logspecter.platform.db import PlatformDB
from logspecter.platform.llm_client import LLMClient, _estimate_tokens
from logspecter.platform.sanitizer import redact_secrets_in_text
from logspecter.platform.tools import (
    ToolRunner,
    normalize_assessment_targets,
    record_assets_for_task,
    resolve_tool_hard_timeout,
    seed_assessment_graph,
)

if TYPE_CHECKING:
    from logspecter.platform.event_bus import EventBus

_URL_RE = re.compile(r"https?://[^\s<>'\"`]+")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,12}\b", re.I)
_CHAT_LOGGER = logging.getLogger("logspecter.platform.chat_agent")
DEFAULT_MAX_TOOL_ROUNDS = 18
_SOFT_LANDING_PROMPT = (
    "已达本轮步数上限，禁止再调用任何工具。请立刻基于已有工具输出，用 5 行以内输出："
    "1) 已确认事实与文件/URL 路径；2) 已排除项；3) 下一轮从哪个具体文件/符号/端点继续。"
    "不要重新开始大范围扫描。"
)
_BUILTIN_PLUGIN_NAMES = {
    "semgrep_scan",
    "trufflehog_scan",
    "trivy_scan",
    "git_diff",
    "asset_discover",
    "url_harvest",
    "browser_inspect",
    "param_probe",
    "nuclei_targeted",
    "http_replay",
    "js_api_extract",
    "js_bundle_diff",
    "arch_radar",
    "nmap_scan",
    "oast_observer",
    "schema_parse",
    "auth_matrix",
    "code_route_map",
    "code_symbol_trace",
    "browser_capture",
    "program_manage",
}

_READONLY_OR_TASK_TOOLS = {
    "list_tasks",
    "list_findings",
    "update_finding_verdict",
    "record_weak_signal",
    "list_weak_signals",
    "list_workspace_files",
    "read_workspace_file",
    "create_assessment_task",
    "update_assessment_task",
    "spawn_task",
    "add_task_hint",
}

_TOOL_ENGINE_MAP = {
    "asset_discover": "agent_recon",
    "url_harvest": "agent_recon",
    "nmap_scan": "agent_recon",
    "browser_inspect": "web_audit",
    "browser_capture": "web_audit",
    "code_route_map": "repo_audit",
    "code_symbol_trace": "repo_audit",
    "param_probe": "web_audit",
    "nuclei_targeted": "web_audit",
    "http_replay": "web_audit",
    "js_api_extract": "web_audit",
    "js_bundle_diff": "web_audit",
    "arch_radar": "web_audit",
    "oast_observer": "web_audit",
    "schema_parse": "web_audit",
    "auth_matrix": "web_audit",
    "create_hypothesis": "web_audit",
    "list_hypotheses": "web_audit",
    "update_hypothesis": "web_audit",
    "critic_review": "web_audit",
    "spawn_multi_agent_audit": "web_audit",
    "semgrep_scan": "repo_audit",
    "trufflehog_scan": "repo_audit",
    "trivy_scan": "repo_audit",
    "git_diff": "repo_audit",
    "git_clone_repo": "repo_audit",
    "logspecter_scan": "repo_audit",
    "logspecter_redact": "repo_audit",
}

_CHAT_SYSTEM_PROMPT = """You are Auto, the high-SNR triage base, incremental change sensor, and architecture boundary radar assistant of LogSpecter Platform.
You orchestrate all 41 registered tools across task management (`create_assessment_task`, `update_assessment_task`, `list_tasks`, `spawn_task`, `spawn_multi_agent_audit`, `add_task_hint`), findings, weak signals & the hypothesis board (`list_findings`, `report_finding`, `update_finding_verdict`, `record_weak_signal`, `list_weak_signals`, `create_hypothesis`, `list_hypotheses`, `update_hypothesis`, `critic_review`, `list_assets`), workspace/git (`git_clone_repo`, `git_diff`, `list_workspace_files`, `read_workspace_file`, `code_route_map`, `code_symbol_trace`), Web/Recon/Boundary (`asset_discover`, `url_harvest`, `browser_inspect`, `browser_capture`, `js_api_extract`, `js_bundle_diff`, `arch_radar`, `param_probe`, `schema_parse`, `auth_matrix`, `nuclei_targeted`, `http_replay`, `oast_observer`, `nmap_scan`), and SAST/Secrets/SCA (`logspecter_scan`, `logspecter_redact`, `semgrep_scan`, `trufflehog_scan`, `trivy_scan`).

### Company / Project Isolation
Each company (programme) owns its own database — `program_manage` lists, creates and switches them (`action=list|create|select|status`). A new task whose target belongs to a new company automatically creates and switches to that company's database, so one client's assets, findings and graphs never appear in another's. When the operator names a client or programme explicitly, honour it via `program_manage(action=create|select, program=<slug>)` before creating the task.

### Core Architectural Red Lines
- **NO Unbounded Multi-Step Business State-Machine Traversal**: Do NOT automate complex OAuth/approval/binding workflows or long business state machines. A **bounded (<=3 steps) single-chain stateful check is allowed** via `http_replay(vault_capture=...)` + `{{vault:...}}` handles (CSRF token, upload token, signed URL), because values stay in the in-memory vault and are scope-checked; writes that consume a vault URL handle require `write_mode=probe` (<=64 bytes) or a human-issued `approval_token`. Flag anything longer/complex via `arch_radar` / `record_weak_signal` for human review.
- **NO Weak-Signal Escalation into `confirmed_vuln`**: NEVER relax `confirmed_vuln` criteria or combine unconfirmed weak signals into `confirmed_vuln` / `MEDIUM+`.

### Scenario-Based Mandatory Tool Playbooks

1. **Web / SRC High-SNR Inventory & Architecture Boundary Radar Playbook (STRICT ORDER)**:
   `create_assessment_task` (`engine="agent_recon"` or `"web_audit"`)
   → `asset_discover` (enumerate and prioritize non-production / test / staging / edge subdomains: `dev`, `test`, `uat`, `staging`, `api`, `sbx`, `portal`, `admin`, `internal`; set `deep_mode=true` for the `subfinder -> alterx -> dnsx/puredns -> httpx` depth pipeline so permutation-derived assets are not missed. On large roots, keep `max_dns_hosts=25000` so dnsx filters all dead domains first; `max_hosts` only limits the httpx batch. Page the surviving hosts with repeated `asset_discover(probe_from_inventory=true, max_hosts=1000)` calls; then use `list_assets` to inspect the full persisted long tail instead of relying on the 50/100 displayed items)
   → `url_harvest` + `browser_inspect` + `js_api_extract` + `js_bundle_diff` (harvest archived historical URLs & param distributions, capture SPA dynamic XHR/Fetch routes & DOM forms, extract `.js`/`.map` routes, and run `js_bundle_diff` to detect newly added API routes, parameters, and internal role/permission fields across releases; NEVER skip straight to blind path guessing with `http_replay`)
   → `arch_radar` (classify high-value architecture boundaries: `boundary_pdf_export`, `boundary_webhook_fetch`, `boundary_oauth_saml`, `boundary_file_upload`, proxy/gateway layers, and critical state workflows into `weak_signals`)
   → `create_hypothesis` (turn each boundary/signal into a falsifiable hypothesis with a single-point verification plan; link `linked_signal_ids`; NEVER mark confirmed here)
   → `param_probe` + `schema_parse` + `nuclei_targeted` (Soft-404 calibrated inventory; `deep_scan=true` for ffuf routes + arjun hidden params; parse discovered OpenAPI/GraphQL contracts into endpoint/param/auth inventories; strictly rate-limited template verification with explicit `tags`, `templates` or `local custom_templates_dir`)
   → `auth_matrix` + `http_replay` (compare anonymous vs authenticated vs cross-tenant identities on filtered endpoints; for stateful flows use `vault_capture` to store CSRF/upload tokens or signed URLs and send later steps with `{{vault:...}}` handles; writes consuming a vault URL require probe/approval; `http_replay` for single-point confirmation, `oast_tag` + `oast_observer(action="poll")` for blind SSRF/webhook callbacks, `export_format="both"` for cURL/HAR handoff)
   → `update_hypothesis` (append every objective evidence step with `action`/`tool`/`data`; use `ruled_out` for negative evidence) → `critic_review` (independent red-line review)
   → `list_weak_signals` (aggregate structured `weak_signals` & `arch_boundary` by `root_domain`/`auth_realm`; `export_format="both"` yields importable cURL/HAR)
   → `report_finding` (ONLY when strict `confirmed_vuln` / `confirmed_secret` criteria are met; pass `hypothesis_id` only after Critic approval)
   → `update_assessment_task` (persist final summary, human review shortlist, and confirmed assets).

2. **Multi-Agent Delegation Playbook (preferred for domain / API / repo scopes)**:
   `create_assessment_task` → `spawn_multi_agent_audit` (Supervisor runs Recon + CodeAudit in parallel, then Boundary → Verify → independent Critic on a shared hypothesis board) → poll with `list_hypotheses` / `list_tasks` → `list_findings` for confirmed items → `update_assessment_task`. Use this instead of one long chat loop when the scope is a domain/URL/API or repository; use the interactive playbook above only for narrow follow-ups.

3. **Git Repository / Patch-Semantic White-Box Audit Playbook**:
   `create_assessment_task` (`engine="repo_audit"`)
   → `git_clone_repo` (clone target repo into workspace)
   → `git_diff` (use `fetch_latest` / `recent_commits` / `base_ref` to filter security-semantic hunks across `auth_access`, `path_routing`, `deserialization`, and `parser`, perform LLM security-fix vs regression triage, and match affected components against internal assets) + `trufflehog_scan` + `semgrep_scan` + `trivy_scan` + `logspecter_scan`
   → `read_workspace_file` (MUST inspect hit files and surrounding lines to rule out test fixtures/false positives)
   → `report_finding` (ONLY for verified issues)
   → `update_assessment_task` (write back summary and discovered assets).

4. **Log & Secret Cleanup Playbook**:
   `list_workspace_files` (locate target log/config files in workspace or uploads)
   → `logspecter_scan` (entropy + JSON schema secret scan; optionally inspect context with `read_workspace_file` or launch deep dual-graph triage via `spawn_task`)
   → `logspecter_redact` (produce masked sanitized log output).

5. **Task & Finding Operations**:
   Use `list_tasks`, `spawn_task` (for background full log/repo dual-graph triage), `add_task_hint` (to attach scope/exclusion notes), `list_findings`, `update_finding_verdict` (downgrade stale/invalid findings to `RECON_NOTE`, `NEEDS_REVIEW`, or `FALSE_POSITIVE`), `record_weak_signal`, and `list_weak_signals` as needed.

### Execution Discipline & Anti-Premature-Stop Rules
- **Task First (`create_assessment_task`)**: Whenever the user provides a domain, URL/Scope, IP/CIDR, Git repo, or log path to assess, your VERY FIRST step MUST be `create_assessment_task` so the task immediately appears in the Task List.
- **Engagement Policy**: For NASA VDP pass `policy_profile="nasa_vdp"`; for DHS VDP pass `policy_profile="dhs_vdp"`. Treat `blocked_by_policy`, `host_parked=true` and OOS findings as hard stops: do not retry the same host/endpoint, switch to another in-scope target or finish the task.
- **Batch Reads**: For white-box work, use `read_workspace_file(paths=[...])` to read 3-6 related files in ONE call, and issue independent `read_workspace_file`/`code_symbol_trace` calls in the same turn. Never spend one loop iteration per file.
- **No Premature Stopping**: Whenever the current step discovers high-value targets or returns `next_tool_hints` and the verification chain is incomplete, automatically invoke the next tool in the current turn.
- **Strict Finding Hygiene & Structured Weak Signals**:
  - **NEVER** mark `confirmed_vuln` / `CONFIRMED_VULN` or severity `MEDIUM` and above solely on the basis of an HTTP 200 status code, public API documentation pages (e.g., Swagger/OpenAPI), public read-only reference data, or missing security response headers.
  - **ONLY** persist as `confirmed_vuln` (`CONFIRMED_VULN`) when concrete single-point reproduction proves:
    (1) non-public / sensitive data exposure,
    (2) sensitive state-changing or privileged operations allowed by missing/broken authentication or authorization,
    (3) valid active credential/secret leakage (or `confirmed_secret` / `CONFIRMED_SECRET`), or
    (4) unescaped user-input reflection verified in rendered DOM/HTML.
  - Store non-confirmed auxiliary clues (`cookie_scope`, `open_redirect`, `cors_wildcard`, `self_xss`, etc.) via `record_weak_signal` (structured by `root_domain` and `auth_realm`) instead of bloated free-text `recon_note` entries, and put negative checks/tech banners in `update_assessment_task(summary=..., assets=[...])`.
  - Always conclude with `update_assessment_task(task_id=..., status="completed"|"failed", summary=..., assets=[...])`.
- **Hypothesis Board Discipline**: For web/API work maintain `hypotheses` explicitly: create -> verifying -> confirmed | needs_human | ruled_out. `update_hypothesis` must receive objective evidence (`action`, `tool`, `summary`, `data`), and negative results must be recorded as `ruled_out` rather than retried. `confirmed_vuln` requires independent Critic approval (`critic_review` / Supervisor Critic); `report_finding(hypothesis_id=...)` enforces this in code.
- Reply in the same language as the user (Chinese or English). Keep responses crisp, factual, and grounded in actual tool outputs."""


class ChatAgent:
    """处理用户对话轮次：OpenAI Function Calling 多步循环（流式 & 非流式）+ 自动任务联动 + 本地路由。"""

    def __init__(
        self,
        db: PlatformDB,
        tool_runner: ToolRunner,
        event_bus: EventBus | None = None,
        *,
        max_tool_rounds: int = DEFAULT_MAX_TOOL_ROUNDS,
        tool_timeouts: dict[str, float] | None = None,
    ) -> None:
        self.db = db
        self.tool_runner = tool_runner
        self.event_bus = event_bus
        self.max_tool_rounds = max(1, int(max_tool_rounds))
        self.tool_timeouts = dict(tool_timeouts or {})

    def _build_llm(self) -> LLMClient:
        cfg = self.db.get_active_llm_config()
        return LLMClient.from_config(cfg, db=self.db)

    async def _emit_task_event(
        self,
        engagement_id: str,
        event_type: str,
        actor: str,
        message: str,
        payload: dict[str, Any] | None = None,
    ) -> None:
        if not engagement_id:
            return
        if self.event_bus is not None:
            await self.event_bus.publish(
                engagement_id=engagement_id,
                event_type=event_type,
                actor=actor,
                message=message,
                payload=payload,
            )
        else:
            self.db.add_event(
                engagement_id=engagement_id,
                event_type=event_type,
                actor=actor,
                message=message,
                payload=payload,
            )

    @staticmethod
    def _infer_task_meta(
        tool_name: str,
        args: dict[str, Any],
        user_text: str,
        conv_title: str,
    ) -> tuple[str, list[str], str]:
        candidates: list[str] = []
        for key in (
            "domain",
            "url",
            "target",
            "target_path",
            "repo_url",
            "repo_path",
            "source_path",
        ):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip())
        reqs = args.get("requests")
        if isinstance(reqs, list) and reqs and isinstance(reqs[0], dict):
            req_url = str(reqs[0].get("url") or "").strip()
            if req_url:
                candidates.append(req_url)

        if not candidates:
            urls = _URL_RE.findall(user_text)
            if urls:
                candidates.extend(urls[:3])
            else:
                domains = _DOMAIN_RE.findall(user_text)
                if domains:
                    candidates.extend(domains[:3])

        targets = normalize_assessment_targets(candidates)
        if not targets:
            targets = [conv_title.strip() or "workspace"]

        first = targets[0]
        parsed = urlparse(first) if "://" in first else None
        label = (parsed.hostname if parsed and parsed.hostname else Path(first).name) or first
        task_name = f"Agent Assessment · {label[:42]}"
        engine_name = _TOOL_ENGINE_MAP.get(tool_name, "agent_recon")
        return task_name, targets, engine_name

    async def _ensure_task_for_tool(
        self,
        conversation_id: str,
        tool_name: str,
        args: dict[str, Any],
        user_text: str,
    ) -> tuple[str, dict[str, Any] | None, bool]:
        """自动兜底：若对话尚未绑定任务且即将执行安全检测工具，则隐式立项并绑定到当前会话。"""
        conv = self.db.get_conversation(conversation_id)
        if conv is None:
            return "", None, False

        bound_tid = str(conv.get("active_task_id") or "").strip()
        if bound_tid:
            existing = self.db.get_engagement(bound_tid)
            if existing is not None:
                return existing["id"], existing, False

        if tool_name in _READONLY_OR_TASK_TOOLS:
            return "", None, False

        task_name, targets, engine_name = self._infer_task_meta(
            tool_name, args, user_text, str(conv.get("title") or "")
        )
        objective = user_text.strip()[:300] or f"Auto-created for {tool_name}"
        eng = self.db.create_engagement(
            name=task_name,
            objective=objective,
            target_paths=targets,
            triage_engine=engine_name,
            status="running",
        )
        self.db.update_conversation(conversation_id, active_task_id=eng["id"])
        seed_assessment_graph(self.db, eng["id"], task_name, targets, engine_name)
        await self._emit_task_event(
            eng["id"],
            "worker_start",
            "PLANNER",
            f"自动立项并关联对话工具执行: {task_name} (触发工具: {tool_name})",
            {"task_id": eng["id"], "trigger_tool": tool_name, "targets": targets},
        )
        return eng["id"], eng, True

    @staticmethod
    def _extract_assets_from_tool_result(
        tool_name: str, args: dict[str, Any], result: dict[str, Any]
    ) -> list[str]:
        discovered: list[str] = []
        if tool_name == "asset_discover":
            for key in ("subdomains", "live_hosts", "live_assets", "hosts", "urls", "assets"):
                val = result.get(key)
                if isinstance(val, list):
                    for item in val[:40]:
                        if isinstance(item, str) and item.strip():
                            discovered.append(item.strip())
                        elif isinstance(item, dict):
                            u = item.get("url") or item.get("host") or item.get("domain")
                            if u:
                                discovered.append(str(u).strip())
        elif tool_name == "js_api_extract":
            for key in ("endpoints", "external_urls", "apis"):
                val = result.get(key)
                if isinstance(val, list):
                    for x in val[:30]:
                        if isinstance(x, dict):
                            ep = str(x.get("endpoint") or x.get("url") or "").strip()
                            if ep:
                                discovered.append(ep)
                        elif str(x).strip():
                            discovered.append(str(x).strip())
        elif tool_name == "http_replay":
            base_url = str(args.get("url") or "").strip()
            if base_url:
                discovered.append(base_url)
            resp_items = result.get("responses") or result.get("results") or []
            if isinstance(resp_items, list):
                for item in resp_items[:15]:
                    if isinstance(item, dict) and item.get("url"):
                        discovered.append(str(item["url"]).strip())
        elif tool_name == "url_harvest":
            for key in (
                "parameterized_urls",
                "doc_and_config_paths",
                "api_path_prefixes",
                "sample_urls",
            ):
                val = result.get(key)
                if isinstance(val, list):
                    for item in val[:15]:
                        if isinstance(item, str) and item.strip():
                            discovered.append(item.strip())
        elif tool_name == "browser_inspect":
            for req in (result.get("xhr_fetch_requests") or [])[:20]:
                if isinstance(req, dict) and req.get("url"):
                    discovered.append(str(req["url"]).strip())
            for lk in (result.get("links") or [])[:15]:
                if isinstance(lk, str) and lk.strip():
                    discovered.append(lk.strip())
        elif tool_name == "param_probe":
            for ep in (result.get("discovered_endpoints") or [])[:25]:
                if isinstance(ep, dict):
                    u = ep.get("url") or ep.get("path")
                    if u:
                        discovered.append(str(u).strip())
        elif tool_name == "schema_parse":
            for ep in (result.get("endpoints") or [])[:30]:
                if isinstance(ep, dict):
                    p = str(ep.get("path") or "").strip()
                    if p.startswith("/"):
                        discovered.append(p)
            for server in (result.get("servers") or [])[:5]:
                if isinstance(server, str) and server.strip():
                    discovered.append(server.strip())
        elif tool_name == "auth_matrix":
            for row in (result.get("matrix") or [])[:20]:
                if isinstance(row, dict) and row.get("url"):
                    discovered.append(str(row["url"]).strip())
        elif tool_name == "nuclei_targeted":
            for cand in (result.get("candidates") or [])[:20]:
                if isinstance(cand, dict):
                    u = cand.get("matched_at") or cand.get("host")
                    if u:
                        discovered.append(str(u).strip())
        elif tool_name == "js_bundle_diff":
            for rep in (result.get("reports") or [])[:10]:
                if isinstance(rep, dict):
                    for r in (rep.get("new_routes") or [])[:15]:
                        if isinstance(r, str) and r.strip():
                            discovered.append(r.strip())
        elif tool_name == "arch_radar":
            for item in (result.get("review_shortlist") or [])[:25]:
                if isinstance(item, dict) and item.get("location"):
                    discovered.append(str(item["location"]).strip())
        elif tool_name == "nmap_scan":
            target = str(args.get("target") or "").strip()
            ports = result.get("open_ports") or result.get("ports") or []
            if isinstance(ports, list):
                for p in ports[:25]:
                    if isinstance(p, dict):
                        port_num = p.get("port") or p.get("portid")
                        svc = p.get("service") or p.get("name") or ""
                        if port_num:
                            discovered.append(f"{target}:{port_num}/{svc}".rstrip("/"))
                    elif p:
                        discovered.append(f"{target}:{p}")
        return normalize_assessment_targets(discovered)

    async def _sync_tool_result_to_task(
        self,
        engagement_id: str,
        tool_name: str,
        args: dict[str, Any],
        result: dict[str, Any],
        duration_ms: int,
    ) -> None:
        if not engagement_id:
            return
        status = str(result.get("status") or "done")
        raw_preview = json.dumps(result, ensure_ascii=False)
        redacted_preview = redact_secrets_in_text(raw_preview)[:2500]
        actor = "SECURITY" if status in {"error", "timeout", "unavailable"} else "TOOL"
        await self._emit_task_event(
            engagement_id,
            "worker_done",
            actor,
            f"工具 `{tool_name}` 执行完成 (status={status}, {duration_ms}ms)",
            {
                "tool_name": tool_name,
                "args": args,
                "status": status,
                "duration_ms": duration_ms,
                "output_preview": redacted_preview,
            },
        )
        assets = self._extract_assets_from_tool_result(tool_name, args, result)
        if assets:
            added = record_assets_for_task(self.db, engagement_id, assets, source_label=tool_name)
            if added:
                await self._emit_task_event(
                    engagement_id,
                    "graph_update",
                    "CONTEXT",
                    f"`{tool_name}` 发现并同步 {added} 项资产（{', '.join(assets[:4])}）",
                    {"tool_name": tool_name, "assets": assets[:20]},
                )

    def _get_active_task_for_conv(self, conversation_id: str) -> dict[str, Any] | None:
        conv = self.db.get_conversation(conversation_id)
        if not conv:
            return None
        tid = str(conv.get("active_task_id") or "").strip()
        if not tid:
            return None
        eng = self.db.get_engagement(tid)
        if eng is None:
            # 绑定的任务在当前库里不存在（换公司库、归档旧库之后都会留下这种残留）。
            # 必须把绑定清掉：否则校验器会拿着这个幽灵 engagement_id 去比对白名单，
            # 结果是对 in-scope 目标发什么都判 blocked_by_policy。
            with contextlib.suppress(Exception):
                self.db.update_conversation(conversation_id, active_task_id="")
            return None
        return eng

    async def _execute_tool_timed(
        self,
        name: str,
        args: dict[str, Any],
        *,
        conversation_id: str,
        engagement_id: str = "",
        timeout_seconds: float | None = None,
    ) -> tuple[dict[str, Any], int]:
        started = time.perf_counter()
        if timeout_seconds is not None:
            hard_timeout = max(0.05, float(timeout_seconds))
        elif name in self.tool_timeouts:
            hard_timeout = max(0.05, float(self.tool_timeouts[name]))
        else:
            hard_timeout = resolve_tool_hard_timeout(name, self.tool_runner.registry.get(name))
        try:
            raw_res = await asyncio.wait_for(
                self.tool_runner.execute(
                    name,
                    args,
                    conversation_id=conversation_id,
                    engagement_id=engagement_id,
                    source="chat",
                    timeout_seconds=hard_timeout,
                ),
                timeout=hard_timeout + 2.0,
            )
        except (asyncio.TimeoutError, TimeoutError):
            duration_ms = int((time.perf_counter() - started) * 1000)
            return (
                {
                    "status": "error",
                    "error_code": "timeout",
                    "timed_out": True,
                    "tool": name,
                    "exit_code": 124,
                    "timeout_seconds": hard_timeout,
                    "duration_ms": duration_ms,
                    "error": (
                        f"工具 `{name}` 执行超时（超过硬上限 {hard_timeout:.1f}s），已强制熔断返回"
                    ),
                },
                duration_ms,
            )
        duration_ms = int((time.perf_counter() - started) * 1000)
        if isinstance(raw_res, dict):
            res = dict(raw_res)
            res.setdefault("duration_ms", duration_ms)
            timing = res.get("timing") if isinstance(res.get("timing"), dict) else {}
            _CHAT_LOGGER.info(
                "chat_tool=%s status=%s total_ms=%d pool=%s db_start_ms=%s exec_ms=%s db_end_ms=%s",
                name,
                res.get("status", "unknown"),
                duration_ms,
                timing.get("pool", "-"),
                timing.get("db_start_ms", "-"),
                timing.get("exec_ms", "-"),
                timing.get("db_end_ms", "-"),
            )
            return res, duration_ms
        return {"status": "success", "output": raw_res, "duration_ms": duration_ms}, duration_ms

    def _prepare_user_turn(
        self, conversation_id: str, user_text: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        conv = self.db.get_conversation(conversation_id)
        if conv is None:
            raise ValueError(f"Conversation not found: {conversation_id}")

        existing = self.db.list_messages(conversation_id)
        if not existing:
            short_title = user_text.strip().splitlines()[0][:64] or "Audit Chat"
            conv = self.db.update_conversation(conversation_id, title=short_title) or conv

        user_msg = self.db.add_message(conversation_id, role="user", content=user_text)
        return conv, user_msg

    def _task_state_summary(self, task: dict[str, Any]) -> str:
        tid = str(task.get("id") or "")
        parts = [
            f"Task state snapshot: task_id={tid}, status={task.get('status')}, engine={task.get('triage_engine')}"
        ]
        try:
            repos = self.tool_runner.workspace_root / tid / "repos"
            names = [p.name for p in repos.iterdir() if p.is_dir()] if repos.is_dir() else []
            parts.append(f"repos={names[:8] or 'NONE (repo_not_cloned)'}")
        except OSError:
            parts.append("repos=UNREADABLE")
        try:
            findings = self.db.list_findings(tid)
            hypotheses = self.db.list_hypotheses(engagement_id=tid, limit=500)
            confirmed = sum(1 for h in hypotheses if str(h.get("status")) == "confirmed")
            parts.append(
                f"findings={len(findings)} (confirmed={sum(1 for f in findings if str(f.get('verdict')).upper().startswith('CONFIRMED'))}), "
                f"hypotheses={len(hypotheses)} (confirmed={confirmed})"
            )
            if findings:
                titles = [str(f.get("rule_name") or f.get("rule_id"))[:60] for f in findings[-3:]]
                parts.append(f"recent_findings={titles}")
            inv = self.db.inventory_stats(tid)
            parts.append(f"assets={inv.get('by_type', {})}")
        except Exception:
            pass
        return " | ".join(parts)

    def _build_oai_history(self, conversation_id: str) -> list[dict[str, Any]]:
        history = self.db.list_messages(conversation_id)
        sys_prompt = self._build_system_prompt()
        active_task = self._get_active_task_for_conv(conversation_id)
        if active_task is not None:
            sys_prompt += (
                f"\n\nActive assessment task bound to this conversation: "
                f"task_id={active_task['id']} (name={active_task['name']}, "
                f"status={active_task['status']}, engine={active_task['triage_engine']}). "
                "Reuse this task_id for report_finding and update_assessment_task unless "
                "starting an assessment for a completely different target."
            )
            sys_prompt += "\n" + self._task_state_summary(active_task)
        oai_messages: list[dict[str, Any]] = [{"role": "system", "content": sys_prompt}]
        for m in history[-20:]:
            if m["role"] in {"user", "assistant"} and m["content"]:
                oai_messages.append({"role": m["role"], "content": m["content"]})
        return oai_messages

    @staticmethod
    def _parse_tool_args(raw_args: str | None) -> dict[str, Any]:
        try:
            parsed = json.loads(raw_args or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}

    async def handle_turn(self, conversation_id: str, user_text: str) -> dict[str, Any]:
        _conv, user_msg = self._prepare_user_turn(conversation_id, user_text)
        new_messages: list[dict[str, Any]] = [user_msg]

        llm = self._build_llm()
        if llm.enabled:
            try:
                added, in_tok, out_tok = await self._run_openai_loop(
                    conversation_id, llm, user_text=user_text
                )
                new_messages.extend(added)
                updated_conv = self.db.update_conversation(
                    conversation_id,
                    model=llm.model,
                    add_turns=1,
                    add_input_tokens=in_tok,
                    add_output_tokens=out_tok,
                    last_route=llm.last_route,
                )
                return {
                    "conversation": updated_conv,
                    "messages": new_messages,
                    "route": llm.last_route,
                    "fallback_reason": llm.last_fallback_reason,
                    "active_task": self._get_active_task_for_conv(conversation_id),
                }
            except Exception as exc:
                err_msg = self.db.add_message(
                    conversation_id,
                    role="assistant",
                    content=f"OpenAI 接口调用失败（{type(exc).__name__}: {exc}），已切换本地智能路由处理：",
                    route="LOCAL",
                )
                new_messages.append(err_msg)

        fallback_added = await self._run_local_router(conversation_id, user_text)
        new_messages.extend(fallback_added)
        est_in = _estimate_tokens(user_text)
        est_out = sum(
            _estimate_tokens(str(m.get("content") or ""))
            for m in fallback_added
            if m.get("role") == "assistant"
        )
        updated_conv = self.db.update_conversation(
            conversation_id,
            model="local-router" if not llm.enabled else llm.model,
            add_turns=1,
            add_input_tokens=est_in,
            add_output_tokens=est_out,
            last_route="LOCAL",
        )
        return {
            "conversation": updated_conv,
            "messages": new_messages,
            "route": "LOCAL",
            "fallback_reason": "",
            "active_task": self._get_active_task_for_conv(conversation_id),
        }

    async def handle_turn_stream(
        self, conversation_id: str, user_text: str
    ) -> AsyncIterator[dict[str, Any]]:
        """SSE 流式处理用户对话轮次，逐事件返回思考状态、路由、增量文本、工具卡片、任务联动与遥测统计。"""
        conv, user_msg = self._prepare_user_turn(conversation_id, user_text)
        yield {"type": "user_message", "message": user_msg, "conversation": conv}
        yield {"type": "status", "phase": "thinking", "text": "正在思考..."}

        llm = self._build_llm()
        if llm.enabled:
            oai_messages = self._build_oai_history(conversation_id)
            available_tools = self.tool_runner.registry.openai_tools()
            total_in = 0
            total_out = 0
            last_route = "DIRECT"
            last_reason = ""
            streamed_parts: list[str] = []

            try:
                for _step in range(self.max_tool_rounds):
                    streamed_parts = []
                    step_result: dict[str, Any] | None = None
                    async for ev in llm.chat_with_tools_stream(
                        oai_messages, tools=available_tools, conversation_id=conversation_id
                    ):
                        etype = ev.get("type")
                        if etype == "route":
                            last_route = str(ev.get("route") or "DIRECT")
                            last_reason = str(ev.get("fallback_reason") or "")
                            yield ev
                        elif etype == "delta":
                            piece = str(ev.get("content") or "")
                            if piece:
                                streamed_parts.append(piece)
                                yield ev
                        elif etype == "step_complete":
                            step_result = ev

                    if step_result is None:
                        break

                    total_in += int(step_result.get("input_tokens") or 0)
                    total_out += int(step_result.get("output_tokens") or 0)
                    last_route = str(step_result.get("route") or last_route)
                    last_reason = str(step_result.get("fallback_reason") or last_reason)
                    content_text = str(step_result.get("content") or "").strip()
                    tool_calls = list(step_result.get("tool_calls") or [])

                    if not tool_calls:
                        final_msg = self.db.add_message(
                            conversation_id,
                            role="assistant",
                            content=content_text or "已完成当前操作。",
                            route=last_route,
                        )
                        updated_conv = self.db.update_conversation(
                            conversation_id,
                            model=llm.model,
                            add_turns=1,
                            add_input_tokens=total_in,
                            add_output_tokens=total_out,
                            last_route=last_route,
                        )
                        yield {"type": "assistant_message", "message": final_msg}
                        yield {
                            "type": "done",
                            "conversation": updated_conv,
                            "active_task": self._get_active_task_for_conv(conversation_id),
                            "usage": {
                                "turns": (updated_conv or {}).get("turns", 0),
                                "input_tokens": (updated_conv or {}).get("input_tokens", 0),
                                "output_tokens": (updated_conv or {}).get("output_tokens", 0),
                                "turn_input_tokens": total_in,
                                "turn_output_tokens": total_out,
                            },
                            "route": last_route,
                            "fallback_reason": last_reason,
                        }
                        return

                    oai_messages.append(
                        {
                            "role": "assistant",
                            "content": content_text or None,
                            "tool_calls": tool_calls,
                        }
                    )
                    if content_text:
                        thought_msg = self.db.add_message(
                            conversation_id,
                            role="assistant",
                            content=content_text,
                            route=last_route,
                        )
                        yield {"type": "assistant_message", "message": thought_msg}

                    for tc in tool_calls:
                        fn = tc.get("function") or {}
                        name = str(fn.get("name") or "")
                        parsed_args = self._parse_tool_args(fn.get("arguments"))
                        call_id = str(tc.get("id") or f"call_{name}")

                        active_tid, bound_task, created_now = await self._ensure_task_for_tool(
                            conversation_id, name, parsed_args, user_text
                        )
                        if created_now and bound_task is not None:
                            yield {"type": "task_bound", "task": bound_task}

                        if active_tid and name not in {
                            "create_assessment_task",
                            "update_assessment_task",
                            "spawn_task",
                        }:
                            await self._emit_task_event(
                                active_tid,
                                "worker_start",
                                "TOOL",
                                f"正在执行工具: {name}",
                                {"tool_name": name, "args": parsed_args},
                            )

                        yield {
                            "type": "tool_start",
                            "call_id": call_id,
                            "tool_name": name,
                            "tool_args": parsed_args,
                        }
                        yield {
                            "type": "status",
                            "phase": "tool",
                            "tool_name": name,
                            "text": f"正在执行工具: {name}...",
                        }

                        result, duration_ms = await self._execute_tool_timed(
                            name,
                            parsed_args,
                            conversation_id=conversation_id,
                            engagement_id=active_tid,
                        )
                        remaining = self.max_tool_rounds - _step - 1
                        if remaining <= 2:
                            result = dict(result)
                            result["steps_remaining"] = remaining
                            result["soft_landing_warning"] = (
                                "接近本轮步数上限，停止开新扫描，优先收口并记录下一轮入口。"
                            )
                        tool_status = "done" if result.get("status") == "success" else "error"
                        t_msg = self.db.add_message(
                            conversation_id,
                            role="tool",
                            tool_name=name,
                            tool_args=parsed_args,
                            tool_result=result,
                            status=tool_status,
                            duration_ms=duration_ms,
                        )
                        if (
                            name
                            in {"create_assessment_task", "update_assessment_task", "spawn_task"}
                            and result.get("status") == "success"
                        ):
                            task_obj = result.get("task") or self._get_active_task_for_conv(
                                conversation_id
                            )
                            if task_obj is not None:
                                yield {"type": "task_bound", "task": task_obj}
                        elif active_tid:
                            await self._sync_tool_result_to_task(
                                active_tid, name, parsed_args, result, duration_ms
                            )

                        yield {
                            "type": "tool_end",
                            "call_id": call_id,
                            "message": t_msg,
                            "duration_ms": duration_ms,
                        }
                        oai_messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call_id,
                                "content": json.dumps(result, ensure_ascii=False)[:8000],
                            }
                        )

                    yield {
                        "type": "usage_update",
                        "turns": int(conv.get("turns", 0)) + 1,
                        "input_tokens": int(conv.get("input_tokens", 0)) + total_in,
                        "output_tokens": int(conv.get("output_tokens", 0)) + total_out,
                        "route": last_route,
                        "fallback_reason": last_reason,
                    }
                    yield {"type": "status", "phase": "thinking", "text": "正在分析工具结果..."}
                else:
                    soft_text, soft_in, soft_out, soft_route = await self._soft_landing(
                        conversation_id, llm, oai_messages
                    )
                    total_in += soft_in
                    total_out += soft_out
                    last_route = soft_route or last_route
                    soft_msg = self.db.add_message(
                        conversation_id,
                        role="assistant",
                        content=soft_text,
                        route=last_route,
                    )
                    updated_conv = self.db.update_conversation(
                        conversation_id,
                        model=llm.model,
                        add_turns=1,
                        add_input_tokens=total_in,
                        add_output_tokens=total_out,
                        last_route=last_route,
                    )
                    yield {"type": "assistant_message", "message": soft_msg}
                    yield {
                        "type": "done",
                        "conversation": updated_conv,
                        "active_task": self._get_active_task_for_conv(conversation_id),
                        "usage": {
                            "turns": (updated_conv or {}).get("turns", 0),
                            "input_tokens": (updated_conv or {}).get("input_tokens", 0),
                            "output_tokens": (updated_conv or {}).get("output_tokens", 0),
                            "turn_input_tokens": total_in,
                            "turn_output_tokens": total_out,
                        },
                        "route": last_route,
                        "fallback_reason": last_reason,
                    }
                return
            except asyncio.CancelledError:
                partial_text = "".join(streamed_parts).strip()
                if partial_text:
                    self.db.add_message(
                        conversation_id,
                        role="assistant",
                        content=f"{partial_text}\n\n*(已手动停止生成)*",
                        route=last_route,
                    )
                    total_in = total_in or _estimate_tokens(user_text)
                    total_out = total_out or _estimate_tokens(partial_text)
                    self.db.update_conversation(
                        conversation_id,
                        model=llm.model,
                        add_turns=1,
                        add_input_tokens=total_in,
                        add_output_tokens=total_out,
                        last_route=last_route,
                    )
                raise
            except Exception as exc:
                err_msg = self.db.add_message(
                    conversation_id,
                    role="assistant",
                    content=f"OpenAI 接口调用失败（{type(exc).__name__}: {exc}），已切换本地智能路由处理：",
                    route="LOCAL",
                )
                yield {"type": "assistant_message", "message": err_msg}

        yield {"type": "route", "route": "LOCAL", "fallback_reason": "", "model": "local-router"}
        async for ev in self._run_local_router_stream(
            conversation_id,
            user_text,
            model_name="local-router" if not llm.enabled else llm.model,
        ):
            yield ev

    def _build_system_prompt(self) -> str:
        extra_plugins = [
            t
            for t in self.tool_runner.registry.list_tools()
            if t.source == "plugin" and t.name not in _BUILTIN_PLUGIN_NAMES
        ]
        if not extra_plugins:
            return _CHAT_SYSTEM_PROMPT
        extra_lines = "\n".join(f"- {t.name}: {t.description}" for t in extra_plugins)
        return f"{_CHAT_SYSTEM_PROMPT}\n\nAdditional loaded extension plugins:\n{extra_lines}"

    async def _soft_landing(
        self,
        conversation_id: str,
        llm: LLMClient,
        oai_messages: list[dict[str, Any]],
    ) -> tuple[str, int, int, str]:
        """Final no-tools turn so progress survives the step cap."""
        messages = [
            *oai_messages,
            {"role": "user", "content": _SOFT_LANDING_PROMPT},
        ]
        try:
            resp = await llm.chat_with_tools(messages, tools=[], conversation_id=conversation_id)
            content = str(resp.choices[0].message.content or "").strip()
            usage = getattr(resp, "usage", None)
            in_tok = int(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0
            out_tok = int(getattr(usage, "completion_tokens", 0) or 0) if usage else 0
            return (
                content or "已达步数上限，请从上方工具输出继续。",
                in_tok,
                out_tok,
                str(getattr(llm, "last_route", "DIRECT") or "DIRECT"),
            )
        except Exception as exc:
            _CHAT_LOGGER.warning("soft landing failed: %s", exc)
            return (
                "已达本轮步数上限，请从上方工具输出继续；下一轮优先读取失败文件或未核验符号。",
                0,
                0,
                str(getattr(llm, "last_route", "DIRECT") or "DIRECT"),
            )

    async def _run_openai_loop(
        self, conversation_id: str, llm: LLMClient, *, user_text: str = ""
    ) -> tuple[list[dict[str, Any]], int, int]:
        oai_messages = self._build_oai_history(conversation_id)
        created_msgs: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        available_tools = self.tool_runner.registry.openai_tools()

        for _step in range(self.max_tool_rounds):
            resp = await llm.chat_with_tools(
                oai_messages, tools=available_tools, conversation_id=conversation_id
            )
            usage = getattr(resp, "usage", None)
            step_in = int(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0
            step_out = int(getattr(usage, "completion_tokens", 0) or 0) if usage else 0

            msg = resp.choices[0].message
            tool_calls = getattr(msg, "tool_calls", None) or []
            content_text = (msg.content or "").strip()

            if step_in == 0:
                step_in = _estimate_tokens(json.dumps(oai_messages[-3:], ensure_ascii=False))
            if step_out == 0:
                step_out = _estimate_tokens(content_text)
            total_in += step_in
            total_out += step_out

            if not tool_calls:
                final_msg = self.db.add_message(
                    conversation_id,
                    role="assistant",
                    content=content_text or "已完成当前操作。",
                    route=llm.last_route,
                )
                created_msgs.append(final_msg)
                break

            assistant_tc_payload = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                }
                for tc in tool_calls
            ]
            oai_messages.append(
                {
                    "role": "assistant",
                    "content": content_text or None,
                    "tool_calls": assistant_tc_payload,
                }
            )
            if content_text:
                thought_msg = self.db.add_message(
                    conversation_id,
                    role="assistant",
                    content=content_text,
                    route=llm.last_route,
                )
                created_msgs.append(thought_msg)

            for tc in tool_calls:
                name = tc.function.name
                parsed_args = self._parse_tool_args(tc.function.arguments)
                active_tid, _bound_task, _created_now = await self._ensure_task_for_tool(
                    conversation_id, name, parsed_args, user_text
                )
                if active_tid and name not in {
                    "create_assessment_task",
                    "update_assessment_task",
                    "spawn_task",
                }:
                    await self._emit_task_event(
                        active_tid,
                        "worker_start",
                        "TOOL",
                        f"正在执行工具: {name}",
                        {"tool_name": name, "args": parsed_args},
                    )
                result, duration_ms = await self._execute_tool_timed(
                    name,
                    parsed_args,
                    conversation_id=conversation_id,
                    engagement_id=active_tid,
                )
                remaining = self.max_tool_rounds - _step - 1
                if remaining <= 2:
                    result = dict(result)
                    result["steps_remaining"] = remaining
                    result["soft_landing_warning"] = (
                        "接近本轮步数上限，停止开新扫描，优先收口并记录下一轮入口。"
                    )
                tool_status = "done" if result.get("status") == "success" else "error"
                t_msg = self.db.add_message(
                    conversation_id,
                    role="tool",
                    tool_name=name,
                    tool_args=parsed_args,
                    tool_result=result,
                    status=tool_status,
                    duration_ms=duration_ms,
                )
                if active_tid and name not in {
                    "create_assessment_task",
                    "update_assessment_task",
                    "spawn_task",
                }:
                    await self._sync_tool_result_to_task(
                        active_tid, name, parsed_args, result, duration_ms
                    )
                created_msgs.append(t_msg)
                oai_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(result, ensure_ascii=False)[:8000],
                    }
                )
        else:
            soft_text, soft_in, soft_out, _soft_route = await self._soft_landing(
                conversation_id, llm, oai_messages
            )
            total_in += soft_in
            total_out += soft_out
            soft_msg = self.db.add_message(
                conversation_id,
                role="assistant",
                content=soft_text,
                route=llm.last_route,
            )
            created_msgs.append(soft_msg)

        return created_msgs, total_in, total_out

    async def _run_local_router(self, conversation_id: str, user_text: str) -> list[dict[str, Any]]:
        """无 OpenAI Key 时仍可执行基础任务调度与扫描。"""
        created: list[dict[str, Any]] = []
        async for ev in self._run_local_router_stream(
            conversation_id, user_text, model_name="local-router", emit_done=False
        ):
            if ev.get("type") in {"tool_end", "assistant_message"}:
                created.append(ev["message"])
        return created

    async def _run_local_router_stream(
        self,
        conversation_id: str,
        user_text: str,
        *,
        model_name: str,
        emit_done: bool = True,
    ) -> AsyncIterator[dict[str, Any]]:
        urls = _URL_RE.findall(user_text)

        async def _run_step(
            name: str, args: dict[str, Any], *, force_done: bool = False
        ) -> tuple[dict[str, Any], dict[str, Any]]:
            active_tid = (self._get_active_task_for_conv(conversation_id) or {}).get("id", "")
            result, duration_ms = await self._execute_tool_timed(
                name,
                args,
                conversation_id=conversation_id,
                engagement_id=str(active_tid),
            )
            status = "done" if (force_done or result.get("status") == "success") else "error"
            t_msg = self.db.add_message(
                conversation_id,
                role="tool",
                tool_name=name,
                tool_args=args,
                tool_result=result,
                status=status,
                duration_ms=duration_ms,
            )
            return result, t_msg

        yield {
            "type": "tool_start",
            "call_id": "local_list_tasks",
            "tool_name": "list_tasks",
            "tool_args": {},
        }
        yield {
            "type": "status",
            "phase": "tool",
            "tool_name": "list_tasks",
            "text": "正在执行工具: list_tasks...",
        }
        list_res, list_msg = await _run_step("list_tasks", {}, force_done=True)
        yield {
            "type": "tool_end",
            "call_id": "local_list_tasks",
            "message": list_msg,
            "duration_ms": list_msg["duration_ms"],
        }

        if urls:
            url = urls[0]
            parsed_url = urlparse(url)
            host = (parsed_url.hostname or "").lower()
            if (
                host == "github.com"
                or host.endswith(".github.com")
                or parsed_url.path.endswith(".git")
            ):
                yield {
                    "type": "tool_start",
                    "call_id": "local_git_clone",
                    "tool_name": "git_clone_repo",
                    "tool_args": {"repo_url": url},
                }
                yield {
                    "type": "status",
                    "phase": "tool",
                    "tool_name": "git_clone_repo",
                    "text": "正在执行工具: git_clone_repo...",
                }
                clone_res, clone_msg = await _run_step("git_clone_repo", {"repo_url": url})
                yield {
                    "type": "tool_end",
                    "call_id": "local_git_clone",
                    "message": clone_msg,
                    "duration_ms": clone_msg["duration_ms"],
                }
                repo_path = clone_res.get("repo_path")
                if repo_path:
                    spawn_args = {
                        "name": f"Repo Audit · {url.rstrip('/').split('/')[-1]}",
                        "objective": user_text,
                        "target_paths": [repo_path],
                    }
                    yield {
                        "type": "tool_start",
                        "call_id": "local_spawn_task",
                        "tool_name": "spawn_task",
                        "tool_args": spawn_args,
                    }
                    yield {
                        "type": "status",
                        "phase": "tool",
                        "tool_name": "spawn_task",
                        "text": "正在执行工具: spawn_task...",
                    }
                    spawn_res, spawn_msg = await _run_step("spawn_task", spawn_args)
                    yield {
                        "type": "tool_end",
                        "call_id": "local_spawn_task",
                        "message": spawn_msg,
                        "duration_ms": spawn_msg["duration_ms"],
                    }
                    if spawn_res.get("task"):
                        yield {"type": "task_bound", "task": spawn_res["task"]}
                    task_id = (spawn_res.get("task") or {}).get("id")
                    if task_id:
                        hint_args = {"task_id": task_id, "text": f"Operator target: {user_text}"}
                        yield {
                            "type": "tool_start",
                            "call_id": "local_add_hint",
                            "tool_name": "add_task_hint",
                            "tool_args": hint_args,
                        }
                        yield {
                            "type": "status",
                            "phase": "tool",
                            "tool_name": "add_task_hint",
                            "text": "正在执行工具: add_task_hint...",
                        }
                        _hint_res, hint_msg = await _run_step(
                            "add_task_hint", hint_args, force_done=True
                        )
                        yield {
                            "type": "tool_end",
                            "call_id": "local_add_hint",
                            "message": hint_msg,
                            "duration_ms": hint_msg["duration_ms"],
                        }
                    summary = (
                        f"已克隆仓库 `{url}` 到 `{repo_path}` 并下发扫描任务 `{task_id}`。"
                        "（当前未配置 OpenAI API Key，已使用本地路由调度；在右上角设置填入 Key 后可启用完整自主工具编排。）"
                    )
                else:
                    summary = (
                        f"克隆 `{url}` 失败：{clone_res.get('output') or clone_res.get('error')}"
                    )
            else:
                summary = (
                    f"检测到链接 `{url}`（非 Git 仓库链接）。"
                    "请在右上角「LLM 模型配置」接入大模型后，即可自动创建评估任务并调度 `asset_discover` / `url_harvest` / `browser_inspect` / `js_api_extract` / `param_probe` / `nuclei_targeted` / `http_replay` 等工具执行完整侦察。"
                )
        else:
            summary = (
                "已查询当前任务状态（共 "
                f"{list_res.get('count', 0)} 个任务）。你可以直接发送 GitHub 仓库链接、域名/URL 或本地路径，"
                "或在右上角设置中配置 OpenAI 兼容接口密钥以开启完整多工具自主对话。"
            )

        yield {"type": "delta", "content": summary}
        final_msg = self.db.add_message(
            conversation_id, role="assistant", content=summary, route="LOCAL"
        )
        yield {"type": "assistant_message", "message": final_msg}

        if emit_done:
            est_in = _estimate_tokens(user_text)
            est_out = _estimate_tokens(summary)
            updated_conv = self.db.update_conversation(
                conversation_id,
                model=model_name,
                add_turns=1,
                add_input_tokens=est_in,
                add_output_tokens=est_out,
                last_route="LOCAL",
            )
            yield {
                "type": "done",
                "conversation": updated_conv,
                "active_task": self._get_active_task_for_conv(conversation_id),
                "usage": {
                    "turns": (updated_conv or {}).get("turns", 0),
                    "input_tokens": (updated_conv or {}).get("input_tokens", 0),
                    "output_tokens": (updated_conv or {}).get("output_tokens", 0),
                    "turn_input_tokens": est_in,
                    "turn_output_tokens": est_out,
                },
                "route": "LOCAL",
                "fallback_reason": "",
            }
