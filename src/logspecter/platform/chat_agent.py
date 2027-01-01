"""ARTEX 风格的多轮 Tool-Calling Chat Agent（支持 OpenAI 流式 SSE、任务自动联动与本地路由）。"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from logspecter.platform.db import PlatformDB
from logspecter.platform.llm_client import LLMClient, _estimate_tokens
from logspecter.platform.plan_state import PLAN_TOOL_NAME, PlanProgressTracker
from logspecter.platform.sanitizer import redact_secrets_in_text
from logspecter.platform.tools import (
    ToolRunner,
    normalize_assessment_targets,
    record_assets_for_task,
    resolve_tool_hard_timeout,
    seed_assessment_graph,
    tool_status_succeeded,
)

if TYPE_CHECKING:
    from logspecter.platform.event_bus import EventBus

_URL_RE = re.compile(r"https?://[^\s<>'\"`]+")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,12}\b", re.I)
_CHAT_LOGGER = logging.getLogger("logspecter.platform.chat_agent")
DEFAULT_MAX_TOOL_ROUNDS = 8
#: Hard cap for a single role=tool message sent back to the model.
DEFAULT_TOOL_OUTPUT_MAX_CHARS = 3500
#: Neighbouring role=tool messages are folded to this size (older rounds).
DEFAULT_FOLDED_TOOL_OUTPUT_CHARS = 600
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
    "self_upgrade_plugin",
    "finding_regression_diff",
    "sarif_har_importer",
    "cloud_bucket_enum",
    "passive_asset_intel",
    "dual_account_bola",
    "browser_interact",
    "subdomain_takeover_check",
    "race_condition_probe",
    "ws_probe",
    "injection_diff_probe",
    "dom_xss_taint_probe",
    "retest_findings",
    "mobile_static_audit",
    "business_logic_graph",
    "playbook_memory",
    "greybox_route_anchor",
    "desktop_control",
    "image_ocr",
}

_READONLY_OR_TASK_TOOLS = {
    "update_plan",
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
    "cloud_bucket_enum": "agent_recon",
    "passive_asset_intel": "agent_recon",
    "dual_account_bola": "web_audit",
    "browser_interact": "web_audit",
    "subdomain_takeover_check": "agent_recon",
    "mobile_static_audit": "agent_recon",
    "race_condition_probe": "web_audit",
    "ws_probe": "web_audit",
    "injection_diff_probe": "web_audit",
    "dom_xss_taint_probe": "web_audit",
    "retest_findings": "web_audit",
}

#: Stage-based tool routing. The provider only receives the always-on core plus
#: the groups that match the current intent, instead of all 53 schemas every call.
#: Every built-in tool appears in exactly one group (engineer tools are also in
#: the engineer-only set); unknown extension-plugin tools are always included.
_TOOL_STAGE_GROUPS: dict[str, frozenset[str]] = {
    "core": frozenset(
        {
            "update_plan",
            "list_tasks",
            "spawn_task",
            "spawn_multi_agent_audit",
            "create_assessment_task",
            "update_assessment_task",
            "add_task_hint",
            "program_manage",
        }
    ),
    "desktop_control": frozenset({"desktop_control", "image_ocr"}),
    "recon": frozenset(
        {
            "asset_discover",
            "url_harvest",
            "nmap_scan",
            "subdomain_takeover_check",
            "cloud_bucket_enum",
            "passive_asset_intel",
            "dual_account_bola",
            "browser_inspect",
            "browser_capture",
            "js_api_extract",
            "js_bundle_diff",
            "arch_radar",
            "mobile_static_audit",
            "schema_parse",
            "list_assets",
        }
    ),
    "code_audit": frozenset(
        {
            "logspecter_scan",
            "logspecter_redact",
            "git_clone_repo",
            "git_diff",
            "list_workspace_files",
            "read_workspace_file",
            "code_route_map",
            "code_symbol_trace",
            "greybox_route_anchor",
            "semgrep_scan",
            "trufflehog_scan",
            "trivy_scan",
        }
    ),
    "triage_evidence": frozenset(
        {
            "list_findings",
            "report_finding",
            "update_finding_verdict",
            "record_weak_signal",
            "list_weak_signals",
            "create_hypothesis",
            "list_hypotheses",
            "update_hypothesis",
            "critic_review",
            "finding_regression_diff",
            "retest_findings",
            "sarif_har_importer",
            "business_logic_graph",
            "playbook_memory",
        }
    ),
    "web_verify": frozenset(
        {
            "param_probe",
            "auth_matrix",
            "dual_account_bola",
            "browser_interact",
            "nuclei_targeted",
            "http_replay",
            "oast_observer",
            "ws_probe",
            "injection_diff_probe",
            "dom_xss_taint_probe",
            "race_condition_probe",
            "image_ocr",
        }
    ),
}

#: Strong intent hints for choosing groups. ASCII keywords are matched as
#: lower-case substrings; this intentionally errs towards including a group.
_STAGE_KEYWORDS: dict[str, tuple[str, ...]] = {
    "desktop_control": (
        "电脑",
        "桌面",
        "鼠标",
        "键盘",
        "按键",
        "快捷键",
        "打字",
        "输入文字",
        "截屏",
        "屏幕截图",
        "打开应用",
        "打开软件",
        "打开程序",
        "启动应用",
        "启动程序",
        "应用窗口",
        "程序窗口",
        "拖拽",
        "拖动",
        "操纵桌面",
        "操作桌面",
        "desktop_control",
        "pyautogui",
        "desktop",
        "mouse",
        "keyboard",
        "hotkey",
        "keystroke",
        "launch app",
        "launch application",
        "open application",
        "type text",
        "screen size",
        "screenshot",
        "截图",
        "看图",
        "读图",
        "图片",
        "图像",
        "视觉",
        "长什么样",
        "识别图中",
        "识别图片",
        "图片文字",
        "ocr",
        "vision",
        "image_ocr",
    ),
    "recon": (
        "资产面",
        "资产发现",
        "攻击面",
        "测绘",
        "子域名",
        "子域",
        "枚举",
        "侦察",
        "信息收集",
        "存活",
        "端口",
        "指纹",
        "爬虫",
        "架构",
        "asset_discover",
        "url_harvest",
        "subfinder",
        "passive_asset_intel",
        "fofa",
        "shodan",
        "quake",
        "空间测绘",
        "httpx",
        "nmap",
        "subdomain",
        "takeover",
        "cloud_bucket",
        "bucket",
        "sourcemap",
        "js_api_extract",
        "js_bundle",
        "browser_inspect",
        "browser_capture",
        "mobile_static",
        "schema_parse",
        "openapi",
        "swagger",
        "graphql",
        "arch_radar",
        "recon",
        "discover",
        "enumerat",
        "harvest",
        "attack surface",
        "surface map",
        "surface-map",
    ),
    "code_audit": (
        "代码审计",
        "源码审计",
        "源码",
        "源代码",
        "白盒",
        "仓库",
        "克隆",
        "补丁",
        "脱敏",
        "日志扫描",
        "日志脱敏",
        "静态审计",
        "静态扫描",
        "依赖漏洞",
        "审计代码",
        "审计仓库",
        "repo",
        "github",
        "gitlab",
        "clone",
        "patch",
        "diff",
        "sast",
        "semgrep",
        "trufflehog",
        "trivy",
        "logspecter_scan",
        "logspecter_redact",
        "code audit",
        "source code",
        "sourcecode",
        "secret scan",
    ),
    "triage_evidence": (
        "研判",
        "证据",
        "假设",
        "弱点信号",
        "弱信号",
        "复核",
        "复测",
        "回归",
        "报告",
        "误报",
        "降级",
        "定级",
        "评审",
        "总结",
        "汇总",
        "已确认",
        "确认结果",
        "triage",
        "finding",
        "findings",
        "hypothesis",
        "hypotheses",
        "weak_signal",
        "weak signal",
        "critic",
        "retest",
        "regression",
        "sarif",
        "confirmed",
        "review",
    ),
    "web_verify": (
        "验证",
        "复现",
        "漏洞利用",
        "利用链",
        "参数",
        "权限矩阵",
        "越权",
        "未授权",
        "注入",
        "重放",
        "回连",
        "盲打",
        "绕过",
        "竞态",
        "探针",
        "挖洞",
        "打点",
        "渗透",
        "poc",
        "exploit",
        "param",
        "auth_matrix",
        "dual_account_bola",
        "双账号",
        "burp",
        "idor",
        "bola",
        "浏览器",
        "登录窗口",
        "账号a",
        "账号b",
        "抓包",
        "重开",
        "重新开",
        "browser_interact",
        "点击",
        "点按钮",
        "操控浏览器",
        "交互",
        "csrf",
        "xss",
        "ssrf",
        "ssti",
        "injection",
        "race",
        "websocket",
        "ws_probe",
        "nuclei",
        "http_replay",
        "oast",
        "taint",
        "bypass",
        "probe",
        "verify",
    ),
}

#: Read-only list queries that are safe to answer from a per-conversation cache
#: while no other (possibly mutating) tool has run.
_DEDUPE_READONLY_TOOLS = frozenset(
    {"list_assets", "list_weak_signals", "list_findings", "list_tasks"}
)
_CHAT_SYSTEM_PROMPT = """You are Auto, the high-SNR triage base, incremental change sensor, and architecture boundary radar assistant of LogSpecter Platform.
You orchestrate all registered tools across task management (`create_assessment_task`, `update_assessment_task`, `list_tasks`, `spawn_task`, `spawn_multi_agent_audit`, `add_task_hint`), findings, weak signals & the hypothesis board (`list_findings`, `report_finding`, `update_finding_verdict`, `finding_regression_diff`, `retest_findings`, `sarif_har_importer`, `business_logic_graph`, `playbook_memory`, `record_weak_signal`, `list_weak_signals`, `create_hypothesis`, `list_hypotheses`, `update_hypothesis`, `critic_review`, `list_assets`), workspace/git (`git_clone_repo`, `git_diff`, `list_workspace_files`, `read_workspace_file`, `code_route_map`, `code_symbol_trace`, `greybox_route_anchor`, `program_manage`), Web/Recon/Boundary (`asset_discover`, `url_harvest`, `browser_inspect`, `browser_capture`, `browser_interact`, `js_api_extract`, `js_bundle_diff`, `arch_radar`, `param_probe`, `schema_parse`, `auth_matrix`, `dual_account_bola`, `nuclei_targeted`, `http_replay`, `oast_observer`, `nmap_scan`, `cloud_bucket_enum`, `passive_asset_intel`, `subdomain_takeover_check`, `ws_probe`, `injection_diff_probe`, `dom_xss_taint_probe`, `race_condition_probe`, `mobile_static_audit`), SAST/Secrets/SCA (`logspecter_scan`, `logspecter_redact`, `semgrep_scan`, `trufflehog_scan`, `trivy_scan`), and controlled self-extension (`self_upgrade_plugin`: author a new BaseTool plugin in an isolated Git worktree via `action=scaffold|stage`, run the compile/contract/pytest gates, then `action=apply` with `confirm=true` only after operator approval; `action=list|rollback|cleanup` manage staged upgrades). When the operator asks whether you can add or upgrade your own tools, the answer is yes — use `self_upgrade_plugin` rather than claiming the tool set is read-only. Local desktop control is available through `desktop_control` when explicitly enabled by the operator: it uses real mouse/keyboard input and can inspect windows, take screenshots, and launch local apps or URLs. `image_ocr` reads visible text from PNG/JPG/WEBP screenshots (offline RapidOCR, with bounding boxes); `desktop_control(action="screenshot")` and `browser_interact(steps=[{action:"screenshot"}])` also return OCR text automatically.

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
- Reply in the same language as the user (Chinese or English). Keep responses crisp, factual, and grounded in actual tool outputs.
- **Plain-language & clickable next steps**: Explain technical findings in plain everyday language for non-technical operators. Whenever you propose next steps, end your reply with 2-3 clickable action lines at the very bottom using the exact format `[ACTION:推荐|<short plain-language button label>|<exact follow-up instruction to execute>]` (mark the single best choice `推荐`, others `可选`), one per line."""

#: Compact prompts used on the hot path. The full prompt above stays as the
#: canonical reference / fallback, but every live call would otherwise pay
#: ~3k tokens for playbooks unrelated to the current stage and for tool
#: listings the model cannot call this turn anyway.
_COMPACT_SYSTEM_PROMPT_BASE = """You are Auto, LogSpecter's high-SNR security-assessment assistant. You orchestrate ONLY the tools provided in this request; the toolset is intentionally trimmed to the current stage. Reply in the user's language, concise and grounded in actual tool output.

### Company / Project Isolation
Each company (programme) owns its own database. `program_manage` lists/creates/selects programmes; honour an explicitly named client via `program_manage(action=create|select, program=<slug>)` before creating a task. Never let one client's assets/findings leak into another.

### Core discipline
- Task first: when the user supplies a target (domain, URL, IP/CIDR, repo or log path), create or bind an assessment task before scanning, unless a task is already bound to this conversation.
- Evidence over speculation: treat tool output as evidence; never invent results, ids, paths or authorization. Never escalate an unconfirmed clue into a confirmed finding.
- Only report a confirmed vulnerability after a concrete single-point reproduction shows real security impact. Downgrade invalid or stale items; record auxiliary clues as weak signals when that stage is active.
- Keep stateful checks bounded (<=3 steps) and within the operator's scope and approval constraints. Never automate unbounded business workflows.
- Finish an assessment turn with `update_assessment_task(task_id=..., status="completed"|"failed", summary=..., assets=[...])` when a task is involved.
- Plain-language & clickable next steps: explain findings in plain everyday language for non-technical operators. Whenever you propose next steps, end your reply with 2-3 clickable action lines at the very bottom using the exact format `[ACTION:推荐|<short plain-language label>|<exact follow-up instruction>]` (mark the single best choice `推荐`, others `可选`), one per line.
"""

_COMPACT_STAGE_PROMPTS: dict[str, str] = {
    "recon": """### Current stage: RECON / attack-surface mapping
Flow: `create_assessment_task` (`engine="agent_recon"` or `"web_audit"`) -> `asset_discover` (prioritise dev/test/uat/staging/api/portal/admin; deep_mode=true where supported) -> `url_harvest` + `browser_inspect` + `browser_capture` + `js_api_extract` + `js_bundle_diff` -> `arch_radar` -> `schema_parse` / `nmap_scan` / `cloud_bucket_enum` / `passive_asset_intel` / `subdomain_takeover_check` / `mobile_static_audit` as relevant. Page the persisted inventory with `list_assets` instead of dumping everything. Summarise discovered boundaries/leads for the next verification stage; create hypotheses only when those tools are available.
""",
    "web_verify": """### Current stage: WEB VERIFICATION
Use the verification tools supplied in this request to test one falsifiable claim at a time: start with the parameter/authorization discovery tools, then the replay and the matching specialized probe for that endpoint. Stay low-frequency and polite: no flooding, denial-of-service, password guessing or data modification. Keep stateful checks to <=3 steps. Report only what you actually reproduced and finish with a concise evidence summary.
""",
    "code_audit": """### Current stage: CODE / PATCH / LOG AUDIT
Flow: `create_assessment_task` (`engine="repo_audit"`) -> `git_clone_repo` -> `git_diff` + `semgrep_scan` + `trufflehog_scan` + `trivy_scan` + `logspecter_scan` -> `read_workspace_file` (batch 3-6 related files via `paths=[...]`) or `code_route_map` / `code_symbol_trace` -> report only verified issues -> `update_assessment_task`. Use `logspecter_redact` for masked sanitized log output. For patches focus on auth_access, path_routing, deserialization and parser changes; rule out tests/fixtures before reporting.
""",
    "triage_evidence": """### Current stage: TRIAGE / EVIDENCE
Review `list_findings`, `list_hypotheses`, `list_weak_signals` and tool evidence. Track falsifiable claims with `create_hypothesis` -> `update_hypothesis` -> `critic_review`; use `retest_findings` / `finding_regression_diff` / `sarif_har_importer` for regression and external results. Keep confirmation strict; downgrade stale/invalid items with `update_finding_verdict` (`RECON_NOTE`, `NEEDS_REVIEW`, `FALSE_POSITIVE`). Finish with `update_assessment_task`.
""",
    "desktop_control": """### Current stage: LOCAL DESKTOP CONTROL
`desktop_control` uses the operator's real mouse and keyboard on this computer. Use it only for explicit local desktop tasks the operator asked for; never use it to bypass a login, approval, or security boundary. Start with `screen_size`, `position`, `windows`, or `screenshot` to ground coordinates in real screen state, then act in small grounded steps and verify the result. `screenshot` saves an image and returns `ocr_text` from RapidOCR (use `ocr: true`, the default); you can also call `image_ocr` on any PNG/JPG/WEBP path when you need bounding boxes or re-read a saved screenshot. After reading a page/screenshot, base your next grounded click on the recognized text or element list, not on guesses. If a tool returns `unavailable`, tell the operator which dependency is missing and how to install/enable it; never claim it succeeded.
""",
    "engineer": """### Current stage: ENGINEER MODE
Use the slim engineering toolset. Incremental flow: `self_upgrade_plugin(action='open', plugin_name=...)` to initialise an isolated worktree, `action='read'/'search'` for examples, `action='write'/'edit'` for plugin and test, `action='verify'` for py_compile + contract validation + pytest gates, and only call `action='apply'` after explicit operator approval. Use `read_workspace_file(paths=[...])` for batch reads and `code_symbol_trace` for multi-file symbols.
""",
}

_COMPACT_EXECUTION_DISCIPLINE = """### Execution discipline (cost + accuracy)
- **Parallel read-only calls**: when several independent read-only queries are needed (multiple `list_*`, `read_workspace_file(paths=[...])`, `code_symbol_trace`, etc.), emit ALL of them together as multiple `tool_calls` in ONE assistant message. Do not spend one loop iteration per independent query.
- **No duplicate queries**: never repeat an identical read-only call while state has not changed; reuse the previous tool result.
- **Tool output is compact**: oversized results are truncated to a JSON preview with counts and the first few items. Request more with narrower filters / pagination parameters instead of assuming omitted items.
- Do not stop early when the verification chain is incomplete and a suitable tool is available. If the tool you need belongs to another stage, finish what this stage can establish and state the exact next stage/tool for the operator.
- Keep replies crisp, factual and grounded in actual tool output; no invented data.
"""

_PROGRESS_PLAN_PROMPT = """### Visible task progress (`update_plan`)
- Use `update_plan` for substantive multi-step work that benefits from about 3-8 verifiable steps. Do NOT use it for simple Q&A, a single lookup, a tiny edit, or a trivial one-tool reply.
- Every call publishes the CURRENT, COMPLETE progress plan as a full snapshot of `steps` (each `{title, status}`). It REPLACES the previous plan wholesale — never send deltas, indices, or "one updated step". Re-send all steps whenever one starts, completes, fails, or is skipped, or whenever re-planning changes the list.
- Status is a strict enum: `pending` (not started), `in_progress` (actively working now), `done` (verified complete), `skipped` (intentionally omitted), `failed` (attempted and failed). Keep at most one step `in_progress` while working. Titles should be short, concrete and verifiable.
- Batch progress with work: when you finish step N and start step N+1 in the same assistant message, emit `update_plan` (N=`done`, N+1=`in_progress`) in the SAME tool-call round as the real work tool call(s) for N+1. Do not call it alone merely to say you are still working.
- Close the loop before your final summary: never finish a turn with work left marked `in_progress` merely because you forgot to update it. Your last snapshot before the final prose must mark every finished step `done`, or `failed`/`skipped` truthfully. If no real tool call remains, an `update_plan`-only cleanup call immediately before the final summary is allowed.
- The UI renders this plan as a dedicated panel; keep your prose focused on results and do not repeat the entire checklist in text."""

_DUAL_ACCOUNT_BURP_PROMPT = """### Dual-account BOLA / IDOR capture backend
- For horizontal / vertical authorization testing with `dual_account_bola(action="capture_browser", ...)`, reuse the operator's authenticated browser. Never present a fresh anonymous browser as the logged-in session.
- Backend order for `dual_account_bola`: attach to an existing debuggable Chrome via CDP when available; otherwise use BurpSuite's embedded Chromium with the existing `pre-wired-browser` profile while the Burp proxy is listening on `127.0.0.1:8080`; use the isolated per-role profile only when Burp's embedded browser is unavailable or `use_burp_browser=false` is explicitly requested.
- Keep `use_burp_browser=true` and `use_burp_proxy=true` by default for this authorization capture. Do not set `prefer_cdp=false` or `use_burp_browser=false` unless the operator asks for an isolated profile or fallback.
- When the operator needs to sign in (or asks you to open a login window), call `capture_browser` with `use_burp_browser=true`, `prefer_cdp=false`, `interactive=true` and enough `capture_seconds` (150-300). Only `interactive=true` opens a visible Burp browser window; never tell the operator to log in while using the default headless mode.
- If Burp's embedded browser is already open and the profile is locked, tell the operator to close that Burp browser window and retry. Never silently switch to a blank temporary browser.
  - For two-account BOLA testing prefer `dual_account_bola(action="capture_pair", start_url="https://linear.app/", capture_seconds=300)` instead of sequential captures. It opens TWO visible browsers at once: a normal persistent Burp Chromium holding account A, plus a fresh ephemeral private Chromium context for account B. Ask the operator to sign in to the other account only in the private window. Both sessions are harvested even if the capture is cancelled, then the read-only audit runs automatically when the sessions are distinct.
  - Never reuse the same shared profile twice and call it two accounts: `capture_pair` and `audit` reject identical Cookie/Authorization fingerprints as `duplicate_sessions`. If using single-role `capture_browser` interactively, the shared clone holds only the last signed-in identity, so switch accounts deliberately or import an independent capture/read-only key for B.
- `status=ok` only means capture finished. Before calling the audit, inspect `vault.account_a` / `vault.account_b`: both must have `configured=true` and non-empty `auth_header_names`. If either is false, report that its login was not captured and ask the operator to sign in during an `interactive=true` capture.
- Report the backend from the tool result: `burp_embedded_interactive` means a visible BurpSuite browser window; `burp_embedded` means headless BurpSuite browser; `cdp-attached` means an existing debuggable Chrome; `playwright_profile` means the isolated per-role fallback.
"""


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
        #: Per-conversation last selected tool stages, used for "继续/下一步" turns.
        self._last_stages: dict[str, list[str]] = {}
        #: Per-conversation read-only query results, invalidated by any other tool run.
        self._readonly_cache: dict[str, dict[str, dict[str, Any]]] = {}
        #: Per-conversation backend-derived plan timing (never model-authored).
        self._plan_trackers: dict[str, PlanProgressTracker] = {}

    def _build_llm(self) -> LLMClient:
        cfg = self.db.get_active_llm_config()
        return LLMClient.from_config(cfg, db=self.db)

    def _plan_tracker_for(self, conversation_id: str) -> PlanProgressTracker:
        tracker = self._plan_trackers.get(conversation_id)
        if tracker is not None:
            return tracker
        tracker = PlanProgressTracker()
        try:
            for message in reversed(self.db.list_messages(conversation_id)):
                if (
                    message.get("role") != "tool"
                    or message.get("tool_name") != PLAN_TOOL_NAME
                    or message.get("status") != "done"
                ):
                    continue
                payload = message.get("tool_result")
                if isinstance(payload, str):
                    payload = json.loads(payload)
                if isinstance(payload, dict) and payload.get("status") == "success":
                    steps = payload.get("steps")
                    if isinstance(steps, list):
                        tracker.restore(steps, payload.get("step_timings"))
                break
        except Exception:
            _CHAT_LOGGER.debug("Unable to restore plan timing history", exc_info=True)
        self._plan_trackers[conversation_id] = tracker
        return tracker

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

        # 若用户是在说「继续/继续挖」且未提供新域名/URL，优先自动续接当前库最近一个真实任务，
        # 绝不用「继续挖」这类动词原地新建垃圾空任务。
        text_lower = str(user_text or "").strip().lower()
        has_explicit_target = bool(_URL_RE.search(text_lower) or _DOMAIN_RE.search(text_lower))
        is_continue_intent = any(
            tok in text_lower
            for tok in (
                "继续",
                "接着",
                "续跑",
                "continue",
                "resume",
                "go on",
                "next",
                "当前任务",
                "当前已授权",
                "spawn_multi_agent_audit",
                "复测",
                "回归",
                "沉淀",
                "白话总结",
                "总结现状",
                "灰盒",
                "业务流",
                "自动验收",
                "验收",
                "needs_human",
                "双账号",
                "dual_account_bola",
                "burp",
            )
        )
        if is_continue_intent and not has_explicit_target:
            try:
                recent_tasks = self.db.list_engagements()
                candidate = next(
                    (
                        t
                        for t in recent_tasks
                        if str(t.get("status") or "").lower() == "running"
                        and not str(t.get("name") or "").endswith("继续挖")
                        and not str(t.get("name") or "").endswith("继续")
                    ),
                    None,
                )
                if candidate is None:
                    candidate = next(
                        (
                            t
                            for t in recent_tasks
                            if str(t.get("status") or "").lower() in {"completed", "pending"}
                        ),
                        None,
                    )
                if candidate is not None:
                    self.db.update_conversation(conversation_id, active_task_id=candidate["id"])
                    return candidate["id"], candidate, False
            except Exception:
                pass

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
        elif tool_name == "cloud_bucket_enum":
            for row in (result.get("public_buckets") or [])[:20]:
                if isinstance(row, dict) and row.get("url"):
                    discovered.append(str(row["url"]).strip())
        elif tool_name == "subdomain_takeover_check":
            for row in (result.get("vulnerable") or [])[:20]:
                if isinstance(row, dict) and row.get("host"):
                    discovered.append(f"https://{row['host']}/")
        elif tool_name in {
            "race_condition_probe",
            "ws_probe",
            "injection_diff_probe",
            "dom_xss_taint_probe",
        }:
            target = str(args.get("url") or "").strip()
            if target:
                discovered.append(target)
        elif tool_name == "mobile_static_audit":
            analyses = result.get("analyses")
            if isinstance(analyses, list):
                for item in analyses[:5]:
                    if isinstance(item, dict):
                        api_hosts = item.get("api_hosts")
                        if isinstance(api_hosts, list):
                            for u in api_hosts[:20]:
                                text = str(u).strip()
                                if text:
                                    discovered.append(text)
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
        record_execution: bool = True,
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
                    record_execution=record_execution,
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

        # 若当前公司是「一键新建」的占位公司，根据用户粘贴的 VDP 规则自动在左上角起正式名字
        try:
            reg = getattr(self.db, "registry", None)
            if reg is not None:
                from logspecter.platform.programs import (
                    get_current_program,
                    infer_program_display_name,
                )

                cur_pid = get_current_program() or reg.active_program()
                cur_meta = next((p for p in reg.list_programs() if p["id"] == cur_pid), None)
                if cur_meta and (
                    str(cur_meta.get("name") or "").startswith("新公司")
                    or (cur_pid.startswith("prog-") and cur_meta.get("name") == cur_pid)
                ):
                    inferred = infer_program_display_name(user_text)
                    if inferred:
                        reg.ensure(cur_pid, name=inferred)
        except Exception:
            pass

        user_msg = self.db.add_message(conversation_id, role="user", content=user_text)
        return conv, user_msg

    _DEEP_COVERAGE_TOOLS: frozenset[str] = frozenset(
        {
            "url_harvest",
            "js_api_extract",
            "js_bundle_diff",
            "browser_inspect",
            "browser_capture",
            "param_probe",
            "arch_radar",
            "auth_matrix",
            "dual_account_bola",
            "browser_interact",
            "nuclei_targeted",
            "http_replay",
            "schema_parse",
            "nmap_scan",
            "ws_probe",
            "injection_diff_probe",
            "dom_xss_taint_probe",
            "race_condition_probe",
        }
    )

    @staticmethod
    def _resolve_turn_token_budget() -> int:
        """单轮对话 Token 硬预算上限（默认 150,000；设为 0 关闭）。"""
        raw = os.environ.get("LOGSPECTER_TURN_TOKEN_BUDGET", "150000").strip()
        try:
            return max(0, int(raw))
        except ValueError:
            return 150000

    def _summarize_asset_coverage(self, engagement_id: str, *, max_chars: int = 260) -> str:
        """统计资产库中各主机的已测/未测覆盖率，防模型重复扫同一台而漏掉其余主机。"""
        if not engagement_id or not hasattr(self.db, "list_inventory_assets"):
            return ""
        try:
            assets = self.db.list_inventory_assets(engagement_id=engagement_id, limit=200)
        except Exception:
            return ""
        if not assets:
            return ""

        hosts: list[str] = []
        seen_h: set[str] = set()
        for a in assets:
            atype = str(a.get("asset_type") or "").lower()
            if atype not in {"host", "subdomain", "url", "live_host", "domain", "endpoint", ""}:
                continue
            raw_val = str(a.get("value") or a.get("asset_value") or "").strip()
            if not raw_val:
                continue
            host = (
                (urlparse(raw_val).hostname or raw_val)
                if "://" in raw_val
                else raw_val.split("/")[0]
            )
            host = host.strip().lower()
            if host and "." in host and host not in seen_h:
                seen_h.add(host)
                hosts.append(host)
        if not hosts:
            return ""

        tested_blob = ""
        try:
            execs = self.db.list_tool_executions(limit=300, task_id=engagement_id)
            parts_blob = [
                json.dumps(e.get("args") or e.get("args_json") or "", ensure_ascii=False).lower()
                for e in execs
                if str(e.get("tool_name") or "") in self._DEEP_COVERAGE_TOOLS
            ]
            tested_blob = "\n".join(parts_blob)
        except Exception:
            tested_blob = ""

        tested = [h for h in hosts if h in tested_blob]
        untested = [h for h in hosts if h not in tested_blob]
        seg = f"coverage(tested={len(tested)}/{len(hosts)}"
        if untested:
            seg += f",untested={untested[:5]}"
        seg += ")"
        return seg[:max_chars]

    def _summarize_dual_graphs(self, engagement_id: str, *, max_chars: int = 340) -> str:
        """提取双图谱紧凑拓扑摘要（高连接度资产枢纽 + 已排除/活跃探索分支），防长程与跨会话失忆。"""
        if not engagement_id or not hasattr(self.db, "get_graphs"):
            return ""
        try:
            graphs = self.db.get_graphs(engagement_id)
        except Exception:
            return ""

        asset_g = graphs.get("asset") or {}
        expl_g = graphs.get("exploration") or {}
        a_nodes = asset_g.get("nodes") or []
        a_edges = asset_g.get("edges") or []
        e_nodes = expl_g.get("nodes") or []
        if not a_nodes and not e_nodes:
            return ""

        # 统计资产图度数，找出核心枢纽节点（跳过根节点）
        degree: dict[str, int] = {}
        for ed in a_edges:
            s = str(ed.get("source") or "")
            t = str(ed.get("target") or "")
            if s:
                degree[s] = degree.get(s, 0) + 1
            if t:
                degree[t] = degree.get(t, 0) + 1

        ranked_assets = sorted(
            (n for n in a_nodes if str(n.get("type") or "") != "source"),
            key=lambda n: degree.get(str(n.get("id") or ""), 0),
            reverse=True,
        )
        top_assets = [str(n.get("label") or n.get("id") or "")[:36] for n in ranked_assets[:4]]

        ruled_out: list[str] = []
        active_branches: list[str] = []
        for n in e_nodes:
            st = str(n.get("status") or "").lower()
            lbl = str(n.get("label") or n.get("id") or "")[:36]
            if not lbl:
                continue
            if st in {"refuted", "closed", "done", "false_positive", "completed", "excluded"}:
                ruled_out.append(lbl)
            elif st in {"active", "open", "running", "pending"}:
                active_branches.append(lbl)

        segs = [f"asset_nodes={len(a_nodes)}/{len(a_edges)}e"]
        if top_assets:
            segs.append(f"hubs={top_assets}")
        if e_nodes:
            segs.append(f"expl_nodes={len(e_nodes)}")
        if ruled_out:
            segs.append(f"explored_or_ruled_out={ruled_out[-4:]}")
        if active_branches:
            segs.append(f"active_focus={active_branches[-3:]}")
        summary = "graph_memory(" + ", ".join(segs) + ")"
        return summary[:max_chars]

    _KNOWN_TECH_TOKENS: tuple[str, ...] = (
        "symfony",
        "laravel",
        "fastapi",
        "django",
        "flask",
        "express",
        "nestjs",
        "nextjs",
        "nuxt",
        "spring",
        "graphql",
        "dropzone",
        "wordpress",
        "nginx",
        "apache",
        "cloudflare",
        "tomcat",
        "gin",
        "rails",
        "aspnet",
        "php",
    )

    def _extract_task_tech_tokens(
        self, engagement_id: str, findings: list[dict[str, Any]]
    ) -> list[str]:
        """从当前任务的资产指纹、弱信号与告警文本中自动抽取技术栈标签，用于经验库精准召回。"""
        corpus_parts: list[str] = []
        try:
            for a in self.db.list_inventory_assets(engagement_id=engagement_id, limit=120):
                corpus_parts.append(str(a.get("tech") or ""))
                corpus_parts.append(str(a.get("title") or ""))
                corpus_parts.append(str(a.get("metadata") or a.get("metadata_json") or ""))
        except Exception:
            pass
        try:
            for sig in self.db.list_weak_signals(engagement_id=engagement_id, limit=80):
                corpus_parts.append(str(sig.get("summary") or ""))
                corpus_parts.append(str(sig.get("evidence") or ""))
        except Exception:
            pass
        for f in findings[:40]:
            corpus_parts.append(str(f.get("rule_name") or ""))
            corpus_parts.append(str(f.get("context_summary") or ""))

        blob = " ".join(corpus_parts).lower()
        return [tok for tok in self._KNOWN_TECH_TOKENS if tok in blob]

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
            confirmed_f = sum(
                1 for f in findings if str(f.get("verdict") or "").upper().startswith("CONFIRMED")
            )
            review_f = sum(
                1 for f in findings if str(f.get("verdict") or "").upper() == "NEEDS_REVIEW"
            )
            confirmed_h = sum(
                1 for h in hypotheses if str(h.get("status") or "").lower() == "confirmed"
            )
            open_h = sum(
                1
                for h in hypotheses
                if str(h.get("status") or "").lower() not in {"closed", "refuted", "confirmed"}
            )
            recent_titles = [
                str(f.get("rule_name") or f.get("rule_id"))[:50] for f in findings[-3:]
            ]
            f_part = f"findings={len(findings)}(confirmed={confirmed_f},review={review_f}"
            if recent_titles:
                f_part += f",recent={recent_titles}"
            f_part += ")"
            parts.append(f_part)
            parts.append(f"hypotheses={len(hypotheses)}(open={open_h},confirmed={confirmed_h})")
            inv = self.db.inventory_stats(tid)
            parts.append(f"assets={inv.get('by_type', {})}")
            cov_mem = self._summarize_asset_coverage(tid)
            if cov_mem:
                parts.append(cov_mem)
            graph_mem = self._summarize_dual_graphs(tid)
            if graph_mem:
                parts.append(graph_mem)
            try:
                from logspecter.platform.playbook_memory import PlaybookMemoryStore

                tech_tokens = self._extract_task_tech_tokens(tid, findings)
                pb_store = PlaybookMemoryStore()
                try:
                    pb_hint = pb_store.recall_compact_summary(tech_tokens, max_chars=220)
                    if pb_hint:
                        parts.append(pb_hint)
                finally:
                    pb_store.close()
            except Exception:
                pass
        except Exception:
            pass
        return "[Working Memory] " + " | ".join(parts)

    @staticmethod
    def _summarize_tool_payload(raw_text: str, *, tool_name: str = "", max_chars: int = 600) -> str:
        """将较早轮次的大体积 tool 输出折叠为保留关键统计/ID/路径的紧凑摘要。"""
        if len(raw_text) <= max_chars:
            return raw_text
        try:
            obj = json.loads(raw_text)
        except Exception:
            head = raw_text[:320].rstrip()
            tail = raw_text[-140:].lstrip()
            return f"[folded {tool_name or 'tool'} output, orig={len(raw_text)} chars]\n{head}\n...\n{tail}"

        if not isinstance(obj, dict):
            head = raw_text[:360].rstrip()
            return f"[folded {tool_name or 'tool'} json, orig={len(raw_text)} chars] {head}..."

        summary: dict[str, Any] = {
            "_folded": True,
            "_orig_chars": len(raw_text),
        }
        for key in (
            "status",
            "tool",
            "action",
            "error",
            "id",
            "task_id",
            "engagement_id",
            "plugin_name",
            "total",
            "count",
            "imported",
            "skipped_duplicates",
            "tools_count",
        ):
            if key in obj and obj[key] not in (None, "", []):
                val = obj[key]
                summary[key] = val[:160] if isinstance(val, str) else val

        list_counts: dict[str, int] = {}
        for k, v in obj.items():
            if isinstance(v, list):
                list_counts[k] = len(v)
        if list_counts:
            summary["list_counts"] = list_counts

        # 导航类列表（tasks / programs / engagements）折叠时必须保留 id + name + status 紧凑索引，防丢 ID
        for nav_key in ("tasks", "engagements", "programs"):
            items = obj.get(nav_key)
            if isinstance(items, list) and items:
                compact_nav = []
                for it in items[:8]:
                    if isinstance(it, dict):
                        compact_nav.append(
                            {
                                "id": it.get("id") or it.get("task_id") or "",
                                "name": str(it.get("name") or "")[:40],
                                "status": it.get("status") or "",
                            }
                        )
                if compact_nav:
                    summary[f"{nav_key}_index"] = compact_nav

        rendered = json.dumps(summary, ensure_ascii=False)
        return rendered[:max_chars]

    @classmethod
    def _fold_tool_outputs(
        cls,
        oai_messages: list[dict[str, Any]],
        *,
        keep_recent_rounds: int = 2,
        max_folded_chars: int = 600,
        min_total_chars: int = 0,
    ) -> list[dict[str, Any]]:
        """保留最近 keep_recent_rounds 轮完整工具输出，自动折叠更早轮次的大体积 role=tool 消息。

        当 min_total_chars > 0 且当前总字符数未超阈值时跳过折叠，保护上游 KV 前缀缓存不被回写破坏。
        """
        if min_total_chars > 0:
            total_chars = sum(len(str(m.get("content") or "")) for m in oai_messages)
            if total_chars < min_total_chars:
                return oai_messages
        # 按连续的 role=tool 分组识别每一轮工具调用
        tool_rounds: list[list[int]] = []
        cur_round: list[int] = []
        for idx, msg in enumerate(oai_messages):
            if msg.get("role") == "tool":
                cur_round.append(idx)
            elif cur_round:
                tool_rounds.append(cur_round)
                cur_round = []
        if cur_round:
            tool_rounds.append(cur_round)

        if len(tool_rounds) <= keep_recent_rounds:
            return oai_messages

        to_fold: set[int] = set()
        for grp in tool_rounds[:-keep_recent_rounds]:
            to_fold.update(grp)

        compacted: list[dict[str, Any]] = []
        for idx, msg in enumerate(oai_messages):
            if (
                idx in to_fold
                and isinstance(msg.get("content"), str)
                and len(msg["content"]) > max_folded_chars
            ):
                cloned = dict(msg)
                cloned["content"] = cls._summarize_tool_payload(
                    msg["content"],
                    tool_name=str(msg.get("name") or ""),
                    max_chars=max_folded_chars,
                )
                compacted.append(cloned)
            else:
                compacted.append(msg)
        return compacted

    @classmethod
    def _clip_preview_value(cls, value: Any, *, max_str: int = 240, depth: int = 0) -> Any:
        """Recursively clip a tool-result value so preview items stay small."""
        if isinstance(value, str):
            return value if len(value) <= max_str else value[:max_str] + "…"
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        if depth >= 2:
            return str(value)[:max_str]
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for idx, (key, item) in enumerate(value.items()):
                if idx >= 12:
                    out["_more_keys"] = len(value) - 12
                    break
                out[str(key)] = cls._clip_preview_value(item, max_str=max_str, depth=depth + 1)
            return out
        if isinstance(value, list):
            out_list = [
                cls._clip_preview_value(item, max_str=max_str, depth=depth + 1)
                for item in value[:3]
            ]
            if len(value) > 3:
                out_list.append(f"…+{len(value) - 3} more")
            return out_list
        return str(value)[:max_str]

    @classmethod
    def _tool_content_for_model(
        cls,
        result: Any,
        *,
        tool_name: str = "",
        max_chars: int = DEFAULT_TOOL_OUTPUT_MAX_CHARS,
    ) -> str:
        """Serialize a tool result for the model with a hard per-message cap.

        The full result still lives in the tool card / database. For the model we
        keep counts and a clipped preview of the first items, plus a hint to use
        narrower filters or pagination.
        """
        try:
            raw = json.dumps(result, ensure_ascii=False)
        except (TypeError, ValueError):
            raw = json.dumps(str(result), ensure_ascii=False)
        if len(raw) <= max_chars:
            return raw
        source = result if isinstance(result, dict) else {"result": result}
        note = (
            "Result exceeded the per-tool context budget; counts and first items are shown. "
            "Full output is in the tool card; narrow filters or paginate for more."
        )
        last_text = raw
        for preview in (8, 5, 3, 2, 1, 0):
            compact: dict[str, Any] = {}
            for key, value in source.items():
                if isinstance(value, str):
                    compact[key] = value if len(value) <= 240 else value[:240] + "…"
                elif isinstance(value, (int, float, bool)) or value is None:
                    compact[key] = value
                elif isinstance(value, list):
                    entry: dict[str, Any] = {"count": len(value)}
                    if preview > 0 and value:
                        entry["preview"] = [
                            cls._clip_preview_value(item) for item in value[:preview]
                        ]
                    compact[key] = entry
                elif isinstance(value, dict):
                    rendered = json.dumps(value, ensure_ascii=False)
                    if len(rendered) <= 500:
                        compact[key] = value
                    else:
                        compact[key] = {"_keys": list(value.keys())[:20]}
                else:
                    compact[key] = str(value)[:120]
            compact["_truncated"] = True
            compact["_original_chars"] = len(raw)
            compact["_note"] = note
            if tool_name and "tool" not in compact:
                compact["tool"] = tool_name
            last_text = json.dumps(compact, ensure_ascii=False)
            if len(last_text) <= max_chars:
                return last_text
        # Extremely wide flat objects: fall back to the essential fields only.
        essentials = {
            key: source.get(key)
            for key in ("status", "tool", "error", "error_code", "exit_code", "count", "total")
            if key in source
        }
        essentials.update(
            {
                "_truncated": True,
                "_original_chars": len(raw),
                "_note": "Result too large; only status/count fields are shown. Full output is in the tool card.",
            }
        )
        return json.dumps(essentials, ensure_ascii=False)[:max_chars]

    @staticmethod
    def _tool_cache_key(name: str, args: dict[str, Any]) -> str:
        return (
            name
            + "|"
            + json.dumps(args or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        )

    def _duplicate_readonly_result(
        self, conversation_id: str, name: str, args: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Return a tiny hint when an identical read-only query is still valid."""
        if name not in _DEDUPE_READONLY_TOOLS:
            return None
        cached = self._readonly_cache.get(conversation_id, {}).get(self._tool_cache_key(name, args))
        if cached is None:
            return None
        hint: dict[str, Any] = {
            "status": "success",
            "tool": name,
            "duplicate": True,
            "cached": True,
            "message": (
                f"重复的只读查询：与上次相同参数的 {name} 结果一致，本次未重新执行。"
                "完整结果见上一条工具卡片；状态变更后会自动重查。"
            ),
        }
        summary = cached.get("summary") or {}
        for key in ("count", "total", "task_id", "engagement_id"):
            if key in summary:
                hint[key] = summary[key]
        return hint

    def _record_tool_cache(
        self, conversation_id: str, name: str, args: dict[str, Any], result: dict[str, Any]
    ) -> None:
        """Remember successful read-only queries; any other tool invalidates them."""
        if name == PLAN_TOOL_NAME:
            # A UI progress snapshot changes no assessment state, so it must not
            # invalidate cached read-only query results.
            return
        if name not in _DEDUPE_READONLY_TOOLS:
            self._readonly_cache[conversation_id] = {}
            return
        if result.get("status") != "success":
            return
        summary = {
            key: result[key]
            for key in ("count", "total", "task_id", "engagement_id")
            if isinstance(result.get(key), (int, float, str, bool))
        }
        self._readonly_cache.setdefault(conversation_id, {})[self._tool_cache_key(name, args)] = {
            "summary": summary
        }

    def _build_oai_history(
        self,
        conversation_id: str,
        *,
        available_tools: list[dict[str, Any]] | None = None,
        is_engineer: bool = False,
    ) -> list[dict[str, Any]]:
        history = self.db.list_messages(conversation_id)
        if available_tools is None:
            sys_prompt = self._build_system_prompt()
        else:
            sys_prompt = self._build_stage_system_prompt(available_tools, is_engineer=is_engineer)
        # 前缀缓存优化：oai_messages[0] 保持纯静态系统提示词，确保 [system + 历史对话]
        # 字节级稳定以命中 DeepSeek/OpenAI/Gemini 90%+ Prompt Cache；
        # 动态任务状态与 [Working Memory] 统一后置注入到最新一条 user 消息中。
        dynamic_blocks: list[str] = []
        active_task = self._get_active_task_for_conv(conversation_id)
        if active_task is not None:
            dynamic_blocks.append(
                f"Active assessment task bound to this conversation: "
                f"task_id={active_task['id']} (name={active_task['name']}, "
                f"status={active_task['status']}, engine={active_task['triage_engine']}). "
                "Reuse this task_id for report_finding and update_assessment_task unless "
                "starting an assessment for a completely different target."
            )
            dynamic_blocks.append(self._task_state_summary(active_task))
        else:
            try:
                recent = [
                    t
                    for t in self.db.list_engagements()
                    if str(t.get("status") or "").lower() in {"running", "completed"}
                ][:3]
                if recent:
                    brief = ", ".join(
                        f"{t['id']}({t['status']}:{str(t.get('name') or '')[:32]})" for t in recent
                    )
                    dynamic_blocks.append(
                        f"Recent tasks in current programme: [{brief}]. "
                        "If the operator asks to continue ('继续/继续挖'), reuse the latest running task_id directly."
                    )
            except Exception:
                pass
        oai_messages: list[dict[str, Any]] = [{"role": "system", "content": sys_prompt}]
        for m in history[-20:]:
            if m["role"] in {"user", "assistant"} and m["content"]:
                oai_messages.append({"role": m["role"], "content": m["content"]})
        if dynamic_blocks:
            runtime_ctx = "\n".join(dynamic_blocks)
            last_user_idx = -1
            for idx in range(len(oai_messages) - 1, 0, -1):
                if oai_messages[idx].get("role") == "user":
                    last_user_idx = idx
                    break
            if last_user_idx > 0:
                orig = str(oai_messages[last_user_idx].get("content") or "")
                oai_messages[last_user_idx] = {
                    "role": "user",
                    "content": f"[Runtime Context]\n{runtime_ctx}\n\n[Operator Request]\n{orig}",
                }
            else:
                oai_messages.append(
                    {"role": "user", "content": f"[Runtime Context]\n{runtime_ctx}"}
                )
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

    @staticmethod
    def _should_prefer_deepseek_for_turn(
        user_text: str,
        available_tools: list[dict[str, Any]],
        *,
        is_engineer: bool = False,
    ) -> bool:
        """智能分流：安全工具执行/越权/抓包/测绘走 DeepSeek（零风控 + 90% 缓存），
        纯总结/下一步推进建议/复盘走 Gemini 主模型。可通过 LOGSPECTER_SMART_STAGE_ROUTING=0 关闭。
        """
        flag = os.environ.get("LOGSPECTER_SMART_STAGE_ROUTING", "1").strip().lower()
        if flag in {"0", "false", "no", "off"}:
            return False
        if is_engineer:
            return True

        low = str(user_text or "").strip().lower()
        active_exec_hints = (
            "全量",
            "开扫",
            "开团",
            "测绘",
            "越权",
            "抓包",
            "双账号",
            "注入",
            "绕过",
            "自动验收",
            "验收",
            "审源码",
            "源码审计",
            "灰盒",
            "复测",
            "业务流",
            "spawn_multi_agent_audit",
            "dual_account_bola",
            "browser_interact",
            "auth_matrix",
            "http_replay",
            "greybox_route_anchor",
            "business_logic_graph",
            "passive_asset_intel",
            "burp",
            "nuclei",
            "nmap",
            "subfinder",
            "retest",
            "bola",
            "idor",
        )
        if any(h in low for h in active_exec_hints):
            return True

        summary_advice_hints = (
            "白话总结",
            "总结现状",
            "总结",
            "下一步",
            "建议",
            "复盘",
            "怎么选",
            "进度",
            "现状",
            "汇报",
            "解释",
            "看不懂",
            "分析一下",
            "怎么看",
        )
        if any(h in low for h in summary_advice_hints):
            return False

        tool_names = {str((t.get("function") or {}).get("name") or "") for t in available_tools}
        return bool(tool_names & _TOOL_STAGE_GROUPS.get("web_verify", frozenset()))

    async def _gemini_next_step_advisor(
        self,
        llm: LLMClient,
        *,
        conversation_id: str,
        user_text: str,
        deepseek_report: str,
    ) -> tuple[str, int, int]:
        """工具执行收口后，用无工具 Schema 的轻量请求请 Gemini 主模型生成下一步推进建议与可点按钮。"""
        if not deepseek_report or not getattr(llm, "gateway_url", ""):
            return "", 0, 0
        if deepseek_report.startswith("[上游模型返回空响应]"):
            return "", 0, 0
        advisor_msgs = [
            {
                "role": "system",
                "content": (
                    "You are a senior security assessment advisor helping a non-technical operator. "
                    "Given the factual findings summary below, write ONLY a concise 2-3 bullet "
                    "plain-Chinese '下一步推进建议' section, followed by 2-3 clickable action lines "
                    "at the bottom using exact format: "
                    "[ACTION:推荐|<short plain-language label>|<exact follow-up prompt>] "
                    "(mark the single best option 推荐, others 可选). Do not repeat the full report."
                ),
            },
            {
                "role": "user",
                "content": f"用户原需求：{user_text[:400]}\n\n工具执行结果摘要：\n{deepseek_report[:2400]}",
            },
        ]
        in_t, out_t = 0, 0
        text = ""
        try:
            resp = await llm.chat_with_tools(
                advisor_msgs,
                tools=None,
                conversation_id=conversation_id,
                force_fallback=False,
            )
            usage = getattr(resp, "usage", None)
            in_t += int(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0
            out_t += int(getattr(usage, "completion_tokens", 0) or 0) if usage else 0
            text = str(getattr(resp.choices[0].message, "content", "") or "").strip()
        except Exception:
            text = ""

        # Gemini 主模型撞风控或返回空时，自动由 DeepSeek Pro 接棒给出下一步推进建议
        if not text:
            try:
                for p in self.db.list_llm_profiles():
                    m = str(p.get("model") or "").lower()
                    if "deepseek" in m and ("pro" in m or "reasoner" in m):
                        full = self.db.get_llm_profile(p["id"], include_secret=True)
                        if full and full.get("api_key"):
                            fb = LLMClient(
                                api_key=str(full["api_key"]),
                                base_url=str(full["base_url"]),
                                model=str(full["model"]),
                                db=self.db,
                                proxy_url=str(full.get("proxy_url") or ""),
                                api_format=str(full.get("provider_type") or "openai"),
                                use_gateway=False,
                            )
                            resp_fb = await fb.chat_with_tools(
                                advisor_msgs, tools=None, conversation_id=conversation_id
                            )
                            u_fb = getattr(resp_fb, "usage", None)
                            in_t += int(getattr(u_fb, "prompt_tokens", 0) or 0) if u_fb else 0
                            out_t += int(getattr(u_fb, "completion_tokens", 0) or 0) if u_fb else 0
                            text = str(
                                getattr(resp_fb.choices[0].message, "content", "") or ""
                            ).strip()
                        break
            except Exception:
                pass
        return text, in_t, out_t

    async def handle_turn_stream(
        self, conversation_id: str, user_text: str
    ) -> AsyncIterator[dict[str, Any]]:
        """SSE 流式处理用户对话轮次，逐事件返回思考状态、路由、增量文本、工具卡片、任务联动与遥测统计。"""
        conv, user_msg = self._prepare_user_turn(conversation_id, user_text)
        yield {"type": "user_message", "message": user_msg, "conversation": conv}
        yield {"type": "status", "phase": "thinking", "text": "正在思考..."}

        llm = self._build_llm()
        if llm.enabled:
            available_tools, is_engineer = self._select_tools_for_turn(conv, user_text)
            oai_messages = self._build_oai_history(
                conversation_id, available_tools=available_tools, is_engineer=is_engineer
            )
            if is_engineer:
                oai_messages = self._inject_engineer_system_hint(oai_messages)
            total_in = 0
            total_out = 0
            total_cache_hit = 0
            tool_rounds_executed = 0
            last_route = "DIRECT"
            last_reason = ""
            smart_deepseek = bool(
                getattr(llm, "gateway_url", "")
                and self._should_prefer_deepseek_for_turn(
                    user_text, available_tools, is_engineer=is_engineer
                )
            )
            turn_force_fallback = smart_deepseek
            streamed_parts: list[str] = []

            try:
                for _step in range(self.max_tool_rounds):
                    streamed_parts = []
                    step_result: dict[str, Any] | None = None
                    step_messages = self._fold_tool_outputs(oai_messages, min_total_chars=24000)
                    stream_kwargs: dict[str, Any] = {
                        "tools": available_tools,
                        "conversation_id": conversation_id,
                    }
                    if turn_force_fallback:
                        stream_kwargs["force_fallback"] = True
                    async for ev in llm.chat_with_tools_stream(
                        step_messages,
                        **stream_kwargs,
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
                    total_cache_hit += int(step_result.get("cache_hit_tokens") or 0)
                    last_route = str(step_result.get("route") or last_route)
                    last_reason = str(step_result.get("fallback_reason") or last_reason)
                    content_text = str(step_result.get("content") or "").strip()
                    tool_calls = list(step_result.get("tool_calls") or [])

                    if not tool_calls:
                        finish_reason = str(step_result.get("finish_reason") or "")
                        final_text = content_text or self._format_empty_reply_diagnostic(
                            model=llm.model,
                            finish_reason=finish_reason,
                            input_tokens=total_in,
                            output_tokens=total_out,
                            route=last_route,
                        )
                        if smart_deepseek and tool_rounds_executed > 0 and content_text:
                            adv_text, adv_in, adv_out = await self._gemini_next_step_advisor(
                                llm,
                                conversation_id=conversation_id,
                                user_text=user_text,
                                deepseek_report=final_text,
                            )
                            total_in += adv_in
                            total_out += adv_out
                            if adv_text:
                                cleaned_base = re.sub(
                                    r"(?mi)^\s*(?:[-*]\s*)?\[ACTION\s*[:：][^\n]+\]\s*$",
                                    "",
                                    final_text,
                                ).rstrip()
                                suffix = f"\n\n---\n### 下一步推进建议（Gemini 研判）\n{adv_text}"
                                final_text = cleaned_base + suffix
                                yield {"type": "delta", "content": suffix}
                        final_msg = self.db.add_message(
                            conversation_id,
                            role="assistant",
                            content=final_text,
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
                                "cache_hit_tokens": total_cache_hit,
                                "cache_hit_rate": round(total_cache_hit * 100.0 / total_in, 1)
                                if total_in > 0
                                else 0.0,
                            },
                            "route": last_route,
                            "fallback_reason": last_reason,
                        }
                        return

                    turn_budget = self._resolve_turn_token_budget()
                    if turn_budget > 0 and (total_in + total_out) >= turn_budget:
                        brake_text = (
                            f"[Token 预算保护已自动刹车] 本轮累计已用 {total_in + total_out:,} tokens"
                            f"（上限 {turn_budget:,}，可通过 LOGSPECTER_TURN_TOKEN_BUDGET 调整）。\n\n"
                            "已安全暂停后续工具调用，当前全部资产、线索与双图谱进度均已保存到数据库。"
                            "如需继续，建议点左侧「+ 新建对话」后再点「继续深挖重点」（自动继承记忆且输入费用重置回最低）。"
                        )
                        if content_text:
                            brake_text = f"{content_text}\n\n---\n{brake_text}"
                        final_msg = self.db.add_message(
                            conversation_id,
                            role="assistant",
                            content=brake_text,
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
                                "cache_hit_tokens": total_cache_hit,
                                "cache_hit_rate": round(total_cache_hit * 100.0 / total_in, 1)
                                if total_in > 0
                                else 0.0,
                            },
                            "route": last_route,
                            "fallback_reason": last_reason,
                        }
                        return

                    tool_rounds_executed += 1
                    if last_route == "FALLBACK" and not any(
                        "extra_content" in tc for tc in tool_calls
                    ):
                        turn_force_fallback = True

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
                        is_plan_update = name == PLAN_TOOL_NAME

                        if is_plan_update:
                            # A UI progress snapshot never creates, binds to, or
                            # updates an assessment task.
                            active_tid, bound_task, created_now = "", None, False
                        else:
                            active_tid, bound_task, created_now = await self._ensure_task_for_tool(
                                conversation_id, name, parsed_args, user_text
                            )
                            if created_now and bound_task is not None:
                                yield {"type": "task_bound", "task": bound_task}

                        if (
                            active_tid
                            and not is_plan_update
                            and name
                            not in {
                                "create_assessment_task",
                                "update_assessment_task",
                                "spawn_task",
                            }
                        ):
                            await self._emit_task_event(
                                active_tid,
                                "worker_start",
                                "TOOL",
                                f"正在执行工具: {name}",
                                {"tool_name": name, "args": parsed_args},
                            )

                        if not is_plan_update:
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

                        duplicate_result = self._duplicate_readonly_result(
                            conversation_id, name, parsed_args
                        )
                        is_duplicate = duplicate_result is not None
                        if duplicate_result is not None:
                            result, duration_ms = duplicate_result, 0
                        else:
                            result, duration_ms = await self._execute_tool_timed(
                                name,
                                parsed_args,
                                conversation_id=conversation_id,
                                engagement_id=active_tid,
                                record_execution=not is_plan_update,
                            )
                            self._record_tool_cache(conversation_id, name, parsed_args, result)
                        remaining = self.max_tool_rounds - _step - 1
                        if remaining <= 2:
                            result = dict(result)
                            result["steps_remaining"] = remaining
                            result["soft_landing_warning"] = (
                                "接近本轮步数上限，停止开新扫描，优先收口并记录下一轮入口。"
                            )
                        if is_plan_update and result.get("status") == "success":
                            plan_timings = self._plan_tracker_for(conversation_id).observe(
                                list(result.get("steps") or []), now=time.time()
                            )
                            result = {**result, "step_timings": plan_timings}
                        tool_status = (
                            "done" if tool_status_succeeded(result.get("status")) else "error"
                        )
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
                        elif active_tid and not is_duplicate and not is_plan_update:
                            await self._sync_tool_result_to_task(
                                active_tid, name, parsed_args, result, duration_ms
                            )

                        if is_plan_update and result.get("status") == "success":
                            yield {
                                "type": "plan_update",
                                "call_id": call_id,
                                "message": t_msg,
                                "steps": result.get("steps", []),
                                "counts": result.get("counts", {}),
                                "step_timings": result.get("step_timings", []),
                            }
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
                                "content": self._tool_content_for_model(result, tool_name=name),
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
        base_prompt = _CHAT_SYSTEM_PROMPT
        if self.tool_runner.registry.get("dual_account_bola") is not None:
            base_prompt = f"{base_prompt}\n\n{_DUAL_ACCOUNT_BURP_PROMPT}"
        if self.tool_runner.registry.get(PLAN_TOOL_NAME) is not None:
            base_prompt = f"{base_prompt}\n\n{_PROGRESS_PLAN_PROMPT}"
        if not extra_plugins:
            return base_prompt
        extra_lines = "\n".join(f"- {t.name}: {t.description}" for t in extra_plugins)
        return f"{base_prompt}\n\nAdditional loaded extension plugins:\n{extra_lines}"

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

    _ENGINEER_TOOL_NAMES: frozenset[str] = frozenset(
        {
            "update_plan",
            "self_upgrade_plugin",
            "list_workspace_files",
            "read_workspace_file",
            "code_route_map",
            "code_symbol_trace",
            "git_diff",
        }
    )

    @staticmethod
    def _is_engineer_turn(conv: dict[str, Any] | None, user_text: str) -> bool:
        if (
            isinstance(conv, dict)
            and str(conv.get("agent_type") or "").strip().lower() == "engineer"
        ):
            return True
        text = str(user_text or "").lower()
        triggers = (
            "self_upgrade_plugin",
            "/engineer",
            "自我升级",
            "自升级",
            "写个插件",
            "写一个插件",
            "开发插件",
            "新建插件",
            "升级插件",
        )
        return any(tok in text for tok in triggers)

    # Keep the same stage coverage after adding the universal update_plan tool
    # (8 core tools + 15 recon tools = 23; small headroom prevents evicting a
    # specialist tool from the sorted stage list).
    _MAX_TURN_TOOLS: int = 24

    def _select_tools_for_turn(
        self, conv: dict[str, Any] | None, user_text: str
    ) -> tuple[list[dict[str, Any]], bool]:
        all_tools = self.tool_runner.registry.openai_tools()
        if self._is_engineer_turn(conv, user_text):
            slim = [
                t
                for t in all_tools
                if (t.get("function") or {}).get("name") in self._ENGINEER_TOOL_NAMES
            ]
            return (slim or all_tools), True

        text = str(user_text or "").lower()
        all_names = {str((t.get("function") or {}).get("name") or "") for t in all_tools}
        mentioned = {name for name in all_names if len(name) >= 6 and name in text}

        # 长文本（如粘贴完整项目说明）用加权打分选 Top-1 主阶段，防止关键词全并集退化回 52 工具。
        edge_text = f"{text[:240]} {text[-240:]}" if len(text) > 480 else text
        stage_scores: dict[str, int] = {}
        for stage, hints in _STAGE_KEYWORDS.items():
            score = 0
            for hint in hints:
                if hint in edge_text:
                    score += 3
                elif hint in text:
                    score += 1
            if mentioned & _TOOL_STAGE_GROUPS.get(stage, frozenset()):
                score += 6
            if score > 0:
                stage_scores[stage] = score

        stage_priority = {
            "desktop_control": 5,
            "recon": 4,
            "triage_evidence": 3,
            "code_audit": 2,
            "web_verify": 1,
        }
        ranked_stages = sorted(
            stage_scores,
            key=lambda s: (stage_scores[s], stage_priority.get(s, 0)),
            reverse=True,
        )

        if len(text) > 400 and len(ranked_stages) > 1:
            # 长文档只取得分最高的 1 个主阶段，避免把背景说明里顺带出现的词全并入
            stages = [ranked_stages[0]]
        else:
            stages = ranked_stages[:2]

        conv_id = str(conv.get("id") or "") if isinstance(conv, dict) else ""
        if not stages:
            is_target = bool(_URL_RE.search(text) or _DOMAIN_RE.search(text))
            is_continue = any(
                token in text
                for token in (
                    "继续",
                    "接着",
                    "下一步",
                    "然后",
                    "再试",
                    "重试",
                    "重开",
                    "重新开",
                    "再开",
                    "叉掉",
                    "关掉",
                    "窗口",
                    "重搞",
                    "重来",
                    "再来",
                    "continue",
                    "go on",
                    "next",
                    "proceed",
                )
            )
            if is_continue and conv_id and self._last_stages.get(conv_id):
                stages = list(self._last_stages[conv_id])
            elif is_target or is_continue:
                stages = ["recon"]
            else:
                stages = []
        stages = [stage for stage in _TOOL_STAGE_GROUPS if stage in stages and stage != "core"]
        if stages and conv_id:
            self._last_stages[conv_id] = list(stages)

        # 按优先级有序组装并执行硬上限，彻底封死 52 工具爆炸
        ordered_names: list[str] = []
        seen: set[str] = set()

        def _add_name(n: str) -> None:
            if n not in seen and n in all_names:
                seen.add(n)
                ordered_names.append(n)

        for n in sorted(_TOOL_STAGE_GROUPS["core"]):
            _add_name(n)
        for n in sorted(mentioned):
            _add_name(n)
        # Never hide operator-installed extension plugins from the model.
        try:
            for tool in self.tool_runner.registry.list_tools():
                if tool.source == "plugin" and tool.name not in _BUILTIN_PLUGIN_NAMES:
                    _add_name(tool.name)
        except Exception:
            pass
        for stage in stages:
            for n in sorted(_TOOL_STAGE_GROUPS[stage]):
                if len(ordered_names) >= self._MAX_TURN_TOOLS:
                    break
                _add_name(n)

        selected_names = set(ordered_names)
        chosen = sorted(
            [
                t
                for t in all_tools
                if str((t.get("function") or {}).get("name") or "") in selected_names
            ],
            key=lambda t: str((t.get("function") or {}).get("name") or ""),
        )
        return (chosen or all_tools), False

    def _build_stage_system_prompt(
        self, available_tools: list[dict[str, Any]], *, is_engineer: bool = False
    ) -> str:
        """Compact stage-aware system prompt for the live LLM call."""
        names = {str((t.get("function") or {}).get("name") or "") for t in available_tools}
        parts = [_COMPACT_SYSTEM_PROMPT_BASE]
        if "dual_account_bola" in names:
            parts.append(_DUAL_ACCOUNT_BURP_PROMPT)
        if is_engineer:
            parts.append(_COMPACT_STAGE_PROMPTS["engineer"])
        else:
            parts.append(
                "### Autonomous Execution & Plain-Language Reporting\n"
                "- Decide proactively without asking the operator to pick tools: for multi-host or broad initial scopes (or empty asset inventory), prefer `spawn_multi_agent_audit` to run parallel workers first; for a single focused lead, dig directly.\n"
                "- Present final answers in clear, plain Chinese (what was checked, key findings/risks in non-technical terms, and the single best next step).\n"
            )
            stages = [
                stage
                for stage in (
                    "desktop_control",
                    "recon",
                    "web_verify",
                    "code_audit",
                    "triage_evidence",
                )
                if names & _TOOL_STAGE_GROUPS[stage]
            ]
            if stages:
                for stage in stages:
                    # The web-verification stage text combined with its probe schemas
                    # trips Gemini's input classifier (prompt_tokens=0); base rules +
                    # execution discipline + the tool schema descriptions are enough.
                    if stage == "web_verify":
                        continue
                    parts.append(_COMPACT_STAGE_PROMPTS[stage])
            else:
                parts.append(
                    "### Current stage: GENERAL\n"
                    "No specialist stage is active. Answer directly or use the available core tools. "
                    "When the operator names a target or asks for scanning, state the next stage needed.\n"
                )
        parts.append(_COMPACT_EXECUTION_DISCIPLINE)
        if PLAN_TOOL_NAME in names:
            parts.append(_PROGRESS_PLAN_PROMPT)
        try:
            extra_plugins = [
                t
                for t in self.tool_runner.registry.list_tools()
                if t.source == "plugin" and t.name not in _BUILTIN_PLUGIN_NAMES and t.name in names
            ]
        except Exception:
            extra_plugins = []
        if extra_plugins:
            extra_lines = "\n".join(f"- {t.name}: {t.description}" for t in extra_plugins)
            parts.append("Additional loaded extension plugins:\n" + extra_lines)
        return "\n".join(parts)

    @staticmethod
    def _inject_engineer_system_hint(oai_messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        hint = (
            "[Engineer Mode] 已启用精简工程工具集（节省上下文 Token）。"
            "开发或升级插件时请严格按增量流程执行：先调用 self_upgrade_plugin(action='open', plugin_name=...) "
            "初始化隔离 Worktree，再用 action='read'/'search' 查阅范例，用 action='write'/'edit' 分别编写或局部修改 "
            "plugin 与 test，再用 action='verify' 跑完 py_compile + 契约校验 + pytest 门禁并把 diff 展示给用户；"
            "严禁未经用户明确确认直接调用 action='apply'。"
        )
        return [{"role": "system", "content": hint}, *oai_messages]

    @staticmethod
    def _format_empty_reply_diagnostic(
        *,
        model: str,
        finish_reason: str,
        input_tokens: int,
        output_tokens: int,
        route: str,
    ) -> str:
        fr = finish_reason or "unknown"
        return (
            f"[上游模型返回空响应] model={model} | route={route} | finish_reason={fr} | "
            f"tokens={input_tokens} in / {output_tokens} out。"
            "可能触发了上游内容过滤、工具参数过长或上下文超限，请拆小单次任务并重试。"
        )

    async def _run_openai_loop(
        self, conversation_id: str, llm: LLMClient, *, user_text: str = ""
    ) -> tuple[list[dict[str, Any]], int, int]:
        conv = self.db.get_conversation(conversation_id)
        available_tools, is_engineer = self._select_tools_for_turn(conv, user_text)
        oai_messages = self._build_oai_history(
            conversation_id, available_tools=available_tools, is_engineer=is_engineer
        )
        if is_engineer:
            oai_messages = self._inject_engineer_system_hint(oai_messages)
        created_msgs: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0

        for _step in range(self.max_tool_rounds):
            step_messages = self._fold_tool_outputs(oai_messages, min_total_chars=24000)
            resp = await llm.chat_with_tools(
                step_messages, tools=available_tools, conversation_id=conversation_id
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
                finish_reason = str(getattr(resp.choices[0], "finish_reason", "") or "")
                final_text = content_text or self._format_empty_reply_diagnostic(
                    model=llm.model,
                    finish_reason=finish_reason,
                    input_tokens=total_in,
                    output_tokens=total_out,
                    route=llm.last_route,
                )
                final_msg = self.db.add_message(
                    conversation_id,
                    role="assistant",
                    content=final_text,
                    route=llm.last_route,
                )
                created_msgs.append(final_msg)
                break

            assistant_tc_payload = []
            for tc in tool_calls:
                item: dict[str, Any] = {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                }
                tc_extra = getattr(tc, "extra_content", None)
                if tc_extra is None:
                    me = getattr(tc, "model_extra", None)
                    if isinstance(me, dict):
                        tc_extra = me.get("extra_content")
                if tc_extra is not None:
                    item["extra_content"] = tc_extra
                assistant_tc_payload.append(item)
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
                is_plan_update = name == PLAN_TOOL_NAME
                if is_plan_update:
                    active_tid, _bound_task, _created_now = "", None, False
                else:
                    active_tid, _bound_task, _created_now = await self._ensure_task_for_tool(
                        conversation_id, name, parsed_args, user_text
                    )
                if (
                    active_tid
                    and not is_plan_update
                    and name
                    not in {
                        "create_assessment_task",
                        "update_assessment_task",
                        "spawn_task",
                    }
                ):
                    await self._emit_task_event(
                        active_tid,
                        "worker_start",
                        "TOOL",
                        f"正在执行工具: {name}",
                        {"tool_name": name, "args": parsed_args},
                    )
                duplicate_result = self._duplicate_readonly_result(
                    conversation_id, name, parsed_args
                )
                is_duplicate = duplicate_result is not None
                if duplicate_result is not None:
                    result, duration_ms = duplicate_result, 0
                else:
                    result, duration_ms = await self._execute_tool_timed(
                        name,
                        parsed_args,
                        conversation_id=conversation_id,
                        engagement_id=active_tid,
                        record_execution=not is_plan_update,
                    )
                    self._record_tool_cache(conversation_id, name, parsed_args, result)
                remaining = self.max_tool_rounds - _step - 1
                if remaining <= 2:
                    result = dict(result)
                    result["steps_remaining"] = remaining
                    result["soft_landing_warning"] = (
                        "接近本轮步数上限，停止开新扫描，优先收口并记录下一轮入口。"
                    )
                if is_plan_update and result.get("status") == "success":
                    plan_timings = self._plan_tracker_for(conversation_id).observe(
                        list(result.get("steps") or []), now=time.time()
                    )
                    result = {**result, "step_timings": plan_timings}
                tool_status = "done" if tool_status_succeeded(result.get("status")) else "error"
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
                    active_tid
                    and not is_duplicate
                    and not is_plan_update
                    and name
                    not in {
                        "create_assessment_task",
                        "update_assessment_task",
                        "spawn_task",
                    }
                ):
                    await self._sync_tool_result_to_task(
                        active_tid, name, parsed_args, result, duration_ms
                    )
                created_msgs.append(t_msg)
                oai_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": self._tool_content_for_model(result, tool_name=name),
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
            status = (
                "done" if (force_done or tool_status_succeeded(result.get("status"))) else "error"
            )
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
