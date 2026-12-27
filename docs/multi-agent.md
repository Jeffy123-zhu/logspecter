# 多 Agent 协作审计架构（Supervisor / Workers / Critic / Hypothesis Board）

本文档对应 `src/logspecter/platform/orchestra.py`、`critic.py`、`db.py` 中新增的假设账本，
以及 `tools_ext/schema_parse.py`、`tools_ext/auth_matrix.py` 两个新维度插件。

目标：把平台从「单 Agent 背全部工具跑 12 轮」推进为 **可并行、可对抗复核、断轮不断链**
的多 Agent 安全审计系统，同时保留既有红线：不自动编排多步业务状态机、不把弱信号升级为
`confirmed_vuln`、所有子进程参数化且限速。

---

## 1. 架构总览

```text
                    ┌──────────────────────────────────────────────┐
                    │ Supervisor (WebAuditSupervisor)              │
                    │ 规划 → 派发 → 汇总 → 人工接力包              │
                    └───────────────┬──────────────────────────────┘
            ┌───────────────────────┼───────────────────────────┐
            ▼                       ▼                           ▼
   ┌────────────────┐      ┌────────────────┐          ┌────────────────┐
   │ ReconWorker    │      │ CodeAuditWorker│  (并行)  │ BoundaryWorker │
   │ 6 tools        │      │ 7 tools        │          │ 9 tools        │
   └───────┬────────┘      └───────┬────────┘          └───────┬────────┘
           └───────────┬───────────┘                           │
                       ▼                                       ▼
              ┌──────────────────┐                  ┌─────────────────────┐
              │ 共享 SQLite 黑板 │◀────────────────▶│ hypotheses /        │
              │ (不是 Prompt)    │                  │ weak_signals /      │
              └────────┬─────────┘                  │ agent_runs          │
                       │                            └─────────────────────┘
                       ▼
              ┌────────────────┐        ┌──────────────────────────┐
              │ VerifyWorker   │───────▶│ CriticAgent（独立复核） │
              │ 7 tools        │ 证据链  │ 确定性红线 + LLM 对抗   │
              └────────────────┘        └──────────┬───────────────┘
                                                   ▼
                                     confirmed / needs_human / ruled_out
                                                   ▼
                                        handoff JSON（人工接力包）
```

- **上下文隔离**：每个 Worker 只挂载 4–7 个工具 Schema（见 `WORKER_SPECS`），不再把 41 个
  工具塞进同一窗口；
- **并行**：`ReconWorker` 与 `CodeAuditWorker` 通过 `asyncio.gather` 并行执行；VerifyWorker
  对互不干扰的假设以 `Semaphore(2)` 并发验证；
- **共享黑板**：Worker 之间只通过 `hypotheses` / `weak_signals` / `agent_runs` 交换结构化状态；
- **独立 Critic**：Critic 不取证，只读证据链，按红线批准/驳回；驳回会触发一次定向补证；
- **LLM 降级**：未配置模型或调用失败时，Worker 自动执行确定性回退（boundary 从弱信号沉降
  假设、recon 走 `url_harvest`、code_audit 走 `list_workspace_files`、verify 转人工复核），
  结果标记 `status=degraded`，不会整条编排失败。

### 与 `agents.py` 的分工

| 引擎 | 场景 | 角色 |
| --- | --- | --- |
| `agents.Orchestrator` | 本地日志/仓库的密钥扫描 | Planner → Scanner → Context → Triage（线性、确定性扫描为主） |
| `orchestra.WebAuditSupervisor` | 域名 / URL / API / 仓库的黑盒审计 | Supervisor → Recon/CodeAudit(并行) → Boundary → Verify → Critic |

两者共用同一 `PlatformDB`、`ToolRunner`、`EventBus` 与假设黑板；日志扫描产出的
`CONFIRMED_SECRET` 仍走原有 Triage 流程，不进入 Web 假设队列。

---

## 2. Worker 与工具白名单

| Worker | 工具 | 职责 |
| --- | --- | --- |
| `recon` | asset_discover, url_harvest, browser_inspect, js_api_extract, js_bundle_diff, schema_parse | 资产/路由/契约测绘，不宣布漏洞 |
| `code_audit` | git_clone_repo, git_diff, semgrep_scan, trivy_scan, trufflehog_scan, list/read_workspace_file | 白盒代码、补丁语义、依赖与凭据 |
| `boundary` | arch_radar, param_probe, schema_parse, list_weak_signals, record_weak_signal, list_findings, create_hypothesis, list_hypotheses, read_workspace_file | 把边界/线索沉降为可验证假设 |
| `verify` | http_replay, auth_matrix, nuclei_targeted, oast_observer, read_workspace_file, update_hypothesis, list_hypotheses | 单点复现并向证据链追加客观证据 |
| `critic` | （不直接调用工具） | 读取证据链，独立批准/驳回 |

白名单在代码层强制：`WorkerAgent` 会把不在 `allowed_tools` 内的调用直接返回
`status=error`，不执行工具、不落库。

---

## 3. 假设账本（hypotheses）

新增表与 CRUD：`PlatformDB.upsert_hypothesis / get_hypothesis / list_hypotheses /
update_hypothesis / hypothesis_stats`。

| 字段 | 说明 |
| --- | --- |
| `hypothesis_type` | authz_boundary / parser_boundary / config_exposure / patch_regression / oast_callback / schema_contract / business_logic / other |
| `linked_signal_ids` | 关联 `weak_signals` / `arch_boundary` |
| `verification_plan` | 1–4 个单点验证步骤 |
| `evidence_chain` | 追加式证据：`{seq, at, agent, action, tool, summary, data}`，最多 50 步 |
| `status` | `open → verifying → confirmed \| needs_human \| ruled_out` |
| `critic_verdict` | `approved / rejected / needs_human / ""` |
| `confidence` | 0–100 |

**代码级准入**：
- `update_hypothesis` 工具**不再接受** `critic_verdict / critic_reason`，只有 `Critic.apply()`
  能写入复核结论；`db.update_hypothesis` 也已移除 `force_confirm` 后门；
- `update_hypothesis(status="confirmed")` 在 `critic_verdict != "approved"` 时抛 `ValueError`；
- `report_finding` 对任何 `confirmed_vuln` 强制门禁：未传 `hypothesis_id` 时按 location
  自动关联已批准假设，找不到则直接拒绝（不会再出现“漏传参数即绕过”）；`confirmed_secret`
  仍保留日志/仓库扫描链路；
- 负向证据用 `status="ruled_out"` 记录，避免同一路径反复重试。

对应工具：`create_hypothesis`、`list_hypotheses`、`update_hypothesis`、`critic_review`。

---

## 4. 独立 Critic 红线

`critic.deterministic_review`（永远生效，不依赖 LLM）：

1. 假设必须已进入 `verifying`，且证据链非空；
2. **强证据必须由 `data` 的结构化事实支撑，`action` 名称本身一律不算**：
   - `authz_boundary`：`permission_matrix` / `verdict` 中必须出现
     `anonymous_accessible | identity_differential | inverted_access`（`protected` /
     `auth_required` 属于正常鉴权，不算）；
   - `oast_callback`：`interactions_count >= 1` 或 `interactions` 非空，0 条交互直接不通过；
   - 复现类：`status_diff / body_diff / significant_diff / length_delta>=32 /
     reproduction{request,response}` 至少一项；
3. **仅 HTTP 200 / 公开文档 / 通用指纹 → `rejected`**（硬失败）；
4. 置信度 ≥ 50，且必须有具体 location。

确定性通过后，`Critic.review` 可选调用 LLM 做对抗复核（要求输出严格 JSON，
任一否决即否决）。复核结论写回 `critic_verdict / critic_reason`（仅一条 `critic_review`
证据，不再重复追加）；未通过自动降级 `needs_human`，不会由取证方自行改判。

**Critic → Verify 定向补证（最多 1 轮）**：Critic 驳回时会把 `missing`（缺哪类结构化证据）
回传给 VerifyWorker 做一次定向补证，然后重新复核；补证成功即 `confirmed`，否则保留
`needs_human` 并记录缺口，避免“驳回即终止”的单向流水线。

---

## 5. 运行方式

### 5.1 对话内

```text
create_assessment_task(target="https://app.example.com")
→ spawn_multi_agent_audit(task_id=...)
→ list_hypotheses(task_id=...) / list_tasks
→ list_findings(task_id=...)
→ update_assessment_task(...)
```

### 5.2 HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/engagements/{id}/orchestrate` | 启动 Supervisor（202 Accepted） |
| GET | `/api/engagements/{id}/hypotheses?status=ALL` | 假设列表 + 统计 |
| GET | `/api/engagements/{id}/handoff` | 人工接力包（JSON） |
| GET | `/api/engagements/{id}/agent-runs` | Worker 运行记录 |

### 5.3 代码内

```python
from logspecter.platform.orchestra import WebAuditSupervisor

supervisor = WebAuditSupervisor(db, tool_runner, bus=bus)
result = await supervisor.run(engagement_id)
```

---

## 6. 人工接力包（handoff）

`build_handoff_package(db, engagement_id)` 输出 `logspecter.handoff/v1`：

- 未闭环假设（`open/verifying/needs_human`）及 Critic 指出的缺口；
- 全部 `weak_signals` 与 `arch_boundary`；
- `js_bundle_snapshots` 的增量路由摘要；
- `patch_audits` 的补丁回归/组件匹配结果；
- `agent_runs` 执行轨迹与建议动作。

Supervisor 结束时写入 `<workspace>/handoff/<engagement_id>.json` 并在 engagement stats 中
记录路径；也可通过 API 随时重新生成。

**confirmed 自动同步 findings**：Critic 批准并把假设置为 `confirmed` 后，Supervisor 会以
确定性 fingerprint 落一条 `CONFIRMED_VULN` finding（`triage_engine=critic`），使 Findings
列表、SARIF/Markdown 导出与前端可见；重复确认按 fingerprint 幂等去重。

---

## 7. 新增测试维度

| 插件 | 输入 | 输出 |
| --- | --- | --- |
| `schema_parse` | OpenAPI 2/3 JSON/YAML 文档 URL 或 GraphQL 端点 | 接口路径/方法/参数（名/位置/类型）、请求体媒体类型、`securitySchemes`、响应码，或 GraphQL Query/Mutation 字段与参数 |
| `auth_matrix` | 端点清单 + 身份模板（匿名/普通用户/跨租户） | 「身份 × 端点」矩阵与分类：`protected` / `anonymous_accessible` / `identity_differential` / `inverted_access` / `auth_required` / `inconclusive` |

`auth_matrix` 默认 8 req/s、3 并发（`auth_matrix.max_rps` / `max_concurrency`，上限 50 / 8）、
墙钟上限 60s、端点 ≤20、身份 ≤6，仅单点只读请求；
认证头只用于发请求，输出仅保留 header 名称。

---

## 8. 测试

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_orchestra.py tests/test_tools_ext_schema_auth.py -q
```

覆盖：假设生命周期与 Critic 准入门禁、`update_hypothesis` 无法自批、`report_finding`
无 `hypothesis_id` 也被门禁（含 location 自动关联）、Worker 白名单（越权工具不执行）、
Supervisor 并行/确认/降级/handoff、Critic 定向补证回环、confirmed→findings 自动同步、
LLM 缺失时的确定性回退、HTTP 路由、OpenAPI/GraphQL 解析、权限矩阵分类与认证头脱敏。
全量测试：528 passed。
