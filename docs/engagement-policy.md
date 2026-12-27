# Engagement Policy（轻量策略闸门）

目标：用**确定性代码**阻止长对话漂移越界，而不是靠提示词记忆。策略随 Task 持久化，
不进入多 Agent 调度器，也不做可视化编辑器。

## 1. 创建任务时绑定策略

```jsonc
create_assessment_task(
  name="NASA VDP",
  target="nasa.gov",
  engine="agent_recon",
  policy_profile="nasa_vdp"
)
```

也可用 `policy` 覆盖字段：

```jsonc
policy: {
  "exclude_hosts": ["*.luna.nasa.gov"],
  "oos_endpoints": ["/xmlrpc.php"],
  "max_consecutive_401_per_host": 4
}
```

预设文件：

- `profiles/nasa_vdp.json`
- `profiles/dhs_vdp.json`

字段：

| 字段 | 作用 |
| --- | --- |
| `exclude_hosts` | 不碰的主机，支持 `*.example.com` |
| `oos_endpoints` | 禁止请求/报告的路径，如 `/xmlrpc.php` |
| `oos_categories` | 禁止报告的类别（DoS、缺失安全头、版本泄露、目录列表等） |
| `internal_sso_markers` | `Location` 命中即自动停放该主机 |
| `max_consecutive_401_per_host` | 同一主机连续不同端点 401/403 达到阈值后停放 |
| `whitebox_require_live_host_mapping` | 克隆仓库必须提供在 Scope 内的 `mapped_live_host` |
| `auth_mode` | `unauthenticated_only` 时启用 SSO/401 自动停放 |

## 2. 三个卡口

### 0. 任务 Scope 隔离

所有联网工具（`http_replay` / `param_probe` / `asset_discover` / `url_harvest` /
`browser_*` / `js_api_extract` / `schema_parse` / `auth_matrix` / `nuclei_targeted` /
`nmap_scan`）在 `ToolRunner` 执行前统一校验目标 host 是否属于当前
`engagement.target_paths`；不匹配直接 `blocked_by_policy`，防止跨项目串台。
`127.0.0.1` / `localhost` 永久放行，供本地 Docker/WSL 验证使用。

新建任务默认 `policy_profile="custom"`；需要 VDP 约束时显式传 `nasa_vdp` / `dhs_vdp`。

### 发包 / 选靶

- `http_replay`：命中 excluded host、parked host 或 OOS endpoint，直接返回
  `status="blocked_by_policy"`，**不发包**。
- `asset_discover`：目标本身或枚举出的子域命中 `exclude_hosts` 时剔除/拦截，不把
  黑名单主机送入 DNS/httpx。
- `param_probe`：基础 URL 命中直接拒绝；内置/外部字典中的 OOS 路径在探测前剔除，
  返回 `blocked_paths_count`。
- `list_assets`：默认隐藏 excluded/parked 主机；`policy_filtered` 显示过滤数量。
  需要排查时可传 `include_policy_excluded=true`。

### 响应层自动停放

`http_replay` / `param_probe` 收到响应后会：

1. `Location` 命中 `internal_sso_markers` → 立即 `PARKED.park(host)`；
2. 同一主机 4 个不同路径返回 401/403 → `PARKED.park(host)`。

返回结果带：

```json
{
  "host_parked": true,
  "parked_hosts": ["app.example.com"],
  "policy_note": "host_parked=true (internal SSO / hard 401 wall); switch target"
}
```

后续对该主机的请求直接 `blocked_by_policy`。

### 报洞 / 白盒

- `create_hypothesis`：location/category 命中 OOS → 直接拒绝创建。
- `critic_review`：确定性策略复核，命中即 `verdict=rejected`，写入
  `engine="policy"`，不进入 LLM。
- `report_finding`：命中 OOS endpoint 或类别 → `blocked_by_policy`，
  不会生成 MEDIUM/confirmed 报告。
- `git_clone_repo`：`whitebox_require_live_host_mapping=true` 时，必须传
  `mapped_live_host` 且该 host 在当前任务 Scope 内，否则在 clone 前拦截。

## 3. 运行时停放存储

- 进程内存，按 `engagement_id` 隔离；
- 与 Vault 同级，重启清空；
- 不是证据，不会写入 Findings；
- 只在当前任务生命周期内生效。

## 4. 边界

- 只做字符串/路径/主机匹配，不做复杂正则引擎；
- `auth_mode=unauthenticated_only` 才自动停放；需要登录的测试应换 profile；
- 策略是**下限**，不替代人工授权判断；
- 该层不改变 Agent 调度、UI 或报告格式。
