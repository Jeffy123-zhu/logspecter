# 有状态多步测试：变量句柄（Vault）与发包前代填

这份文档对应 `src/logspecter/platform/vault.py` 与 `http_replay` 的 `vault_capture` /
`{{vault:...}}` / `write_mode` 能力。目标是在**不把真实凭据送进模型/日志/报告**的前提下，
让工具链能跑通「领票 → 使用票 → 验证结果」这类多步、强依赖流程。

> 只对明确授权的目标使用。该能力不是“免检测”方案，也不提供绕过 WAF/风控的隐匿手段；
> Scope 校验、TTL 与写操作闸门都是为了把影响限制在授权范围内。

## 1. 核心模型

```text
响应中的 csrf_token / upload_token / signed_url
        │
        ▼
  SecretVault（进程内存，按 engagement 隔离，默认 TTL 900s）
        │  只返回
        ▼
  {{vault:csrf_01}} + {kind, host, path, query_param_names, expires_at}
        │
        ▼  LLM 下一步：header/body/url 引用句柄
  http_replay 发包前：
    1) Scope 校验（fail-closed）
    2) 句柄解析 + TTL 校验
    3) 写操作闸门（block / probe / allow+approval_token）
    4) 内存替换真实值 → 发送
    5) 响应/结果再次 scrub（真实值替换回句柄）
```

- 真实值**只存在于进程内存**，不写 SQLite、不写日志、不进入 LLM 消息、不进入工具预览；
- 任务结束 / 进程退出即失效；服务重启后旧句柄不可用；
- 句柄全局唯一（`csrf_01`、`upload_02`…），跨 engagement 不共享；
- 单任务最多 120 条，单值最大 16 KiB，默认 TTL 15 分钟（`vault_ttl` 可调 15–7200s）；
- URL 类型句柄（`signed_url/upload_url/presigned_url/location`）会记录 host，只能用于该 host。

## 2. 捕获响应变量

```jsonc
{
  "url": "https://app.example.com/login",
  "vault_capture": {
    "csrf":  {"from": "body_json", "path": "csrf_token", "kind": "csrf"},
    "upload": {"from": "header", "name": "Location", "kind": "signed_url"},
    "token": {"from": "body_json", "path": "data.upload_token", "kind": "upload_url"}
  }
}
```

支持的 `from`：

| from | 说明 |
| --- | --- |
| `body_json`（默认） | `path` 支持 `a.b.c` / `$.a.b` / 数组下标 |
| `header` | `name` 大小写不敏感，常见 `Location` / `X-Upload-Token` |
| `url` | 直接把最终响应 URL 作为值（适合 302 后的签名 URL） |
| `regex` | `pattern` 对响应正文做正则，取第 1 组（无分组取整体） |
| `auto` | 或 `vault_capture: {"auto": true}`：自动识别 csrf/xsrf/upload token/signed URL/Location |

返回示例（无真实值）：

```json
{
  "vault_handles": [
    {
      "handle": "{{vault:csrf_01}}",
      "label": "csrf",
      "kind": "csrf",
      "host": "",
      "path": "",
      "query_param_names": [],
      "expires_at": "2026-12-05T00:25:00Z",
      "url_bound": false
    },
    {
      "handle": "{{vault:upload_02}}",
      "label": "upload",
      "kind": "signed_url",
      "host": "bucket.example.net",
      "path": "/put",
      "query_param_names": ["X-Amz-Expires", "X-Amz-Signature"],
      "expires_at": "2026-12-05T00:20:00Z",
      "url_bound": true
    }
  ]
}
```

模型据此可以判断存储桶归属、object key 路径、签名参数名与过期时间，但看不到
`X-Amz-Signature` 的实际值。

## 3. 下一步引用句柄

```jsonc
{
  "requests": [
    {
      "label": "submit",
      "url": "https://app.example.com/api/submit",
      "method": "POST",
      "headers": {"X-CSRF-Token": "{{vault:csrf_01}}"},
      "body": "{\"upload_token\":\"{{vault:upload_02}}\"}"
    }
  ]
}
```

也可以直接把句柄放在 URL：

```jsonc
{"url": "{{vault:upload_02}}", "method": "PUT", "body": "probe"}
```

约束：

1. **Scope fail-closed**：请求最终 URL 的 host 必须属于任务 `target_paths`
   （精确 host 或根域子域）；否则返回 `error_code=out_of_scope`，不发送请求。
2. **URL 句柄 host 绑定**：签名 URL 只能发往其捕获时的 host；混入其它非 URL 类型凭证会被拒绝。
3. **未绑定任务**：没有 `engagement_id` 时拒绝 capture/代填。
4. 响应回显、`body_preview`、导出结果都会再次 scrub，真实值替换回句柄。

## 4. 写操作闸门（预签名 PUT 等）

对“URL 中含 Vault 句柄的 `PUT/PATCH/DELETE`”：

| `write_mode` | 行为 |
| --- | --- |
| `block`（默认） | **不发送**，返回 `status=approval_required` + 审批说明 |
| `probe` | 仅允许 ≤64 字节请求体（缺省填 `probe`），发送一次无害探针，结果标记 `write_probe=true` |
| `allow` | 必须携带人工签发的一次性 `approval_token` 才发送 |

审批由人工/UI 完成：

```http
POST /api/engagements/{id}/write-approvals
Content-Type: application/json

{"method": "PUT", "target": "{{vault:upload_02}}", "ttl": 300}
```

返回：

```json
{"status":"ok","approval_token":"...","method":"PUT","target":"{{vault:upload_02}}","expires_in":300,"one_time":true}
```

然后把 `write_mode=allow` + `approval_token` 传给 `http_replay`。token 与
`engagement/method/target` 绑定、一次性、默认 5 分钟过期。

### 4.1 UI 审批（聊天内联为主，任务页兜底）

- **聊天流内联**：当 `http_replay` 返回 `approval_required` 时，工具卡片顶部直接显示
  `APPROVAL` 状态，并在卡片下半部渲染审批卡：`method`、句柄、脱敏 `host/path`、
  请求体长度、有效期，以及 **[放行一次] / [拒绝]**。
- 点击“放行一次”会调用：

  ```http
  POST /api/engagements/{id}/write-approvals/{approval_id}/execute
  ```

  后端用一次性 token 自动重放被拦截的请求（无需再让模型跑一轮），把结果追加到当前对话，
  前端刷新消息列表；按钮立即置灰并显示“已放行并执行”，防止连点。
- **任务详情页兜底**：`/tasks/{id}` 增加“待放行写请求”卡片，列出该任务所有 pending
  审批（跨对话汇总），同样支持放行/拒绝；过期或用掉后自动消失。
- 聊天顶部任务条另有 `⚠ N 个待放行` 徽章，点击跳到最近的审批卡。
- 审批卡只展示脱敏元信息（句柄、host、path、body 长度），**绝不展示真实 token/签名**。
- 审批队列是进程内存，默认 10 分钟过期；服务重启后清空。

> `probe` 仍会真实写入一个极小对象；仅在目标方接受且明确授权时使用。
> 真正写入请走 `allow`，由人审阅后再放行。

## 5. 典型两阶段流程

```text
1) http_replay(GET /login, vault_capture={"csrf": {...}})
   → {{vault:csrf_01}}
2) http_replay(POST /api/submit, headers={"X-CSRF-Token": "{{vault:csrf_01}}"})
   → 200 + 业务响应
3) 证据写入 update_hypothesis(evidence={action:"authz_diff", ...})
4) 可选的第三阶段：申请 approval_token 后对预签名 URL 做 PUT
```

> 单链最多 3 步；更复杂的审批/OAuth/绑定流程仍应交给人工，或先用 `arch_radar` /
> `record_weak_signal` 标记后人工接力。

## 6. 安全与运维边界

- 内存 Vault 不做磁盘持久化；**服务重启后旧句柄失效**，需要重新捕获；
- 工具结果中的 `vault_handles` 只含脱敏元信息；可安全进入对话上下文与报告；
- 不要手工把真实值写回 `http_replay` 参数——那会绕过 Vault 并可能进入日志；
- 只对 `target_paths` 内的 host 使用；遇到 401/403/429 应降速或停止；
- 审批接口不需要暴露给模型；它应由 UI/人工操作。

## 7. 测试

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_vault_stateful.py -q
```

覆盖：Vault 隔离/TTL/scrub、响应捕获→句柄→header 代填、Scope fail-closed、
签名 URL host 绑定、block/probe/allow 三态写闸门、一次性 approval token、审批 API。
