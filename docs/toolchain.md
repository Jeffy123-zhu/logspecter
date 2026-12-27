# LogSpecter 黑盒探测工具链（tools_ext）扩展说明

本文档对应 `tools_ext/` 下 4 项能力扩展：深度资产发现、OAST 无回显观测、接口/参数双阶段测绘、
自定义 Nuclei 模板与代理工作台导出。所有能力保持既有安全约束：**参数化 `shell=False` 子进程**、
**逐工具超时 + 全局硬熔断**、**输出统一经 `logspecter_redact` 多重脱敏**、**结构化 JSON 结果**。

---

## 1. 本地环境与安装

### 1.1 环境检测结果（本机）

| 组件 | 版本 / 路径 |
| --- | --- |
| Go | go1.27.4 windows/amd64（`C:\Program Files\Go\bin\go.exe`） |
| Python | 3.12.10（项目 `.venv` 同版本） |
| Rust | 未安装（本工具链不依赖） |
| pipx | 未安装（arjun 使用 `pip install` 安装） |

### 1.2 已安装 CLI 与版本

| 工具 | 版本 | 安装位置 |
| --- | --- | --- |
| subfinder | v2.17.0 | `%USERPROFILE%\go\bin`（已在 PATH） |
| httpx | v1.13.0 | `%USERPROFILE%\go\bin`（已在 PATH） |
| nuclei | v3.11.1 | `%USERPROFILE%\go\bin`（已在 PATH） |
| alterx | v0.1.0 | `<项目>/tools/bin/alterx.exe` |
| dnsx | v1.3.1 | `<项目>/tools/bin/dnsx.exe` |
| puredns | v2.1.1 | `<项目>/tools/bin/puredns.exe`（缺少 massdns，见下） |
| interactsh-client | v1.3.0 | `<项目>/tools/bin/interactsh-client.exe` |
| ffuf | v2.1.0-dev | `<项目>/tools/bin/ffuf.exe` |
| arjun | 2.2.7 | `%LOCALAPPDATA%\Programs\Python\Python312\Scripts\arjun.exe`（已在 PATH） |

> `tools/bin` 由 `_config.bin_dir` 解析，无需手工改 PATH；`arjun` 通过 `pip install arjun` 安装。
> `go install` 命令（使用隔离 `GOPATH`，避免污染全局 module cache）：
>
> ```powershell
> $env:GOPATH="$PWD\go"; $env:GOBIN="$PWD\bin"; $env:GOMODCACHE="$PWD\go\pkg\mod"
> go install github.com/projectdiscovery/alterx/cmd/alterx@latest
> go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
> go install github.com/d3mondev/puredns/v2@latest
> go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.3.0
> go install github.com/ffuf/ffuf/v2@latest
> ```

### 1.3 Windows 注意事项

1. **alterx 首次运行**需要在 `%USERPROFILE%\.config\alterx\` 存在默认
   `permutation_v0.1.0.yaml`，并在 `%APPDATA%\alterx\config.yaml` 存在 goflags 配置，
   否则会直接 `FTL` 退出。若缺失，可从 alterx 源码 `permutations.yaml` 复制为
   `%USERPROFILE%\.config\alterx\permutation_v0.1.0.yaml`，并创建空的
   `%APPDATA%\alterx\config.yaml`（本项目 `tools/alterx/permutations.yaml` 已保留一份模板）。
2. **interactsh-client 首次运行**同样需要 `%APPDATA%\interactsh-client\config.yaml`
   （空 YAML 即可）。请使用 **>= v1.3.0**：更早版本与当前公共节点存在 AES 载荷不兼容，
   会持续输出 `Could not unmarshal interaction data` 而观测不到回调。
3. **puredns 依赖 massdns**（C 程序，需 MSYS2/Clang 构建）。本机未安装 massdns，
   因此 `asset_discover` 会自动回退 `dnsx`；如需 puredns，请在 `toolchain.config.json`
   的 `puredns.massdns_path` 指向 `massdns.exe`。

---

## 2. 配置体系

配置加载顺序（低 → 高，深合并）：

1. `_config.DEFAULT_CONFIG` 内置默认值；
2. 包内 `src/logspecter/platform/tools_ext/toolchain.config.json`；
3. 工作区 `<workspace_root>/toolchain.config.json`（可选覆盖）；
4. 环境变量 `LOGSPECTER_TOOLCHAIN_CONFIG` 指向的 JSON 文件（CI/容器推荐）。

单字段环境变量覆盖：

| 环境变量 | 字段 |
| --- | --- |
| `LOGSPECTER_BIN_DIR` | `bin_dir` |
| `LOGSPECTER_SUBFINDER_PROVIDER_CONFIG` | `subfinder.provider_config` |
| `LOGSPECTER_DNSX_RESOLVERS` | `dnsx.resolvers` |
| `LOGSPECTER_PUREDNS_RESOLVERS` / `LOGSPECTER_MASSDNS_PATH` | `puredns.*` |
| `LOGSPECTER_INTERACTSH_SERVER` / `LOGSPECTER_INTERACTSH_TOKEN` | `interactsh.*` |
| `LOGSPECTER_FFUF_WORDLIST` / `LOGSPECTER_ARJUN_WORDLIST` | `ffuf.wordlist` / `arjun.wordlist` |
| `LOGSPECTER_PARAM_WORDLIST` | `param_probe.wordlist` |
| `LOGSPECTER_NUCLEI_CUSTOM_TEMPLATES` | `nuclei.custom_templates_dir` |

关键字段：

```jsonc
{
  "bin_dir": "tools/bin",                  // 相对项目根目录，或绝对路径
  "subfinder": { "provider_config": "", "all_sources": false },
  "alterx": { "patterns": "", "limit": 5000 },
  "dnsx": { "resolvers": "", "rate_limit": 250, "threads": 50 },
  "puredns": { "massdns_path": "", "resolvers": "" },
  "httpx": { "rate_limit": 150 },
  "interactsh": { "server": "", "token": "", "session_ttl": 900, "poll_wait": 5 },
  "ffuf": { "wordlist": "", "rate": 50, "threads": 10, "request_timeout": 8 },
  "arjun": { "wordlist": "", "threads": 8, "request_timeout": 10, "rate_limit": 10 },
  "param_probe": { "wordlist": "", "max_external_paths": 2000 },
  "nuclei": { "custom_templates_dir": "" },
  "asset_discover": { "deep_mode_default": false, "max_permutations": 2000 }
}
```

多源 API Key：把 subfinder 的 `provider-config.yaml` 路径写入
`subfinder.provider_config`，`asset_discover` 会以 `-pc <path>` 传入，不会把密钥写入命令行以外的日志。

---

## 3. 能力说明

### 3.1 `asset_discover`：被动枚举 + 排列扩面 + 主动解析

```text
subfinder(种子) ──> alterx(排列变体, -limit max_permutations)
                    └─> dnsx(A/AAAA/CNAME, 随机子域泛解析基线过滤)
                        或 puredns(resolve + 可信 resolvers) ──> httpx(存活/标题/技术栈)
```

- `deep_mode`（默认 `false`，可用 `asset_discover.deep_mode_default` 全局开启）：
  开启后才执行 alterx / DNS 阶段；任一可选二进制缺失只降级并写入 `warnings`。
- 泛解析过滤不依赖 dnsx 的 `-wd` 语义：先用 2 个随机子域解析出 baseline IP，
  再丢弃“仅命中 baseline IP 且无 CNAME”的记录（`pipeline[dnsx].wildcard_filtered`）。
- 输出新增：`seeds_count`、`permutations_count`、`resolved_count`、`dns_records`、
  `pipeline[]`（每阶段 `status/exit_code/duration_ms/count`）、`warnings[]`。
- 每阶段超时：subfinder 90s / alterx 45s / dnsx 90s / puredns 120s / httpx 120s，
  并整体受 `timeout`（默认 240s）预算约束；超时阶段标记 `status="timeout"` 后继续或降级。
- **完整输出不走 stdout 截断**：subfinder / alterx / dnsx / httpx 都改用 `-o <临时文件>`，
  Python 读取完整文件后再解析；通用 `run_subprocess` 的 `max_output_chars=12000` 只影响
  终端日志，不会再腰斩 400–500 个子域/资产。返回给模型时仅截断展示列表
  （`subdomains` 100 条、`live_assets` 50 条、`dns_records` 50 条），
  精确总数仍在 `subdomains_count` / `live_count` / `resolved_count`，并附带
  `*_truncated` 标志。
- **DNS 与 HTTP 分开限流**：`max_dns_hosts`（默认 25000，最大 50000）只限制
  dnsx/puredns 的输入；`max_hosts`（默认 1000，最大 2000）只限制 **httpx 每批**数量，
  不再卡在 DNS 之前。大域先把 2–3 万条原始种子全量洗一遍，死域在 DNS 阶段淘汰，
  存活主机再按 1,000 一批做 HTTP 探测。
- **按批续跑**：`probe_offset` 从优先级排序后的存活主机列表中取下一批；
  更推荐 `probe_from_inventory=true`，跳过 subfinder/dnsx，直接从 `asset_inventory`
  取 `resolved=1` 且 `probed_at=''` 的主机做下一批，`probe_unprobed=false` 可重测。
  每批成功后写入 `probed_at/probe_status`，不会重复扫。
- **高价值优先 + 全量落盘**：进入 `max_dns_hosts`/`max_hosts` 截断前，先按
  `api/dev/stg/test/auth/sso/upload/admin/internal` 等关键词排序；`live_assets` 前 50 条
  也按 host 关键词、`200/401/403`、技术栈（GraphQL/Swagger/Actuator…）排序。
  **原始 subfinder 种子在进入 `max_dns_hosts` 之前就全量写入 `asset_inventory` 表**
  （`seeds_total` 为真实总数，`seeds_count` 为实际参与 DNS 的数量），
  完整 live URL / endpoint 同样落盘；返回列表只是展示截断。
- 用 `list_assets` 分页翻查长尾，不撑爆 LLM 上下文：

  ```jsonc
  list_assets(task_id="eng-...", query="admin", min_score=100, limit=50, offset=0)
  // -> total=25524, returned=50, has_more=true, stats.by_type={"host":25524}
  ```

  大域推荐流程：

  ```jsonc
  // 1) 全量枚举 + DNS 洗死域，只探测前 1000 个活主机
  asset_discover(domain="nasa.gov", deep_mode=false, max_dns_hosts=25000, max_hosts=1000)
  // 2) 从落盘结果继续探测下一批，不重跑 subfinder/dnsx
  asset_discover(domain="nasa.gov", probe_from_inventory=true, max_hosts=1000)
  // 3) 按业务关键词只看长尾
  list_assets(task_id="eng-...", query="upload", asset_type="host", limit=50)
  ```

### 3.2 `code_route_map` / `code_symbol_trace`：白盒入口与引用

- `code_route_map`：Django/Flask/FastAPI/Express/Next/Remix 路由测绘，输出
  `method/path/file:line/auth_hint/anonymous_candidate`，优先列出未发现鉴权保护的路由。
- `code_symbol_trace`：ripgrep（无 rg 时纯 Python）追踪变量/函数定义、赋值、调用点，
  避免只检查第一个参数。
- 二者只读，不执行目标代码；适合 `git_clone_repo` 后立即调用。

### 3.3 `browser_capture`：真实 SPA XHR/Fetch 捕获

- Playwright 无头打开页面，捕获 `xhr/fetch/graphql` 的 Method/URL/Headers/Payload；
- Headers/Cookies/Token 脱敏为 `[REDACTED]`；
- 结果落 `asset_inventory(endpoint)`，并给出 `http_replay` 模板；
- 需 `pip install playwright && playwright install chromium`，缺失时返回 `unavailable`。

### 3.4 `js_api_extract` SourceMap 还原

- `.js.map` 含 `sourcesContent` 时，自动还原到
  `workspace/extracted_sources/<engagement>/js_api_extract/`；
- 同时检索 `BYPASS/DEBUG/ADMIN/INTERNAL/TOKEN/ENDPOINT` 配置键，输出
  `config_findings`（文件、行号、代码片段），可直接用 `read_workspace_file` /
  `code_symbol_trace` 继续审计。

### 3.5 `git_clone_repo` 历史与 Windows 兼容

- 默认 `depth=50`，保证 `git_diff` 有历史、TruffleHog 能扫近期提交；
- `full_history=true` 克隆完整历史；`no_checkout=true` 只取 git 对象；
- 检出遇到 Windows 非法路径（`?`/`&` 等）时自动重试
  `--filter=blob:none --no-checkout`，返回 `degraded=true` + 警告。

### 3.6 `oast_observer`：Interactsh 异步回调管理
```text
action=start_session      启动/复用 interactsh-client -json 会话（server/token 可配）
action=generate_callback  -> { callback_url, correlation_token, dns_callback_host, match_hints }
action=poll               长轮询 -> { protocol, remote_address, timestamp, request_summary, tags }
action=stop_session / status
```

- 进程内单例 `OastManager` 统一管理会话；后台线程消费 stdout+stderr 合并流；
  空闲超过 `interactsh.session_ttl` 自动回收，`atexit` 统一终止，避免僵尸进程。
- 其他 DAST 工具可直接复用模块级接口：
  `generate_callback_for_tool("ssrf-avatar", ctx=ctx)` / `poll_interactions_for_tool(session_id)`。
- `http_replay` 的 `oast_tag` 参数会自动把请求模板中的 `{{OAST_URL}}` 替换为回调地址。
- 匹配说明：HTTP 回调通过 URL 路径中的唯一 token 精确关联；纯 DNS 回调不携带路径，
  `tags` 为空属预期，可结合 `dns_callback_host` 与时间窗定位。

### 3.3 `param_probe`：外部字典 + ffuf/arjun 双阶段测绘

- `wordlist` / `param_probe.wordlist`：外部业务字典（如 Assetnote API 路径字典），
  与内置 150 条规则合并；`max_external_paths` 限制条数。默认 15 req/s / 6 并发，
  可用 `param_probe.max_rps`、`max_concurrency` 调整（硬上限 100 / 32），
  遇 429/503 自动降速退避，httpx 阶段仍受 45s 墙钟预算约束。
- `deep_scan=true`：

  ```text
  ffuf -u <base>/FUZZ -w <wordlist> -of json -o <tmp> -ac \
       -mc 200,204,301,302,307,401,403 -rate 50 -t 10 -timeout 8 -s -noninteractive
  arjun -u <endpoint> -oJ <tmp> -t 8 -T 10 --rate-limit 10 -m GET -q
  arjun -u <endpoint> -oJ <tmp> -t 8 -T 10 --rate-limit 10 -m POST -q
  arjun -u <endpoint> -oJ <tmp> -t 8 -T 10 --rate-limit 10 -m JSON -q
  ```

  > arjun 的 `-m` 只接受**单个**方法（GET/POST/XML/JSON），因此按方法分三次独立运行，
  > 再合并 `param_methods`；arjun 原生 JSON 结构为
  > `{url: {"params": [...], "method": "...", "headers": {...}}}`。

  `-ac` 自动校准 + 既有 Soft-404 基线（状态码/长度带/标题/哈希）双重过滤通用回退页；
  ffuf/arjun 各自独立速率与单目标超时，整体受 110s 深度预算约束。
- 输出新增：`external_wordlist`、`deep_scan.{ffuf,arjun,route_context,rate_limits}`、
  `route_context[]`（URL → 参数名/方法）、`params_discovered_count`，并将参数回写到
  `discovered_endpoints[].params`。

### 3.4 `nuclei_targeted`：私有/定制模板

- `custom_templates_dir`（参数或 `nuclei.custom_templates_dir` / 环境变量）会以
  `-t <dir>` 追加，允许 `tags` / `templates` / `custom_templates_dir` 任一作为过滤条件，
  仍然禁止无过滤全量运行；目录不存在或含 `..` 直接拒绝。
- 继续强制 `-rl 10 -c 5 -timeout 10 -es info -jsonl`。

### 3.5 代理工作台导出（Burp Suite / Caido）

- `http_replay` 新增 `export_format`（`none|curl|har|both`）与 `export_name`：
  - `exports.curl_commands[]`：标准 `curl -i -sS -X ...` 单行命令；
  - `exports.har`：`<workspace>/exports/<name>.har`（HAR 1.2，含 request/response/timings）。
- `record_weak_signal` / `list_weak_signals` 同样支持 `export_format`，把架构边界/弱信号
  位置与 `evidence.{method,headers,body}` 还原为可导入代理工具的请求。
- 认证类头（Authorization/Cookie/X-API-Key 等）统一替换为 `<REDACTED_HEADER>`，
  避免导出文件再次泄露凭据；导入后手工替换为实际会话值即可复现。

---

### 3.6 有状态多步测试（变量句柄 Vault）

多步强依赖场景（CSRF 写操作、预签名直传、OAuth 回调）通过 `http_replay` 的
`vault_capture` + `{{vault:...}}` 完成：响应中的 token/signed URL 只存进程内存，
模型只拿到句柄与脱敏元信息；发包前经 Scope 校验后代填真实值。写操作默认 `block`，
可选 `probe`（≤64 字节）或人工 `approval_token` 放行。

详见 [stateful-testing.md](stateful-testing.md)。

## 4. 子进程超时与异常处理机制

| 层级 | 机制 |
| --- | --- |
| 单次子进程 | `BaseCLITool.run_subprocess(..., shell=False, timeout=...)`；`subprocess.TimeoutExpired` 由插件捕获并降级为阶段级 `status="timeout"`，不中断整体流水线 |
| 阶段预算 | `asset_discover` 每阶段超时 + `deadline` 总预算；`param_probe` ffuf/arjun 共享 110s 深度预算，剩余不足 8s 时跳过并标记 `budget_exhausted` |
| 工具级 | `BaseTool.execute` 统一捕获 `TimeoutExpired`(124) / `CancelledError`(130) / `Exception`(1)，落库 `tool_executions` 并脱敏预览 |
| 全局硬熔断 | `ToolRunner.execute` 用 `asyncio.wait_for(resolve_tool_hard_timeout(...))` 熔断：`asset_discover` 250s、`param_probe` 170s、`oast_observer` 75s，其余沿用原值 |
| 长驻进程 | OAST 会话由 `atexit` + TTL 回收 + `terminate()→wait(2s)→kill()` 兜底，读线程异常仅记录日志不阻塞主流程 |

---

## 5. 离线测试

新增 `tests/test_tools_ext_dast.py`（9 个用例，全部 Mock 子进程 / `httpx.MockTransport`）：

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_tools_ext_dast.py -q
```

覆盖：配置深合并与环境变量、`bin_dir` 解析、asset_discover 深度流水线（alterx→dnsx 泛解析过滤→httpx）、
可选二进制缺失降级、OAST 注册/回调生成/交互轮询与脱敏、param_probe 外部字典 + ffuf/arjun 参数合并、
nuclei 自定义模板（参数/环境变量/非法路径）、http_replay 的 cURL/HAR 与 `{{OAST_URL}}`、
weak_signals 的 cURL/HAR 导出与新工具注册表校验。
