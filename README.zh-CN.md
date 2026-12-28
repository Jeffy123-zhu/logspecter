# LogSpecter

<div align="center">

**停止把密钥泄露进云端日志和 AI Agent。**<br/>
常驻内存约 35 MiB 的流式凭据扫描器、本地 LLM/MCP 脱敏盾、`SpecterQL` 查询引擎与泄露后爆炸半径分析器。核心扫描引擎 100% 离线，零出网请求。

<p>
  <a href="https://pepy.tech/project/logspecter"><img src="https://img.shields.io/pepy/dt/logspecter?style=flat-square&color=4F46E5&label=PyPI%20downloads" alt="PyPI Total Downloads"></a>
  <a href="https://pepy.tech/project/logspecter"><img src="https://static.pepy.tech/personalized-badge/logspecter?period=month&units=international_system&left_color=grey&right_color=blue&left_text=monthly%20downloads" alt="PyPI Monthly Downloads"></a>
  <a href="https://pypi.org/project/logspecter/"><img src="https://img.shields.io/pypi/v/logspecter.svg?style=flat-square&color=0284C7" alt="PyPI version"></a>
  <a href="https://github.com/BlackArch/blackarch/tree/master/packages/logspecter"><img src="https://img.shields.io/badge/BlackArch%20Linux-official-1793D1?style=flat-square&logo=archlinux&logoColor=white" alt="BlackArch Linux"></a>
  <a href="https://registry.modelcontextprotocol.io/v0/servers?search=logspecter"><img src="https://img.shields.io/badge/MCP%20Registry-active-0F766E?style=flat-square" alt="Official MCP Registry"></a>
  <a href="https://glama.ai/mcp/servers/Jeffy123-zhu/logspecter"><img src="https://img.shields.io/badge/Glama%20MCP-rated%20A-16A34A?style=flat-square" alt="Glama MCP Rated A"></a>
  <a href="https://github.com/marketplace/actions/logspecter-secret-scan"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Action-7C3AED?style=flat-square&logo=githubactions&logoColor=white" alt="GitHub Marketplace"></a>
  <br/>
  <a href="https://github.com/Jeffy123-zhu/logspecter/actions/workflows/ci.yml"><img src="https://github.com/Jeffy123-zhu/logspecter/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
  <a href="https://github.com/Jeffy123-zhu/logspecter/actions/workflows/codeql.yml"><img src="https://github.com/Jeffy123-zhu/logspecter/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL"></a>
  <a href="https://github.com/Jeffy123-zhu/logspecter/attestations"><img src="https://img.shields.io/badge/SLSA-Level%203-2563EB?style=flat-square" alt="SLSA Level 3 Provenance"></a>
  <a href="https://www.bestpractices.dev/projects/14441"><img src="https://www.bestpractices.dev/projects/14441/badge" alt="OpenSSF Best Practices"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Jeffy123-zhu/logspecter"><img src="https://api.scorecard.dev/projects/github.com/Jeffy123-zhu/logspecter/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=Jeffy123-zhu_logspecter"><img src="https://sonarcloud.io/api/project_badges/measure?project=Jeffy123-zhu_logspecter&metric=alert_status" alt="Quality Gate Status"></a>
  <a href="https://doi.org/10.5281/zenodo.25640660"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.25640660.svg" alt="DOI 10.5281/zenodo.25640660"></a>
  <a href="https://github.com/Jeffy123-zhu/logspecter/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-059669?style=flat-square" alt="License"></a>
</p>

<br/>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workbench-zh-dark.webp">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/workbench-zh-light.webp">
  <img alt="LogSpecter v1.2.4 工作台仪表盘深色界面实拍" src="docs/assets/workbench-zh-dark.webp" width="100%">
</picture>

<br/>
<sub><b>真实界面，不是概念图。</b> 截图来自实际运行的 LogSpecter v1.2.4 工作台，随 GitHub 深色 / 浅色主题自动切换。<br/>演示数据位于隔离工作区，仅含合成日志与虚构项目名，不含任何客户数据。</sub>

</div>

**正则负责初筛，香农熵与启发式层判断「像不像真钥匙」，JSON 结构层回答「谁、通过哪个字段、泄露了什么」，扫几十 GB 日志内存不涨。** 安装 `[platform]` 即可解锁 59 工具多智能体安全工作台与原生桌面客户端。

---

## 为什么还要再写一个

市面上的日志扫描器大多是一堆正则的堆叠。这在生产环境会在三个地方翻车，本项目逐个正面处理。

### 一、光靠正则分不清密钥和会话令牌

「32 位以上 Base64 串」这种规则会把分页游标、trace ID、Base64 编码的 JSON 全部报出来。
LogSpecter 对每个候选跑第二道校验：

| 校验项 | 挡掉什么 |
| --- | --- |
| 香农熵 + 按字符集归一化的熵 | 只是「看起来长」但字符分布很差的串 |
| 字符集覆盖率（唯一字符 ÷ **可达到的**唯一字符数） | `aaaa…`、`ababab…`；同时**不会**冤枉 64 位十六进制哈希 |
| 重复 / 连续序列检测 | `xxxxxxxx`、`abcdefgh`、`987654321` |
| 自然语言相似度（二元组 + 元音比例） | `SpringBootApplicationConfigurationLoader` |
| Base64 解码回读 | 解出来是可读文本或 JSON 的 —— 那是编码后的**数据**，不是密钥 |
| 占位符与厂商文档示例识别 | `AKIAIOSFODNN7EXAMPLE`、`changeme`、`<your-api-key>`、`${VAR}` |
| 关键词邻近 | 32 位十六进制串只有出现在 `key`/`secret`/`hmac` 附近才算 |

每一步判定都会写进命中记录，方便审计「为什么报了」或「为什么没报」：

```json
"evidence": ["entropy=5.61/6.00(base64url)", "charset_coverage=0.85",
             "non-linguistic", "keyword-nearby", "also-matched:authorization-header-bearer"]
```

熵门限是**按规则**配置的，不是一个全局值。`Authorization: Basic` 规则会刻意关闭「解码回读」这条启发式
（Basic 认证的本质就是 base64 文本）；数据库连接串规则把熵门限压得很低以便抓到人设的弱口令，精度则交给
`scheme://user:pass@host` 这个极强的结构特征来保证。

### 二、把日志当纯文本，等于把上下文全部丢掉

用 [orjson](https://github.com/ijl/orjson)（Rust 实现）解析记录，并识别它属于哪种日志 Schema：

* AWS CloudTrail —— IAM 身份、`eventName`、区域、来源 IP、账号
* GCP Cloud Logging —— `principalEmail`、`methodName`、资源、项目
* Kubernetes 审计日志 —— 用户、动作、`objectRef`
* Azure Activity Log —— 身份声明、`operationName`、结果
* Elastic Common Schema、Logback / Log4j2 JSON（含 MDC）

「JSON 字符串里再套 JSON」也会被递归展开 —— `requestParameters` 和 MDC 字段里到处都是这种结构。
最终给出的是精确路径（`protoPayload.request.credential`）加上身份与动作，可以直接进入应急处置流程。

### 三、对 30GB 日志执行 `readlines()` 就是 OOM

输入层先规划出**行边界对齐**的字节区间（只做少量 seek 和尾部小读，**不读全文**），再把区间分给各个进程。
压缩文件和 stdin 走生产者-消费者路径，提交窗口有界。常驻内存只和分块大小相关，与文件大小无关：

| 场景 | 耗时 | 吞吐 | 主进程 RSS | worker 峰值 RSS |
| --- | --- | --- | --- | --- |
| 256 MiB，1 进程 | 20.7 s | 12.4 MiB/s | 45 MiB | — |
| 256 MiB，8 进程 | 5.1 s | 49.9 MiB/s | 42 MiB | 34 MiB |
| 1 GiB，8 进程 | 18.6 s | 55.0 MiB/s | 43 MiB | 35 MiB |

扫 1 GiB 和扫 256 MiB 的内存完全一样。数据来自 `GetProcessMemoryInfo` / `/proc/self/status`，
由 `--stats` 直接输出 —— 这不是宣传口径，是一个输出字段。

<details>
<summary><b>纯 Python 是怎么做到的</b>（这部分花的功夫最多）</summary>

最直觉的「逐行 × 逐规则跑正则」实测只有 **3.4 MiB/s**。三个改动把单核拉到 12.4 MiB/s：

1. **全程走字节。** 规则编译成 `bytes` 正则，于是不需要按块解码，匹配偏移**就是**文件偏移，
   `\b`/`\w` 也恒为 ASCII 语义、行为可预测。

2. **用出现位置驱动，取代逐行遍历。** 静态分析每条正则的 AST，提取「匹配成功时必然出现」的字面量
   （`\b((?:AKIA|ASIA)[A-Z0-9]{16})\b` → `AKIA|ASIA`），用 `bytes.find`（约 3.7 GiB/s）定位这些字面量，
   只在包含它们的那一行上执行正则。每个字面量配一个单调游标，因此**不存在的**字面量整块只扫一次而不是
   每行扫一次 —— 这一点最初写错，代价是 50 倍的性能劣化。

3. **锚定匹配。** 分析器还会算出「字面量之前最多有多少字节仍属于同一次匹配」。
   `(?:sk|rk)_live_…` 中的 `_live_` 前缀宽度恒为 2，于是扫描器不再在整行里 `search()`，
   而是在一个确定位置上 `match()`。这一步砍掉了剩余开销的大部分：真实日志里最高频的情形恰恰是
   「字面量在、但正则不匹配」（每条 CloudTrail 的 S3 记录都含 `"key":`）。

字面量会被合并成前缀树形正则（`key|keystore|kms` → `k(?:ey(?:store)?|ms)`），
这样 CPython 的 `INFO` 首字符集优化才能生效：一个 8 MiB 缓冲区若完全不含目标字面量，2.5 ms 就能否决。
这条快速通道让干净数据和二进制文件几乎零成本。

分析器只在**能证明必现**时才产出字面量，证明不了就退回全量扫描。`tests/test_prefilter.py` 对每一条内置规则
断言两件事：预筛绝不否决正则本来能匹配的输入；锚定区间必然包含真实的匹配起点。

</details>

---

## 安装

```bash
pip install logspecter
```

从源码：

```bash
git clone https://github.com/Jeffy123-zhu/logspecter
cd logspecter
pip install -e ".[dev]"
```

需要 Python 3.10+。运行时依赖：`typer`、`rich`、`PyYAML`、`orjson`。

## 使用

```bash
# 文件、目录、压缩包
logspecter scan /var/log/app.log
logspecter scan /var/log/ --recursive
logspecter scan cloudtrail-2026-08-30.json.gz

# 管道
kubectl logs deploy/api --since=1h | logspecter scan -
aws logs tail /aws/lambda/api --format short | logspecter scan -

# CI 门禁：只对新增的高危泄露报警
logspecter scan ./logs --baseline .logspecter-baseline.json --fail-on critical

# 机器可读输出
logspecter scan ./logs -f json -o findings.json
logspecter scan ./logs -f csv  -o soc2-evidence.csv
logspecter scan ./logs -f sarif -o results.sarif   # GitHub 代码扫描可直接消费
```

退出码：`0` 干净，`1` 存在达到 `--fail-on`（默认 `high`）的命中，`2` 输入或配置有误。

### 常用参数

| 参数 | 作用 |
| --- | --- |
| `-j, --workers N` | 进程数，默认 `min(8, CPU)`，`1` 表示单进程 |
| `--chunk-size 4MB` | 内存旋钮 —— 常驻数据约为 2 × 分块 × 进程数 |
| `--min-entropy 4.5` | 抬高全局熵门限（精度优先） |
| `--min-confidence 0.8` | 丢掉低置信度命中 |
| `--aggressive` | 打开默认关闭的纯高熵规则（召回优先） |
| `--pack aws --tag github` | 收窄规则集 |
| `--no-structured` | 完全跳过 JSON 解析，最快，但失去云端上下文 |
| `--show-secrets` | 输出明文（默认脱敏） |
| `--stats` | 吞吐、内存峰值与完整的降噪漏斗 |

### 其他子命令

```bash

logspecter rules show aws-secret-access-key  # 正则、熵门限、预筛条件
logspecter rules validate ./my-rules.yaml    # 校验自定义规则
logspecter selftest                          # 66 条正样本 + 25 条负样本
logspecter benchmark --size 1GB -j 8         # 在你自己的机器上测吞吐与内存
```

## GitHub Action

```yaml
# .github/workflows/secret-scan.yml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # 仅上传 SARIF 时需要
jobs:
  logspecter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Jeffy123-zhu/logspecter@v1
        with:
          path: logs/
          format: sarif
          output: logspecter.sarif
          fail-on: high          # critical | high | medium | low | info | none
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: logspecter.sarif
```

输入：`path`（默认 `.`）、`format`（`table`/`json`/`csv`/`sarif`）、`output`、`fail-on`（默认 `high`）、
`baseline`、`args`（透传给 `logspecter scan` 的额外参数）、`python-version`。输出：`exit-code`。

## pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Jeffy123-zhu/logspecter
    rev: v1.0.0   # 或更新的 tag
    hooks:
      - id: logspecter
```

## 自定义规则

规则就是普通 YAML。与内置规则同 `id` 会**覆盖**内置规则，这是按环境重新调阈值的推荐方式。

```yaml
version: 1
pack: acme

rules:
  - id: acme-internal-token
    name: ACME Internal Service Token
    severity: critical
    confidence: high
    pattern: '\bacme_(?:live|prod)_([A-Za-z0-9]{40})\b'
    capture: 1
    tags: [acme, internal]
    entropy:
      min_entropy: 4.4
      min_normalized: 0.72        # 熵 ÷ log2(字符集规模)
      min_length: 40
      min_charset_coverage: 0.6   # 唯一字符 ÷ 可达到的唯一字符数
      reject_encoded_text: true

  - id: acme-mdc-secret
    name: Secret in ACME MDC field
    severity: high
    pattern: '\A\s*(\S{12,4096})\s*\Z'
    capture: 1
    json_keys: [acme_token, acme_signature]   # 只作用于这些 JSON 键
    entropy:
      min_entropy: 3.5
```

```bash
logspecter rules validate acme.yaml
logspecter scan ./logs --rules acme.yaml
```

完整字段说明见 [`docs/rules.md`](docs/rules.md)。

## 作为库使用

```python
from logspecter import engine
from logspecter.rules import load_ruleset
from logspecter.scanner import ScanOptions

config = engine.ScanConfig(ruleset=load_ruleset(), options=ScanOptions())
result = engine.scan(["/var/log/app.log"], config, workers=4)

for group in result.groups:
    f = group.representative
    print(f.severity.value, f.rule_id, f.context_summary(), f"×{group.occurrences}")

print(result.stats.throughput_mb_s, result.stats.peak_rss_max_process)
```

## 准确率

`logspecter selftest` 在**全部规则开启**的条件下跑内置语料：

```
检出率 66/66  ·  负样本零误报 25/25
```

66 条正样本（每条规则一条，用固定随机种子生成，仓库里没有任何真实凭据），25 条负样本全部取自真实日志中
最容易骗过纯正则扫描器的形态：UUID 请求 ID、git 提交哈希、Base64 编码的 JSON 游标、驼峰类名、模板占位符、
`AKIAIOSFODNN7EXAMPLE`、ISO 时间戳、CSS 颜色值、服务账号 token 的文件路径、无关键词的 SHA-256 摘要。
每一条对应熵值层里一个独立的拒绝原因，也各自是一个回归测试。

`--stats` 会在你自己的数据上输出这个漏斗，所以数字是你的而不是我们的：

```
降噪  正则候选 1,245 → 熵值/上下文层拦下 16 条（1.3%）
```

## 设计要点

```
logspecter/
├── ingest.py      字节区间规划、mmap 窗口读取、gz/bz2/xz/stdin 流式读取
├── engine.py      分块调度、有界窗口多进程、行号前缀和修正、指纹聚合
├── prefilter.py   正则 AST → 必现字面量 + 前缀宽度、trie 合并、筛选树
├── scanner.py     检测流水线
├── entropy.py     香农熵与启发式校验门
├── rules.py       YAML 加载、校验、字节正则编译
├── cloud.py       云日志 Schema 识别与上下文抽取
├── structured.py  orjson 解析与 JSON 展开
├── report/        Rich 终端、JSON、CSV、SARIF
└── rules/*.yaml   内置规则包
```

两处容易做错、值得单独说明的细节：

**多进程下的行号。** worker 只知道自己在文件中的偏移，因此它汇报「块内相对行号」加上「该块的总行数」。
主进程对各块行数做前缀和，再回写命中的绝对行号。不需要预先通读文件，`file:line` 依然精确。

**报告可读性。** 同一把密钥在日志里出现 5 万次，应该是 1 条结论而不是 5 万行。命中按
`SHA-256(rule_id ‖ secret)[:16]` 聚合，附出现次数与若干定位样本。同一个值上互相包含的多条规则会折叠为
最精确的那一条（`openai-api-key` 优于 `authorization-header-bearer` 优于 `sensitive-json-key-value`），
其余保留在证据链里，信息不丢失。

## LogSpecter Platform — 多智能体安全审计工作台与原生桌面端

默认 `pip install logspecter` 仅安装**确定性、零出网的核心扫描引擎**（`typer`、`rich`、`PyYAML`、`orjson`）。

安装可选 `platform` 扩展即可启动完整的 **59 工具多智能体安全审计工作台** 与 **原生桌面客户端**（`pywebview` / Edge WebView2）：

```bash
pip install "logspecter[platform]"
logspecter serve --host 127.0.0.1 --port 8003
# 或直接启动原生桌面客户端
python -m logspecter.desktop
```

### 真实工作台一瞥

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/home-zh-dark.webp"><img src="docs/assets/home-zh-dark.webp" alt="LogSpecter 深色首页：自然语言输入框与一键审计快捷入口" width="100%"></a>
      <br/><sub><b>一句话开审的主页。</b> 粘贴 GitHub 仓库、输入本地日志路径，或直接点选一套审计剧本。</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/findings-zh-dark.webp"><img src="docs/assets/findings-zh-dark.webp" alt="漏洞与凭据列表：脱敏密文、文件行号、判定结果与置信度" width="100%"></a>
      <br/><sub><b>证据可见，密钥不裸奔。</b> 掩码密文、<code>file:line</code> 定位、研判结论、置信度与引擎同屏可查。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/graph-zh-dark.webp"><img src="docs/assets/graph-zh-dark.webp" alt="资产与 Schema 图谱：从演示日志源出发，经字段路径与检测规则，连到脱敏告警" width="100%"></a>
      <br/><sub><b>从日志源头到脱敏告警。</b> Asset / Schema Graph 把 source → schema path → rule → finding 的每一跳摊开给你看。</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/tools-zh-dark.webp"><img src="docs/assets/tools-zh-dark.webp" alt="工具执行记录：来源、运行状态、耗时与入参摘要一目了然" width="100%"></a>
      <br/><sub><b>每次工具调用都有账可查。</b> 来源、状态、耗时、完整入参与脱敏输出，点击任意行即可展开。</sub>
    </td>
  </tr>
</table>

<p align="center"><sub><b>以上四张均为实际运行界面截图。</b> 点击卡片可查看完整分辨率，或直接看 <a href="docs/assets/workbench-zh-light.webp">浅色模式仪表盘</a>。<br/>截图取自 LogSpecter v1.2.4：隔离的 SQLite 工作区，仅使用合成日志和虚构演示任务。</sub></p>

### 三级托管与多智能体架构

```mermaid
flowchart LR
    U["操作员 / 原生桌面端"] --> P["每家公司独立 SQLite\n+ 作用域策略与审批保险库"]
    P --> E["一级：高速执行器\n前缀缓存多工具循环"]
    E --> W["59 个内置安全插件\nWeb / API / 双账号越权 / 浏览器 / AST"]
    W --> B["双图谱黑板\n资产库 · 弱信号 · 假设板"]
    B --> D["二/三级：指挥官 + 兜底指挥官\n独立复核 · 预算与停滞双刹车"]
    D -->|下发纠偏与推进指令| E
```

### 59 工具核心能力矩阵

| 能力域 | 核心内置插件 | 关键特性与安全护栏 |
| :--- | :--- | :--- |
| **Web / API 测绘与验证** | `schema_parse`, `nuclei_targeted`, `passive_asset_intel`, `injection_diff_probe`, `dom_xss_taint_probe`, `race_condition_probe`, `ws_probe`, `cloud_bucket_enum`, `subdomain_takeover_check`, `mobile_static_audit` | OpenAPI / Swagger 2.0 精准区分显式 `security: []` 匿名接口与全局继承鉴权；40+ 技术栈指纹自动映射 Nuclei 标签 + WAF/429 自适应降速；FOFA / Shodan / Quake 环境变量接入。 |
| **双账号双向越权（BOLA/IDOR）** | `dual_account_bola`, `dual_account_vault` | 账号 A/B 独立会话槽位、Burp 代理联动与 XML/HAR 1.2 导入、动态字段剥离语义 Diff 与独占金丝雀泄漏判定。 |
| **受控拟人浏览器交互** | `browser_interact`, `browser_inspect`, `browser_capture` | 隔离 Playwright Chromium 沙箱（`goto`/`click`/`fill`/`press`/`scroll`/`wait`/`extract`），强制同根域护栏、自动捕获 XHR/Fetch 接口入库，遇验证码自动停手交回人工。 |
| **灰盒 AST 与回归闭环** | `greybox_route_anchor`, `business_logic_graph`, `finding_regression_diff`, `sarif_har_importer`, `playbook_memory` | Python AST 跨文件路由与中间件鉴权定位、协议行为驱动业务流图谱、`NEW/PERSISTENT/RESOLVED/REGRESSED` 回归对比、SARIF 2.1.0 / HAR 导入与脱敏经验记忆库。 |
| **治理、成本与可视化** | `EngagementPolicy`, `EvidenceStep` Critic, `autopilot.py` | 作用域强拦截、写操作人工审批、前缀稳定 Prompt 缓存、实时缓存命中/路由监控、Token 预算与停滞双刹车。 |

## 安全

报告默认脱敏：只输出掩码值与真实长度，除非显式指定 `--show-secrets`。基线文件只存指纹。
扫描器不发起任何网络请求。

如果发现安全问题，请通过私有安全公告提交，不要开公开 issue。

## 参与开发

完整的贡献指南（环境搭建、新增规则、PR 流程）见 [CONTRIBUTING.md](CONTRIBUTING.md)；
想找入门任务可以看带 [`good first issue`](https://github.com/Jeffy123-zhu/logspecter/labels/good%20first%20issue) 标签的 issue。

```bash
pip install -e ".[dev]"
pytest              # 完整单元、集成与 fuzz 测试
ruff check .
logspecter selftest
```

新增规则需要在 `src/logspecter/samples.py` 里补一条正样本 —— 缺少正样本的规则会导致测试失败；
如果你的正则让预筛失效，`tests/test_prefilter.py` 会直接指出来。

## 贡献者

感谢每一位贡献代码、测试和文档的朋友：

<a href="https://github.com/CodeByPeace"><img src="https://github.com/CodeByPeace.png?size=60" width="60" height="60" alt="CodeByPeace" /></a>
<a href="https://github.com/st0rm-bless3d"><img src="https://github.com/st0rm-bless3d.png?size=60" width="60" height="60" alt="st0rm-bless3d" /></a>
<a href="https://github.com/Triple-S-Sajjad"><img src="https://github.com/Triple-S-Sajjad.png?size=60" width="60" height="60" alt="Triple-S-Sajjad" /></a>
<a href="https://github.com/cnYui"><img src="https://github.com/cnYui.png?size=60" width="60" height="60" alt="cnYui" /></a>

想加入他们？挑一个
[`good first issue`](https://github.com/Jeffy123-zhu/logspecter/labels/good%20first%20issue)，
在 issue 下评论认领即可。

## 许可

Apache-2.0。
