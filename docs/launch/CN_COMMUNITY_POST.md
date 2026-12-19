# 中文技术社区首发帖（V2EX 分享创造 / 掘金 / 先知社区）

**标题建议：**
`开源了 LogSpecter：纯 Python 跑出 55 MiB/s + 35 MiB 恒定内存的云日志密钥扫描、SpecterQL 查询与爆炸半径推演引擎`

**正文：**

市面上的密钥扫描器（Gitleaks / TruffleHog）主要面向 Git 仓库，但在真实 SecOps / 云安全响应里，把几十 GB 的 CloudTrail、K8s Audit 或 Nginx `.gz` 归档丢进去经常会遇到三个痛点：
1. 只报「第 81421 行疑似密钥」，不知道是哪个 IAM 身份、调了什么 API、从哪个嵌套 JSON 字段漏出来的；
2. 纯正则在日志里误报爆炸（Base64 分页游标、Trace ID、JWT 载荷全是高熵长串）；
3. 泄露之后还得人工去翻几十万行审计日志查爆炸半径。

所以我做并开源了 **LogSpecter**（Apache-2.0，OpenSSF Best Practices 通过，支持 Linux/macOS/Windows 全矩阵 CI），最近刚完成三大硬核升级：

1. **纯 Python 55 MiB/s + 35 MiB 恒定内存（防 OOM / 防 ReDoS）**
   - 对每条正则规则做静态 AST 分析提取必现字面量并构建 `ScreenTree` 前缀树，8 MiB 干净块 2.5 ms 跳过；
   - 行对齐 `mmap` 分块 + 压缩炸弹膨胀比（200:1）熔断 + 无换行巨行截断；
   - 内置静态正则 AST ReDoS 审计器（`logspecter rules validate --strict-redos`），不执行正则即可拦截嵌套量词、循环内重叠分支、反向引用。
2. **零依赖自研 SpecterQL 查询语言（`logspecter query`）**
   - 手写词法/递归下降语法分析器 + 流式求值引擎，支持语义级严重度比较（`severity >= "high"`）、`GROUP BY / SORT BY / LIMIT`、查询正则静态 ReDoS 拦截，配套 660+ 变异输入 Parser Fuzzing 套件。
3. **跨日志凭证泄露爆炸半径推演（`logspecter blast-radius`）**
   - 自动将泄露的 AWS Access Key / K8s Token 与后续时间窗内的 CloudTrail / K8s Audit 事件关联（`AssumeRole`、`GetSecretValue`、`clusterrolebindings`、异常新 IP、跨 Region 扩散），输出 0–100 确定性风险分级、Markdown 应急简报及企业级 SARIF 2.1.0（含 `relatedLocations`）。
4. **零依赖 stdio MCP Server（`logspecter mcp`）**
   - 5 行配置接入 Claude Code / Cursor，本地离线对 AI Agent 日志、对话或文件做扫描与一键脱敏，零外联。

在内置确定性语料（48 个跨格式真实形态密钥 + 40 个强负样本，`python bench/compare_scanners.py --seed 2026`）上与本机 TruffleHog 实测对比：
- **LogSpecter**：`0.148s`，峰值 RSS `32.1 MiB`，`48/0/0`（Precision `1.000` / Recall `1.000` / F1 `1.000`），ReDoS 诱饵 `45.7 ms`
- **TruffleHog 3.100.1**：`1.193s`，`24/0/24`（Recall `0.500` / F1 `0.667`）

安装与试用：
```bash
pip install logspecter
logspecter scan cloudtrail.json.gz --stats
logspecter blast-radius ./cloudtrail.jsonl --window 24h -f md
```

GitHub 地址：https://github.com/Jeffy123-zhu/logspecter
欢迎各位 SecEng / SRE / Python 开发者拍砖、提 Issue 或 Star 支持。
