<!-- mcp-name: io.github.Jeffy123-zhu/logspecter -->
<div align="center">

<h1>LogSpecter</h1>

**Stop leaking secrets into cloud logs and AI agents.**<br/>
Flat ~35 MiB streaming secret scanner, local LLM/MCP redaction shield, `SpecterQL` engine, and post-leak blast-radius analyzer. The core scanner is 100% offline, with zero outbound calls.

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

<p>
  <a href="#quick-start"><b>Quick Start</b></a> &nbsp;·&nbsp;
  <a href="#security-workbench"><b>Workbench Gallery</b></a> &nbsp;·&nbsp;
  <a href="#mcp-server-ai-agents"><b>MCP / AI Shield</b></a> &nbsp;·&nbsp;
  <a href="#benchmarks"><b>Benchmarks</b></a> &nbsp;·&nbsp;
  <a href="#specterql"><b>SpecterQL</b></a> &nbsp;·&nbsp;
  <a href="#blast-radius"><b>Blast-Radius</b></a> &nbsp;·&nbsp;
  <a href="#plugin-sdk"><b>Plugin SDK</b></a> &nbsp;·&nbsp;
  <a href="#architecture"><b>Architecture</b></a> &nbsp;·&nbsp;
  <a href="README.zh-CN.md"><b>中文文档</b></a>
</p>

<br/>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workbench-en-dark.webp">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/workbench-en-light.webp">
  <img alt="LogSpecter v1.2.4 workbench dashboard in dark mode — genuine UI screenshot" src="docs/assets/workbench-en-dark.webp" width="100%">
</picture>

<br/>
<sub><b>Real UI. No concept art.</b> Captured from the live LogSpecter v1.2.4 workbench and themed for GitHub Dark &amp; Light.<br/>Demo screens use an isolated workspace with synthetic logs and fictional project names — no customer data.</sub>

</div>

---

## Quick Start

Requires Python 3.10+. Core runtime dependencies: `typer`, `rich`, `PyYAML`, `orjson`.

```bash
# Zero-install run via uvx
uvx logspecter scan /var/log/app.log

# Or install via pip / pipx
pip install logspecter

# Or run via Docker (multi-arch GHCR)
docker run --rm -v "$PWD:/logs:ro" ghcr.io/jeffy123-zhu/logspecter scan /logs
```

```bash
# Scan files, directories, compressed archives, or live pipes
logspecter scan /var/log/app.log
logspecter scan cloudtrail-2026-08-30.json.gz --stats
kubectl logs deploy/api --since=1h | logspecter scan -

# CI gate: fail only on new critical/high leaks, export Enterprise SARIF 2.1.0
logspecter scan ./logs --baseline .logspecter-baseline.json --fail-on high -f sarif -o results.sarif

# Redact logs in-place to a clean output directory (preserves valid JSON)
logspecter redact ./logs/*.log --output-dir ./sanitized --min-severity high
```

Exit codes: `0` clean · `1` findings at or above `--fail-on` (default `high`) · `2` invalid input or rule error.

---

## Highlights

| Pillar | What you get out of the box |
| :--- | :--- |
| **AI / MCP Secret Shield (`logspecter mcp`)** | Offline stdio MCP server (Official MCP Registry, Glama Grade A) for Claude Code, Cursor & Antigravity — scan and redact logs locally before secrets ever reach an LLM. |
| **Flat-Memory Streaming + Anti-OOM** | Line-aligned `mmap` / buffered chunks, bounded worker queues (~35 MiB RSS whether scanning 256 MiB or 30 GiB), giant-line caps, and zip-bomb ratio circuit breakers for `.gz` / `.bz2` / `.xz`. |
| **Zero-Noise Detection + ReDoS AST Guard** | Occurrence-driven `ScreenTree` prefilter, per-rule Shannon entropy + charset coverage + base64 decode-back + linguistic checks, plus static regex AST ReDoS auditing (`rules validate --strict-redos`). |
| **Cloud-Native Schema Context** | Rust-backed `orjson` parsing with recursive nested-JSON expansion for **AWS CloudTrail**, **GCP Cloud Logging**, **Kubernetes Audit**, **Azure Activity Log**, **ECS**, and **Logback / Log4j2 MDC**. |
| **SpecterQL (`logspecter query`)** | Hand-written, zero-dependency Lexer / Parser / AST / Streaming Evaluator with severity-aware comparisons, built-in functions, regex ReDoS guards, and a 660+ input fuzz-tested parser. |
| **Cross-Log Blast-Radius (`logspecter blast-radius`)** | Correlates leaked credentials against downstream **AWS CloudTrail**, **Kubernetes Audit**, **GCP Cloud Logging**, and **Azure Activity Log** events (`accessKeyId`, `actor`, `source_ip`) over a time window with deterministic 0–100 risk grading and evidence chains. |
| **Plugin SDK v1 & Enterprise SARIF 2.1.0** | `Protocol`-based `RuleProvider`, `SchemaExtractor`, `Validator`, and `Exporter` plugins (`entry_points` / `--plugin`) + GitHub Code Scanning SARIF (`security-severity`, `partialFingerprints`, `relatedLocations`). |

---

## Benchmarks

<div align="center">
  <img src="docs/assets/benchmark.svg" alt="LogSpecter vs TruffleHog Benchmark" width="880">
</div>

<br/>

Reproducible 4-way head-to-head harness (`bench/compare_scanners.py --seed 2026`, comparing **LogSpecter**, **Gitleaks**, **TruffleHog**, and **detect-secrets** on 48 planted secrets across 4 log formats + 40 hard negatives + ReDoS trap lines; tools not in `PATH` are auto-marked `skipped`).

Latest local run: **2026-12-27**, Windows x64, CPython 3.12.10, `--seed 2026`. Gitleaks and detect-secrets were not installed on the benchmark host, so their rows are reported as `skipped` rather than estimated:

| Tool | Version | Status | Time (s) | Peak RSS (MiB) | TP / FP / FN | Precision | Recall | F1 | ReDoS Trap (ms) |
| :--- | :--- | :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **LogSpecter** | `1.2.4` | ok | **0.124** | **32.4** | **48 / 0 / 0** | **1.000** | **1.000** | **1.000** | **39.3** |
| TruffleHog | `3.100.1` | ok | 1.076 | — | 24 / 0 / 24 | 1.000 | 0.500 | 0.667 | — |
| Gitleaks | — | skipped (not on PATH) | — | — | — | — | — | — | — |
| detect-secrets | — | skipped (not on PATH) | — | — | — | — | — | — | — |

Flat-memory scaling on large synthetic CloudTrail + application logs (`logspecter benchmark --size 1GB -j 8`, 8 cores / CPython 3.13):

| Corpus Size | Workers | Wall Time | Throughput | Main RSS | Peak Worker RSS |
| :--- | :---: | ---: | ---: | ---: | ---: |
| `256 MiB` | `1` | `20.7 s` | `12.4 MiB/s` | `45 MiB` | — |
| `256 MiB` | `8` | `5.1 s` | `49.9 MiB/s` | `42 MiB` | `34 MiB` |
| `1 GiB` | `8` | `18.6 s` | `55.0 MiB/s` | `43 MiB` | `35 MiB` |

## SpecterQL

Query live log scans, raw structured cloud events, or offline JSON reports with a zero-dependency KQL/SQL pipeline language:

```bash
# Offline triage over a saved JSON scan report
logspecter query \
  'FIND findings WHERE severity >= "high" AND cloud.schema == "aws-cloudtrail" | GROUP BY cloud.actor, rule_id | SORT BY count DESC | LIMIT 10' \
  --input findings.json -f table

# Direct structured event hunting across CloudTrail / K8s Audit logs
logspecter query \
  'FIND events WHERE cloud.schema == "aws-cloudtrail" AND cloud.action IN ("AssumeRole", "GetSecretValue") | LIMIT 20' \
  ./cloudtrail.jsonl
```

Built-in safety caps: `MAX_TOKENS=4096`, `MAX_AST_DEPTH=64`, `MAX_REGEX_LEN=256`, and static ReDoS auditing on every `/regex/` literal at parse time.

---

## Blast-Radius

Correlate leaked credentials against downstream **AWS CloudTrail**, **Kubernetes Audit**, **GCP Cloud Logging**, and **Azure Activity Log** events within a configurable time window (`30m`, `24h`, `7d`) to compute a deterministic **0–100 risk grade** (`critical` / `high` / `medium` / `low`) and chronological attack timeline:

```bash
# Generate a Markdown incident response brief
logspecter blast-radius ./cloudtrail.jsonl ./k8s-audit.jsonl --window 24h -f md

# Export SARIF 2.1.0 enriched with relatedLocations and blastRadius properties
logspecter blast-radius ./logs/ --window 24h -f sarif -o blast.sarif
```

Scoring dimensions: base credential sensitivity (`0–35`) + post-leak privilege escalation & persistence (`0–35`) + sensitive data access (`0–20`) + multi-region/account/namespace & anomalous IP spread (`0–10`).

---

## Plugin SDK

Extend LogSpecter without forking via `typing.Protocol` plugins discovered through `entry_points` (`logspecter.plugins`) or loaded directly via `--plugin`:

- `RuleProviderPlugin` — register custom rule packs
- `SchemaExtractorPlugin` — parse proprietary JSON log schemas into `cloud_context`
- `ValidatorPlugin` — offline checksum verification, custom allowlists, or confidence adjustments
- `ExporterPlugin` — add custom report formats to `-f <format>`

```bash
logspecter plugins list --plugin ./my_plugin.py
logspecter plugins check --plugin ./my_plugin.py --strict-redos
logspecter scan ./logs --plugin ./my_plugin.py -f my-custom-format
```

---

## MCP Server (AI Agents)

Run LogSpecter as an offline **stdio MCP server** (`logspecter mcp`; no platform extras or outbound calls required) so **Claude Code**, **Cursor**, or **Antigravity** can scan logs, redact transcripts before sending to LLMs, run SpecterQL, and analyze blast radius locally:

```json
{
  "mcpServers": {
    "logspecter": {
      "command": "logspecter",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools (default, zero platform imports): `scan_text`, `redact_text`, `scan_path`, `query_specterql`, `blast_radius`.

Optional deterministic governance tools (`logspecter mcp --enable-platform-tools` or `LOGSPECTER_MCP_PLATFORM_TOOLS=1`): adds `review_evidence` (typed `EvidenceStep` + Critic red-line validator) and `check_scope_policy` (`EngagementPolicy` host/URL scope gate).

**Agent Skill (`SKILL.md`)**: Ready-to-use cross-agent skill included at [`skills/logspecter/SKILL.md`](skills/logspecter/SKILL.md) for Claude Code, Antigravity, Codex, and Cursor. MCP registry manifests (`glama.json` and `smithery.yaml`) are bundled in the repo root.

---

## GitHub Action & SARIF 2.1.0

```yaml
# .github/workflows/secret-scan.yml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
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
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: logspecter.sarif
```

**pre-commit hook:**

```yaml
repos:
  - repo: https://github.com/Jeffy123-zhu/logspecter
    rev: v1.2.4
    hooks:
      - id: logspecter
```

---

## Architecture

```mermaid
flowchart LR
    A["Logs / .gz / stdin"] --> B["ingest.py\nmmap + Zip-Bomb Guard"]
    B --> C["prefilter.py\nScreenTree + Trie"]
    C --> D["scanner.py + redos.py\nAnchored Regex + Entropy Gate"]
    D --> E["cloud.py + structured.py\norjson + CloudTrail / K8s"]
    E --> F["specterql/\nLexer -> Parser -> Stream Eval"]
    E --> G["blast_radius/\nTemporal Correlator + Scorer"]
    E --> H["report/ + sdk/\nSARIF 2.1.0 / JSON / CSV / Plugins"]
```

<details>
<summary><b>How it gets 55 MiB/s in pure Python (Prefilter &amp; Detection Pipeline)</b></summary>

A naive line-by-line regex loop benchmarks at **3.4 MiB/s**. Three architectural choices push LogSpecter to **12.4 MiB/s per core** (55 MiB/s on 8 cores):

1. **Bytes end to end** — Rules compile to `bytes` patterns so there is no per-chunk decode and match offsets are exact file byte offsets.
2. **Occurrence-driven scanning** — Each rule's regex AST is analyzed for mandatory literals (`\b((?:AKIA|ASIA)[A-Z0-9]{16})\b` -> `AKIA|ASIA`), located at C speed via `bytes.find` (~3.7 GiB/s) with a monotonic cursor per literal.
3. **Anchored matching + ScreenTree** — Literals are merged into prefix-tree regexes so clean 8 MiB chunks are rejected in ~2.5 ms. Every surviving candidate passes Shannon entropy, charset coverage, linguistic bigram, base64 decode-back, placeholder, and keyword-proximity gates.

</details>

<details>
<summary><b>Module Map</b></summary>

```text
src/logspecter/
├── ingest.py       byte-range planning, mmap/buffered reads, zip-bomb & giant-line guards
├── engine.py       chunk scheduling, bounded-window multiprocessing, prefix sums, bounded grouping
├── prefilter.py    regex AST -> mandatory literals + prefix widths, trie merging, screen tree
├── redos.py        static regex AST ReDoS auditor (nested quantifiers, overlapping loops, backrefs)
├── scanner.py      byte-level detection pipeline + candidate length guardrails
├── entropy.py      Shannon entropy and the heuristic gate
├── rules.py        YAML loading, validation, bytes compilation
├── cloud.py        cloud log schema detection and context extraction (+ SDK schema hooks)
├── structured.py   orjson parsing and bounded JSON flattening
├── sdk/            Plugin SDK v1 (RuleProvider, SchemaExtractor, Validator, Exporter, registry)
├── specterql/      hand-written Lexer, Parser (AST depth/token/ReDoS caps), streaming Evaluator
├── blast_radius/   CloudTrail & K8s Audit temporal correlator, 0-100 risk scorer, MD/SARIF render
├── report/         Rich console, JSON, CSV, Enterprise SARIF 2.1.0
└── rules/*.yaml    built-in & gitleaks rule packs
```

</details>

<details>
<summary><b>Custom YAML Rules &amp; Python Library API</b></summary>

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
    entropy:
      min_entropy: 4.4
      min_normalized: 0.72
      min_length: 40
      reject_encoded_text: true
```

```python
from logspecter import engine
from logspecter.rules import load_ruleset
from logspecter.scanner import ScanOptions

config = engine.ScanConfig(ruleset=load_ruleset(), options=ScanOptions())
result = engine.scan(["/var/log/app.log"], config, workers=4)
for group in result.groups:
    f = group.representative
    print(f.severity.value, f.rule_id, f.context_summary(), f"x{group.occurrences}")
```

Full rule reference: [`docs/rules.md`](docs/rules.md).

</details>

<a id="security-workbench"></a>
## LogSpecter Platform — Autonomous Security Workbench &amp; Desktop App

The default `pip install logspecter` installs only the **deterministic, zero-network core engine** (`typer`, `rich`, `PyYAML`, `orjson`).

Install the optional `platform` extra to unlock the full **59-tool Multi-Agent Security Operations Workbench** and **Native Desktop App** (`pywebview` / Edge WebView2):

```bash
pip install "logspecter[platform]"
logspecter serve --host 127.0.0.1 --port 8003
# Or launch the native desktop app directly
python -m logspecter.desktop
```

### Inside the real workbench

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/home-en-dark.webp"><img src="docs/assets/home-en-dark.webp" alt="LogSpecter home screen in dark mode with natural-language prompt bar and workflow shortcuts" width="100%"></a>
      <br/><sub><b>Prompt-native home.</b> Start from a GitHub repo, a local log path, or a one-click audit playbook.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/findings-en-dark.webp"><img src="docs/assets/findings-en-dark.webp" alt="Findings table showing masked credentials, locations, heuristic verdicts and confidence" width="100%"></a>
      <br/><sub><b>Evidence without exposure.</b> Masked secrets, <code>file:line</code> locations, verdicts, confidence and triage engine in one view.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/graph-en-dark.webp"><img src="docs/assets/graph-en-dark.webp" alt="Asset and Schema Graph linking demo log sources to schema paths, detection rules and masked findings" width="100%"></a>
      <br/><sub><b>From raw log to masked finding.</b> The Asset / Schema Graph traces every source → schema path → rule → finding hop.</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/tools-en-dark.webp"><img src="docs/assets/tools-en-dark.webp" alt="Tool execution log with run source, status, latency and arguments" width="100%"></a>
      <br/><sub><b>Every tool call on the record.</b> Source, status, latency, arguments and redacted output — expand any row.</sub>
    </td>
  </tr>
</table>

<p align="center"><sub><b>All four views are real captures of the running app.</b> Open any card at full resolution, or jump to the <a href="docs/assets/workbench-en-light.webp">light-mode dashboard</a>.<br/>Captured from LogSpecter v1.2.4 against an isolated SQLite workspace seeded with synthetic logs and fictional demo tasks.</sub></p>

### 3-Tier Auto-Pilot &amp; Multi-Agent Architecture

```mermaid
flowchart LR
    U["Operator / Native Desktop App"] --> P["Per-Program SQLite\n+ Policy &amp; Approval Vault"]
    P --> E["Tier 1: Fast Executor\nPrefix-Cached Tool Loop"]
    E --> W["59 Built-In Plugins\nWeb / API / BOLA / Browser / AST"]
    W --> B["Dual-Graph Blackboard\nAssets · Weak Signals · Hypotheses"]
    B --> D["Tier 2/3: Director + Fallback\nCritic Review · Budget &amp; Stall Brakes"]
    D -->|Next Verified Directive| E
```

### 59-Tool Platform Capability Matrix

| Domain | Key Built-In Plugins | Highlights &amp; Guardrails |
| :--- | :--- | :--- |
| **Web &amp; API Recon / Verification** | `schema_parse`, `nuclei_targeted`, `passive_asset_intel`, `injection_diff_probe`, `dom_xss_taint_probe`, `race_condition_probe`, `ws_probe`, `cloud_bucket_enum`, `subdomain_takeover_check`, `mobile_static_audit` | Swagger 2.0 / OpenAPI `security: []` explicit anonymous vs. inherited auth separation; 40+ tech fingerprint auto-tags &amp; WAF/429 adaptive backoff; FOFA / Shodan / Quake env-key support. |
| **Dual-Account BOLA / IDOR** | `dual_account_bola`, `dual_account_vault` | Isolated Account A / B credential vault, Burp Suite proxy &amp; XML/HAR 1.2 import, volatile-field-stripped JSON semantic diff, and exclusive owner-canary leak detection. |
| **Controlled Browser Automation** | `browser_interact`, `browser_inspect`, `browser_capture` | Isolated Playwright Chromium sandbox (`goto`, `click`, `fill`, `press`, `scroll`, `wait`, `extract`), same-root-domain scope guard, automatic XHR/Fetch endpoint persistence, and automatic stop on CAPTCHA (`captcha_human_required`). |
| **Greybox AST &amp; Regression Loop** | `greybox_route_anchor`, `business_logic_graph`, `finding_regression_diff`, `sarif_har_importer`, `playbook_memory` | Cross-file Python AST route &amp; middleware auth tracing, protocol-driven workflow graphs, `NEW/PERSISTENT/RESOLVED/REGRESSED` diffs, SARIF 2.1.0 / HAR import, and anonymized cross-engagement memory. |
| **Governance &amp; Cost Control** | `EngagementPolicy`, `EvidenceStep` Critic, `autopilot.py` | Mandatory scope gating, human-in-the-loop write approvals, prefix-stable prompt caching, live route/cache telemetry, and hard token-budget + stall brakes. |

---

## Feature Matrix

| Capability | LogSpecter | Gitleaks | TruffleHog | detect-secrets |
| :--- | :---: | :---: | :---: | :---: |
| Streaming multi-GB logs (`.gz`/`.bz2`/`.xz`/stdin) | yes | — | — | — |
| Cloud schema path & identity context (CloudTrail/K8s/GCP/Azure) | yes | — | — | — |
| Entropy + heuristic + static ReDoS AST audit | yes | entropy | — | entropy |
| Built-in query language (SpecterQL) | yes | no | no | no |
| Cross-log blast-radius correlation & 0–100 risk grading | yes | no | no | no |
| Enterprise SARIF 2.1.0 (`security-severity`, `relatedLocations`) | yes | yes | — | — |
| Plugin SDK (`Rule`/`Schema`/`Validator`/`Exporter`) | yes | no | no | plugins |
| Live credential verification | no | no | yes | — |
| Git history scanning | no | yes | yes | — |

---

## Security

> [!IMPORTANT]
> Reports are **redacted by default** (masked value + length, never plaintext unless `--show-secrets` is passed). Baseline files store only SHA-256 fingerprints. The core scanner makes **zero outbound network calls**.

To report a security vulnerability, please open a private GitHub Security Advisory.

---

## Contributing & Verification

```bash
pip install -e ".[dev]"
pytest -q                                        # full unit, integration & fuzz test suite
ruff check . && ruff format --check .            # zero-warning lint & formatting
logspecter selftest                              # recall & zero-false-positive self-test
python bench/compare_scanners.py --seed 2026     # reproducible comparison benchmark
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [`good first issue`](https://github.com/Jeffy123-zhu/logspecter/labels/good%20first%20issue).

<div align="center">
  <h3>Contributors</h3>
  <a href="https://github.com/CodeByPeace"><img src="https://github.com/CodeByPeace.png?size=60" width="60" height="60" alt="CodeByPeace" /></a>
  <a href="https://github.com/st0rm-bless3d"><img src="https://github.com/st0rm-bless3d.png?size=60" width="60" height="60" alt="st0rm-bless3d" /></a>
  <a href="https://github.com/Triple-S-Sajjad"><img src="https://github.com/Triple-S-Sajjad.png?size=60" width="60" height="60" alt="Triple-S-Sajjad" /></a>
  <a href="https://github.com/cnYui"><img src="https://github.com/cnYui.png?size=60" width="60" height="60" alt="cnYui" /></a>
  <br/><br/>
  <sub>Licensed under the <a href="LICENSE">Apache-2.0 License</a>.</sub>
</div>
