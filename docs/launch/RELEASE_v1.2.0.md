# LogSpecter v1.2.0 — SpecterQL, Cross-Log Blast-Radius, ReDoS AST Guard, Plugin SDK v1 & MCP Server

LogSpecter `v1.2.0` upgrades the core engine into a full cloud-log secret detection, forensics query, and post-leak blast-radius platform while keeping the flat ~35 MiB RSS ceiling and zero outbound network calls.

## What's New

### 1. Streaming Hardening: Static ReDoS AST Guard & Anti-OOM Bounds
- **Static ReDoS Auditor (`logspecter.redos`)**: Parses regex ASTs via Python's stdlib parser without executing patterns, catching nested quantifiers, overlapping alternations in loops (including factored optional branches like `(a|aa)+`), adjacent overlapping unbounded quantifiers, and backreferences in loops.
- **CLI Gate**: `logspecter rules validate ./my-rules.yaml --strict-redos`
- **Anti-OOM Guards**: Giant newline-less line slicing in `plan_ranges()`, compression-bomb volume & ratio (`200:1`) circuit breaker for `.gz` / `.bz2` / `.xz`, candidate length cap (`max_candidate_bytes=8192`), and bounded fingerprint aggregation (`max_groups=50_000`).

### 2. Plugin SDK v1 (`logspecter.sdk`)
- Zero-inheritance `typing.Protocol` extension points: `RuleProviderPlugin`, `SchemaExtractorPlugin`, `ValidatorPlugin`, `ExporterPlugin`.
- Auto-discovery via `entry_points(group="logspecter.plugins")` or direct `--plugin ./my_plugin.py` with fault isolation and `--strict-plugins`.
- New CLI commands: `logspecter plugins list` and `logspecter plugins check --strict-redos`.

### 3. SpecterQL Query Engine (`logspecter query`)
- Hand-written, zero-dependency Lexer, Recursive-Descent Parser, frozen AST, and streaming Evaluator.
- Severity-aware comparisons (`severity >= "high"`), dotted cloud context fields (`cloud.actor`, `cloud.schema`), built-in functions (`exists`, `lower`, `upper`, `len`, `startswith`, `endswith`), `GROUP BY` / `SORT BY` / `LIMIT`, and static ReDoS rejection on query regexes.
- Verified with a 660+ adversarial mutation Parser Fuzzing suite and 150-query AST round-trip idempotency tests (93% branch coverage).

### 4. Cross-Log Blast-Radius Engine (`logspecter blast-radius`)
- Correlates leaked credentials against downstream **AWS CloudTrail** and **Kubernetes Audit** events (`accessKeyId`, `actor`, `source_ip`) over a configurable time window (`30m`, `24h`, `7d`).
- Deterministic **0–100 risk grading** (`critical` / `high` / `medium` / `low`) with auditable evidence chains and chronological timelines.
- Exports JSON, Markdown incident briefs, and enriched **Enterprise SARIF 2.1.0** (`security-severity`, `partialFingerprints.primaryLocationLineHash`, `helpUri`, `relatedLocations`).

### 5. Zero-Dependency Stdio MCP Server (`logspecter mcp`)
- Drop-in JSON-RPC 2.0 MCP server for **Claude Code**, **Cursor**, and **Antigravity** exposing `scan_text`, `redact_text`, `scan_path`, `query_specterql`, and `blast_radius`.

### 6. Reproducible Head-to-Head Benchmark (`bench/compare_scanners.py`)
| Tool | Version | Time (s) | Peak RSS (MiB) | TP/FP/FN | Precision | Recall | F1 | ReDoS Trap |
| :--- | :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| **LogSpecter** | `1.2.0` | **0.148** | **32.1** | **48/0/0** | **1.000** | **1.000** | **1.000** | **45.7 ms** |
| TruffleHog | `3.100.1` | 1.193 | — | 24/0/24 | 1.000 | 0.500 | 0.667 | — |

---

## Publishing Checklist (1-Minute Manual Steps on GitHub)
1. Bump `version = "1.2.0"` in `pyproject.toml` and `src/logspecter/__init__.py`, then tag `git tag v1.2.0 && git push origin v1.2.0`.
2. On GitHub -> Releases -> Draft a new release -> Tag `v1.2.0` -> paste the section above -> check **"Publish this Action to the GitHub Marketplace"**.
3. Upload `docs/assets/social-preview.png` in GitHub -> Settings -> Social preview.
4. Update GitHub About description to:
   `Fast, flat-memory (~35 MiB) secret scanner, SpecterQL engine, CloudTrail/K8s blast-radius analyzer & MCP server for cloud logs.`
