# English Launch Posts (Show HN & Reddit)

## 1. Hacker News (Show HN)

**Title:**
`Show HN: LogSpecter – 55 MiB/s flat-memory secret scanner, SpecterQL & blast-radius engine for cloud logs`

**URL:**
`https://github.com/Jeffy123-zhu/logspecter`

**First Comment (Author Context):**
Hi HN,

I built LogSpecter because existing secret scanners (Gitleaks, TruffleHog) are great for Git repositories, but break down when you throw a 20 GB CloudTrail or Kubernetes Audit log archive at them:

1. They treat logs as flat text, telling you "suspicious token on line 81421" instead of *which IAM user*, *which API call*, and *which nested JSON path* leaked it.
2. Regex-only rules fire constantly on base64 cursors, trace IDs, and JWT payloads.
3. Naive line-by-line Python scanners run at ~3 MiB/s and OOM on multi-GB `.gz` logs.

A few engineering choices that worked surprisingly well in pure Python:
- **Bytes end-to-end + regex AST prefiltering (`prefilter.py`)**: We statically extract mandatory literals from every rule's regex AST and merge them into a `ScreenTree` trie. Clean 8 MiB chunks are rejected in ~2.5 ms; throughput jumped from 3.4 MiB/s to 12.4 MiB/s per core (55 MiB/s on 8 workers) with a flat ~35 MiB RSS ceiling whether scanning 256 MiB or 1 GiB+.
- **Static ReDoS AST Guard + Anti-OOM (`redos.py`, `ingest.py`)**: Rules and query regexes are statically audited for nested quantifiers, overlapping alternations in loops, and backrefs before running; compressed streams have a 200:1 zip-bomb circuit breaker.
- **SpecterQL (`logspecter query`)**: A small zero-dependency Lexer/Parser/Streaming Evaluator (fuzz-tested with 660+ mutated inputs) so you can triage findings or raw events with pipes like `FIND findings WHERE severity >= "high" | GROUP BY cloud.actor | SORT BY count DESC`.
- **Cross-Log Blast-Radius (`logspecter blast-radius`)**: Correlates leaked AWS Access Keys / K8s tokens against downstream CloudTrail & K8s Audit events (`AssumeRole`, `GetSecretValue`, `clusterrolebindings`, anomalous source IPs) to output a deterministic 0-100 risk score and SARIF 2.1.0 `relatedLocations`.
- **Zero-dep stdio MCP Server (`logspecter mcp`)**: Lets Claude Code / Cursor scan or redact transcripts locally with zero outbound network calls.

Reproducible benchmark on our seeded 4-format corpus (`python bench/compare_scanners.py --seed 2026`, 48 planted secrets + 40 hard negatives):
- LogSpecter 1.1.0: 0.148s, 32.1 MiB RSS, 48/0/0 (F1 1.000), ReDoS trap 45.7 ms
- TruffleHog 3.100.1: 1.193s, 24/0/24 (F1 0.667)

Apache-2.0, OpenSSF Best Practices passing, 500+ tests across Linux/macOS/Windows. Would love feedback on false positives, CloudTrail/K8s correlation heuristics, or rules you'd want supported.

---

## 2. Reddit (`r/netsec`, `r/cybersecurity`, `r/devops`, `r/Python`)

**Title (`r/netsec` / `r/devops`):**
`LogSpecter: Schema-aware secret scanner for multi-GB CloudTrail/K8s logs (~35 MiB flat RSS) with SpecterQL, Blast-Radius correlation, and an offline MCP server`

**Body:**
Most secret scanners are built for Git repos, not multi-gigabyte cloud audit logs. I built **LogSpecter** (Apache-2.0, Python 3.10+) specifically for streaming production logs and triaging leaks with cloud context:

- **Cloud context, not just line numbers**: Parses CloudTrail, GCP Cloud Logging, K8s Audit, Azure Activity, ECS, and Logback MDC (including nested JSON-inside-JSON strings) via `orjson`.
- **Flat ~35 MiB RSS + Anti-OOM / ReDoS guardrails**: Line-aligned `mmap` chunks, zip-bomb ratio circuit breaker, and static regex AST ReDoS auditing (`logspecter rules validate --strict-redos`).
- **SpecterQL (`logspecter query`)**: Zero-dependency query language for triaging findings or raw audit events.
- **Blast-Radius (`logspecter blast-radius`)**: Correlates leaked keys against downstream CloudTrail/K8s Audit events (`AssumeRole`, `GetSecretValue`, `clusterrolebindings`, anomalous IPs) into a 0-100 risk grade + Markdown brief + Enterprise SARIF 2.1.0 (`relatedLocations`).
- **Offline MCP Server (`logspecter mcp`)**: Scan or redact text/logs directly from Claude Code or Cursor with zero outbound network calls.

Benchmark (`python bench/compare_scanners.py --seed 2026`, 48 secrets + 40 hard negatives):
- LogSpecter: `0.148s`, `32.1 MiB RSS`, `48/0/0` (`F1 1.000`)
- TruffleHog `3.100.1`: `1.193s`, `24/0/24` (`F1 0.667`)

Repo: https://github.com/Jeffy123-zhu/logspecter (`pip install logspecter`)
