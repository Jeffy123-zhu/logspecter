# Black Hat Arsenal CFP Submission Pack — LogSpecter

> Copy-paste ready submission material for Black Hat Arsenal (USA / Europe / Asia).
> Target tracks: **Cloud Security**, **DFIR / Incident Response**, **DevSecOps**, **AI / LLM Security**.

---

## Tool Name
**LogSpecter** — Schema-Aware Cloud Log Secret Scanner, SpecterQL & Multi-Cloud Blast-Radius Engine

## Repository / Homepage
- GitHub: `https://github.com/Jeffy123-zhu/logspecter`
- PyPI: `https://pypi.org/project/logspecter/`
- BlackArch Linux: `https://github.com/BlackArch/blackarch/tree/master/packages/logspecter`
- Official MCP Registry: `io.github.Jeffy123-zhu/logspecter`
- License: Apache-2.0

## Short Abstract (<= 150 words)
Repository secret scanners like Gitleaks and TruffleHog were built for Git commits—not multi-gigabyte cloud audit logs. When pointed at AWS CloudTrail, Kubernetes Audit, GCP Cloud Logging, or Azure Activity dumps, naive scanners OOM, choke on ReDoS traps, lose JSON field context, and cannot tell responders whether a leaked key was actually abused.

**LogSpecter** is a zero-network, open-source Python security engine that streams multi-gigabyte plain and compressed logs (`.gz`/`.bz2`/`.xz`/`stdin`) under a flat ~35 MiB memory ceiling at 55 MiB/s. Using regex AST literal extraction (`ScreenTree`), static ReDoS auditing, and Shannon entropy heuristics, it pinpoints the exact JSON path and cloud identity behind each leak, supports ad-hoc hunting via a zero-dependency query language (**SpecterQL**), correlates leaked keys against downstream multi-cloud audit logs to compute a deterministic **0–100 Blast-Radius score**, and runs as an offline **MCP server** to redact secrets before they reach AI coding agents.

---

## Detailed Description (for CFP Reviewers)

### The Problem
Cloud environments emit tens of gigabytes of nested JSON logs daily. When credentials leak into request payloads, headers, or debug dumps:
1. **OOM & Zip-Bomb Exposure**: Loading large `.json.gz` dumps into memory crashes incident-response laptops and CI runners.
2. **Context Blindness**: Getting *"suspicious string on line 800"* forces manual jq/grep forensics to discover *which IAM principal*, *which API call*, and *which JSON key path* leaked the secret.
3. **No Post-Leak Impact Triage**: Finding a leaked key does not answer the urgent DFIR question: *did an attacker already use this key for `AssumeRole`, `CreateServiceAccountKey`, `ClusterRoleBinding`, or `GetSecretValue`?*
4. **AI Agent Leakage**: Developers routinely paste raw logs into LLM assistants, accidentally exfiltrating live production credentials.

### What LogSpecter Does Differently
1. **55 MiB/s Pure-Python Streaming + Anti-OOM**: Line-aligned `mmap` and bounded-window multiprocessing keep RSS flat (~35 MiB whether scanning 256 MiB or 30 GiB), backed by giant-line caps and decompression-ratio circuit breakers.
2. **Regex AST Prefilter (`ScreenTree`) + Static ReDoS Auditor**: Extracts mandatory literals and prefix widths directly from rule ASTs to reject clean 8 MiB chunks in ~2.5 ms, while statically rejecting vulnerable nested-quantifier rules (`rules validate --strict-redos`).
3. **Cloud-Native Schema Context**: Uses `orjson` recursive flattening to emit actionable coordinates across **AWS CloudTrail**, **Kubernetes Audit**, **GCP Cloud Logging**, **Azure Activity Log**, **ECS**, and **Logback/Log4j2 MDC**.
4. **SpecterQL**: Zero-dependency, fuzz-tested KQL/SQL pipeline language (`FIND findings WHERE severity >= "high" AND cloud.schema == "aws-cloudtrail" | GROUP BY cloud.actor, rule_id | LIMIT 10`).
5. **Multi-Cloud Blast-Radius Engine**: Correlates leaked credentials against downstream AWS CloudTrail, Kubernetes Audit, GCP Cloud Logging, and Azure Activity Log events over a configurable time window (`30m`/`24h`/`7d`) to output a deterministic 0–100 risk grade, chronological attack timeline, and Enterprise SARIF 2.1.0 with `relatedLocations`.
6. **Offline MCP Server & Optional Multi-Agent Governance**: Zero-dependency stdio MCP server (`logspecter mcp`) for Claude Code / Cursor / Antigravity to scan, redact, query, and run blast-radius locally, plus optional deterministic Critic evidence validation and EngagementPolicy scope gating (`--enable-platform-tools`).

---

## Live Demo Plan (30-Minute Arsenal Station Flow)

1. **Minute 0–5 — High-Speed Flat-Memory Scan**: Stream a 1 GiB compressed CloudTrail + K8s Audit corpus live (`logspecter scan ... --stats`) while showing `~35 MiB` RSS and exact JSON path + actor output.
2. **Minute 5–12 — ReDoS Resistance & Head-to-Head Benchmark**: Run `python bench/compare_scanners.py --seed 2026` live, demonstrating `F1 = 1.000` (48/0/0) and `37 ms` ReDoS trap immunity.
3. **Minute 12–20 — Multi-Cloud Blast-Radius Forensics**: Run `logspecter blast-radius` across synthetic AWS CloudTrail, K8s Audit, GCP Cloud Logging, and Azure Activity logs to produce an instant 0–100 risk grade, anomalous IP spread, and chronological attack timeline in Markdown and SARIF 2.1.0.
4. **Minute 20–26 — SpecterQL Live Hunting**: Execute interactive pipeline queries over findings and raw cloud events (`FIND events WHERE ... | GROUP BY ...`).
5. **Minute 26–30 — Offline MCP Guardrail for AI Agents**: Trigger `redact_text`, `scan_path`, and `review_evidence` from an MCP client to demonstrate local zero-telemetry secret redaction before LLM prompts.

---

## Key Takeaways for Attendees
- A ready-to-deploy, zero-network CLI/GitHub Action/Docker/BlackArch tool for cloud log secret triage and DFIR blast-radius correlation.
- Concrete techniques for achieving ~55 MiB/s regex scanning in pure Python via regex AST literal extraction and prefix-tree (`ScreenTree`) chunk pruning.
- How to protect AI coding/SOC workflows from accidental secret leakage using a local stdio MCP redaction server.

---

## Speaker Bio (Edit Before Submitting)
**Runze Zhu** is a cybersecurity researcher at Rochester Institute of Technology and the creator of LogSpecter. His work focuses on cloud-native secret detection, automated incident response, and deterministic guardrails for AI security agents.
