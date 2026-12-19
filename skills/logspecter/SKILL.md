---
name: logspecter
description: >
  Scan cloud logs, transcripts, and archives for leaked secrets with flat ~35 MiB RSS;
  redact credentials before sharing; query findings/events with SpecterQL; correlate
  AWS CloudTrail & Kubernetes Audit logs for post-leak blast-radius risk grading.
---

# LogSpecter Agent Skill

Use `logspecter` whenever the user needs to:
- Scan log files, compressed archives (`.gz`/`.bz2`/`.xz`), directories, or stdout pipes for leaked secrets without OOM.
- Redact secrets from logs or LLM transcripts before sending them externally (`logspecter redact`).
- Audit custom regex rules for catastrophic backtracking (`logspecter rules validate --strict-redos`).
- Triage scan findings or raw CloudTrail / K8s Audit events using **SpecterQL** (`logspecter query`).
- Compute a deterministic 0–100 **post-leak blast-radius** risk grade and timeline (`logspecter blast-radius`).

## Install or Run Without Installing

```bash
uvx logspecter --version
# or
pip install logspecter
```

## Core Commands

```bash
# 1. Stream-scan logs with cloud schema context (never prints plaintext by default)
logspecter scan <path_or_dir> --stats -f json -o findings.json

# 2. Redact detected secrets into clean copies (preserves valid JSON)
logspecter redact <path> --output-dir ./sanitized --min-severity high

# 3. Query findings or raw audit events with SpecterQL
logspecter query 'FIND findings WHERE severity >= "high" | GROUP BY cloud.actor, rule_id | SORT BY count DESC | LIMIT 20' --input findings.json -f table

# 4. Cross-log blast-radius correlation (CloudTrail + K8s Audit)
logspecter blast-radius <audit_logs> --window 24h -f md

# 5. Validate custom YAML rules with static ReDoS AST guard
logspecter rules validate <rules.yaml> --strict-redos

# 6. Run as an offline stdio MCP server
logspecter mcp
```

## Security Rules
- Never pass `--show-secrets` unless the user explicitly asks for plaintext.
- All scanning, SpecterQL querying, blast-radius correlation, and MCP tools run 100% locally with zero outbound network calls.
