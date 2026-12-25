---
title: 'LogSpecter: A Schema-Aware Secret Scanner, Query Engine, and Blast-Radius Analyzer for Multi-Gigabyte Cloud Logs'
tags:
  - Python
  - cybersecurity
  - DevSecOps
  - DFIR
  - cloud security
  - secret scanning
  - log analysis
authors:
  - name: Runze Zhu
    orcid: 0009-0007-8441-9595
    affiliation: 1
affiliations:
  - name: Rochester Institute of Technology, United States
    index: 1
date: 24 December 2026
bibliography: paper.bib
---

# Summary

Cloud platforms generate multi-gigabyte streams of structured JSON audit and application logs (e.g., AWS CloudTrail, Kubernetes Audit, GCP Cloud Logging, and Azure Activity Log). Accidental credential exposure in these logs is a high-impact security incident, yet existing secret scanners are primarily designed for source code repositories rather than streaming cloud telemetry. `LogSpecter` is an open-source, zero-network Python security engine that scans multi-gigabyte plain and compressed log archives (`.gz`, `.bz2`, `.xz`, `stdin`) under a flat ~35–50 MiB memory ceiling. Beyond locating raw credential strings, it parses nested JSON structures to report exact schema paths and cloud identity context, provides a zero-dependency query language (`SpecterQL`), and correlates leaked credentials against downstream multi-cloud audit events to compute a deterministic 0–100 post-leak blast-radius score.

# Statement of need

Security engineers, incident responders (DFIR), and DevSecOps pipelines routinely audit large log dumps for accidentally logged API keys, session tokens, database URIs, and private keys. Applying repository-focused tools to cloud logs exposes three operational gaps:

1. **Memory exhaustion and archive hazards**: Naively loading multi-gigabyte JSONL or compressed archives causes out-of-memory failures, while untrusted compressed logs expose scanners to decompression bombs and pathological single-line payloads.
2. **Context loss and false-positive noise**: Plain-text line matches lack the JSON coordinate (`requestParameters.headers.Authorization`) and cloud identity (`AWS IAM User`, `GCP Principal`, `K8s ServiceAccount`) needed for rapid triage. Conversely, unconstrained regular expressions suffer from both false positives on UUIDs/hashes and catastrophic backtracking (ReDoS) on adversarial log lines.
3. **Lack of post-leak impact correlation**: Detecting a leaked key in line 800 does not answer the primary incident-response question: *was the credential subsequently used for privilege escalation or sensitive data access?*

`LogSpecter` addresses all three gaps in a single deterministic, offline tool distributed via PyPI, BlackArch Linux, GitHub Actions, Docker, and the Official Model Context Protocol (MCP) Registry.

# State of the field

Widely used open-source secret scanners include Gitleaks [@gitleaks], TruffleHog [@trufflehog], and Yelp's `detect-secrets` [@detectsecrets]. These tools excel at scanning Git commit history, pull requests, and source trees (with TruffleHog additionally supporting live online credential verification). However, none of them natively combine flat-memory streaming over multi-gigabyte compressed cloud logs, cloud-schema identity and JSON-path extraction across AWS/GCP/Kubernetes/Azure, static regex AST ReDoS auditing, a built-in pipeline query language, and cross-log temporal blast-radius scoring. `LogSpecter` complements repository scanners by targeting the cloud-log and incident-response layer while exporting Enterprise SARIF 2.1.0 [@sarif210] for seamless integration into GitHub Code Scanning and SIEM pipelines.

# Software architecture

`LogSpecter` is organized into a modular, zero-network core (`typer`, `rich`, `PyYAML`, `orjson` with automatic standard-library `json` fallback):

- **Streaming ingest and anti-OOM (`ingest.py`, `engine.py`)**: Line-aligned `mmap` and bounded-window multiprocessing keep worker RSS near ~35 MiB regardless of corpus size, guarded by giant-line caps and decompression-ratio circuit breakers.
- **AST-driven prefilter and ReDoS guard (`prefilter.py`, `redos.py`, `scanner.py`, `entropy.py`)**: Static analysis of each rule's regex AST extracts mandatory literals and prefix widths, merges them into prefix-tree (`ScreenTree`) regexes that reject clean 8 MiB chunks in ~2.5 ms, and audits rules against nested quantifiers and overlapping loops before scanning. Candidates pass Shannon entropy [@shannon1948], charset coverage, base64 decode-back, and placeholder gates.
- **Cloud schema extraction (`cloud.py`, `structured.py`)**: Recursive `orjson` flattening recovers exact dot-notation JSON paths and normalized actor/action/resource/region/IP context for AWS CloudTrail, GCP Cloud Logging, Kubernetes Audit, Azure Activity Log, Elastic Common Schema (ECS), and JVM JSON logs.
- **SpecterQL (`specterql/`)**: A hand-written, zero-dependency Lexer, Parser, and streaming Evaluator (`FIND ... WHERE ... | GROUP BY ... | SORT BY ... | LIMIT ...`) hardened with token, AST-depth, and regex-ReDoS caps and validated by fuzzing.
- **Multi-cloud Blast-Radius (`blast_radius/`)**: Correlates leaked credentials against downstream AWS CloudTrail, Kubernetes Audit, GCP Cloud Logging, and Azure Activity Log events over a configurable time window (`30m`, `24h`, `7d`) to produce a deterministic 0–100 risk score, chronological attack timeline, and SARIF `relatedLocations`.
- **Plugin SDK and MCP Server (`sdk/`, `mcp_server.py`)**: `typing.Protocol`-based extension hooks (`RuleProvider`, `SchemaExtractor`, `Validator`, `Exporter`) and a zero-dependency stdio MCP server allow local AI coding and SOC agents to scan and redact logs without outbound telemetry.

# Evaluation and reproducibility

`LogSpecter` ships with a deterministic seeded benchmark harness (`bench/compare_scanners.py --seed 2026`) containing 48 planted secrets across four log formats, 40 hard negatives (UUIDs, SHA-256 digests, placeholders, benign high-entropy tokens), and pathological ReDoS trap lines. On this corpus (`v1.2.2`, CPython 3.12), `LogSpecter` achieves `Precision = 1.000`, `Recall = 1.000`, and `F1 = 1.000` in `0.122 s` with `32.2 MiB` peak RSS and `37.0 ms` on the ReDoS trap, compared to `F1 = 0.667` (`1.081 s`) for TruffleHog `3.100.1`. On a 1 GiB synthetic CloudTrail and application log corpus (`8` workers), `LogSpecter` sustains `55.0 MiB/s` with `43 MiB` main RSS and `35 MiB` peak worker RSS. The test suite contains 620+ unit, integration, fuzz, and contract tests verified across Linux, macOS, and Windows on Python 3.10–3.13.

# Acknowledgements

We acknowledge the open-source cybersecurity community and project contributors for testing, rule feedback, and packaging support across PyPI, BlackArch Linux, and the MCP ecosystem.

# References
