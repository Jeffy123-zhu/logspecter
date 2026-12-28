# README benchmark: 30 high-star repositories (2026-12-27)

Snapshot collected from the GitHub REST API (`stargazers_count`) and each repository's default-branch README via `raw.githubusercontent.com`. Badge counts are inline status/version badges outside fenced code blocks (approximate, counted mechanically).

| # | Repository | Stars | Language | README lines | Inline badges | Main README pattern |
| ---: | :--- | ---: | :--- | ---: | ---: | :--- |
| 1 | [torvalds/linux](https://github.com/torvalds/linux) | 258,116 | C | 169 | 0 | Minimal plain-text README; delegates details to official docs. |
| 2 | [facebook/react](https://github.com/facebook/react) | 251,674 | JavaScript | 79 | 5 | Tagline, small badge row, install, docs, examples, contributing. |
| 3 | [ollama/ollama](https://github.com/ollama/ollama) | 191,625 | Go | 359 | 0 | Product pitch and `ollama run` commands first; no badge wall. |
| 4 | [huggingface/transformers](https://github.com/huggingface/transformers) | 170,421 | Python | 195 | 8 | Model-first task examples, then install/setup links. |
| 5 | [open-webui/open-webui](https://github.com/open-webui/open-webui) | 162,262 | Svelte | 135 | 9 | Screenshots/demo video, one-line quick start, related resources. |
| 6 | [langchain-ai/langchain](https://github.com/langchain-ai/langchain) | 151,262 | Python | 81 | 4 | Short value prop, install snippet, ecosystem/resource links. |
| 7 | [vercel/next.js](https://github.com/vercel/next.js) | 144,130 | JavaScript | 51 | 4 | Thin entry page: getting started, docs, community. |
| 8 | [golang/go](https://github.com/golang/go) | 138,667 | Go | 43 | 0 | Very short landing page pointing to docs and install. |
| 9 | [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | 127,944 | Go | 101 | 1 | Quick start for users and developers, support/governance links. |
| 10 | [electron/electron](https://github.com/electron/electron) | 124,688 | C++ | 100 | 1 | Install, platform support, learning resources, docs. |
| 11 | [rust-lang/rust](https://github.com/rust-lang/rust) | 122,292 | Rust | 80 | 0 | Why Rust, quick start, contributing, help links. |
| 12 | [denoland/deno](https://github.com/denoland/deno) | 109,110 | Rust | 117 | 6 | Install command, first program, modest badge row. |
| 13 | [fastapi/fastapi](https://github.com/fastapi/fastapi) | 105,807 | Python | 534 | 4 | Long README, but requirements/install/example are easy to find. |
| 14 | [oven-sh/bun](https://github.com/oven-sh/bun) | 97,597 | Rust | 450 | 3 | Install script first; quick links and concise examples. |
| 15 | [astral-sh/uv](https://github.com/astral-sh/uv) | 93,953 | Rust | 327 | 3 | Highlights, installation, features; few but meaningful badges. |
| 16 | [mermaid-js/mermaid](https://github.com/mermaid-js/mermaid) | 91,663 | TypeScript | 501 | 15 | Many badges, but live examples and syntax content carry the page. |
| 17 | [ansible/ansible](https://github.com/ansible/ansible) | 72,167 | Python | 108 | 6 | Design principles, usage, communication and contribution links. |
| 18 | [scikit-learn/scikit-learn](https://github.com/scikit-learn/scikit-learn) | 68,765 | Python | 218 | 11 | Badge wall plus installation and documentation links. |
| 19 | [vuejs/core](https://github.com/vuejs/core) | 55,565 | TypeScript | 61 | 3 | Getting started, sponsors, support, contribution. |
| 20 | [astral-sh/ruff](https://github.com/astral-sh/ruff) | 52,259 | Rust | 455 | 6 | Testimonials, table of contents, install, rules; rich but navigable. |
| 21 | [pandas-dev/pandas](https://github.com/pandas-dev/pandas) | 50,985 | Python | 44 | 12 | Badge wall as a launchpad to docs and ecosystem. |
| 22 | [cli/cli](https://github.com/cli/cli) | 47,856 | Go | 123 | 0 | Installation and documentation links; no badge clutter. |
| 23 | [psf/black](https://github.com/psf/black) | 42,354 | Python | 232 | 11 | Install/usage, style examples, configuration, testimonials. |
| 24 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 41,437 | Go | 148 | 5 | Quick start, FAQ, docs/community links. |
| 25 | [pola-rs/polars](https://github.com/pola-rs/polars) | 40,933 | Rust | 196 | 5 | Vertical pitch, runnable examples, performance, install. |
| 26 | [docker/compose](https://github.com/docker/compose) | 39,581 | Go | 93 | 6 | Table of contents, install/usage, docs. |
| 27 | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | 32,192 | Go | 631 | 5 | Getting started, usage, configuration and exit codes in detail. |
| 28 | [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) | 30,386 | Go | 933 | 2 | Very long reference README with 34 H2 sections; badges are not the focus. |
| 29 | [semgrep/semgrep](https://github.com/semgrep/semgrep) | 18,554 | C | 238 | 9 | Badges, one-line install, docs and community. |
| 30 | [anchore/grype](https://github.com/anchore/grype) | 13,555 | Go | 102 | 7 | Features, installation, basic usage, contributing. |

## Aggregate observations

- **2.95M combined stars.** Median README length: **148 lines**; mean: **230 lines**. 430 lines is long but within range for feature-rich developer tools (Ruff 455, Gitleaks 631, TruffleHog 933).
- **Most top repositories keep badges restrained.** Median inline badges: **5**; mean: **5**. 22/30 use six or fewer; the top 10 by stars average **3.2**. Only two READMEs have more than ten inline badges, and both (Mermaid, pandas) pair them with a doc-portal-style page.
- **No correlation between badge count and stars.** The highest-star repos often use 0–5 badges, mostly dynamic build/version signals. Static self-awarded badges are rare at the top.
- **Install/quick start is early.** React, uv, Bun, Ollama, LangChain, FastAPI, Deno, and others make the first runnable command available immediately or right after a short pitch. LogSpecter originally placed a large benchmark table before Quick Start.
- **Project length is acceptable when navigation is clear.** Ruff and Mermaid use an explicit table of contents; FastAPI, Gitleaks, and TruffleHog rely on clear H2 sections. LogSpecter's centered anchor nav plus H2 sections already serves this purpose.
- **Visual proof matters.** FastAPI, Open WebUI, Mermaid, and similar projects use real screenshots/demos. LogSpecter's real light/dark captures are a strength; keep them.

## What was changed in LogSpecter after this benchmark

1. **Curated the top badge row** to authoritative/health signals: PyPI version, Python versions, CI, OpenSSF Best Practices, OpenSSF Scorecard, SonarCloud Quality Gate, DOI, license. Moved PyPI downloads, BlackArch, MCP Registry, Glama, GitHub Marketplace, and SLSA to a clearly separated "Distribution & provenance" section.
2. **Moved Quick Start directly under the hero.** The detailed benchmark now follows the highlights instead of blocking first-run instructions.
3. **Refreshed benchmark data** from a real `python bench/compare_scanners.py --seed 2026` run (LogSpecter 1.2.4, TruffleHog 3.100.1) and made skipped competitors explicit instead of silently omitting them. Updated the stale benchmark SVG numbers too.
4. **Removed inaccurate/stale claims**: "zero-dependency" MCP server wording (it still uses core runtime deps), stale test-count comments, and old 1.2.2 benchmark numbers. Added the missing `pywebview` dependency to the `platform` extra so the documented native desktop launch is installable from the extra alone.
5. **Fixed the failing health signals**: CI lint/test failures and actionable SonarCloud findings (see the accompanying commits). Badges are only useful when the underlying status is real.
