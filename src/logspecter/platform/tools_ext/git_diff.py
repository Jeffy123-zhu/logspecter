"""Git 增量变更审查、凭据扫描与安全补丁语义分析插件（git_diff）。

在现有 Diff 新增行高熵/规则密钥扫描基础上，新增：
1. 面向核心开源组件最新 Commit 的拉取与差异提取（支持 ``fetch_latest`` / ``recent_commits``）；
2. 仅保留涉及 ``auth_access``（鉴权逻辑）、``path_routing``（路径校验）、
   ``deserialization``（反序列化）、``parser``（数据解析器）四类安全敏感 Hunk；
3. 交由 LLM 判断是否属于安全缺陷修复（Security Fix）或潜在逻辑回归（未配置 LLM 时自动降级启发式摘要）；
4. 自动检索内部资产库匹配目标并持久化至 ``patch_audit_records``。
"""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, ClassVar

from logspecter.platform.llm_client import LLMClient, _parse_json_response
from logspecter.platform.tools import BaseCLITool, ToolContext, redact_text_with_logspecter
from logspecter.redact import fingerprint
from logspecter.rules import load_ruleset
from logspecter.scanner import Scanner, ScanOptions

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

_SECURITY_DOMAIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "auth_access",
        re.compile(
            r"\b(?:auth(?:enticat\w*|oriz\w*)?|rbac|acl|permission\w*|privilege\w*|role\w*|"
            r"jwt|oauth2?|oidc|saml|sso|session\w*|csrf|xsrf|token\w*|verify_?token|"
            r"require_?auth|is_?admin|current_?user|principal|subject|tenant|impersonat\w*|"
            r"access_?control|guard|middleware|login|logout|revoke)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "path_routing",
        re.compile(
            r"(?:\.\./|\.\.\\|%2e%2e|;[/\\]|"
            r"\b(?:path|filepath|realpath|abspath|normpath|canonical\w*|normalize\w*|"
            r"sanitize_?path|safe_?join|os\.path\.join|pathlib|resolve|traversal|"
            r"redirect(?:_uri|_url)?|return_?url|next_?url|allowlist|whitelist|cors|"
            r"x-forwarded-(?:for|host|proto)|host_?header|router|route|urljoin|urlparse)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "deserialization",
        re.compile(
            r"\b(?:pickle|cPickle|unpickle|yaml\.(?:load|unsafe_load|full_load)|"
            r"marshal\.loads?|jsonpickle|shelve|ObjectInputStream|readObject|readResolve|"
            r"unserialize|__wakeup|__destruct|BinaryFormatter|LosFormatter|SoapFormatter|"
            r"enableDefaultTyping|activateDefaultTyping|TypeNameHandling|Kryo|"
            r"fastjson|ParserConfig|autoType|deserializ\w*|serdes?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "parser",
        re.compile(
            r"\b(?:xml|etree|ElementTree|minidom|pulldom|lxml|SAXParser|DocumentBuilder|"
            r"XMLReader|TransformerFactory|SchemaFactory|xxe|resolve_entities|no_network|"
            r"svg|html_?parser|BeautifulSoup|DOMParser|sanitiz\w*|bleach|purify|"
            r"pdf|wkhtmltopdf|weasyprint|puppeteer|playwright|chromium|libreoffice|"
            r"imagemagick|ghostscript|jinja2?|template|render_template|spel|ognl|"
            r"tarfile|zipfile|extractall|multipart|content_disposition|mime)\b",
            re.IGNORECASE,
        ),
    ),
)

_MANIFEST_FILE_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pyproject.toml",
        "poetry.lock",
        "go.mod",
        "go.sum",
        "pom.xml",
        "cargo.toml",
        "gemfile",
        "composer.json",
    }
)


def parse_unified_diff_added_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """解析 unified diff，抽取所有新增行 ``(file_path, new_line_number, content)``。"""
    current_file = "<diff>"
    new_line = 0
    added: list[tuple[str, int, str]] = []

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            raw_path = line[4:].strip()
            if raw_path == "/dev/null":
                current_file = "/dev/null"
            elif raw_path.startswith("b/"):
                current_file = raw_path[2:]
            else:
                current_file = raw_path
            continue
        if line.startswith("--- ") or line.startswith("diff --git "):
            continue
        hunk_match = _HUNK_RE.match(line)
        if hunk_match:
            new_line = int(hunk_match.group(1))
            continue
        if line.startswith("+"):
            if current_file != "/dev/null":
                added.append((current_file, new_line, line[1:]))
            new_line += 1
        elif line.startswith("-") or line.startswith("\\"):
            continue
        else:
            new_line += 1

    return added


def parse_unified_diff_hunks(diff_text: str) -> list[dict[str, Any]]:
    """解析 unified diff 为结构化 Hunk 列表，保留增删行与上下文便于安全语义过滤。"""
    current_file = "<diff>"
    hunks: list[dict[str, Any]] = []
    active: dict[str, Any] | None = None
    new_line = 0

    def _flush() -> None:
        nonlocal active
        if active is not None:
            hunks.append(active)
            active = None

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            _flush()
            continue
        if line.startswith("--- "):
            continue
        if line.startswith("+++ "):
            _flush()
            raw_path = line[4:].strip()
            if raw_path == "/dev/null":
                current_file = "/dev/null"
            elif raw_path.startswith("b/"):
                current_file = raw_path[2:]
            else:
                current_file = raw_path
            continue
        hunk_match = _HUNK_RE.match(line)
        if hunk_match:
            _flush()
            new_line = int(hunk_match.group(1))
            active = {
                "file": current_file,
                "new_start_line": new_line,
                "added_lines": [],
                "removed_lines": [],
                "raw_lines": [line],
            }
            continue
        if active is None:
            continue
        active["raw_lines"].append(line)
        if line.startswith("+"):
            if current_file != "/dev/null":
                active["added_lines"].append((new_line, line[1:]))
            new_line += 1
        elif line.startswith("-"):
            active["removed_lines"].append(line[1:])
        elif not line.startswith("\\"):
            new_line += 1

    _flush()
    return hunks


def filter_security_semantic_hunks(diff_text: str) -> dict[str, Any]:
    """过滤 Diff，仅保留涉及 auth_access / path_routing / deserialization / parser 的代码 Hunk。"""
    hunks = parse_unified_diff_hunks(diff_text)
    security_hunks: list[dict[str, Any]] = []
    domain_counter: Counter[str] = Counter()
    manifest_changes: list[str] = []
    seen_manifests: set[str] = set()

    for hunk in hunks:
        file_path = str(hunk["file"])
        base_name = Path(file_path).name.lower()
        if (
            base_name in _MANIFEST_FILE_NAMES
            or base_name.startswith(("requirements", "dockerfile", "build.gradle"))
        ) and file_path not in seen_manifests:
            seen_manifests.add(file_path)
            manifest_changes.append(file_path)

        corpus_lines = [text for _, text in hunk["added_lines"]] + list(hunk["removed_lines"])
        corpus = f"{file_path}\n" + "\n".join(corpus_lines)
        matched_domains: list[str] = []
        for domain_name, pattern in _SECURITY_DOMAIN_PATTERNS:
            if pattern.search(corpus):
                matched_domains.append(domain_name)
                domain_counter[domain_name] += 1

        if not matched_domains:
            continue

        raw_preview = "\n".join(hunk["raw_lines"][:40])
        security_hunks.append(
            {
                "file": file_path,
                "start_line": int(hunk["new_start_line"]),
                "domains": matched_domains,
                "added_count": len(hunk["added_lines"]),
                "removed_count": len(hunk["removed_lines"]),
                "hunk_preview": redact_text_with_logspecter(raw_preview)[:1600],
            }
        )

    security_hunks.sort(
        key=lambda item: (len(item["domains"]), item["added_count"] + item["removed_count"]),
        reverse=True,
    )
    return {
        "total_hunks_scanned": len(hunks),
        "security_hunks_count": len(security_hunks),
        "security_domains_summary": dict(domain_counter),
        "dependency_manifest_changes": sorted(manifest_changes),
        "security_hunks": security_hunks[:30],
    }


def scan_added_lines(added_lines: list[tuple[str, int, str]]) -> list[dict[str, Any]]:
    """使用 LogSpecter 引擎仅扫描 diff 新增行，并精确映射回目标行号（全量脱敏）。"""
    if not added_lines:
        return []

    by_file: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for file_path, line_no, content in added_lines:
        by_file[file_path].append((line_no, content))

    scanner = Scanner(load_ruleset(), ScanOptions(decode_base64=True))
    findings: list[dict[str, Any]] = []

    for file_path, entries in by_file.items():
        payload_bytes = ("\n".join(text for _, text in entries) + "\n").encode(
            "utf-8", errors="replace"
        )
        chunk_res = scanner.scan_chunk(payload_bytes, source=file_path)
        for f in chunk_res.findings:
            idx = max(0, min(len(entries) - 1, f.local_line - 1))
            actual_line = entries[idx][0]
            findings.append(
                {
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "source": file_path,
                    "line": actual_line,
                    "secret_masked": f.secret_masked,
                    "fingerprint": fingerprint(f.rule_id, f.secret),
                    "entropy": round(f.entropy, 4),
                    "context": redact_text_with_logspecter(f.matched_context),
                }
            )
    return findings


def _heuristic_patch_triage(
    *,
    component_name: str,
    security_hunks: list[dict[str, Any]],
    domains_summary: dict[str, int],
    affected_version: str = "",
) -> dict[str, Any]:
    if not security_hunks:
        return {
            "llm_used": False,
            "is_security_fix": "no",
            "confidence": "high",
            "affected_version_hint": affected_version,
            "summary": "未在当前 Diff 中识别到鉴权、路径校验、反序列化或解析器相关的安全敏感变更。",
            "review_points": [],
        }
    domains = sorted(domains_summary.keys())
    files = list(dict.fromkeys(h["file"] for h in security_hunks))[:5]
    return {
        "llm_used": False,
        "is_security_fix": "possible_regression",
        "confidence": "medium",
        "affected_version_hint": affected_version,
        "summary": (
            f"组件 `{component_name}` 的增量变更命中 {len(security_hunks)} 处安全敏感代码段"
            f"（涉及领域: {', '.join(domains)}），建议结合上下文核查是否属于静默安全修复或鉴权/解析逻辑回归。"
        ),
        "review_points": [
            f"{h['file']}:{h['start_line']} ({','.join(h['domains'])})" for h in security_hunks[:8]
        ],
        "priority_files": files,
    }


def _evaluate_security_diff_with_llm(
    ctx: ToolContext,
    *,
    component_name: str,
    diff_mode: str,
    security_hunks: list[dict[str, Any]],
    domains_summary: dict[str, int],
    affected_version: str = "",
) -> dict[str, Any]:
    fallback = _heuristic_patch_triage(
        component_name=component_name,
        security_hunks=security_hunks,
        domains_summary=domains_summary,
        affected_version=affected_version,
    )
    if not security_hunks or getattr(ctx, "db", None) is None:
        return fallback

    try:
        cfg = ctx.db.get_active_llm_config()
        llm = LLMClient.from_config(cfg, db=ctx.db)
    except Exception:
        return fallback

    if not llm.enabled:
        return fallback

    hunks_payload = [
        {
            "file": h["file"],
            "start_line": h["start_line"],
            "domains": h["domains"],
            "preview": h["hunk_preview"][:900],
        }
        for h in security_hunks[:6]
    ]
    system_msg = (
        "You are a senior application security code reviewer. Analyze the provided security-sensitive "
        "git diff hunks (filtered for auth_access, path_routing, deserialization, parser). "
        "Return strict JSON only with keys: "
        '{"is_security_fix": "yes"|"possible_regression"|"no", '
        '"confidence": "high"|"medium"|"low", '
        '"affected_version_hint": "string", '
        '"summary": "concise Chinese/English technical summary", '
        '"review_points": ["file:line reason"]}.'
    )
    user_msg = json.dumps(
        {
            "component": component_name,
            "diff_mode": diff_mode,
            "affected_version_input": affected_version,
            "domains_summary": domains_summary,
            "hunks": hunks_payload,
        },
        ensure_ascii=False,
    )[:4800]

    async def _call_llm() -> dict[str, Any]:
        resp = await asyncio.wait_for(
            llm.chat_with_tools(
                [
                    {"role": "system", "content": system_msg},
                    {"role": "user", "content": user_msg},
                ],
                tools=[],
                conversation_id=ctx.conversation_id,
            ),
            timeout=20.0,
        )
        content = ""
        choices = getattr(resp, "choices", None) or []
        if choices:
            content = str(getattr(choices[0].message, "content", "") or "")
        parsed = _parse_json_response(content)
        verdict = str(parsed.get("is_security_fix") or "").strip().lower()
        if verdict not in {"yes", "possible_regression", "no"}:
            verdict = fallback["is_security_fix"]
        return {
            "llm_used": True,
            "model": llm.model,
            "is_security_fix": verdict,
            "confidence": str(parsed.get("confidence") or "medium").lower(),
            "affected_version_hint": str(
                parsed.get("affected_version_hint") or affected_version
            ).strip()[:120],
            "summary": redact_text_with_logspecter(
                str(parsed.get("summary") or fallback["summary"])
            )[:1000],
            "review_points": [
                redact_text_with_logspecter(str(p))[:200]
                for p in (parsed.get("review_points") or fallback["review_points"])[:10]
            ],
        }

    try:
        return asyncio.run(_call_llm())
    except Exception:
        return fallback


class GitDiffTool(BaseCLITool):
    name = "git_diff"
    category = "git"
    description = (
        "Inspect incremental Git diffs (working tree, staged, recent N commits, or base..head) with optional "
        "upstream fetch (`fetch_latest`), scan added lines for secrets, filter security-semantic hunks across "
        "auth_access / path_routing / deserialization / parser, triage security fixes vs logic regressions via LLM, "
        "and cross-match affected components against internal assets in PlatformDB. Downstream: read_workspace_file."
    )
    description_zh = (
        "Git 增量变更与补丁语义分析器：支持拉取组件最新 Commit、对新增行扫描凭据，"
        "并专项过滤鉴权/路径校验/反序列化/解析器四类敏感 Diff，交由 LLM 研判安全修复/回归并检索内部资产库匹配目标。"
    )
    binary = "git"
    install_hint = "Install Git CLI (https://git-scm.com)"
    timeout_seconds = 90
    redact_before_parse = False
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "repo_path": {"type": "string", "description": "Local Git repository path"},
            "base_ref": {
                "type": "string",
                "default": "",
                "description": "Base Git ref (e.g. 'HEAD~1', 'origin/main', or commit SHA)",
            },
            "head_ref": {
                "type": "string",
                "default": "HEAD",
                "description": "Target Git ref when base_ref is provided",
            },
            "staged": {
                "type": "boolean",
                "default": False,
                "description": "Inspect staged index changes (--cached)",
            },
            "pathspec": {
                "type": "string",
                "default": "",
                "description": "Optional relative file or directory path filter",
            },
            "fetch_latest": {
                "type": "boolean",
                "default": False,
                "description": "Fetch latest remote refs/commits (git fetch --depth=20) before diffing",
            },
            "recent_commits": {
                "type": "integer",
                "default": 0,
                "description": "When >0 and base_ref is empty, inspect the latest N commits (HEAD~N..HEAD, max 10)",
            },
            "component_name": {
                "type": "string",
                "default": "",
                "description": "Open-source component/package name for internal asset matching (defaults to repo dir name)",
            },
            "affected_version": {
                "type": "string",
                "default": "",
                "description": "Optional affected version range hint (e.g. '<= 2.14.1')",
            },
            "scan_secrets": {
                "type": "boolean",
                "default": True,
                "description": "Scan added diff lines with LogSpecter secret engine",
            },
            "analyze_security_semantics": {
                "type": "boolean",
                "default": True,
                "description": "Filter auth_access/path_routing/deserialization/parser hunks and run patch triage",
            },
            "use_llm_triage": {
                "type": "boolean",
                "default": True,
                "description": "Use active LLM to evaluate security-filtered hunks when available",
            },
            "include_patch": {
                "type": "boolean",
                "default": True,
                "description": "Include redacted diff patch preview in output",
            },
        },
        "required": ["repo_path"],
    }

    def validate_args(self, args: dict[str, Any], ctx: ToolContext) -> str | None:
        raw_repo = str(args.get("repo_path") or "").strip()
        if not raw_repo:
            return "repo_path 不能为空"
        repo = ctx.resolve_target(raw_repo)
        if not repo.is_dir():
            return f"仓库目录不存在: {repo}"
        for key in ("base_ref", "head_ref", "pathspec"):
            val = str(args.get(key) or "").strip()
            if val.startswith("-"):
                return f"非法 {key} 参数: {val}"
        if not (repo / ".git").exists():
            code, _, _ = self.run_subprocess(
                self.resolve_binary_cmd(["-C", str(repo), "rev-parse", "--git-dir"]),
                timeout=10,
                redact=False,
            )
            if code != 0:
                return f"目标目录不是有效的 Git 仓库: {repo}"
        return None

    def _build_diff_cmd(
        self,
        repo: Path,
        *,
        base_ref: str = "",
        head_ref: str = "HEAD",
        staged: bool = False,
        pathspec: str = "",
    ) -> list[str]:
        cmd_args = ["-C", str(repo), "diff", "--no-color", "--unified=0"]
        if staged:
            cmd_args.append("--cached")
        elif base_ref:
            cmd_args.extend([base_ref, head_ref or "HEAD"])
        else:
            cmd_args.append("HEAD")
        if pathspec:
            cmd_args.extend(["--", pathspec])
        return self.resolve_binary_cmd(cmd_args)

    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        repo = ctx.resolve_target(str(args.get("repo_path") or ""))
        return self._build_diff_cmd(
            repo,
            base_ref=str(args.get("base_ref") or "").strip(),
            head_ref=str(args.get("head_ref") or "HEAD").strip() or "HEAD",
            staged=bool(args.get("staged", False)),
            pathspec=str(args.get("pathspec") or "").strip(),
        )

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        err = self.validate_args(args, ctx)
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}

        repo = ctx.resolve_target(str(args.get("repo_path") or ""))
        base_ref = str(args.get("base_ref") or "").strip()
        head_ref = str(args.get("head_ref") or "HEAD").strip() or "HEAD"
        staged = bool(args.get("staged", False))
        pathspec = str(args.get("pathspec") or "").strip()
        fetch_latest = bool(args.get("fetch_latest", False))
        try:
            recent_commits = max(0, min(10, int(args.get("recent_commits", 0))))
        except (TypeError, ValueError):
            recent_commits = 0
        component_name = str(args.get("component_name") or "").strip() or repo.name
        affected_version = str(args.get("affected_version") or "").strip()
        scan_secrets = bool(args.get("scan_secrets", True))
        analyze_semantics = bool(args.get("analyze_security_semantics", True))
        use_llm_triage = bool(args.get("use_llm_triage", True))
        include_patch = bool(args.get("include_patch", True))
        timeout = self.get_timeout(args)

        fetch_status = "skipped"
        if fetch_latest:
            f_code, _, _ = self.run_subprocess(
                self.resolve_binary_cmd(["-C", str(repo), "fetch", "--quiet", "--depth=20"]),
                timeout=min(25, timeout),
                redact=False,
            )
            fetch_status = "ok" if f_code == 0 else f"failed_exit_{f_code}"

        if not staged and not base_ref and recent_commits > 0:
            cnt_code, cnt_out, _ = self.run_subprocess(
                self.resolve_binary_cmd(["-C", str(repo), "rev-list", "--count", "HEAD"]),
                timeout=10,
                redact=False,
            )
            if cnt_code == 0:
                try:
                    total_commits = int(cnt_out.strip())
                except ValueError:
                    total_commits = 1
                steps_back = min(recent_commits, max(0, total_commits - 1))
                if steps_back >= 1:
                    base_ref = f"HEAD~{steps_back}"
                    head_ref = "HEAD"

        if staged:
            diff_mode = "staged"
        elif base_ref:
            diff_mode = f"{base_ref}..{head_ref}"
        else:
            diff_mode = "working_tree"

        cmd = self._build_diff_cmd(
            repo,
            base_ref=base_ref,
            head_ref=head_ref,
            staged=staged,
            pathspec=pathspec,
        )
        code, stdout, stderr = self.run_subprocess(cmd, timeout=timeout, redact=False)
        if code != 0:
            err_msg = self.redact_text(stderr or stdout)[: self.max_output_chars]
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": code,
                "diff_mode": diff_mode,
                "error": err_msg,
            }

        # 未指定 ref 且工作区干净时，若存在上一提交则自动回退到 HEAD~1..HEAD
        if not staged and not base_ref and not stdout.strip():
            chk_code, _, _ = self.run_subprocess(
                self.resolve_binary_cmd(
                    ["-C", str(repo), "rev-parse", "--verify", "--quiet", "HEAD~1"]
                ),
                timeout=10,
                redact=False,
            )
            if chk_code == 0:
                fallback_cmd = self._build_diff_cmd(
                    repo,
                    base_ref="HEAD~1",
                    head_ref="HEAD",
                    staged=False,
                    pathspec=pathspec,
                )
                fb_code, fb_out, fb_err = self.run_subprocess(
                    fallback_cmd, timeout=timeout, redact=False
                )
                if fb_code == 0:
                    stdout = fb_out
                    stderr = fb_err
                    base_ref = "HEAD~1"
                    diff_mode = "last_commit_fallback"

        recent_commit_subjects: list[str] = []
        if recent_commits > 0 or diff_mode == "last_commit_fallback":
            log_n = max(1, recent_commits)
            l_code, l_out, _ = self.run_subprocess(
                self.resolve_binary_cmd(["-C", str(repo), "log", f"-n{log_n}", "--oneline"]),
                timeout=10,
                redact=False,
            )
            if l_code == 0:
                recent_commit_subjects = [
                    self.redact_text(line.strip()) for line in l_out.splitlines() if line.strip()
                ]

        added_lines = parse_unified_diff_added_lines(stdout)
        files_changed = sorted({fp for fp, _, _ in added_lines})
        findings = scan_added_lines(added_lines) if scan_secrets else []

        res: dict[str, Any] = {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "repo_path": str(repo),
            "component_name": component_name,
            "diff_mode": diff_mode,
            "fetch_status": fetch_status,
            "recent_commits": recent_commit_subjects,
            "files_changed": files_changed,
            "added_lines_count": len(added_lines),
            "findings_count": len(findings),
            "findings": findings[:50],
        }

        if analyze_semantics:
            sem_res = filter_security_semantic_hunks(stdout)
            security_hunks = sem_res["security_hunks"]
            domains_summary = sem_res["security_domains_summary"]
            if use_llm_triage:
                triage = _evaluate_security_diff_with_llm(
                    ctx,
                    component_name=component_name,
                    diff_mode=diff_mode,
                    security_hunks=security_hunks,
                    domains_summary=domains_summary,
                    affected_version=affected_version,
                )
            else:
                triage = _heuristic_patch_triage(
                    component_name=component_name,
                    security_hunks=security_hunks,
                    domains_summary=domains_summary,
                    affected_version=affected_version,
                )

            matched_assets: list[dict[str, Any]] = []
            if getattr(ctx, "db", None) is not None and (security_hunks or component_name):
                search_terms = [
                    component_name,
                    repo.name,
                    *(
                        Path(m).stem.lower()
                        for m in sem_res["dependency_manifest_changes"]
                        if Path(m).stem
                    ),
                ]
                matched_assets = ctx.db.search_internal_assets(search_terms, limit=30)

            patch_audit_id = ""
            if getattr(ctx, "db", None) is not None and security_hunks:
                audit_rec = ctx.db.record_patch_audit(
                    engagement_id=ctx.engagement_id,
                    component_name=component_name,
                    repo_url=str(repo),
                    base_ref=base_ref or "HEAD",
                    head_ref=head_ref,
                    affected_version_hint=str(
                        triage.get("affected_version_hint") or affected_version
                    ),
                    security_domains=sorted(domains_summary.keys()),
                    is_security_fix=str(triage.get("is_security_fix") or "unknown"),
                    llm_summary=str(triage.get("summary") or ""),
                    matched_assets=matched_assets,
                )
                patch_audit_id = str(audit_rec["id"])

            res.update(
                {
                    "total_hunks_scanned": sem_res["total_hunks_scanned"],
                    "security_hunks_count": sem_res["security_hunks_count"],
                    "security_domains_summary": domains_summary,
                    "dependency_manifest_changes": sem_res["dependency_manifest_changes"],
                    "security_hunks": security_hunks,
                    "security_triage": triage,
                    "matched_internal_assets": matched_assets,
                    "patch_audit_id": patch_audit_id,
                }
            )

            hints: list[dict[str, Any]] = []
            if security_hunks:
                hints.append(
                    {
                        "tool": "read_workspace_file",
                        "reason": (
                            "Diff 命中鉴权/路径校验/反序列化/解析器敏感代码片段，请用 read_workspace_file "
                            "核查完整函数上下文以确认是否存在安全修复或逻辑回归。"
                        ),
                        "targets": [
                            {
                                "path": str((repo / h["file"]).resolve()),
                                "start_line": max(1, int(h["start_line"]) - 15),
                                "end_line": int(h["start_line"]) + 60,
                            }
                            for h in security_hunks[:3]
                        ],
                    }
                )
            if sem_res["dependency_manifest_changes"]:
                hints.append(
                    {
                        "tool": "trivy_scan",
                        "reason": "检测到依赖清单文件变更，建议执行 trivy_scan (scan_type='fs') 核对组件版本与 CVE。",
                        "target_path": str(repo),
                    }
                )
            if hints:
                res["next_tool_hints"] = hints

        if include_patch:
            res["patch_preview"] = self.redact_text(stdout)[: self.max_output_chars]
        return res


def scan_repo_git_diff(
    repo_path: Path,
    *,
    base_ref: str = "",
    head_ref: str = "HEAD",
    staged: bool = False,
    pathspec: str = "",
    scan_secrets: bool = True,
    include_patch: bool = True,
) -> dict[str, Any]:
    """供内部模块（例如 git_clone_repo）复用的增量 diff 扫描辅助函数。"""
    tool = GitDiffTool()
    if not tool.is_installed():
        return {
            "status": "unavailable",
            "tool": tool.name,
            "error": f"宿主机未检测到 `{tool.binary}`，安装建议: {tool.install_hint}",
        }
    dummy_ctx = ToolContext(
        db=None,  # type: ignore[arg-type]
        workspace_root=repo_path.parent,
        repos_dir=repo_path.parent,
    )
    return tool.run(
        {
            "repo_path": str(repo_path),
            "base_ref": base_ref,
            "head_ref": head_ref,
            "staged": staged,
            "pathspec": pathspec,
            "scan_secrets": scan_secrets,
            "include_patch": include_patch,
        },
        dummy_ctx,
    )
