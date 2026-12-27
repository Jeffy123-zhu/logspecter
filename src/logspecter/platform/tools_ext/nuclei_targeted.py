"""严格限速的本地 Nuclei 定向模板合规核查封装插件（nuclei_targeted）。

调用本机 ``nuclei`` CLI（自动探测 PATH 与 ``%USERPROFILE%\\go\\bin``；未安装时返回安装提示）：
- 强制锁定低频参数 ``-rl 10 -c 5 -timeout 10``；
- 强制要求传入明确的 ``tags`` / ``templates`` / ``custom_templates_dir`` 过滤条件，
  禁止无过滤全量运行；
- 支持加载本地私有/定制 YAML 模板目录（``custom_templates_dir`` 参数或全局配置
  ``nuclei.custom_templates_dir`` / ``LOGSPECTER_NUCLEI_CUSTOM_TEMPLATES``），补齐通用公开
  特征库盲区；
- 默认排除 ``info`` 级别条目（``-es info``），解析 ``-jsonl`` 输出仅返回低/中/高/严重候选条目供复核。
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.tools import BaseCLITool, ToolContext
from logspecter.platform.tools_ext._config import (
    get_section,
    load_toolchain_config,
    resolve_config_path,
)

_SAFE_TARGET_RE = re.compile(r"^https?://[^\s'\"`]+$|^[A-Za-z0-9._:/-]+$")
_SAFE_TAGS_RE = re.compile(r"^[A-Za-z0-9_,.-]+$")
_SAFE_TEMPLATES_RE = re.compile(r"^[A-Za-z0-9_/,.-]+$")
_ALLOWED_SEVERITIES = ("low", "medium", "high", "critical")

#: 指纹关键词 -> Nuclei 官方模板 tags 精准映射（避免全量乱扫，把本地 14k+ 模板精准对准真实技术栈）
_TECH_TO_NUCLEI_TAGS: dict[str, tuple[str, ...]] = {
    "wordpress": ("wordpress", "wp-plugin"),
    "wp-content": ("wordpress", "wp-plugin"),
    "symfony": ("symfony", "php"),
    "laravel": ("laravel", "php"),
    "drupal": ("drupal",),
    "joomla": ("joomla",),
    "magento": ("magento",),
    "spring": ("springboot", "spring"),
    "tomcat": ("tomcat",),
    "weblogic": ("weblogic",),
    "jboss": ("jboss",),
    "nginx": ("nginx",),
    "apache": ("apache",),
    "iis": ("iis",),
    "grafana": ("grafana",),
    "jenkins": ("jenkins",),
    "gitlab": ("gitlab",),
    "jira": ("jira", "atlassian"),
    "confluence": ("confluence", "atlassian"),
    "bitbucket": ("bitbucket", "atlassian"),
    "next.js": ("nextjs",),
    "nextjs": ("nextjs",),
    "nuxt": ("nuxt",),
    "keycloak": ("keycloak",),
    "django": ("django",),
    "flask": ("flask",),
    "fastapi": ("fastapi",),
    "rails": ("rails",),
    "strapi": ("strapi",),
    "swagger": ("swagger",),
    "openapi": ("swagger",),
    "graphql": ("graphql",),
    "kibana": ("kibana",),
    "elasticsearch": ("elasticsearch",),
    "fortinet": ("fortinet", "fortios"),
    "fortios": ("fortinet", "fortios"),
    "citrix": ("citrix",),
    "ivanti": ("ivanti",),
    "paloalto": ("panos",),
    "big-ip": ("bigip",),
    "bigip": ("bigip",),
    "exchange": ("exchange",),
    "sharepoint": ("sharepoint",),
    "php": ("php",),
    "express": ("express", "nodejs"),
    "envoy": ("envoy",),
}

_WAF_HINTS = (
    "modsecurity",
    "modsec",
    "cloudflare",
    "akamai",
    "imperva",
    "incapsula",
    "datadome",
    "aws-waf",
    "f5",
    "waf",
)


def _find_nuclei_binary() -> str | None:
    found = shutil.which("nuclei")
    if found:
        return found
    candidates_dirs: list[Path] = []
    user_profile = os.environ.get("USERPROFILE", "").strip()
    if user_profile:
        candidates_dirs.append(Path(user_profile) / "go" / "bin")
    candidates_dirs.append(Path.home() / "go" / "bin")
    go_path = os.environ.get("GOPATH", "").strip()
    if go_path:
        candidates_dirs.append(Path(go_path) / "bin")

    seen: set[str] = set()
    for d in candidates_dirs:
        key = str(d).lower()
        if key in seen or not d.is_dir():
            continue
        seen.add(key)
        for suffix in (".exe", ""):
            candidate = d / f"nuclei{suffix}"
            if candidate.is_file():
                return str(candidate)
    return None


class NucleiTargetedTool(BaseCLITool):
    name = "nuclei_targeted"
    category = "dast"
    description = (
        "Run strictly rate-limited local Nuclei template verification (-rl 10 -c 5 -timeout 10 -es info -jsonl) "
        "against an authorized URL/host. MANDATORY: must provide explicit tech-stack `tags` or `templates` "
        "(unfiltered full scans are forbidden). Returns low/medium/high/critical candidate matches for "
        "follow-up single-point confirmation via http_replay before report_finding."
    )
    description_zh = (
        "严格限速的本地 Nuclei 定向模板核查插件（强制锁定 -rl 10 -c 5 -timeout 10 -es info -jsonl），"
        "必须传入明确的 tags 或 templates 分类标签，禁止全量运行；结果需经 http_replay 单点复核。"
    )
    binary = "nuclei"
    install_hint = (
        "Install nuclei: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest "
        "(https://github.com/projectdiscovery/nuclei)"
    )
    timeout_seconds = 120
    success_exit_codes = (0,)
    output_file_flag = "-o"
    output_file_suffix = ".jsonl"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Authorized target http(s):// URL or hostname",
            },
            "tags": {
                "type": "string",
                "default": "",
                "description": (
                    "Comma-separated template tags matching detected tech stack "
                    "(e.g., 'swagger,misconfig,exposure,spring'). Required unless `templates` "
                    "or `custom_templates_dir` is set."
                ),
            },
            "templates": {
                "type": "string",
                "default": "",
                "description": (
                    "Comma-separated template paths or IDs (e.g., 'http/exposures/apis/swagger-api.yaml'). "
                    "Required unless `tags` or `custom_templates_dir` is set."
                ),
            },
            "custom_templates_dir": {
                "type": "string",
                "default": "",
                "description": (
                    "Local directory holding private/custom Nuclei YAML templates "
                    "(falls back to config `nuclei.custom_templates_dir`)"
                ),
            },
            "severity": {
                "type": "string",
                "default": "low,medium,high,critical",
                "description": "Allowed candidate severities excluding info (low,medium,high,critical)",
            },
            "auto_tags_from_inventory": {
                "type": "boolean",
                "default": True,
                "description": "Automatically map detected tech-stack fingerprints in DB inventory to Nuclei tags",
            },
            "waf_safe_mode": {
                "type": "boolean",
                "default": False,
                "description": "Ultra-low rate limit (-rl 3 -c 2 -mhe 12) for WAF/429-protected hosts (auto-enabled when WAF is detected)",
            },
            "recent_cves_only": {
                "type": "boolean",
                "default": False,
                "description": "Focus on recent high/critical CVEs (last 3 years) to hunt fresh N-days fast",
            },
            "update_templates": {
                "type": "boolean",
                "default": False,
                "description": "Run `nuclei -ut -silent` before scanning to sync the latest official CVE templates",
            },
            "timeout": {
                "type": "integer",
                "default": 120,
                "description": "Subprocess wall-clock timeout in seconds (10-180)",
            },
        },
        "required": ["target"],
    }

    def is_installed(self) -> bool:
        return _find_nuclei_binary() is not None

    def missing_binaries(self) -> list[str]:
        return [] if self.is_installed() else [self.binary]

    def resolve_binary_cmd(self, extra_args: list[str]) -> list[str]:
        found = _find_nuclei_binary()
        if found:
            return [found, *extra_args]
        return [self.binary, *extra_args]

    @staticmethod
    def _clean_severity(raw_sev: str) -> tuple[str, str | None]:
        raw = (raw_sev or "low,medium,high,critical").strip().lower()
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        filtered = [p for p in parts if p in _ALLOWED_SEVERITIES]
        if not filtered:
            return "", "severity 至少需包含 low/medium/high/critical 之一（已禁止仅运行 info）"
        return ",".join(dict.fromkeys(filtered)), None

    def resolve_custom_templates_dir(
        self, args: dict[str, Any], ctx: ToolContext
    ) -> tuple[Path | None, str | None]:
        """解析并校验自定义模板目录（参数 > 全局配置 > 环境变量）。"""
        raw = str(args.get("custom_templates_dir") or "").strip()
        if not raw:
            cfg = load_toolchain_config(ctx)
            raw = str(get_section(cfg, "nuclei").get("custom_templates_dir") or "").strip()
        if not raw:
            return None, None
        if raw.startswith("-") or "\x00" in raw or ".." in raw.replace("\\", "/").split("/"):
            return None, f"非法 custom_templates_dir 路径: {raw}"
        path = resolve_config_path(raw, ctx=ctx, want_dir=True)
        if path is None:
            return None, f"custom_templates_dir 不存在或不是目录: {raw}"
        return path, None

    @staticmethod
    def _infer_tags_and_waf_from_inventory(
        target: str, ctx: ToolContext
    ) -> tuple[list[str], bool]:
        """从当前任务资产库提取目标指纹，自动映射精准 Nuclei tags 并识别 WAF 存在。"""
        if ctx.db is None or not ctx.engagement_id:
            return [], False
        host = (urlparse(target).hostname or target.split("/")[0].split(":")[0]).strip().lower()
        try:
            assets = ctx.db.list_inventory_assets(engagement_id=ctx.engagement_id, limit=200)
        except Exception:
            return [], False

        blob_parts: list[str] = []
        for a in assets:
            val = str(a.get("value") or "").lower()
            url = str(a.get("url") or "").lower()
            if host and host not in val and host not in url and val not in host:
                continue
            tech = a.get("tech") or []
            if isinstance(tech, list):
                blob_parts.extend(str(t).lower() for t in tech)
            elif tech:
                blob_parts.append(str(tech).lower())
            if a.get("title"):
                blob_parts.append(str(a["title"]).lower())
            meta = a.get("metadata")
            if isinstance(meta, dict):
                blob_parts.append(json.dumps(meta, ensure_ascii=False).lower())

        joined = " ".join(blob_parts)
        if not joined.strip():
            return [], False

        mapped: list[str] = []
        seen: set[str] = set()
        for kw, tag_tuple in _TECH_TO_NUCLEI_TAGS.items():
            if kw in joined:
                for t in tag_tuple:
                    if t not in seen:
                        seen.add(t)
                        mapped.append(t)
        waf_detected = any(w in joined for w in _WAF_HINTS)
        return mapped[:12], waf_detected

    def _resolve_effective_tags_and_waf(
        self, args: dict[str, Any], ctx: ToolContext
    ) -> tuple[str, list[str], bool]:
        raw_tags = str(args.get("tags") or "").strip()
        target = str(args.get("target") or "").strip()
        auto_tags = bool(args.get("auto_tags_from_inventory", True))
        recent_cves = bool(args.get("recent_cves_only", False))

        inferred: list[str] = []
        waf_detected = False
        if auto_tags:
            inferred, waf_detected = self._infer_tags_and_waf_from_inventory(target, ctx)

        tag_list: list[str] = []
        for part in raw_tags.split(","):
            p = part.strip().lower()
            if p and p not in tag_list:
                tag_list.append(p)
        for t in inferred:
            if t not in tag_list:
                tag_list.append(t)
        if recent_cves:
            yr = datetime.now(timezone.utc).year
            for y in (yr, yr - 1, yr - 2):
                ct = f"cve{y}"
                if ct not in tag_list:
                    tag_list.append(ct)

        waf_safe = bool(args.get("waf_safe_mode", False)) or waf_detected
        return ",".join(tag_list), inferred, waf_safe

    def validate_args(self, args: dict[str, Any], ctx: ToolContext) -> str | None:
        target = str(args.get("target") or "").strip()
        if not target:
            return "target 不能为空"
        if target.startswith("-") or not _SAFE_TARGET_RE.match(target):
            return f"非法 target 参数: {target}"

        raw_tags = str(args.get("tags") or "").strip()
        if raw_tags and (raw_tags.startswith("-") or not _SAFE_TAGS_RE.match(raw_tags)):
            return f"非法 tags 参数: {raw_tags}"

        effective_tags, _, _ = self._resolve_effective_tags_and_waf(args, ctx)
        templates = str(args.get("templates") or "").strip()
        custom_dir, dir_err = self.resolve_custom_templates_dir(args, ctx)
        if dir_err:
            return dir_err
        if not effective_tags and not templates and custom_dir is None:
            return (
                "必须显式传入 tags / templates / custom_templates_dir 过滤条件，"
                "或先让资产库识别出技术栈指纹，禁止无过滤全量运行 nuclei"
            )

        if templates and (
            templates.startswith("-")
            or ".." in templates
            or not _SAFE_TEMPLATES_RE.match(templates)
        ):
            return f"非法 templates 参数: {templates}"

        _, sev_err = self._clean_severity(str(args.get("severity") or "low,medium,high,critical"))
        if sev_err:
            return sev_err
        return None

    def get_timeout(self, args: dict[str, Any]) -> int:
        raw = args.get("timeout")
        if raw is None or raw == "":
            return self.timeout_seconds
        try:
            val = int(raw)
        except (TypeError, ValueError):
            return self.timeout_seconds
        return max(10, min(180, val))

    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        target = str(args.get("target") or "").strip()
        effective_tags, _, waf_safe = self._resolve_effective_tags_and_waf(args, ctx)
        templates = str(args.get("templates") or "").strip()
        custom_dir, _ = self.resolve_custom_templates_dir(args, ctx)
        raw_sev = str(args.get("severity") or "")
        if not raw_sev and bool(args.get("recent_cves_only", False)):
            raw_sev = "high,critical"
        cleaned_sev, _ = self._clean_severity(raw_sev or "low,medium,high,critical")

        if bool(args.get("update_templates", False)):
            with contextlib.suppress(Exception):
                subprocess.run(
                    self.resolve_binary_cmd(["-ut", "-silent"]),
                    capture_output=True,
                    timeout=25,
                    check=False,
                )

        # 强制锁定低频限速与排除 info 级别；命中 WAF / waf_safe_mode 时进一步降速并开启 -mhe 12 熔断
        rl = "3" if waf_safe else "10"
        conc = "2" if waf_safe else "5"
        cmd_args = [
            "-u",
            target,
            "-rl",
            rl,
            "-c",
            conc,
            "-timeout",
            "10",
            "-es",
            "info",
            "-jsonl",
            "-silent",
            "-nc",
        ]
        if waf_safe:
            cmd_args.extend(["-mhe", "12"])
        if effective_tags:
            cmd_args.extend(["-tags", effective_tags])
        if templates:
            cmd_args.extend(["-t", templates])
        if custom_dir is not None:
            cmd_args.extend(["-t", str(custom_dir)])
        if cleaned_sev:
            cmd_args.extend(["-severity", cleaned_sev])
        return self.resolve_binary_cmd(cmd_args)

    def parse_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        args: dict[str, Any],
        ctx: ToolContext,
    ) -> dict[str, Any]:
        target = str(args.get("target") or "").strip()
        tags = str(args.get("tags") or "").strip()
        templates = str(args.get("templates") or "").strip()
        custom_dir, _ = self.resolve_custom_templates_dir(args, ctx)

        candidates: list[dict[str, Any]] = []
        severity_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        filtered_info_count = 0
        raw_lines: list[str] = []

        for line in stdout.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                raw_lines.append(stripped)
                continue
            if not isinstance(obj, dict):
                continue
            info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
            sev = str(info.get("severity") or "").strip().lower()
            if sev == "info" or not sev:
                filtered_info_count += 1
                continue
            if sev not in severity_counts:
                severity_counts[sev] = 0
            severity_counts[sev] += 1

            raw_tags = info.get("tags")
            tag_list = (
                [str(t) for t in raw_tags[:10]]
                if isinstance(raw_tags, list)
                else [str(raw_tags)]
                if raw_tags
                else []
            )
            extracted = obj.get("extracted-results")
            extracted_clean = (
                [self.redact_text(str(x))[:200] for x in extracted[:10]]
                if isinstance(extracted, list)
                else []
            )

            candidates.append(
                {
                    "template_id": str(obj.get("template-id") or obj.get("template") or ""),
                    "name": self.redact_text(str(info.get("name") or "")),
                    "severity": sev,
                    "type": str(obj.get("type") or ""),
                    "host": self.redact_text(str(obj.get("host") or "")),
                    "matched_at": self.redact_text(
                        str(obj.get("matched-at") or obj.get("url") or "")
                    ),
                    "matcher_name": str(obj.get("matcher-name") or ""),
                    "tags": tag_list,
                    "extracted_results": extracted_clean,
                }
            )

        if stderr.strip():
            raw_lines.append(stderr.strip())

        res: dict[str, Any] = {
            "status": "success" if code in self.success_exit_codes else "error",
            "tool": self.name,
            "target": self.redact_text(target),
            "exit_code": code,
            "locked_flags": {
                "rate_limit": 10,
                "concurrency": 5,
                "timeout": 10,
                "exclude_severity": "info",
            },
            "tags": tags,
            "templates": templates,
            "custom_templates_dir": str(custom_dir) if custom_dir is not None else "",
            "filtered_info_count": filtered_info_count,
            "severity_counts": severity_counts,
            "findings_count": len(candidates),
            "candidates": candidates[:50],
        }
        if raw_lines:
            res["output"] = "\n".join(raw_lines)[: self.max_output_chars]
        if candidates:
            res["next_tool_hints"] = [
                {
                    "tool": "http_replay",
                    "reason": (
                        "nuclei_targeted 仅返回候选模板命中结果，请使用 http_replay 对具体端点进行单点"
                        "复核（确认存在真实非公开数据暴露或未鉴权操作）后再决定是否调用 report_finding。"
                    ),
                    "targets": [
                        c["matched_at"] or c["host"]
                        for c in candidates[:5]
                        if c.get("matched_at") or c.get("host")
                    ],
                }
            ]
        return res
