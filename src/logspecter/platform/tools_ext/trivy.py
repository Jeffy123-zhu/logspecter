"""Trivy SCA 依赖漏洞与 IaC 配置审计插件（支持 scan_type: fs | config）。"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from logspecter.platform.tools import BaseCLITool, ToolContext

_ALLOWED_SCAN_TYPES = {"fs", "config"}


class TrivyScanTool(BaseCLITool):
    name = "trivy_scan"
    category = "sca"
    description = (
        "Run Trivy SCA & IaC scan in 'fs' mode (vulnerable dependencies, secrets, misconfigs) or "
        "'config' mode (Dockerfile/Kubernetes/Terraform IaC misconfigurations). Trigger & chaining: "
        "call after git_clone_repo alongside trufflehog_scan, semgrep_scan, and logspecter_scan "
        "to cover dependency CVEs and IaC risks; inspect hits with read_workspace_file before report_finding."
    )
    description_zh = "在 git_clone_repo 完成后与 trufflehog_scan、semgrep_scan、logspecter_scan 组合调用，覆盖供应链依赖漏洞（scan_type='fs'）与 IaC 合规配置审计（scan_type='config'）。"
    binary = "trivy"
    install_hint = "Install trivy: https://trivy.dev"
    timeout_seconds = 180
    success_exit_codes = (0, 1)
    output_file_flag = "-o"
    output_file_suffix = ".json"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target_path": {"type": "string", "description": "Directory or file path to scan"},
            "scan_type": {
                "type": "string",
                "enum": ["fs", "config"],
                "default": "fs",
                "description": "Trivy scan mode: 'fs' or 'config'",
            },
            "scanners": {
                "type": "string",
                "default": "vuln,secret,misconfig",
                "description": "Comma-separated scanners used when scan_type='fs'",
            },
        },
        "required": ["target_path"],
    }

    def validate_args(self, args: dict[str, Any], ctx: ToolContext) -> str | None:
        raw_target = str(args.get("target_path") or "").strip()
        if not raw_target:
            return "target_path 不能为空"
        target = ctx.resolve_target(raw_target)
        if not target.exists():
            return f"目标路径不存在: {target}"
        scan_type = str(args.get("scan_type") or "fs").strip().lower()
        if scan_type not in _ALLOWED_SCAN_TYPES:
            return f"scan_type 仅支持 fs 或 config，收到: {scan_type}"
        scanners = str(args.get("scanners") or "vuln,secret,misconfig").strip()
        if scanners.startswith("-"):
            return "非法 scanners 参数"
        return None

    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        target = ctx.resolve_target(str(args.get("target_path") or ""))
        scan_type = str(args.get("scan_type") or "fs").strip().lower()
        if scan_type == "config":
            return self.resolve_binary_cmd(["config", "--format", "json", "--quiet", str(target)])
        scanners = str(args.get("scanners") or "vuln,secret,misconfig").strip()
        return self.resolve_binary_cmd(
            ["fs", "--format", "json", "--scanners", scanners, "--quiet", str(target)]
        )

    def parse_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        args: dict[str, Any],
        ctx: ToolContext,
    ) -> dict[str, Any]:
        scan_type = str(args.get("scan_type") or "fs").strip().lower()
        combined = f"{stdout}\n{stderr}".strip() if stderr else stdout.strip()
        parsed: Any = None
        for candidate in (stdout.strip(), combined):
            if not candidate:
                continue
            try:
                parsed = json.loads(candidate)
                break
            except Exception:
                continue

        findings_count = 0
        if isinstance(parsed, dict) and isinstance(parsed.get("Results"), list):
            results = parsed["Results"]
            detailed_count = 0
            has_detail_keys = False
            for item in results:
                if not isinstance(item, dict):
                    continue
                for key in ("Vulnerabilities", "Misconfigurations", "Secrets"):
                    val = item.get(key)
                    if isinstance(val, list):
                        has_detail_keys = True
                        detailed_count += len(val)
            findings_count = detailed_count if has_detail_keys else len(results)

        return {
            "status": "success" if code in self.success_exit_codes else "error",
            "tool": self.name,
            "scan_type": scan_type,
            "exit_code": code,
            "findings_count": findings_count,
            "data": parsed if parsed is not None else combined[: self.max_output_chars],
        }
