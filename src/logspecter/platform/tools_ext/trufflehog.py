"""TruffleHog 文件系统密钥检测与活跃验证插件。"""

from __future__ import annotations

from typing import Any, ClassVar

from logspecter.platform.tools import BaseCLITool, ToolContext


class TruffleHogScanTool(BaseCLITool):
    name = "trufflehog_scan"
    category = "secrets"
    description = (
        "Run TruffleHog filesystem secret scanner with JSONL output and optional --only-verified "
        "active credential verification. Trigger & chaining: call right after git_clone_repo (alongside "
        "semgrep_scan, trivy_scan, and logspecter_scan) for white-box secret hunting; MUST verify "
        "findings with read_workspace_file to exclude test placeholders before calling report_finding."
    )
    description_zh = "在 git_clone_repo 完成后优先与 semgrep_scan、trivy_scan、logspecter_scan 组合调用，检测并可验证活跃密钥；命中后用 read_workspace_file 核验排除测试样例再上报。"
    binary = "trufflehog"
    install_hint = "Install trufflehog: https://github.com/trufflesecurity/trufflehog"
    timeout_seconds = 180
    success_exit_codes = (0, 183)
    stdout_max_chars = 8_000_000
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target_path": {"type": "string", "description": "Directory or file path to scan"},
            "only_verified": {
                "type": "boolean",
                "default": False,
                "description": "Only output verified active credentials (--only-verified)",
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
        return None

    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        target = ctx.resolve_target(str(args.get("target_path") or ""))
        cmd_args = ["filesystem", str(target), "--json", "--no-update"]
        if bool(args.get("only_verified", False)):
            cmd_args.append("--only-verified")
        return self.resolve_binary_cmd(cmd_args)

    def parse_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        args: dict[str, Any],
        ctx: ToolContext,
    ) -> dict[str, Any]:
        res = self.parse_jsonl_output(code, stdout, stderr)
        res["only_verified"] = bool(args.get("only_verified", False))
        return res
