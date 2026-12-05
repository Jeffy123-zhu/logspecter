"""Semgrep 静态代码安全审计（SAST）插件。"""

from __future__ import annotations

from typing import Any, ClassVar

from logspecter.platform.tools import BaseCLITool, ToolContext


class SemgrepScanTool(BaseCLITool):
    name = "semgrep_scan"
    category = "sast"
    description = (
        "Run Semgrep static code analysis (SAST) with JSON output on a directory or repository. "
        "Trigger & chaining: call after git_clone_repo (or on local source dirs) in parallel/sequence "
        "with trufflehog_scan, trivy_scan, and logspecter_scan; MUST verify hits with "
        "read_workspace_file to exclude false positives before calling report_finding."
    )
    description_zh = "在 git_clone_repo 克隆后或针对本地源码目录，与 trufflehog_scan、trivy_scan、logspecter_scan 并行/串联执行静态代码安全审计（SAST）；命中后必先调用 read_workspace_file 核验再上报。"
    binary = "semgrep"
    python_module = "semgrep"
    install_hint = "pip install semgrep"
    timeout_seconds = 180
    success_exit_codes = (0, 1)
    output_file_flag = "-o"
    output_file_suffix = ".json"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target_path": {"type": "string", "description": "Directory or file path to scan"},
            "config": {
                "type": "string",
                "default": "auto",
                "description": "Semgrep rule config (e.g. 'auto', 'p/secrets', 'p/security-audit')",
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
        config = str(args.get("config") or "auto").strip()
        if config.startswith("-"):
            return "非法 config 参数"
        return None

    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        target = ctx.resolve_target(str(args.get("target_path") or ""))
        config = str(args.get("config") or "auto").strip()
        return self.resolve_binary_cmd(["scan", "--json", "--config", config, str(target)])

    def parse_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        args: dict[str, Any],
        ctx: ToolContext,
    ) -> dict[str, Any]:
        return self.parse_json_output(code, stdout, stderr, key="results")
