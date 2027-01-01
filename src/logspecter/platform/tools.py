"""动态插件化安全工具注册表与 OpenAI Function Calling 执行引擎。

架构设计：
- ``BaseTool`` / ``BaseCLITool``：统一封装 ``subprocess.run(..., shell=False)``、
  宿主机二进制探测、超时控制、``logspecter_redact`` 流式脱敏以及 ``tool_executions`` 落库。
- ``ToolRegistry``：内置 10 个核心平台/编排工具，并自动扫描加载 ``tools_ext/``
  目录（及可选 ``LOGSPECTER_TOOLS_EXT_DIR``）下的扩展工具插件。

内置核心工具（#1–#10）：
  `list_tasks`, `spawn_task`, `add_task_hint`, `list_findings`, `report_finding`,
  `logspecter_scan`, `logspecter_redact`, `git_clone_repo`,
  `list_workspace_files`, `read_workspace_file`
扩展插件工具（`tools_ext/`，含 #11–#13 与增量扫描）：
  `semgrep_scan`, `trufflehog_scan`, `trivy_scan`, `git_diff`
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import importlib
import importlib.util
import inspect
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from logspecter import engine, ingest
from logspecter.platform.db import PlatformDB
from logspecter.platform.plan_state import (
    PLAN_MAX_STEPS,
    PLAN_MAX_TITLE_CHARS,
    PLAN_STATUSES,
    PLAN_TOOL_NAME,
    plan_counts,
    validate_plan_snapshot,
)
from logspecter.platform.policy import (
    asset_policy_blocked,
    blocked_result,
    build_policy,
    host_in_scope,
    policy_for_engagement,
    policy_for_engagement_id,
    tool_scope_reason,
)
from logspecter.platform.sanitizer import redact_secrets_in_text
from logspecter.platform.tools_ext._config import tool_tempdir
from logspecter.redact import redact_file, redact_stream
from logspecter.rules import load_ruleset
from logspecter.scanner import Scanner, ScanOptions

if TYPE_CHECKING:
    from logspecter.platform.event_bus import EventBus

_MAX_OUTPUT_CHARS = 12000
_SAFE_SUBDIR_RE = re.compile(r"[^A-Za-z0-9._-]+")
_RULESET_INIT_LOCK = threading.Lock()
_SHARED_RULESET: Any = None
_REDACT_TLS = threading.local()
_TOOL_LOGGER = logging.getLogger("logspecter.platform.tools")

# Tool plugins grew up with two success spellings: older built-ins return
# ``success`` while newer tools_ext adapters return ``ok``.  Treat them as the
# same persisted state instead of forcing the UI to understand every plugin.
_TOOL_SUCCESS_STATUSES = frozenset({"success", "ok", "done", "completed", "passed"})


def tool_status_succeeded(status: Any) -> bool:
    """Return whether a tool result status represents a completed success."""
    return str(status or "").strip().lower() in _TOOL_SUCCESS_STATUSES


_DB_ORCHESTRATION_TOOLS: frozenset[str] = frozenset(
    {
        "update_plan",
        "list_tasks",
        "spawn_task",
        "create_assessment_task",
        "update_assessment_task",
        "add_task_hint",
        "list_findings",
        "report_finding",
        "update_finding_verdict",
        "record_weak_signal",
        "list_weak_signals",
        "create_hypothesis",
        "list_hypotheses",
        "update_hypothesis",
        "critic_review",
        "spawn_multi_agent_audit",
        "list_assets",
        "list_workspace_files",
        "read_workspace_file",
    }
)

DEFAULT_TOOL_HARD_TIMEOUTS: dict[str, float] = {
    "update_plan": 5.0,
    "list_tasks": 15.0,
    "spawn_task": 15.0,
    "create_assessment_task": 15.0,
    "update_assessment_task": 15.0,
    "add_task_hint": 15.0,
    "list_findings": 15.0,
    "report_finding": 15.0,
    "update_finding_verdict": 15.0,
    "record_weak_signal": 15.0,
    "list_weak_signals": 15.0,
    "create_hypothesis": 15.0,
    "list_hypotheses": 15.0,
    "update_hypothesis": 15.0,
    "critic_review": 20.0,
    "spawn_multi_agent_audit": 20.0,
    "list_assets": 15.0,
    "code_route_map": 20.0,
    "code_symbol_trace": 20.0,
    "browser_capture": 90.0,
    "schema_parse": 60.0,
    "auth_matrix": 90.0,
    "list_workspace_files": 15.0,
    "read_workspace_file": 15.0,
    "arch_radar": 35.0,
    "url_harvest": 70.0,
    "browser_inspect": 55.0,
    "param_probe": 170.0,
    "http_replay": 60.0,
    "js_api_extract": 60.0,
    "js_bundle_diff": 70.0,
    "git_diff": 90.0,
    "nmap_scan": 120.0,
    "git_clone_repo": 120.0,
    "logspecter_scan": 120.0,
    "logspecter_redact": 120.0,
    "nuclei_targeted": 150.0,
    "asset_discover": 250.0,
    "oast_observer": 75.0,
    "semgrep_scan": 180.0,
    "trufflehog_scan": 180.0,
    "trivy_scan": 180.0,
}
DEFAULT_FALLBACK_TOOL_TIMEOUT = 90.0


def resolve_tool_hard_timeout(tool_name: str, tool: BaseTool | None = None) -> float:
    """解析工具全局硬超时熔断上限（秒）。"""
    if tool_name in DEFAULT_TOOL_HARD_TIMEOUTS:
        return DEFAULT_TOOL_HARD_TIMEOUTS[tool_name]
    if tool is not None and getattr(tool, "timeout_seconds", 0):
        return float(tool.timeout_seconds)
    return DEFAULT_FALLBACK_TOOL_TIMEOUT


TOOLS_EXT_DIR = Path(__file__).parent / "tools_ext"


def _get_redact_scanner() -> Scanner:
    scanner: Scanner | None = getattr(_REDACT_TLS, "scanner", None)
    if scanner is None:
        global _SHARED_RULESET
        if _SHARED_RULESET is None:
            with _RULESET_INIT_LOCK:
                if _SHARED_RULESET is None:
                    _SHARED_RULESET = load_ruleset()
        scanner = Scanner(
            _SHARED_RULESET,
            ScanOptions(decode_base64=False),
        )
        _REDACT_TLS.scanner = scanner
    return scanner


def redact_text_with_logspecter(text: str) -> str:
    """使用线程本地 LogSpecter 引擎 + redact_stream + sanitizer 对工具输出执行无锁多重脱敏。"""
    if not text:
        return ""
    raw_bytes = text.encode("utf-8", errors="replace")
    scanner = _get_redact_scanner()
    chunk_res = scanner.scan_chunk(raw_bytes, source="<tool-output>")
    secrets = list(dict.fromkeys(f.secret for f in chunk_res.findings if f.secret))
    if secrets:
        out_buf = io.BytesIO()
        redact_stream(io.BytesIO(raw_bytes), out_buf, secrets)
        cleaned = out_buf.getvalue().decode("utf-8", errors="replace")
    else:
        cleaned = text
    return redact_secrets_in_text(cleaned)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    category: str  # "builtin" | "orchestration" | "sast" | "secrets" | "sca" | "git" | "recon"
    description: str
    description_zh: str
    binary: str | None
    install_hint: str
    parameters: dict[str, Any]


def normalize_assessment_targets(raw: Any) -> list[str]:
    """标准化目标域名/URL/路径输入为去重后的列表。"""
    items: list[str] = []
    if isinstance(raw, str):
        for chunk in re.split(r"[\r\n,;]+", raw):
            val = chunk.strip()
            if val:
                items.append(val)
    elif isinstance(raw, list):
        for entry in raw:
            val = str(entry or "").strip()
            if val:
                items.append(val)
    deduped: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


def seed_assessment_graph(
    db: PlatformDB,
    engagement_id: str,
    name: str,
    targets: list[str],
    engine_name: str,
) -> None:
    """为对话立项/侦察评估任务初始化探索图与资产图根节点。"""
    db.upsert_graph_node(
        engagement_id,
        "exploration",
        f"goal:{engagement_id}",
        node_type="goal",
        label=name,
        status="active",
        metadata={"engine": engine_name, "targets": targets[:20]},
    )
    for target in targets[:20]:
        db.upsert_graph_node(
            engagement_id,
            "asset",
            f"target:{target}",
            node_type="source",
            label=target,
            status="active",
            metadata={"engine": engine_name},
        )


def record_assets_for_task(
    db: PlatformDB,
    engagement_id: str,
    assets: list[str],
    *,
    source_label: str = "agent",
) -> int:
    """将发现的子域、URL、接口或技术栈写入任务资产图。"""
    cleaned = normalize_assessment_targets(assets)
    if not cleaned:
        return 0
    eng = db.get_engagement(engagement_id)
    targets = list((eng or {}).get("target_paths") or [])
    root_key = f"target:{targets[0]}" if targets else f"target:scope:{engagement_id}"
    return db.upsert_graph_assets_batch(
        engagement_id,
        root_key,
        cleaned,
        source_label=source_label,
        create_root_if_missing=not targets,
    )


@dataclass
class ToolContext:
    """工具执行上下文，封装 DB、工作区路径与会话/任务关联信息。"""

    db: PlatformDB
    workspace_root: Path
    repos_dir: Path
    spawn_task_cb: Callable[[str], None] | None = None
    spawn_web_audit_cb: Callable[[str], None] | None = None
    conversation_id: str = ""
    engagement_id: str = ""
    source: str = "chat"
    record_execution: bool = True
    execution_id: str = ""
    db_end_ms: int = 0
    publish_event_cb: Callable[[str, str, str, str, dict[str, Any] | None], None] | None = None

    def emit_event(
        self,
        engagement_id: str,
        event_type: str,
        actor: str,
        message: str,
        payload: dict[str, Any] | None = None,
    ) -> None:
        if not engagement_id:
            return
        if self.publish_event_cb is not None:
            self.publish_event_cb(engagement_id, event_type, actor, message, payload)
        else:
            self.db.add_event(
                engagement_id=engagement_id,
                event_type=event_type,
                actor=actor,
                message=message,
                payload=payload,
            )

    def resolve_target(self, raw_path: str) -> Path:
        candidate = Path(raw_path).expanduser()
        if candidate.exists():
            return candidate.resolve()
        ws_candidate = (self.workspace_root / raw_path).resolve()
        if ws_candidate.exists():
            return ws_candidate
        repo_candidate = (self.repos_dir / raw_path).resolve()
        if repo_candidate.exists():
            return repo_candidate
        return candidate


class BaseTool(ABC):
    """所有平台内置工具与动态扩展插件工具的统一抽象基类。"""

    name: str = ""
    category: str = "builtin"
    description: str = ""
    description_zh: str = ""
    parameters: ClassVar[dict[str, Any]] = {"type": "object", "properties": {}, "required": []}
    binary: str | None = None
    python_module: str | None = None
    install_hint: str = ""
    timeout_seconds: int = 120
    enabled: bool = True
    source: str = "core"

    def missing_binaries(self) -> list[str]:
        if self.binary is None:
            return []
        return [] if self.is_installed() else [self.binary]

    def is_installed(self) -> bool:
        if self.binary is None:
            return True
        if shutil.which(self.binary) is not None:
            return True
        if self.python_module:
            return importlib.util.find_spec(self.python_module) is not None
        return False

    def to_spec(self) -> ToolSpec:
        return ToolSpec(
            name=self.name,
            category=self.category,
            description=self.description,
            description_zh=self.description_zh,
            binary=self.binary,
            install_hint=self.install_hint,
            parameters=self.parameters,
        )

    def to_openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "description_zh": self.description_zh,
            "binary": self.binary,
            "installed": self.is_installed(),
            "install_hint": self.install_hint,
            "parameters": self.parameters,
            "source": self.source,
        }

    def redact_text(self, text: str) -> str:
        return redact_text_with_logspecter(text)

    @abstractmethod
    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        """执行工具核心逻辑并返回结构化字典结果。"""

    def execute(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        """统一包装：Scope 闸门、宿主机探测、异常/超时捕获、脱敏与 tool_executions 持久化。

        The engagement scope gate is enforced *here*, not only in the orchestrator
        dispatcher: library callers, the headless runner and future plugin hosts all
        go through ``execute``, and a guard that only exists one layer up is not a
        guard (a direct ``tool.execute(...)`` used to reach any host on the internet).
        """
        started = time.perf_counter()
        scope_reason = tool_scope_reason(self.name, args, ctx)
        if scope_reason:
            blocked = blocked_result(self.name, scope_reason, engagement_id=ctx.engagement_id)
            if ctx.record_execution and ctx.engagement_id:
                ctx.db.record_tool_execution(
                    tool_name=self.name,
                    args=args,
                    status="blocked_by_policy",
                    exit_code=3,
                    output_preview=self.redact_text(json.dumps(blocked, ensure_ascii=False)),
                    findings_count=0,
                    duration_ms=int((time.perf_counter() - started) * 1000),
                    source=ctx.source,
                    conversation_id=ctx.conversation_id,
                    engagement_id=ctx.engagement_id,
                )
            return blocked
        if self.binary and not self.is_installed():
            missing = ", ".join(self.missing_binaries() or [self.binary])
            duration_ms = int((time.perf_counter() - started) * 1000)
            res: dict[str, Any] = {
                "status": "unavailable",
                "tool": self.name,
                "error": f"宿主机未检测到 `{missing}`，安装建议: {self.install_hint}",
            }
            if ctx.record_execution:
                ctx.db.record_tool_execution(
                    tool_name=self.name,
                    args=args,
                    status="unavailable",
                    exit_code=127,
                    output_preview=self.redact_text(res["error"]),
                    findings_count=0,
                    duration_ms=duration_ms,
                    source=ctx.source,
                    conversation_id=ctx.conversation_id,
                    engagement_id=ctx.engagement_id,
                )
            return res

        exec_id = ""
        if ctx.record_execution:
            if ctx.execution_id:
                exec_id = ctx.execution_id
            else:
                exec_rec = ctx.db.start_tool_execution(
                    tool_name=self.name,
                    args=args,
                    source=ctx.source,
                    conversation_id=ctx.conversation_id,
                    engagement_id=ctx.engagement_id,
                )
                exec_id = str(exec_rec["id"])

        status = "error"
        exit_code = 1
        findings_count = 0
        res: dict[str, Any] = {
            "status": "error",
            "tool": self.name,
            "exit_code": 1,
            "error": f"工具 `{self.name}` 执行异常中断",
        }

        try:
            raw_res = self.run(args, ctx)
            res = (
                raw_res
                if isinstance(raw_res, dict)
                else {"status": "success", "tool": self.name, "output": raw_res}
            )
            raw_status = str(res.get("status") or "success").strip().lower()
            status = (
                "success"
                if raw_status == "running" or tool_status_succeeded(raw_status)
                else raw_status
            )
            raw_exit = res.get("exit_code")
            if raw_exit is None:
                exit_code = 0 if status == "success" else 1
            else:
                try:
                    exit_code = int(raw_exit)
                except (TypeError, ValueError):
                    exit_code = 0 if status == "success" else 1
            try:
                findings_count = int(res.get("findings_count") or 0)
            except (TypeError, ValueError):
                findings_count = 0
        except subprocess.TimeoutExpired as exc:
            status = "timeout"
            exit_code = 124
            findings_count = 0
            timeout_val = exc.timeout or self.timeout_seconds
            res = {
                "status": "timeout",
                "tool": self.name,
                "exit_code": 124,
                "error": f"工具 `{self.name}` 执行超时（>{timeout_val}s）",
            }
        except (asyncio.CancelledError, KeyboardInterrupt):
            status = "cancelled"
            exit_code = 130
            findings_count = 0
            res = {
                "status": "cancelled",
                "tool": self.name,
                "exit_code": 130,
                "error": f"工具 `{self.name}` 执行已取消",
            }
            raise
        except Exception as exc:
            status = "error"
            exit_code = 1
            findings_count = 0
            res = {
                "status": "error",
                "tool": self.name,
                "exit_code": 1,
                "error": f"{type(exc).__name__}: {exc}",
            }
        except BaseException as exc:
            status = "error"
            exit_code = 1
            findings_count = 0
            res = {
                "status": "error",
                "tool": self.name,
                "exit_code": 1,
                "error": f"{type(exc).__name__}: {exc}",
            }
            raise
        finally:
            duration_ms = int((time.perf_counter() - started) * 1000)
            try:
                raw_preview = json.dumps(res, ensure_ascii=False, default=str)[:16000]
            except Exception:
                raw_preview = str(res)[:16000]
            try:
                preview = self.redact_text(raw_preview)
            except Exception:
                preview = raw_preview
            if ctx.record_execution and exec_id:
                t_db_end = time.perf_counter()
                with contextlib.suppress(sqlite3.ProgrammingError):
                    ctx.db.complete_tool_execution(
                        exec_id,
                        status=status,
                        exit_code=exit_code,
                        output_preview=preview,
                        findings_count=findings_count,
                        duration_ms=duration_ms,
                        only_if_running=True,
                    )
                ctx.db_end_ms = int((time.perf_counter() - t_db_end) * 1000)
        return res


class BaseCLITool(BaseTool, ABC):
    """外部 CLI 安全工具通用基类。

    统一提供：
    - 宿主机二进制与 Python 模块回退探测
    - ``subprocess.run(..., shell=False)`` 参数化安全执行
    - 可配置超时控制
    - 输出级 ``logspecter_redact`` 脱敏与长度截断
    - JSON / JSONL 结果解析辅助
    """

    binary: str = ""
    python_module: str | None = None
    timeout_seconds: int = 180
    success_exit_codes: tuple[int, ...] = (0,)
    max_output_chars: int = _MAX_OUTPUT_CHARS
    redact_before_parse: bool = True
    # 需要解析长输出的工具可声明输出文件参数（例如 "-o" / "-oX"），
    # BaseCLITool.run 会在临时目录中读取完整文件后再解析，避免 stdout 12000 字符截断。
    output_file_flag: str | None = None
    output_file_suffix: str = ".out"
    stdout_max_chars: int | None = None

    def resolve_binary_cmd(self, extra_args: list[str]) -> list[str]:
        found = shutil.which(self.binary)
        if found:
            return [found, *extra_args]
        if self.python_module and importlib.util.find_spec(self.python_module) is not None:
            return [sys.executable, "-m", self.python_module, *extra_args]
        return [self.binary, *extra_args]

    def validate_args(self, args: dict[str, Any], ctx: ToolContext) -> str | None:
        return None

    @abstractmethod
    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        """构造参数列表（绝不使用 shell 字符串拼接）。"""

    def get_cwd(self, args: dict[str, Any], ctx: ToolContext) -> Path | None:
        return None

    def get_timeout(self, args: dict[str, Any]) -> int:
        raw = args.get("timeout")
        if raw is None or raw == "":
            return self.timeout_seconds
        try:
            val = int(raw)
        except (TypeError, ValueError):
            return self.timeout_seconds
        return max(5, min(600, val))

    def run_subprocess(
        self,
        cmd: list[str],
        *,
        timeout: int | None = None,
        cwd: Path | None = None,
        redact: bool | None = None,
        input_text: str | None = None,
        max_output_chars: int | None = None,
    ) -> tuple[int, str, str]:
        effective_timeout = timeout if timeout is not None else self.timeout_seconds
        # Host tools (subfinder/dnsx/httpx/nuclei/ffuf) create their own scratch
        # dirs under TMP/TEMP.  Under a restricted Windows token that path is not
        # writable and every stage dies with a misleading exit code, so hand them a
        # workspace-owned temp root instead.
        from logspecter.platform.tools_ext._config import tool_env

        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=effective_timeout,
            shell=False,
            env=tool_env(cwd=Path(cwd) if cwd else None),
        )
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        should_redact = self.redact_before_parse if redact is None else redact
        if should_redact:
            limit = max_output_chars if max_output_chars is not None else self.max_output_chars
            stdout = self.redact_text(stdout)[:limit]
            stderr = self.redact_text(stderr)[: self.max_output_chars]
        return proc.returncode, stdout, stderr

    def parse_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        args: dict[str, Any],
        ctx: ToolContext,
    ) -> dict[str, Any]:
        combined = f"{stdout}\n{stderr}".strip() if stderr else stdout.strip()
        return {
            "status": "success" if code in self.success_exit_codes else "error",
            "tool": self.name,
            "exit_code": code,
            "findings_count": 0,
            "output": combined[: self.max_output_chars],
        }

    def parse_json_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        *,
        key: str | None = None,
    ) -> dict[str, Any]:
        combined = f"{stdout}\n{stderr}".strip() if stderr else stdout.strip()
        findings_count = 0
        parsed: Any = None
        for candidate in (stdout.strip(), combined):
            if not candidate:
                continue
            try:
                parsed = json.loads(candidate)
                break
            except Exception:
                continue
        if isinstance(parsed, list):
            findings_count = len(parsed)
        elif isinstance(parsed, dict) and key and isinstance(parsed.get(key), list):
            findings_count = len(parsed[key])
        return {
            "status": "success" if code in self.success_exit_codes else "error",
            "tool": self.name,
            "exit_code": code,
            "findings_count": findings_count,
            "data": parsed if parsed is not None else combined[: self.max_output_chars],
        }

    def parse_jsonl_output(
        self,
        code: int,
        stdout: str,
        stderr: str,
        *,
        limit: int = 50,
    ) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        raw_lines: list[str] = []
        for line in stdout.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    items.append(obj)
                else:
                    raw_lines.append(stripped)
            except json.JSONDecodeError:
                raw_lines.append(stripped)
        if stderr.strip():
            raw_lines.append(stderr.strip())
        res: dict[str, Any] = {
            "status": "success" if code in self.success_exit_codes else "error",
            "tool": self.name,
            "exit_code": code,
            "findings_count": len(items),
            "findings": items[: max(1, int(limit))],
        }
        if raw_lines:
            res["output"] = "\n".join(raw_lines)[: self.max_output_chars]
        return res

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        err = self.validate_args(args, ctx)
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}
        cmd = self.build_command(args, ctx)
        cwd = self.get_cwd(args, ctx)
        timeout = self.get_timeout(args)
        if self.output_file_flag:
            with tool_tempdir(ctx, prefix=f"{self.name}-") as tmp:
                out_file = Path(tmp) / f"output{self.output_file_suffix}"
                cmd = [*cmd, self.output_file_flag, str(out_file)]
                code, stdout, stderr = self.run_subprocess(
                    cmd,
                    timeout=timeout,
                    cwd=cwd,
                    max_output_chars=self.stdout_max_chars,
                )
                try:
                    if out_file.is_file() and out_file.stat().st_size > 0:
                        text = out_file.read_text(encoding="utf-8", errors="replace")
                        if text.strip():
                            stdout = self.redact_text(text) if self.redact_before_parse else text
                except OSError:
                    pass
        else:
            code, stdout, stderr = self.run_subprocess(
                cmd,
                timeout=timeout,
                cwd=cwd,
                max_output_chars=self.stdout_max_chars,
            )
        return self.parse_output(code, stdout, stderr, args, ctx)


# ----------------------------------------------------------------------
# #1 – #10 Core Tools
# ----------------------------------------------------------------------


class ListTasksTool(BaseTool):
    name = "list_tasks"
    category = "orchestration"
    description = (
        "List all assessment engagements/tasks and their status, targets, and triage statistics. "
        "Use when checking existing tasks, resuming progress, or fetching a task_id before calling "
        "list_findings, add_task_hint, or update_assessment_task."
    )
    description_zh = "列出全部安全评估/扫描任务及其状态、目标与降噪统计；常用于获取 task_id 后衔接 list_findings、add_task_hint 或 update_assessment_task。"
    parameters: ClassVar[dict[str, Any]] = {"type": "object", "properties": {}, "required": []}

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tasks = ctx.db.list_engagements()
        return {"status": "success", "count": len(tasks), "tasks": tasks[:25]}


class SpawnTaskTool(BaseTool):
    name = "spawn_task"
    category = "orchestration"
    description = (
        "Create and asynchronously launch a background LogSpecter full-scan & dual-graph triage task "
        "for local log files or cloned repo directories. Use ONLY for background batch log/repo triage "
        "(for interactive Web/SRC recon or step-by-step audits use create_assessment_task instead). "
        "Upstream: git_clone_repo or list_workspace_files. Downstream: list_tasks, list_findings."
    )
    description_zh = "对本地日志目录或已克隆仓库异步拉起 LogSpecter 全量扫描与双图研判后台任务（交互式侦察请用 create_assessment_task）；上游常接 git_clone_repo/list_workspace_files。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Short task name"},
            "objective": {"type": "string", "description": "Audit objective"},
            "target_paths": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Local file/directory paths inside workspace or host",
            },
        },
        "required": ["name", "objective", "target_paths"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        name = str(args.get("name") or "Audit Task")
        objective = str(args.get("objective") or "Security audit")
        raw_paths = args.get("target_paths") or []
        if isinstance(raw_paths, str):
            raw_paths = [raw_paths]
        resolved_paths = [str(ctx.resolve_target(str(p))) for p in raw_paths if str(p).strip()]
        if not resolved_paths:
            return {"status": "error", "error": "target_paths 不能为空"}
        pub = ctx.db.get_public_settings()
        eng = ctx.db.create_engagement(
            name=name,
            objective=objective,
            target_paths=resolved_paths,
            triage_engine="openai" if pub["api_key_set"] else "heuristic",
        )
        if ctx.conversation_id:
            ctx.db.update_conversation(ctx.conversation_id, active_task_id=eng["id"])
        if ctx.spawn_task_cb is not None:
            ctx.spawn_task_cb(eng["id"])
        return {"status": "success", "task": eng}


class CreateAssessmentTaskTool(BaseTool):
    name = "create_assessment_task"
    category = "orchestration"
    description = (
        "Create and activate a security assessment task (status=running), bind it to the current chat, "
        "and return task_id. MUST be called FIRST whenever the user provides a domain, URL/Scope, "
        "IP/CIDR, Git repo, or log path to assess (use engine='agent_recon' for domain/port recon, "
        "'web_audit' for Web/API/JS checks, 'repo_audit' for code/log audits). Downstream: "
        "asset_discover, js_api_extract, git_clone_repo, or logspecter_scan; finish with update_assessment_task."
    )
    description_zh = "立即创建 running 状态的安全评估任务并绑定当前会话（评估域名/URL/仓库/日志时必须作为第一步调用）；下游衔接侦察/扫描工具并以 update_assessment_task 收尾。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Short task name"},
            "target": {
                "type": "string",
                "description": "Target domain, URL(s), scope list, or repository/log path",
            },
            "engine": {
                "type": "string",
                "enum": ["agent_recon", "web_audit", "api_audit", "repo_audit"],
                "default": "agent_recon",
                "description": "Assessment engine type",
            },
            "description": {
                "type": "string",
                "description": "Assessment scope and objective description",
            },
            "policy_profile": {
                "type": "string",
                "default": "custom",
                "description": "Policy preset: nasa_vdp, dhs_vdp, or custom (default)",
            },
            "policy": {
                "type": "object",
                "description": "Optional policy overrides (exclude_hosts, oos_endpoints, oos_categories, auth_mode, ...)",
            },
        },
        "required": ["name", "target"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        name = str(args.get("name") or "Security Assessment").strip()
        targets = normalize_assessment_targets(args.get("target") or args.get("targets"))
        if not targets:
            return {"status": "error", "error": "target 不能为空"}
        engine_name = str(args.get("engine") or "agent_recon").strip() or "agent_recon"
        description = str(args.get("description") or f"Assess {', '.join(targets[:3])}").strip()
        try:
            policy = build_policy(
                str(args.get("policy_profile") or "custom").strip(),
                args.get("policy") if isinstance(args.get("policy"), dict) else None,
            )
        except ValueError as exc:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": str(exc)}

        eng = ctx.db.create_engagement(
            name=name,
            objective=description,
            target_paths=targets,
            triage_engine=engine_name,
            status="running",
            policy=policy.to_dict() if policy.enabled else {},
        )
        if ctx.conversation_id:
            ctx.db.update_conversation(ctx.conversation_id, active_task_id=eng["id"])
        seed_assessment_graph(ctx.db, eng["id"], name, targets, engine_name)
        ctx.emit_event(
            eng["id"],
            "worker_start",
            "PLANNER",
            f"创建安全评估任务: {name} (engine={engine_name}, targets={', '.join(targets[:5])})",
            {"task_id": eng["id"], "engine": engine_name, "targets": targets},
        )
        return {
            "status": "success",
            "task_id": eng["id"],
            "task": eng,
            "policy": eng.get("policy") or {},
        }


class UpdateAssessmentTaskTool(BaseTool):
    name = "update_assessment_task"
    category = "orchestration"
    description = (
        "Update an active assessment task status (running/completed/failed), write back the executive "
        "summary, and persist confirmed subdomains, URLs, endpoints, or tech stacks into Assets. "
        "MUST be called at the end of an assessment or phase; record ALL negative checks, tech-stack "
        "banners, and out-of-scope notes here (NEVER via report_finding)."
    )
    description_zh = "更新安全评估任务状态与阶段/最终摘要，并将确认子域/接口/技术栈同步写入资产图；负向检查与指纹信息必须写入本工具 summary 而非 report_finding。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "description": "Engagement/task ID (e.g., eng-...)"},
            "status": {
                "type": "string",
                "enum": ["running", "completed", "failed"],
                "description": "Updated task status",
            },
            "summary": {"type": "string", "description": "Stage or final assessment summary"},
            "assets": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional discovered subdomains, live URLs, endpoints, or tech stacks",
            },
        },
        "required": ["task_id", "status", "summary"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id).strip()
        if not tid or ctx.db.get_engagement(tid) is None:
            return {"status": "error", "error": f"无效 task_id: {tid}"}
        status = str(args.get("status") or "completed").strip().lower()
        if status not in {"running", "completed", "failed"}:
            status = "completed"
        summary = self.redact_text(str(args.get("summary") or "").strip())

        update_fields: dict[str, Any] = {"status": status, "summary": summary}
        if status in {"completed", "failed"}:
            update_fields["completed_at"] = datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        ctx.db.update_engagement(tid, **update_fields)

        assets = normalize_assessment_targets(args.get("assets"))
        added_assets = 0
        if assets:
            added_assets = record_assets_for_task(ctx.db, tid, assets, source_label="agent_update")
            ctx.emit_event(
                tid,
                "graph_update",
                "CONTEXT",
                f"资产图谱已同步 {added_assets} 项确认资产（{', '.join(assets[:5])}）",
                {"assets": assets[:20]},
            )

        ev_type = (
            "engagement_complete"
            if status == "completed"
            else ("engagement_failed" if status == "failed" else "agent_thought")
        )
        ctx.emit_event(
            tid,
            ev_type,
            "PLANNER",
            summary or f"任务状态更新为 {status}",
            {"status": status, "summary": summary, "assets_added": added_assets},
        )
        updated = ctx.db.get_engagement(tid)
        return {
            "status": "success",
            "task_id": tid,
            "assets_added": added_assets,
            "task": updated,
        }


class AddTaskHintTool(BaseTool):
    name = "add_task_hint"
    category = "orchestration"
    description = (
        "Attach an operator hint, scope constraint, or tactical lead to an existing task. "
        "Use when the user provides extra scope rules, exclusions, or investigation clues after "
        "create_assessment_task, spawn_task, or list_tasks."
    )
    description_zh = "向已有任务追加范围约束、排除规则或战术提示（Hint）；上游为 create_assessment_task、spawn_task 或 list_tasks。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "description": "Engagement/task ID (e.g., eng-...)"},
            "text": {"type": "string", "description": "Hint text"},
        },
        "required": ["task_id", "text"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id)
        text = str(args.get("text") or "").strip()
        if not tid or not text or ctx.db.get_engagement(tid) is None:
            return {"status": "error", "error": f"无效 task_id: {tid}"}
        hint = ctx.db.add_task_hint(tid, text)
        return {"status": "success", "hint": hint}


class ListFindingsTool(BaseTool):
    name = "list_findings"
    category = "orchestration"
    description = (
        "List persisted security findings, optionally filtered by task_id and verdict. "
        "Use to review existing alerts, deduplicate before calling report_finding, or summarize "
        "confirmed vulnerabilities/secrets at the end of an assessment."
    )
    description_zh = "查询已入库的安全告警（支持按 task_id 与 verdict 过滤），用于复盘汇总或在 report_finding 上报前去重核对。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "description": "Optional engagement ID"},
            "verdict": {
                "type": "string",
                "enum": [
                    "ALL",
                    "CONFIRMED",
                    "CONFIRMED_SECRET",
                    "CONFIRMED_VULN",
                    "NEEDS_REVIEW",
                    "RECON_NOTE",
                    "FALSE_POSITIVE",
                ],
            },
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or "").strip() or None
        verdict = str(args.get("verdict") or "ALL")
        items = ctx.db.list_findings(tid, verdict=verdict)
        return {"status": "success", "count": len(items), "findings": items[:40]}


_ALLOWED_FINDING_TYPES = {
    "recon_note",
    "config_issue",
    "suspected_vuln",
    "confirmed_vuln",
    "confirmed_secret",
}
_ALLOWED_FINDING_VERDICTS = {
    "RECON_NOTE",
    "NEEDS_REVIEW",
    "CONFIRMED_VULN",
    "CONFIRMED_SECRET",
    "FALSE_POSITIVE",
}


def resolve_finding_classification(
    severity: str,
    *,
    finding_type: str = "",
    verdict: str = "",
) -> tuple[str, str, int, str, float]:
    """根据严重度、发现类型与显式研判结论推导最终的 ``(finding_type, verdict, ai_confidence, confidence, confidence_score)``。"""
    sev = (severity or "medium").strip().lower()
    raw_ftype = (finding_type or "").strip().lower()
    raw_verdict = (verdict or "").strip().upper()
    ftype = raw_ftype if raw_ftype in _ALLOWED_FINDING_TYPES else ""
    explicit_verdict = raw_verdict if raw_verdict in _ALLOWED_FINDING_VERDICTS else ""

    if explicit_verdict:
        final_verdict = explicit_verdict
        if ftype:
            final_ftype = ftype
        elif final_verdict == "RECON_NOTE":
            final_ftype = "recon_note"
        elif final_verdict == "CONFIRMED_SECRET":
            final_ftype = "confirmed_secret"
        elif final_verdict == "CONFIRMED_VULN":
            final_ftype = "confirmed_vuln"
        elif final_verdict == "FALSE_POSITIVE":
            final_ftype = "recon_note"
        else:
            final_ftype = "config_issue" if sev in {"low", "info"} else "suspected_vuln"
    elif ftype == "recon_note" or sev == "info":
        final_ftype = "recon_note"
        final_verdict = "RECON_NOTE"
    elif ftype == "confirmed_secret":
        final_ftype = "confirmed_secret"
        final_verdict = "CONFIRMED_SECRET"
    elif ftype == "confirmed_vuln":
        final_ftype = "confirmed_vuln"
        final_verdict = "CONFIRMED_VULN"
    elif ftype in {"config_issue", "suspected_vuln"}:
        final_ftype = ftype
        final_verdict = "NEEDS_REVIEW"
    else:
        final_ftype = "config_issue" if sev == "low" else "suspected_vuln"
        final_verdict = "NEEDS_REVIEW"

    if final_verdict == "RECON_NOTE":
        return final_ftype, final_verdict, 0, "info", 0.0
    if final_verdict == "FALSE_POSITIVE":
        return final_ftype, final_verdict, 0, "low", 0.1
    if final_verdict == "NEEDS_REVIEW":
        conf = 50 if final_ftype == "config_issue" else 60
        return final_ftype, final_verdict, conf, "medium", round(conf / 100.0, 2)
    if final_verdict == "CONFIRMED_VULN":
        return final_ftype, final_verdict, 90, "high", 0.9
    return final_ftype, final_verdict, 95, "high", 0.95


def _match_approved_hypothesis(
    db: PlatformDB, engagement_id: str, location: str
) -> dict[str, Any] | None:
    """按 location 前缀自动关联已批准的 confirmed 假设（避免漏传 hypothesis_id 绕过门禁）。"""
    loc = (location or "").strip()
    if not loc:
        return None
    for hyp in db.list_hypotheses(engagement_id=engagement_id, status="confirmed", limit=200):
        if str(hyp.get("critic_verdict") or "") != "approved":
            continue
        hloc = str(hyp.get("location") or "").strip()
        if not hloc:
            continue
        if hloc == loc or loc.startswith(hloc) or hloc.startswith(loc):
            return hyp
    return None


class ReportFindingTool(BaseTool):
    name = "report_finding"
    category = "orchestration"
    description = (
        "Persist a verified vulnerability, active secret leak, or strong suspected issue into Findings. "
        "Call ONLY after confirming real risk via http_replay reproduction or read_workspace_file "
        "manual context verification, setting finding_type and verdict accurately. NEVER mark "
        "confirmed_vuln or MEDIUM+ severity solely for HTTP 200 status, public API docs, public "
        "read-only data, or missing security headers; put those and negative checks in "
        "update_assessment_task or recon_note."
    )
    description_zh = (
        "将经 http_replay 复现或 read_workspace_file 核验确认的真实漏洞/活跃凭据写入 Findings；"
        "严禁仅凭 HTTP 200、公开 API 文档、公开只读数据或缺少安全响应头就标记 confirmed_vuln 或 MEDIUM 及以上。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "description": "Engagement ID"},
            "rule_id": {"type": "string", "description": "Rule or vulnerability identifier"},
            "severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "info"],
            },
            "finding_type": {
                "type": "string",
                "enum": [
                    "recon_note",
                    "config_issue",
                    "suspected_vuln",
                    "confirmed_vuln",
                    "confirmed_secret",
                ],
                "description": (
                    "Category of finding: confirmed_secret (verified active key), "
                    "confirmed_vuln (reproduced vulnerability), suspected_vuln / config_issue "
                    "(unconfirmed lead), or recon_note (informational note)."
                ),
            },
            "verdict": {
                "type": "string",
                "enum": [
                    "RECON_NOTE",
                    "NEEDS_REVIEW",
                    "CONFIRMED_VULN",
                    "CONFIRMED_SECRET",
                    "FALSE_POSITIVE",
                ],
                "description": (
                    "Optional explicit verdict. Defaults automatically based on "
                    "severity and finding_type."
                ),
            },
            "title": {"type": "string", "description": "Finding title"},
            "location": {"type": "string", "description": "File path, line, or URL"},
            "evidence": {"type": "string", "description": "Redacted technical evidence"},
            "remediation": {"type": "string", "description": "Fix recommendation"},
            "hypothesis_id": {
                "type": "string",
                "default": "",
                "description": (
                    "Optional hypothesis board ID. When provided, the hypothesis MUST already be "
                    "confirmed by the independent Critic (critic_verdict=approved); otherwise the "
                    "finding is rejected."
                ),
            },
        },
        "required": ["task_id", "rule_id", "severity", "title", "location", "evidence"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id)
        if not tid or ctx.db.get_engagement(tid) is None:
            return {"status": "error", "error": f"无效 task_id: {tid}"}
        hypothesis_id = str(args.get("hypothesis_id") or "").strip()
        rule_id = str(args.get("rule_id") or "custom-finding")
        severity = str(args.get("severity") or "medium").lower()
        ftype, verdict, ai_conf, conf_lbl, conf_score = resolve_finding_classification(
            severity,
            finding_type=str(args.get("finding_type") or ""),
            verdict=str(args.get("verdict") or ""),
        )
        title = str(args.get("title") or rule_id)
        location = str(args.get("location") or "workspace")
        policy_reason = policy_for_engagement_id(ctx.db, tid).finding_policy_reason(
            location, ftype, rule_id, title
        )
        if policy_reason:
            return {
                "status": "blocked_by_policy",
                "tool": self.name,
                "exit_code": 3,
                "blocked_by_policy": True,
                "error": f"EngagementPolicy 禁止报告该问题: {policy_reason}",
                "policy_reason": policy_reason,
            }
        # ---- Critic 门禁：任何 confirmed_vuln 都必须绑定已批准的假设 ----
        if ftype == "confirmed_vuln":
            if not hypothesis_id:
                matched = _match_approved_hypothesis(ctx.db, tid, location)
                if matched is None:
                    return {
                        "status": "error",
                        "exit_code": 2,
                        "error": (
                            "confirmed_vuln 必须绑定已通过独立 Critic 复核的假设："
                            "请先 create_hypothesis → update_hypothesis(evidence=...) → "
                            "critic_review → update_hypothesis(status=confirmed)，"
                            "再以 hypothesis_id 调用 report_finding；未闭环的线索请用 "
                            "NEEDS_REVIEW / RECON_NOTE 记录。"
                        ),
                    }
                hypothesis_id = str(matched["id"])
            hyp = ctx.db.get_hypothesis(hypothesis_id)
            if hyp is None:
                return {
                    "status": "error",
                    "exit_code": 2,
                    "error": f"无效 hypothesis_id: {hypothesis_id}",
                }
            if hyp["status"] != "confirmed" or hyp["critic_verdict"] != "approved":
                return {
                    "status": "error",
                    "exit_code": 2,
                    "error": (
                        f"假设 {hypothesis_id} 尚未通过独立 Critic 复核"
                        f"（status={hyp['status']}, critic={hyp['critic_verdict'] or 'pending'}）；"
                        "请先经 VerifyWorker + critic_review，或改以 NEEDS_REVIEW/RECON_NOTE 记录"
                    ),
                }
        evidence = self.redact_text(str(args.get("evidence") or ""))
        remediation = str(args.get("remediation") or "Review and remediate.")
        fp = hashlib.sha256(f"{rule_id}:{location}:{title}".encode()).hexdigest()[:16]
        row = ctx.db.insert_finding(
            {
                "engagement_id": tid,
                "fingerprint": fp,
                "rule_id": rule_id,
                "rule_name": title,
                "severity": severity,
                "confidence": conf_lbl,
                "confidence_score": conf_score,
                "source": location,
                "line": 1,
                "secret_masked": evidence[:64] or "<tool-finding>",
                "context_summary": f"{title} @ {location}",
                "sanitized_context": evidence[:900],
                "verdict": verdict,
                "ai_confidence": ai_conf,
                "ai_reasoning": f"Reported via tool finding ({ftype}): {title}",
                "remediation": remediation,
                "triage_engine": "tool",
                "finding_type": ftype,
            }
        )
        if hypothesis_id:
            ctx.db.update_hypothesis(
                hypothesis_id,
                evidence={
                    "agent": "REPORT",
                    "action": "evidence_captured",
                    "tool": "report_finding",
                    "summary": f"Finding {row['id']} persisted ({verdict})",
                    "data": {"finding_id": row["id"], "rule_id": rule_id},
                },
            )
        if verdict in {"CONFIRMED_SECRET", "CONFIRMED_VULN"}:
            node_type, node_status = "security_alert", "confirmed"
        elif verdict == "NEEDS_REVIEW":
            node_type, node_status = "review", "review"
        elif verdict == "RECON_NOTE":
            node_type, node_status = "fact", "active"
        else:
            node_type, node_status = "dismissed", "false_positive"

        ctx.db.upsert_graph_node(
            tid,
            "exploration",
            f"finding:{fp}",
            node_type=node_type,
            label=f"{verdict}: {title}",
            status=node_status,
            metadata={"rule_id": rule_id, "location": location, "finding_type": ftype},
        )
        if ftype == "recon_note":
            ctx.db.upsert_weak_signal(
                engagement_id=tid,
                signal_type=rule_id,
                category="weak_signal",
                source_tool="report_finding",
                location=location,
                summary=f"{title}: {evidence[:240]}",
                evidence={"finding_id": row["id"], "rule_id": rule_id},
            )
        ctx.emit_event(
            tid,
            "finding_created",
            "SECURITY" if verdict in {"CONFIRMED_SECRET", "CONFIRMED_VULN"} else "TOOL",
            f"记录发现 [{severity.upper()}/{verdict}] {title} @ {location}",
            {
                "finding_id": row["id"],
                "rule_id": rule_id,
                "severity": severity,
                "finding_type": ftype,
                "verdict": verdict,
                "location": location,
            },
        )
        return {"status": "success", "finding": row, "findings_count": 1}


class UpdateFindingVerdictTool(BaseTool):
    name = "update_finding_verdict"
    category = "orchestration"
    description = (
        "Downgrade, upgrade, or reclassify an existing persisted finding's verdict "
        "(RECON_NOTE / NEEDS_REVIEW / CONFIRMED_VULN / CONFIRMED_SECRET / FALSE_POSITIVE) "
        "with an explicit justification. Trigger & chaining: call after list_findings or "
        "report_finding when verification reveals a false positive, informational note, or "
        "confirmed risk so stale/invalid items do not remain in high-severity lists."
    )
    description_zh = (
        "将已入库的 finding 降级或改判（支持 RECON_NOTE / NEEDS_REVIEW / CONFIRMED_VULN / "
        "CONFIRMED_SECRET / FALSE_POSITIVE）并记录改判原因，避免无效记录滞留在高危列表。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "finding_id": {"type": "string", "description": "Persisted finding ID (e.g., fnd-...)"},
            "verdict": {
                "type": "string",
                "enum": [
                    "RECON_NOTE",
                    "NEEDS_REVIEW",
                    "CONFIRMED_VULN",
                    "CONFIRMED_SECRET",
                    "FALSE_POSITIVE",
                ],
                "description": "Target verdict for the finding",
            },
            "reason": {
                "type": "string",
                "description": "Concise technical justification for the verdict update",
            },
        },
        "required": ["finding_id", "verdict", "reason"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        finding_id = str(args.get("finding_id") or "").strip()
        if not finding_id:
            return {"status": "error", "error": "finding_id 不能为空"}
        existing = ctx.db.get_finding(finding_id)
        if existing is None:
            return {"status": "error", "error": f"无效 finding_id: {finding_id}"}

        raw_verdict = str(args.get("verdict") or "").strip().upper()
        if raw_verdict not in _ALLOWED_FINDING_VERDICTS:
            return {
                "status": "error",
                "error": f"verdict 必须为 {sorted(_ALLOWED_FINDING_VERDICTS)} 之一，收到: {raw_verdict}",
            }

        reason = self.redact_text(str(args.get("reason") or "").strip())
        if not reason:
            return {"status": "error", "error": "reason 不能为空"}

        ftype, final_verdict, ai_conf, conf_lbl, conf_score = resolve_finding_classification(
            existing.get("severity", "medium"),
            verdict=raw_verdict,
        )
        prev_verdict = str(existing.get("verdict") or "")
        updated = ctx.db.update_finding(
            finding_id,
            verdict=final_verdict,
            finding_type=ftype,
            ai_confidence=ai_conf,
            confidence=conf_lbl,
            confidence_score=conf_score,
            ai_reasoning=f"[Agent 改判 {prev_verdict} → {final_verdict}] {reason}",
        )

        tid = str(existing.get("engagement_id") or "")
        if tid:
            if final_verdict in {"CONFIRMED_SECRET", "CONFIRMED_VULN"}:
                node_type, node_status = "security_alert", "confirmed"
            elif final_verdict == "NEEDS_REVIEW":
                node_type, node_status = "review", "review"
            elif final_verdict == "RECON_NOTE":
                node_type, node_status = "fact", "active"
            else:
                node_type, node_status = "dismissed", "false_positive"

            fp = str(existing.get("fingerprint") or finding_id)
            ctx.db.upsert_graph_node(
                tid,
                "exploration",
                f"finding:{fp}",
                node_type=node_type,
                label=f"{final_verdict}: {existing.get('rule_name') or existing.get('rule_id')}",
                status=node_status,
                metadata={
                    "finding_id": finding_id,
                    "rule_id": existing.get("rule_id"),
                    "finding_type": ftype,
                },
            )

            all_findings = ctx.db.list_findings(tid)
            total = len(all_findings)
            confirmed_n = sum(
                1
                for item in all_findings
                if item["verdict"] in {"CONFIRMED_SECRET", "CONFIRMED_VULN"}
            )
            fp_n = sum(1 for item in all_findings if item["verdict"] == "FALSE_POSITIVE")
            review_n = sum(1 for item in all_findings if item["verdict"] == "NEEDS_REVIEW")
            eng = ctx.db.get_engagement(tid)
            if eng:
                stats = dict(eng.get("stats") or {})
                triage_stats = dict(stats.get("triage") or {})
                triage_stats.update(
                    {
                        "total_candidates": total,
                        "confirmed": confirmed_n,
                        "false_positive": fp_n,
                        "needs_review": review_n,
                        "fp_reduction_pct": round((fp_n / total) * 100, 1) if total else 0.0,
                    }
                )
                stats["triage"] = triage_stats
                ctx.db.update_engagement(tid, stats=stats)

            ctx.emit_event(
                tid,
                "finding_updated",
                "TRIAGE",
                f"改判告警 {finding_id}: {prev_verdict} → {final_verdict} ({reason[:120]})",
                {
                    "finding_id": finding_id,
                    "previous_verdict": prev_verdict,
                    "verdict": final_verdict,
                    "reason": reason,
                },
            )

        return {
            "status": "success",
            "finding_id": finding_id,
            "previous_verdict": prev_verdict,
            "verdict": final_verdict,
            "finding": updated,
        }


class LogSpecterScanTool(BaseTool):
    name = "logspecter_scan"
    category = "secrets"
    description = (
        "Run LogSpecter's streaming Shannon-entropy & JSON schema-aware secret scanner (with Base64 "
        "decoding) on a file or directory. Trigger conditions & chaining: in log cleanup workflows, "
        "call right after list_workspace_files and follow with logspecter_redact if secrets are found; "
        "in Git white-box audits after git_clone_repo, run alongside trufflehog_scan, semgrep_scan, "
        "and trivy_scan, then verify hits with read_workspace_file before report_finding."
    )
    description_zh = "运行 LogSpecter 流式熵值与 Schema 感知凭据扫描器：日志清理中紧接 list_workspace_files 后调用并可衔接 logspecter_redact；Git 审计中与 trufflehog_scan/semgrep_scan/trivy_scan 组合使用。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "target_path": {"type": "string", "description": "File or directory path to scan"},
            "decode_base64": {"type": "boolean", "default": True},
        },
        "required": ["target_path"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        target = ctx.resolve_target(str(args.get("target_path") or ""))
        if not target.exists():
            return {"status": "error", "error": f"路径不存在: {target}"}
        resolved = ingest.resolve_inputs([str(target)], follow_all=True)
        cfg = engine.ScanConfig(
            ruleset=load_ruleset(),
            options=ScanOptions(decode_base64=bool(args.get("decode_base64", True))),
        )
        result = engine.scan(resolved, cfg, workers=1)
        findings = [g.to_dict(include_secret=False) for g in result.groups[:30]]
        return {
            "status": "success",
            "files_scanned": len(resolved),
            "lines": result.stats.lines,
            "findings_count": len(result.groups),
            "findings": findings,
        }


class LogSpecterRedactTool(BaseTool):
    name = "logspecter_redact"
    category = "secrets"
    description = (
        "Mask detected secrets inside a local log file and write the sanitized copy to dest_path. "
        "Trigger conditions & chaining: call in log/secret cleanup workflows AFTER "
        "list_workspace_files -> logspecter_scan confirms secret leaks and a redacted log copy is needed."
    )
    description_zh = "对本地日志文件中的敏感凭据执行掩码脱敏并输出到指定路径；通常在 list_workspace_files → logspecter_scan 发现凭据后调用完成清理。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "source_path": {"type": "string"},
            "dest_path": {"type": "string"},
        },
        "required": ["source_path", "dest_path"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        src = ctx.resolve_target(str(args.get("source_path") or ""))
        dst_raw = str(args.get("dest_path") or "").strip()
        if not dst_raw:
            return {"status": "error", "error": "dest_path 不能为空"}
        dst = Path(dst_raw).expanduser()
        if not src.is_file():
            return {"status": "error", "error": f"源文件不存在: {src}"}
        resolved = [str(src)]
        cfg = engine.ScanConfig(ruleset=load_ruleset())
        scan_res = engine.scan(resolved, cfg, workers=1)
        secrets = [g.representative.secret for g in scan_res.groups]
        count = redact_file(src, dst, secrets)
        return {"status": "success", "redactions": count, "dest_path": str(dst)}


class GitCloneRepoTool(BaseCLITool):
    name = "git_clone_repo"
    category = "git"
    description = (
        "Clone an HTTP(S) Git/GitHub repository into the workspace (with optional diff_base incremental "
        "scan). Trigger conditions & chaining: call immediately after create_assessment_task when "
        "given a Git repo URL for white-box audit; once cloned, MUST chain trufflehog_scan, "
        "semgrep_scan, trivy_scan, and logspecter_scan on repo_path (plus git_diff for commit/PR deltas)."
    )
    description_zh = "克隆 Git/GitHub 仓库到工作区（Git 白盒审计在 create_assessment_task 后必调）；克隆完成后必须串联 trufflehog_scan、semgrep_scan、trivy_scan 与 logspecter_scan（增量审查结合 git_diff）。"
    binary = "git"
    install_hint = "Install Git CLI (https://git-scm.com)"
    timeout_seconds = 120
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "repo_url": {"type": "string", "description": "HTTPS/HTTP Git repository URL"},
            "branch": {"type": "string", "default": "", "description": "Optional branch or tag"},
            "depth": {
                "type": "integer",
                "default": 50,
                "description": "Clone depth (0 for full history; default 50 so git_diff/trufflehog have history)",
            },
            "full_history": {
                "type": "boolean",
                "default": False,
                "description": "Clone without --depth for secret-history scanning (implies full git history)",
            },
            "no_checkout": {
                "type": "boolean",
                "default": False,
                "description": "Clone git objects without checking out a working tree (Windows-illegal path fallback)",
            },
            "diff_base": {
                "type": "string",
                "default": "",
                "description": "Optional base Git ref (e.g., HEAD~1) to run incremental git_diff scan after clone",
            },
            "mapped_live_host": {
                "type": "string",
                "default": "",
                "description": "Live in-scope host mapped to this repo (required when policy.whitebox_require_live_host_mapping=true)",
            },
        },
        "required": ["repo_url"],
    }

    def _policy_gate(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any] | None:
        policy = policy_for_engagement(ctx)
        if policy.whitebox_require_live_host_mapping:
            mapped = str(args.get("mapped_live_host") or "").strip()
            if not mapped:
                return {
                    "status": "blocked_by_policy",
                    "tool": self.name,
                    "exit_code": 3,
                    "blocked_by_policy": True,
                    "error": "whitebox_require_live_host_mapping=true: 必须提供 mapped_live_host",
                }
            eng = ctx.db.get_engagement(ctx.engagement_id) if ctx.engagement_id else None
            targets = list((eng or {}).get("target_paths") or [])
            if not host_in_scope(mapped, targets):
                return {
                    "status": "blocked_by_policy",
                    "tool": self.name,
                    "exit_code": 3,
                    "blocked_by_policy": True,
                    "error": f"mapped_live_host 不在当前任务 Scope 内: {mapped}",
                }
        return None

    @staticmethod
    def _repo_dest(repo_url: str, ctx: ToolContext) -> Path:
        slug = _SAFE_SUBDIR_RE.sub("_", repo_url.rstrip("/").split("/")[-1].removesuffix(".git"))
        base = ctx.repos_dir
        if ctx.engagement_id:
            base = ctx.workspace_root / ctx.engagement_id / "repos"
        base.mkdir(parents=True, exist_ok=True)
        return base / (slug or f"repo-{int(time.time())}")

    def validate_args(self, args: dict[str, Any], ctx: ToolContext) -> str | None:
        repo_url = str(args.get("repo_url") or "").strip()
        if not repo_url.startswith(("https://", "http://")):
            return "仅支持 http(s):// Git 仓库地址"
        branch = str(args.get("branch") or "").strip()
        diff_base = str(args.get("diff_base") or "").strip()
        if branch.startswith("-"):
            return "非法 branch 参数"
        if diff_base.startswith("-"):
            return "非法 diff_base 参数"
        return None

    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        repo_url = str(args.get("repo_url") or "").strip()
        branch = str(args.get("branch") or "").strip()
        diff_base = str(args.get("diff_base") or "").strip()
        full_history = bool(args.get("full_history", False))
        no_checkout = bool(args.get("no_checkout", False))
        depth_raw = args.get("depth", 50)
        try:
            depth = int(depth_raw)
        except (TypeError, ValueError):
            depth = 50

        dest = self._repo_dest(repo_url, ctx)
        cmd = self.resolve_binary_cmd(["-c", "core.longpaths=true", "clone"])
        if no_checkout:
            cmd.extend(["--filter=blob:none", "--no-checkout"])
        if branch:
            cmd.extend(["--branch", branch])
        if full_history:
            pass
        elif diff_base and depth <= 1:
            cmd.extend(["--depth", "2"])
        elif depth > 0:
            cmd.extend(["--depth", str(depth)])
        cmd.extend([repo_url, str(dest)])
        return cmd

    def _hydrate_sparse_checkout(self, dest: Path, ctx: ToolContext) -> bool:
        """Try to check out source files while excluding known illegal fixtures."""
        patterns = "\n".join(
            [
                "/*",
                "!**/fixtures/**",
                "!**/test_data/**",
                "!**/testdata/**",
                "!**/__snapshots__/**",
                "!**/*.snap",
            ]
        )
        try:
            info = dest / ".git" / "info"
            info.mkdir(parents=True, exist_ok=True)
            (info / "sparse-checkout").write_text(patterns + "\n", encoding="utf-8")
        except OSError:
            return False
        git = shutil.which("git") or "git"
        for cmd in (
            [git, "-C", str(dest), "config", "core.sparseCheckout", "true"],
            [git, "-C", str(dest), "checkout", "-f"],
        ):
            try:
                code, _, _ = self.run_subprocess(cmd, timeout=60)
            except (OSError, subprocess.SubprocessError):
                return False
            if code != 0:
                return False
        return True

    def _run_diff_if_requested(
        self, dest: Path, diff_base: str, ctx: ToolContext
    ) -> dict[str, Any] | None:
        if not diff_base:
            return None
        from logspecter.platform.tools_ext.git_diff import scan_repo_git_diff

        return scan_repo_git_diff(
            dest,
            base_ref=diff_base,
            head_ref="HEAD",
            scan_secrets=True,
            include_patch=True,
        )

    @staticmethod
    def _build_next_tool_hints(repo_path: str) -> list[dict[str, Any]]:
        return [
            {
                "tool": "trufflehog_scan",
                "reason": "仓库已克隆到工作区，请立即串联 TruffleHog 扫描硬编码密钥与活跃凭据。",
                "suggested_args": {"target_path": repo_path},
            },
            {
                "tool": "semgrep_scan",
                "reason": "执行 Semgrep 静态代码安全审计（SAST）排查代码漏洞。",
                "suggested_args": {"target_path": repo_path, "config": "auto"},
            },
            {
                "tool": "trivy_scan",
                "reason": "执行 Trivy 供应链依赖漏洞与 IaC 配置审计。",
                "suggested_args": {"target_path": repo_path, "scan_type": "fs"},
            },
            {
                "tool": "logspecter_scan",
                "reason": "使用 LogSpecter 熵值与 Schema 感知引擎补充扫描配置文件与日志中的隐藏凭据。",
                "suggested_args": {"target_path": repo_path},
            },
        ]

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        blocked = self._policy_gate(args, ctx)
        if blocked is not None:
            return blocked
        err = self.validate_args(args, ctx)
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}

        repo_url = str(args.get("repo_url") or "").strip()
        diff_base = str(args.get("diff_base") or "").strip()
        dest = self._repo_dest(repo_url, ctx)

        if dest.exists() and (dest / ".git").exists():
            res: dict[str, Any] = {
                "status": "success",
                "tool": self.name,
                "repo_path": str(dest),
                "cached": True,
                "message": f"仓库已存在于工作区: {dest}",
                "findings_count": 0,
                "next_tool_hints": self._build_next_tool_hints(str(dest)),
            }
            diff_res = self._run_diff_if_requested(dest, diff_base, ctx)
            if diff_res is not None:
                res["git_diff"] = diff_res
                res["findings_count"] = int(diff_res.get("findings_count", 0))
            return res

        cmd = self.build_command(args, ctx)
        code, stdout, stderr = self.run_subprocess(cmd, timeout=self.get_timeout(args))
        combined = f"{stdout}\n{stderr}".strip() if stderr else stdout.strip()
        degraded = False
        if code != 0 and not bool(args.get("no_checkout", False)):
            low = combined.lower()
            checkout_problem = any(
                marker in low
                for marker in (
                    "invalid path",
                    "checkout",
                    "unable to create file",
                    "filename too long",
                    "invalid argument",
                )
            )
            if checkout_problem:
                if dest.exists():
                    shutil.rmtree(dest, ignore_errors=True)
                retry_args = dict(args)
                retry_args["no_checkout"] = True
                retry_args["full_history"] = False
                retry_args["depth"] = 1
                retry_cmd = self.build_command(retry_args, ctx)
                code, stdout, stderr = self.run_subprocess(
                    retry_cmd, timeout=self.get_timeout(args)
                )
                combined = f"{stdout}\n{stderr}".strip() if stderr else stdout.strip()
                degraded = code == 0
                if degraded:
                    degraded = not self._hydrate_sparse_checkout(dest, ctx)
        if code != 0:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": code,
                "output": combined[: self.max_output_chars],
            }

        res = {
            "status": "success",
            "tool": self.name,
            "repo_path": str(dest),
            "cached": False,
            "degraded": degraded,
            "output": combined[: self.max_output_chars],
            "findings_count": 0,
            "next_tool_hints": self._build_next_tool_hints(str(dest)),
        }
        if degraded:
            res["warning"] = (
                "工作区检出失败，已降级为 --filter=blob:none --no-checkout；"
                "可先用 git_diff 审历史，或在 WSL/Docker 中检出后重扫。"
            )
        diff_res = self._run_diff_if_requested(dest, diff_base, ctx)
        if diff_res is not None:
            res["git_diff"] = diff_res
            res["findings_count"] = int(diff_res.get("findings_count", 0))
        return res


class ListWorkspaceFilesTool(BaseTool):
    name = "list_workspace_files"
    category = "builtin"
    description = (
        "List files inside the platform workspace, uploads directory, or a cloned repository. "
        "Use FIRST in log/secret cleanup workflows to locate target logs before logspecter_scan -> "
        "logspecter_redact, or in repo audits to inspect directory layout before read_workspace_file / js_api_extract."
    )
    description_zh = "列出工作区、上传目录或仓库内文件清单；日志清理链路起点必调以定位目标（下游接 logspecter_scan → logspecter_redact），白盒审计中用于摸清文件结构。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Optional subpath or directory"},
            "limit": {"type": "integer", "default": 100},
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw = str(args.get("path") or "").strip()
        base = ctx.resolve_target(raw) if raw else ctx.workspace_root
        if not base.exists():
            return {"status": "error", "error": f"目录不存在: {base}"}
        limit = max(1, min(300, int(args.get("limit", 100))))
        files: list[dict[str, Any]] = []
        if base.is_file():
            files.append({"path": str(base), "size": base.stat().st_size})
        else:
            for p in sorted(base.rglob("*")):
                if ".git" in p.parts:
                    continue
                if p.is_file():
                    files.append({"path": str(p), "size": p.stat().st_size})
                    if len(files) >= limit:
                        break
        return {"status": "success", "root": str(base), "count": len(files), "files": files}


class ReadWorkspaceFileTool(BaseTool):
    name = "read_workspace_file"
    category = "builtin"
    description = (
        "Read a line range from a workspace or repository file (with automatic secret redaction). "
        "MUST be called to manually verify code/log context and filter out test fixtures or false "
        "positives after semgrep_scan, trufflehog_scan, trivy_scan, logspecter_scan, or git_diff "
        "reports hits, BEFORE calling report_finding."
    )
    description_zh = "按行号范围读取工作区或仓库文件（自动脱敏）；在 semgrep/trufflehog/trivy/logspecter/git_diff 命中后、调用 report_finding 前必须先用本工具核验上下文排除误报。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Single file path"},
            "paths": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Batch mode: read 3-6 related files in one call",
            },
            "start_line": {"type": "integer", "default": 1},
            "end_line": {"type": "integer", "default": 120},
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw_paths = args.get("paths")
        if isinstance(raw_paths, list) and raw_paths:
            files: list[dict[str, Any]] = []
            total_chars = 0
            for raw in raw_paths[:6]:
                target = ctx.resolve_target(str(raw or ""))
                if not target.is_file():
                    files.append({"path": str(target), "status": "error", "error": "文件不存在"})
                    continue
                lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
                start = max(1, int(args.get("start_line", 1) or 1))
                end = max(
                    start, min(start + 250, int(args.get("end_line", start + 120) or start + 120))
                )
                numbered = "\n".join(
                    f"{idx}: {line}" for idx, line in enumerate(lines[start - 1 : end], start=start)
                )
                snippet = self.redact_text(numbered)
                remaining = max(0, _MAX_OUTPUT_CHARS - total_chars)
                snippet = snippet[:remaining]
                total_chars += len(snippet)
                files.append(
                    {
                        "path": str(target),
                        "status": "success",
                        "total_lines": len(lines),
                        "content": snippet,
                    }
                )
                if total_chars >= _MAX_OUTPUT_CHARS:
                    break
            return {
                "status": "success",
                "files_count": len(files),
                "files": files,
                "truncated": len(raw_paths) > len(files) or total_chars >= _MAX_OUTPUT_CHARS,
                "hint": "批量读取完成；不要再用一个文件占一轮。",
            }

        target = ctx.resolve_target(str(args.get("path") or ""))
        if not target.is_file():
            return {"status": "error", "error": f"文件不存在: {target}"}
        start = max(1, int(args.get("start_line", 1)))
        end = max(start, min(start + 250, int(args.get("end_line", start + 120))))
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        numbered = "\n".join(
            f"{idx}: {line}" for idx, line in enumerate(lines[start - 1 : end], start=start)
        )
        snippet = self.redact_text(numbered)
        return {
            "status": "success",
            "path": str(target),
            "total_lines": len(lines),
            "content": snippet[:_MAX_OUTPUT_CHARS],
        }


def _weak_signal_request(signal: dict[str, Any]) -> dict[str, Any] | None:
    """把 weak_signal 记录还原为可导入代理工具的请求描述（仅 http(s) location）。"""
    location = str(signal.get("location") or "").strip()
    if not location.startswith(("http://", "https://")):
        return None
    evidence = signal.get("evidence") if isinstance(signal.get("evidence"), dict) else {}
    method = str(evidence.get("method") or "GET").strip().upper() or "GET"
    raw_headers = evidence.get("headers")
    headers = (
        {str(k): str(v) for k, v in raw_headers.items() if v is not None}
        if isinstance(raw_headers, dict)
        else {}
    )
    body = evidence.get("body") or evidence.get("request_body") or ""
    return {"method": method, "url": location, "headers": headers, "body": str(body)}


def _export_weak_signals(
    tool: BaseTool,
    signals: list[dict[str, Any]],
    ctx: ToolContext,
    export_format: str,
    export_name: str = "",
) -> dict[str, Any]:
    """将 weak_signals / arch_boundary 记录导出为 cURL 命令与 HAR 文件。"""
    from logspecter.platform.tools_ext._exporters import (
        build_curl,
        build_har,
        build_har_entry,
        har_summary,
        write_har,
    )

    fmt = (export_format or "none").strip().lower()
    if fmt not in {"curl", "har", "both"}:
        return {}
    curls: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    for signal in signals[:60]:
        req = _weak_signal_request(signal)
        if req is None:
            continue
        url = tool.redact_text(req["url"])
        headers = {k: tool.redact_text(v) for k, v in req["headers"].items()}
        body = tool.redact_text(req["body"]) if req["body"] else ""
        label = f"{signal.get('signal_type') or 'weak_signal'} · {signal.get('id') or ''}".strip()
        if fmt in {"curl", "both"}:
            curls.append(
                {
                    "signal_id": signal.get("id") or "",
                    "signal_type": signal.get("signal_type") or "",
                    "label": label,
                    "method": req["method"],
                    "url": url,
                    "command": build_curl(req["method"], url, headers, body or None),
                }
            )
        if fmt in {"har", "both"}:
            entries.append(
                build_har_entry(
                    method=req["method"],
                    url=url,
                    request_headers=headers,
                    request_body=body or None,
                    status_code=0,
                    response_body="",
                    comment=(
                        f"LogSpecter weak_signal {signal.get('id') or ''} "
                        f"({signal.get('signal_type') or ''}); response not captured"
                    ),
                )
            )
    exported: dict[str, Any] = {"format": fmt}
    if curls:
        exported["curl_commands"] = curls
    if entries:
        stem = (export_name or "").strip() or f"weak-signals-{signal_stem_suffix()}"
        har = build_har(entries, comment="LogSpecter weak_signals export (redacted)")
        path = write_har(Path(ctx.workspace_root) / "exports", stem, har)
        exported["har"] = har_summary(path, har)
    return exported


def signal_stem_suffix() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


class RecordWeakSignalTool(BaseTool):
    name = "record_weak_signal"
    category = "orchestration"
    description = (
        "Persist a structured non-confirmed auxiliary weak signal or architecture boundary tag "
        "(e.g., cookie_scope, open_redirect, cors_wildcard, self_xss, boundary_pdf_export, "
        "boundary_webhook_fetch, boundary_oauth_saml, boundary_file_upload) into `weak_signals` "
        "(replacing unstructured free-text recon_note). Groups by root_domain and auth_realm for "
        "human triage WITHOUT inflating confirmed_vuln."
    )
    description_zh = (
        "将非确诊弱信号（如 cookie_scope / open_redirect / cors_wildcard / self_xss）或架构边界标签"
        "结构化写入 weak_signals 表并按根域名与认证体系归类，供人工研判而不触发高危误报。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "default": "", "description": "Optional engagement ID"},
            "root_domain": {
                "type": "string",
                "default": "",
                "description": "Root domain (auto-inferred from location if omitted)",
            },
            "auth_realm": {
                "type": "string",
                "default": "default",
                "description": "Unified authentication realm label (e.g., sso.example.com)",
            },
            "signal_type": {
                "type": "string",
                "description": "Structured tag (e.g., cookie_scope, open_redirect, cors_wildcard, self_xss)",
            },
            "category": {
                "type": "string",
                "enum": ["weak_signal", "arch_boundary"],
                "default": "weak_signal",
            },
            "location": {"type": "string", "description": "URL, route, or file path"},
            "summary": {"type": "string", "description": "Concise factual observation"},
            "evidence": {
                "type": "object",
                "default": {},
                "description": (
                    "Structured context (header name, param name, method, request headers/body, etc.)"
                ),
            },
            "export_format": {
                "type": "string",
                "enum": ["none", "curl", "har", "both"],
                "default": "none",
                "description": (
                    "Export this signal as a cURL command / HAR entry for Burp Suite or Caido import"
                ),
            },
        },
        "required": ["signal_type", "location", "summary"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id or "").strip()
        sig_type = str(args.get("signal_type") or "").strip().lower()
        location = self.redact_text(str(args.get("location") or "").strip())
        summary = self.redact_text(str(args.get("summary") or "").strip())
        if not sig_type or not location:
            return {"status": "error", "error": "signal_type 与 location 不能为空"}
        raw_ev = args.get("evidence") if isinstance(args.get("evidence"), dict) else {}
        cleaned_ev = {str(k): self.redact_text(str(v))[:300] for k, v in raw_ev.items()}
        row = ctx.db.upsert_weak_signal(
            engagement_id=tid,
            root_domain=str(args.get("root_domain") or "").strip(),
            auth_realm=str(args.get("auth_realm") or "default").strip(),
            signal_type=sig_type,
            category=str(args.get("category") or "weak_signal").strip().lower(),
            source_tool="agent",
            location=location,
            summary=summary,
            evidence=cleaned_ev,
        )
        res: dict[str, Any] = {"status": "success", "signal": row, "findings_count": 1}
        exports = _export_weak_signals(
            self,
            [row],
            ctx,
            str(args.get("export_format") or "none"),
            f"weak-signal-{row.get('id') or signal_stem_suffix()}",
        )
        if exports:
            res["exports"] = exports
        return res


class ListWeakSignalsTool(BaseTool):
    name = "list_weak_signals"
    category = "orchestration"
    description = (
        "Query and aggregate structured weak signals and architecture boundaries by root_domain and "
        "auth_realm to produce a clean human-reviewable triage shortlist."
    )
    description_zh = "按根域名与统一认证体系聚合查询弱信号与架构边界，输出结构化人工待研判清单。"
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "default": "", "description": "Optional engagement ID"},
            "root_domain": {
                "type": "string",
                "default": "",
                "description": "Optional root domain filter",
            },
            "category": {
                "type": "string",
                "enum": ["ALL", "weak_signal", "arch_boundary"],
                "default": "ALL",
            },
            "status": {
                "type": "string",
                "enum": ["ALL", "open", "reviewed", "dismissed"],
                "default": "open",
            },
            "aggregate": {"type": "boolean", "default": True},
            "export_format": {
                "type": "string",
                "enum": ["none", "curl", "har", "both"],
                "default": "none",
                "description": (
                    "Export matched signal locations as standard cURL commands and/or a HAR 1.2 file "
                    "importable by Burp Suite / Caido"
                ),
            },
            "export_name": {
                "type": "string",
                "default": "",
                "description": "File stem for the exported HAR",
            },
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or "").strip() or None
        rdom = str(args.get("root_domain") or "").strip() or None
        cat = str(args.get("category") or "ALL").strip()
        cat_filter = None if cat.upper() == "ALL" else cat
        st = str(args.get("status") or "open").strip()
        st_filter = None if st.upper() == "ALL" else st
        aggregate = bool(args.get("aggregate", True))

        items = ctx.db.list_weak_signals(
            engagement_id=tid,
            root_domain=rdom,
            category=cat_filter,
            status=st_filter,
            limit=200,
        )
        groups = (
            ctx.db.aggregate_weak_signals_by_domain(
                engagement_id=tid,
                root_domain=rdom,
                category=cat_filter,
                status=st_filter,
            )
            if aggregate
            else []
        )
        res: dict[str, Any] = {
            "status": "success",
            "total": len(items),
            "groups_count": len(groups),
            "groups": groups,
            "signals": items[:60],
        }
        exports = _export_weak_signals(
            self,
            items,
            ctx,
            str(args.get("export_format") or "none"),
            str(args.get("export_name") or ""),
        )
        if exports:
            res["exports"] = exports
        return res


class CreateHypothesisTool(BaseTool):
    name = "create_hypothesis"
    category = "orchestration"
    description = (
        "Create or update one verifiable hypothesis on the shared hypothesis board "
        "(`hypotheses` table) linking weak signals / architecture boundaries to a concrete "
        "endpoint or code location. Use hypothesis_type authz_boundary / parser_boundary / "
        "config_exposure / patch_regression / oast_callback / schema_contract. MUST include a "
        "single-point verification_plan. Downstream: update_hypothesis during VerifyWorker, "
        "then critic_review. NEVER mark a hypothesis confirmed without Critic approval."
    )
    description_zh = (
        "在共享假设黑板创建/更新一条可验证假设（关联弱信号与具体端点/代码位置），必须给出单点"
        "验证计划；下游由 VerifyWorker 调 update_hypothesis 追加证据、critic_review 独立复核，"
        "禁止未经 Critic 批准直接确认。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "default": "", "description": "Optional engagement ID"},
            "hypothesis_type": {
                "type": "string",
                "enum": [
                    "authz_boundary",
                    "parser_boundary",
                    "config_exposure",
                    "patch_regression",
                    "oast_callback",
                    "schema_contract",
                    "business_logic",
                    "other",
                ],
                "description": "Hypothesis category",
            },
            "title": {"type": "string", "description": "Concise falsifiable claim"},
            "location": {"type": "string", "description": "Concrete URL / path / file location"},
            "root_domain": {"type": "string", "default": ""},
            "auth_realm": {"type": "string", "default": "default"},
            "linked_signal_ids": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Weak signal / arch boundary IDs supporting this hypothesis",
            },
            "verification_plan": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "1-4 single-point verification steps (no multi-step state machines)",
            },
            "confidence": {
                "type": "integer",
                "default": 0,
                "description": "Initial confidence 0-100",
            },
            "owner_agent": {
                "type": "string",
                "default": "",
                "description": "Worker owning verification",
            },
        },
        "required": ["hypothesis_type", "title", "location"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id or "").strip()
        if not tid:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "task_id 不能为空",
            }
        hyp_type = str(args.get("hypothesis_type") or "other").strip().lower()
        title = self.redact_text(str(args.get("title") or "").strip())
        location = self.redact_text(str(args.get("location") or "").strip())
        if not title or not location:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "title 与 location 不能为空",
            }
        policy_reason = policy_for_engagement_id(ctx.db, tid).finding_policy_reason(
            location, hyp_type, title
        )
        if policy_reason:
            return {
                "status": "blocked_by_policy",
                "tool": self.name,
                "exit_code": 3,
                "blocked_by_policy": True,
                "error": f"EngagementPolicy 禁止创建该假设: {policy_reason}",
                "policy_reason": policy_reason,
            }
        linked = (
            args.get("linked_signal_ids") if isinstance(args.get("linked_signal_ids"), list) else []
        )
        plan = (
            args.get("verification_plan") if isinstance(args.get("verification_plan"), list) else []
        )
        try:
            confidence = max(0, min(100, int(args.get("confidence", 0) or 0)))
        except (TypeError, ValueError):
            confidence = 0
        row = ctx.db.upsert_hypothesis(
            engagement_id=tid,
            root_domain=str(args.get("root_domain") or "").strip(),
            auth_realm=str(args.get("auth_realm") or "default").strip(),
            hypothesis_type=hyp_type,
            title=title,
            location=location,
            source_tool="agent",
            linked_signal_ids=[str(x) for x in linked],
            verification_plan=[str(x) for x in plan],
            owner_agent=str(args.get("owner_agent") or "").strip(),
            confidence=confidence,
        )
        ctx.emit_event(
            tid,
            "hypothesis_created",
            "BOUNDARY",
            f"新假设 {row['id']}: {hyp_type} @ {location[:80]}",
            {"hypothesis": row},
        )
        return {"status": "success", "tool": self.name, "hypothesis": row, "findings_count": 0}


class ListHypothesesTool(BaseTool):
    name = "list_hypotheses"
    category = "orchestration"
    description = (
        "Read the shared hypothesis board for an engagement: open/verifying/confirmed/"
        "needs_human/ruled_out counts, evidence-chain length, critic verdicts and suggested "
        "next actions. Use it to resume work after a truncated turn instead of re-deriving "
        "state from chat history."
    )
    description_zh = (
        "读取共享假设黑板：按状态/类型聚合计数、证据链长度、Critic 结论与建议动作；"
        "用于轮次中断后直接续跑，避免从聊天记录重新推导。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "default": "", "description": "Optional engagement ID"},
            "status": {
                "type": "string",
                "enum": ["ALL", "open", "verifying", "confirmed", "needs_human", "ruled_out"],
                "default": "ALL",
            },
            "hypothesis_type": {"type": "string", "default": "ALL"},
            "limit": {"type": "integer", "default": 100},
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id or "").strip() or None
        status = str(args.get("status") or "ALL").strip()
        hyp_type = str(args.get("hypothesis_type") or "ALL").strip()
        try:
            limit = max(1, min(500, int(args.get("limit", 100))))
        except (TypeError, ValueError):
            limit = 100
        items = ctx.db.list_hypotheses(
            engagement_id=tid,
            status=status,
            hypothesis_type=hyp_type,
            limit=limit,
        )
        stats = ctx.db.hypothesis_stats(tid)
        pending = [h for h in items if h["status"] in {"open", "verifying", "needs_human"}]
        return {
            "status": "success",
            "tool": self.name,
            "total": len(items),
            "stats": stats,
            "pending_count": len(pending),
            "pending": pending[:30],
            "hypotheses": items[:60],
        }


class UpdateHypothesisTool(BaseTool):
    name = "update_hypothesis"
    category = "orchestration"
    description = (
        "Append structured evidence to a hypothesis and move its status "
        "(open -> verifying -> confirmed | needs_human | ruled_out). Evidence convention: "
        "{agent, action, tool, summary, data}. `confirmed` is rejected unless the hypothesis "
        "already carries critic_verdict=approved — the independent Critic owns that decision. "
        "Use `ruled_out` for negative evidence so dead ends are documented instead of retried."
    )
    description_zh = (
        "向假设追加结构化证据并推进状态（open→verifying→confirmed/needs_human/ruled_out）；"
        "证据建议含 {agent, action, tool, summary, data}；未经 Critic 批准不得置 confirmed，"
        "负向结论请用 ruled_out 记录，避免重复打转。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "hypothesis_id": {"type": "string", "description": "Hypothesis ID (hyp-...)"},
            "status": {
                "type": "string",
                "enum": ["open", "verifying", "confirmed", "needs_human", "ruled_out"],
            },
            "confidence": {"type": "integer", "description": "Updated confidence 0-100"},
            "evidence": {
                "type": "object",
                "default": {},
                "description": "Evidence step: {agent, action, tool, summary, data}",
            },
            "verification_plan": {"type": "array", "items": {"type": "string"}, "default": []},
            "linked_signal_ids": {"type": "array", "items": {"type": "string"}, "default": []},
            "owner_agent": {"type": "string", "default": ""},
        },
        "required": ["hypothesis_id"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        hyp_id = str(args.get("hypothesis_id") or "").strip()
        if not hyp_id:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "hypothesis_id 不能为空",
            }
        evidence = args.get("evidence") if isinstance(args.get("evidence"), dict) else {}
        if evidence:
            evidence = {
                str(k): (self.redact_text(str(v))[:1200] if not isinstance(v, (dict, list)) else v)
                for k, v in evidence.items()
            }
        plan = (
            args.get("verification_plan")
            if isinstance(args.get("verification_plan"), list)
            else None
        )
        linked = (
            args.get("linked_signal_ids")
            if isinstance(args.get("linked_signal_ids"), list)
            else None
        )
        status = str(args.get("status") or "").strip() or None
        if status is None and evidence:
            current = ctx.db.get_hypothesis(hyp_id)
            if current is not None and current["status"] == "open":
                status = "verifying"
        try:
            confidence = (
                None
                if args.get("confidence") in (None, "")
                else max(0, min(100, int(args.get("confidence"))))
            )
        except (TypeError, ValueError):
            confidence = None
        try:
            updated = ctx.db.update_hypothesis(
                hyp_id,
                status=status,
                confidence=confidence,
                evidence=evidence or None,
                verification_plan=plan,
                linked_signal_ids=linked,
                owner_agent=str(args.get("owner_agent") or "").strip() or None,
            )
        except ValueError as exc:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": str(exc)}
        if updated is None:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"无效 hypothesis_id: {hyp_id}",
            }
        ctx.emit_event(
            str(updated.get("engagement_id") or ""),
            "hypothesis_updated",
            "VERIFY",
            f"假设 {hyp_id} -> {updated['status']} (confidence={updated['confidence']})",
            {"hypothesis": updated},
        )
        return {"status": "success", "tool": self.name, "hypothesis": updated, "findings_count": 0}


class CriticReviewTool(BaseTool):
    name = "critic_review"
    category = "orchestration"
    description = (
        "Deterministic independent review of a hypothesis evidence chain against the "
        "confirmed_vuln admission red lines (rejects HTTP-200-only / public-doc-only evidence, "
        "requires identity differential for authz hypotheses and real interactions for OAST). "
        "Writes critic_verdict and downgrades unproven hypotheses to needs_human. The async "
        "Supervisor additionally runs an LLM adversarial reviewer on approved chains."
    )
    description_zh = (
        "对假设证据链执行确定性独立复核（拒绝仅 HTTP 200/公开文档证据；访问控制类必须有身份差异，"
        "带外类必须有真实回连），写入 critic_verdict，未通过则降级 needs_human。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "hypothesis_id": {"type": "string", "description": "Hypothesis ID to review"},
        },
        "required": ["hypothesis_id"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        from logspecter.platform.critic import Critic, deterministic_review

        hyp_id = str(args.get("hypothesis_id") or "").strip()
        hyp = ctx.db.get_hypothesis(hyp_id)
        if hyp is None:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"无效 hypothesis_id: {hyp_id}",
            }
        policy_reason = policy_for_engagement_id(
            ctx.db, hyp.get("engagement_id") or ctx.engagement_id
        ).finding_policy_reason(
            str(hyp.get("location") or ""),
            str(hyp.get("hypothesis_type") or ""),
            str(hyp.get("title") or ""),
        )
        if policy_reason:
            from logspecter.platform.critic import Critic, CriticDecision

            decision = CriticDecision(
                verdict="rejected",
                reason=f"EngagementPolicy: {policy_reason}",
                checks=[{"check": "engagement_policy", "passed": False}],
                engine="policy",
            )
            critic = Critic(ctx.db, None)
            updated = critic.apply(hyp_id, decision)
            return {
                "status": "success",
                "tool": self.name,
                "decision": decision.to_dict(),
                "hypothesis": updated,
                "policy_blocked": True,
                "policy_reason": policy_reason,
                "findings_count": 0,
            }
        llm = None
        try:
            from logspecter.platform.llm_client import LLMClient

            cfg = ctx.db.get_active_llm_config()
            llm = LLMClient.from_config(cfg, db=ctx.db)
        except Exception:
            llm = None
        critic = Critic(ctx.db, llm if getattr(llm, "enabled", False) else None)
        try:
            decision = asyncio.run(critic.review(hyp))
        except (RuntimeError, ValueError):
            # 已存在运行中的事件循环（如流式对话线程）时退回确定性复核
            decision = deterministic_review(hyp)
        updated = critic.apply(hyp_id, decision)
        return {
            "status": "success",
            "tool": self.name,
            "decision": decision.to_dict(),
            "hypothesis": updated,
            "findings_count": 0,
        }


class SpawnMultiAgentAuditTool(BaseTool):
    name = "spawn_multi_agent_audit"
    category = "orchestration"
    description = (
        "Launch the Supervisor multi-agent audit (Recon + CodeAudit in parallel, then Boundary, "
        "Verify and an independent Critic) for an existing assessment task. Use after "
        "create_assessment_task when the scope is a domain/URL/API or repository and you want "
        "parallel specialist workers instead of one long chat loop. Returns immediately; poll "
        "with list_hypotheses / list_tasks."
    )
    description_zh = (
        "对已创建的评估任务启动 Supervisor 多 Agent 审计（Recon 与 CodeAudit 并行 → Boundary → "
        "Verify → 独立 Critic）；适合域名/URL/API 或仓库范围，异步执行，用 list_hypotheses 跟踪。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "default": "", "description": "Assessment task ID"},
            "urls": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Optional additional URLs to merge into the task scope",
            },
            "local_paths": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Optional additional local repo/path targets",
            },
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id or "").strip()
        eng = ctx.db.get_engagement(tid) if tid else None
        if eng is None:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "找不到评估任务；请先调用 create_assessment_task",
            }
        extra: list[str] = []
        for key in ("urls", "local_paths"):
            raw = args.get(key)
            if isinstance(raw, list):
                extra.extend(str(x).strip() for x in raw if str(x).strip())
        if extra:
            merged = list(dict.fromkeys([*eng["target_paths"], *extra]))
            ctx.db.update_engagement(tid, target_paths=merged)
        if ctx.spawn_web_audit_cb is None:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "当前运行环境未配置多 Agent 编排回调（仅 Web 服务模式可用）",
            }
        ctx.spawn_web_audit_cb(tid)
        ctx.emit_event(
            tid,
            "worker_start",
            "SUPERVISOR",
            "多 Agent 审计已入队（Recon/CodeAudit 并行 → Boundary → Verify → Critic）",
            {"task_id": tid},
        )
        return {
            "status": "success",
            "tool": self.name,
            "task_id": tid,
            "accepted": True,
            "agents": ["recon", "code_audit", "boundary", "verify", "critic"],
            "findings_count": 0,
        }


class ListAssetsTool(BaseTool):
    name = "list_assets"
    category = "orchestration"
    description = (
        "Page through the FULL persisted enumeration inventory (hosts, live URLs, endpoints) "
        "for an assessment task, which is not limited to the 50/100 items shown by asset_discover/"
        "param_probe. Filter by substring, asset_type, minimum priority score or status code and "
        "page with limit/offset. Use it to inspect the long tail (dev/staging/api/admin/upload…) "
        "without blowing up the LLM context."
    )
    description_zh = (
        "分页查询任务中完整落盘的枚举资产（主机/存活 URL/接口端点），不受 asset_discover 50 条或 "
        "param_probe 100 条展示限制；支持关键词、类型、最低优先级、状态码与 limit/offset，"
        "用于翻查长尾资产而不撑爆模型上下文。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {"type": "string", "default": "", "description": "Optional engagement ID"},
            "query": {
                "type": "string",
                "default": "",
                "description": "Substring filter on value/title/tech (e.g. 'admin', 'graphql')",
            },
            "asset_type": {
                "type": "string",
                "enum": ["ALL", "host", "url", "endpoint"],
                "default": "ALL",
            },
            "min_score": {"type": "integer", "default": 0},
            "status_code": {"type": "integer", "description": "Exact HTTP status filter"},
            "include_policy_excluded": {
                "type": "boolean",
                "default": False,
                "description": "Include hosts excluded/parked by EngagementPolicy (default false)",
            },
            "limit": {"type": "integer", "default": 50, "description": "Page size 1-200"},
            "offset": {"type": "integer", "default": 0},
        },
        "required": [],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tid = str(args.get("task_id") or ctx.engagement_id or "").strip()
        if not tid:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "task_id 不能为空",
            }
        try:
            limit = max(1, min(200, int(args.get("limit", 50))))
        except (TypeError, ValueError):
            limit = 50
        try:
            offset = max(0, int(args.get("offset", 0)))
        except (TypeError, ValueError):
            offset = 0
        try:
            min_score = max(-100, min(1000, int(args.get("min_score", 0))))
        except (TypeError, ValueError):
            min_score = 0
        status_code = args.get("status_code")
        try:
            status_filter = int(status_code) if status_code not in (None, "") else None
        except (TypeError, ValueError):
            status_filter = None
        query = str(args.get("query") or "").strip()
        asset_type = str(args.get("asset_type") or "ALL").strip()
        items = ctx.db.list_inventory_assets(
            engagement_id=tid,
            asset_type=asset_type,
            query=query or None,
            min_score=min_score,
            status_code=status_filter,
            limit=limit,
            offset=offset,
        )
        total = ctx.db.count_inventory_assets(
            engagement_id=tid,
            asset_type=asset_type,
            query=query or None,
            min_score=min_score,
            status_code=status_filter,
        )
        cleaned: list[dict[str, Any]] = []
        for item in items:
            row = dict(item)
            row["value"] = self.redact_text(str(row.get("value") or ""))
            row["title"] = self.redact_text(str(row.get("title") or ""))
            cleaned.append(row)
        policy_filtered = 0
        if not bool(args.get("include_policy_excluded", False)):
            policy = policy_for_engagement_id(ctx.db, tid)
            visible: list[dict[str, Any]] = []
            for row in cleaned:
                if asset_policy_blocked(policy, tid, str(row.get("value") or "")):
                    policy_filtered += 1
                    continue
                visible.append(row)
            cleaned = visible
        return {
            "status": "success",
            "tool": self.name,
            "task_id": tid,
            "total": total,
            "returned": len(cleaned),
            "policy_filtered": policy_filtered,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(cleaned) < total,
            "stats": ctx.db.inventory_stats(tid),
            "items": cleaned,
        }


class UpdatePlanTool(BaseTool):
    """Internal, side-effect-free progress plan for the current conversation.

    The chat host persists the returned result as a normal tool message and
    translates it into a dedicated SSE event. The tool itself performs no I/O:
    validating one small JSON snapshot is all the "host intercept" needs to do.
    """

    name = PLAN_TOOL_NAME
    category = "orchestration"
    description = (
        "Publish the CURRENT, COMPLETE progress plan for a multi-step task as one full snapshot. "
        "Call it for substantive work that needs about 3-8 verifiable steps; do NOT call it for "
        "simple Q&A, a single lookup, or a trivial one-tool reply. Every call REPLACES the whole "
        "previous plan (never send deltas or indices). Re-send all steps whenever one starts, "
        "completes, fails, or is skipped, or when re-planning changes the list. Keep exactly one "
        "step in_progress while actively working when possible. Emit update_plan together with "
        "the real work tool call(s) in the same assistant message so progress is shown without "
        "an extra model round; do not call it alone just to report that you are still working. "
        "Statuses: pending (not started), in_progress (currently working), done (verified "
        "complete), skipped (intentionally omitted), failed (attempted and failed). "
        "Titles must be short, concrete, and verifiable."
    )
    description_zh = (
        "发布当前多步任务的完整进度快照（每步含 title 与严格枚举 status）。"
        "实质性的多步工作建议拆 3–8 步；简单问答或单次查询不要调用。"
        "每次必须发送全部步骤并整体覆盖旧计划，不做增量修改；步骤开始/完成/失败/跳过或重规划时重发。"
        "尽量与真正执行工作的工具调用放在同一条 assistant tool_calls 中，不要只为说“仍在工作”单独调用。"
        "状态仅允许：pending、in_progress、done、skipped、failed。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "steps": {
                "type": "array",
                "description": (
                    "The complete ordered plan. REPLACES the previous snapshot; send every step "
                    "on every update."
                ),
                "minItems": 1,
                "maxItems": PLAN_MAX_STEPS,
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": PLAN_MAX_TITLE_CHARS,
                            "description": "Short, concrete, verifiable step label.",
                        },
                        "status": {
                            "type": "string",
                            "enum": list(PLAN_STATUSES),
                            "description": "Strict lifecycle state for this step.",
                        },
                    },
                    "required": ["title", "status"],
                    "additionalProperties": False,
                },
            }
        },
        "required": ["steps"],
        "additionalProperties": False,
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        plan, errors = validate_plan_snapshot(args)
        if errors or plan is None:
            return {
                "status": "error",
                "tool": self.name,
                "error_code": "invalid_plan",
                "error": "Invalid progress plan snapshot: " + "; ".join(errors),
                "errors": errors,
                "hint": (
                    "Resend the complete list. Each step needs only title and status; status must "
                    f"be one of {list(PLAN_STATUSES)}; at most {PLAN_MAX_STEPS} steps."
                ),
            }
        steps = plan["steps"]
        return {
            "status": "success",
            "tool": self.name,
            "steps": steps,
            "counts": plan_counts(steps),
            "replaced": True,
        }


CORE_TOOL_CLASSES: tuple[type[BaseTool], ...] = (
    UpdatePlanTool,
    ListTasksTool,
    SpawnTaskTool,
    CreateAssessmentTaskTool,
    UpdateAssessmentTaskTool,
    AddTaskHintTool,
    ListFindingsTool,
    ReportFindingTool,
    UpdateFindingVerdictTool,
    RecordWeakSignalTool,
    ListWeakSignalsTool,
    CreateHypothesisTool,
    ListHypothesesTool,
    UpdateHypothesisTool,
    CriticReviewTool,
    SpawnMultiAgentAuditTool,
    ListAssetsTool,
    LogSpecterScanTool,
    LogSpecterRedactTool,
    GitCloneRepoTool,
    ListWorkspaceFilesTool,
    ReadWorkspaceFileTool,
)


class ToolRegistry:
    """动态安全工具注册表，支持核心工具注册与 ``tools_ext/`` 目录自动扫描加载。"""

    def __init__(self) -> None:
        self._tools: dict[str, BaseTool] = {}
        self.load_errors: dict[str, str] = {}

    def register(self, tool: BaseTool) -> None:
        if not tool.name:
            raise ValueError(f"Tool {type(tool).__name__} 缺少 name 属性")
        self._tools[tool.name] = tool

    def unregister(self, name: str) -> bool:
        return self._tools.pop(name, None) is not None

    def get(self, name: str) -> BaseTool | None:
        return self._tools.get(name)

    def list_tools(self) -> list[BaseTool]:
        return list(self._tools.values())

    def list_specs(self) -> list[dict[str, Any]]:
        return [tool.to_public_dict() for tool in self._tools.values()]

    def openai_tools(self) -> list[dict[str, Any]]:
        return [tool.to_openai_tool() for tool in self._tools.values()]

    def discover_directory(
        self,
        plugin_dir: Path,
        *,
        package_prefix: str | None = None,
        reload_modules: bool = False,
    ) -> list[str]:
        """自动扫描目录内的 ``*.py`` 模块并注册其中定义的 ``BaseTool`` 子类。"""
        if not plugin_dir.is_dir():
            return []

        registered: list[str] = []
        for py_file in sorted(plugin_dir.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            mod_stem = py_file.stem
            try:
                if package_prefix:
                    mod_name = f"{package_prefix}.{mod_stem}"
                    if reload_modules and mod_name in sys.modules:
                        mod = importlib.reload(sys.modules[mod_name])
                    else:
                        mod = importlib.import_module(mod_name)
                else:
                    digest = hashlib.sha1(str(py_file.resolve()).encode("utf-8")).hexdigest()[:8]
                    mod_name = f"_logspecter_ext_{mod_stem}_{digest}"
                    spec = importlib.util.spec_from_file_location(mod_name, py_file)
                    if spec is None or spec.loader is None:
                        continue
                    mod = importlib.util.module_from_spec(spec)
                    sys.modules[mod_name] = mod
                    spec.loader.exec_module(mod)

                for _, obj in inspect.getmembers(mod, inspect.isclass):
                    if obj.__module__ != mod.__name__:
                        continue
                    if not issubclass(obj, BaseTool) or inspect.isabstract(obj):
                        continue
                    if not getattr(obj, "enabled", True) or not getattr(obj, "name", ""):
                        continue
                    instance = obj()
                    instance.source = "plugin"
                    self.register(instance)
                    registered.append(instance.name)
            except Exception as exc:
                self.load_errors[py_file.name] = f"{type(exc).__name__}: {exc}"
        return registered

    def reload(
        self,
        *,
        extra_plugin_dirs: Iterable[Path] = (),
        reload_modules: bool = True,
    ) -> list[dict[str, Any]]:
        """原地重建注册表，确保所有持有 DEFAULT_REGISTRY 引用的组件立即可见。"""
        self._tools.clear()
        self.load_errors.clear()

        for cls in CORE_TOOL_CLASSES:
            inst = cls()
            inst.source = "core"
            self.register(inst)

        self.discover_directory(
            TOOLS_EXT_DIR,
            package_prefix="logspecter.platform.tools_ext",
            reload_modules=reload_modules,
        )

        env_dir = os.environ.get("LOGSPECTER_TOOLS_EXT_DIR", "").strip()
        if env_dir:
            self.discover_directory(Path(env_dir).expanduser(), reload_modules=reload_modules)

        for extra_dir in extra_plugin_dirs:
            self.discover_directory(Path(extra_dir), reload_modules=reload_modules)

        return self.list_specs()


def build_default_registry(extra_plugin_dirs: Iterable[Path] = ()) -> ToolRegistry:
    registry = ToolRegistry()
    registry.reload(extra_plugin_dirs=extra_plugin_dirs, reload_modules=False)
    return registry


DEFAULT_REGISTRY = build_default_registry()
OPENAI_TOOLS: list[dict[str, Any]] = DEFAULT_REGISTRY.openai_tools()
TOOL_SPECS: tuple[ToolSpec, ...] = tuple(t.to_spec() for t in DEFAULT_REGISTRY.list_tools())


def list_registered_tools(registry: ToolRegistry | None = None) -> list[dict[str, Any]]:
    """返回全部注册工具及其在当前宿主机上的可用状态。"""
    target = registry or DEFAULT_REGISTRY
    return target.list_specs()


def get_openai_tools(registry: ToolRegistry | None = None) -> list[dict[str, Any]]:
    target = registry or DEFAULT_REGISTRY
    return target.openai_tools()


def reload_tools(extra_plugin_dirs: Iterable[Path] = ()) -> list[dict[str, Any]]:
    """重新扫描 core 与 ``tools_ext/`` 插件并原地刷新全局注册表。"""
    global TOOL_SPECS
    specs = DEFAULT_REGISTRY.reload(extra_plugin_dirs=extra_plugin_dirs, reload_modules=True)
    OPENAI_TOOLS[:] = DEFAULT_REGISTRY.openai_tools()
    TOOL_SPECS = tuple(t.to_spec() for t in DEFAULT_REGISTRY.list_tools())
    return specs


class ToolRunner:
    """参数化安全工具执行器，基于 ToolRegistry 分发并自动记录执行日志与脱敏输出。"""

    def __init__(
        self,
        db: PlatformDB,
        workspace_root: Path,
        spawn_task_cb: Callable[[str], None] | None = None,
        registry: ToolRegistry | None = None,
        event_bus: EventBus | None = None,
        spawn_web_audit_cb: Callable[[str], None] | None = None,
    ) -> None:
        self.db = db
        self.workspace_root = workspace_root
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.repos_dir = self.workspace_root / "repos"
        self.repos_dir.mkdir(parents=True, exist_ok=True)
        self._spawn_task_cb = spawn_task_cb
        self._spawn_web_audit_cb = spawn_web_audit_cb
        self.registry = registry or DEFAULT_REGISTRY
        self.event_bus = event_bus
        self._db_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="logspecter-db")
        self._io_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="logspecter-io")

    def shutdown(self) -> None:
        """非阻塞释放隔离线程池，防止被卡住的网络 IO 线程拖死进程退出。"""
        self._db_pool.shutdown(wait=False, cancel_futures=True)
        self._io_pool.shutdown(wait=False, cancel_futures=True)

    def _resolve_target(self, raw_path: str) -> Path:
        ctx = ToolContext(
            db=self.db,
            workspace_root=self.workspace_root,
            repos_dir=self.repos_dir,
            spawn_task_cb=self._spawn_task_cb,
            spawn_web_audit_cb=self._spawn_web_audit_cb,
        )
        return ctx.resolve_target(raw_path)

    async def execute(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        conversation_id: str = "",
        engagement_id: str = "",
        source: str = "chat",
        record_execution: bool = True,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        tool = self.registry.get(tool_name)
        if tool is None:
            return {"status": "error", "error": f"未知工具: {tool_name}"}
        hard_timeout = (
            max(0.05, float(timeout_seconds))
            if timeout_seconds is not None
            else resolve_tool_hard_timeout(tool_name, tool)
        )

        loop = asyncio.get_running_loop()

        def _publish_sync(
            eid: str,
            event_type: str,
            actor: str,
            message: str,
            payload: dict[str, Any] | None = None,
        ) -> None:
            ev = self.db.add_event(
                engagement_id=eid,
                event_type=event_type,
                actor=actor,
                message=message,
                payload=payload,
            )
            if self.event_bus is not None:
                self.event_bus.notify_from_thread(loop, ev)

        started = time.perf_counter()
        exec_id = ""
        db_start_ms = 0
        should_precreate = record_execution and not (tool.binary and not tool.is_installed())
        if should_precreate:
            t_db_start = time.perf_counter()
            exec_rec = self.db.start_tool_execution(
                tool_name=tool_name,
                args=args,
                source=source,
                conversation_id=conversation_id,
                engagement_id=engagement_id,
            )
            db_start_ms = int((time.perf_counter() - t_db_start) * 1000)
            exec_id = str(exec_rec["id"])

        ctx = ToolContext(
            db=self.db,
            workspace_root=self.workspace_root,
            repos_dir=self.repos_dir,
            spawn_task_cb=self._spawn_task_cb,
            spawn_web_audit_cb=self._spawn_web_audit_cb,
            conversation_id=conversation_id,
            engagement_id=engagement_id,
            source=source,
            record_execution=record_execution,
            execution_id=exec_id,
            publish_event_cb=_publish_sync,
        )
        scope_reason = tool_scope_reason(tool_name, args, ctx)
        if scope_reason:
            blocked = blocked_result(tool_name, scope_reason, engagement_id=engagement_id)
            if exec_id:
                self.db.complete_tool_execution(
                    exec_id,
                    status="error",
                    exit_code=3,
                    output_preview=json.dumps(blocked, ensure_ascii=False),
                    findings_count=0,
                    duration_ms=0,
                    only_if_running=True,
                )
            return blocked
        settled = False
        pool_kind = "db" if tool_name in _DB_ORCHESTRATION_TOOLS else "io"
        pool = self._db_pool if pool_kind == "db" else self._io_pool

        def _settle_if_running(status: str, exit_code: int, error_msg: str) -> int:
            if not exec_id:
                return 0
            duration_ms = int((time.perf_counter() - started) * 1000)
            payload = json.dumps(
                {
                    "status": status,
                    "tool": tool_name,
                    "exit_code": exit_code,
                    "error": error_msg,
                },
                ensure_ascii=False,
            )
            t_db_end = time.perf_counter()
            with contextlib.suppress(sqlite3.ProgrammingError):
                self.db.complete_tool_execution(
                    exec_id,
                    status=status,
                    exit_code=exit_code,
                    output_preview=payload,
                    findings_count=0,
                    duration_ms=duration_ms,
                    only_if_running=True,
                )
            return int((time.perf_counter() - t_db_end) * 1000)

        t_exec_start = time.perf_counter()
        try:
            result = await asyncio.wait_for(
                loop.run_in_executor(pool, tool.execute, args, ctx),
                timeout=hard_timeout,
            )
            exec_ms = int((time.perf_counter() - t_exec_start) * 1000)
            settled = True
            timing_info = {
                "pool": pool_kind,
                "db_start_ms": db_start_ms,
                "exec_ms": exec_ms,
                "db_end_ms": ctx.db_end_ms,
            }
            if isinstance(result, dict):
                result.setdefault("timing", timing_info)
            _TOOL_LOGGER.info(
                "tool=%s pool=%s status=%s db_start_ms=%d exec_ms=%d db_end_ms=%d",
                tool_name,
                pool_kind,
                result.get("status", "success") if isinstance(result, dict) else "success",
                db_start_ms,
                exec_ms,
                ctx.db_end_ms,
            )
            return result
        except (asyncio.TimeoutError, TimeoutError):
            exec_ms = int((time.perf_counter() - t_exec_start) * 1000)
            duration_ms = int((time.perf_counter() - started) * 1000)
            timeout_res: dict[str, Any] = {
                "status": "error",
                "error_code": "timeout",
                "timed_out": True,
                "tool": tool_name,
                "exit_code": 124,
                "timeout_seconds": hard_timeout,
                "duration_ms": duration_ms,
                "error": (
                    f"工具 `{tool_name}` 执行超时（超过全局硬上限 {hard_timeout:.1f}s），"
                    "已强制熔断返回"
                ),
            }
            db_end_ms = 0
            if exec_id:
                t_db_end = time.perf_counter()
                with contextlib.suppress(sqlite3.ProgrammingError):
                    self.db.complete_tool_execution(
                        exec_id,
                        status="error",
                        exit_code=124,
                        output_preview=json.dumps(timeout_res, ensure_ascii=False),
                        findings_count=0,
                        duration_ms=duration_ms,
                        only_if_running=True,
                    )
                db_end_ms = int((time.perf_counter() - t_db_end) * 1000)
            timeout_res["timing"] = {
                "pool": pool_kind,
                "db_start_ms": db_start_ms,
                "exec_ms": exec_ms,
                "db_end_ms": db_end_ms,
            }
            _TOOL_LOGGER.warning(
                "tool=%s pool=%s status=timeout db_start_ms=%d exec_ms=%d db_end_ms=%d",
                tool_name,
                pool_kind,
                db_start_ms,
                exec_ms,
                db_end_ms,
            )
            settled = True
            return timeout_res
        except asyncio.CancelledError:
            db_end_ms = _settle_if_running("cancelled", 130, f"工具 `{tool_name}` 执行已取消")
            _TOOL_LOGGER.info(
                "tool=%s pool=%s status=cancelled db_start_ms=%d db_end_ms=%d",
                tool_name,
                pool_kind,
                db_start_ms,
                db_end_ms,
            )
            settled = True
            raise
        except BaseException as exc:
            _settle_if_running("error", 1, f"{type(exc).__name__}: {exc}")
            settled = True
            raise
        finally:
            if not settled:
                _settle_if_running("error", 1, f"工具 `{tool_name}` 异常退出")
