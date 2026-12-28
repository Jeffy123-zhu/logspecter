"""LogSpecter 受控自升级引擎（Git Worktree 隔离 + 契约/单测门禁 + 原子回滚）。

设计约束（防自毁护栏）：
1. 路径白名单：仅允许写入 ``src/logspecter/platform/tools_ext/<plugin_name>.py``
   与 ``tests/test_plugin_<plugin_name>.py``，禁止触碰核心框架、数据库、启动脚本或门禁本身。
2. Worktree 隔离：所有代码写入、编译检查、单测与注册表冒烟均在独立 Git Worktree 内完成，
   不影响当前运行中的主目录与 8003 进程。
3. 四重门禁：py_compile -> 插件契约校验（BaseTool 子类、Schema 合法、无加载错误）
   -> pytest 单测 -> 独立进程 ToolRegistry 全量加载零错误。
4. 人工确认 + 原子回滚：``apply`` 必须显式传入 ``confirm=True``；合并后调用 ``reload_tools()``
   热加载，若出现任何 ``load_errors`` 自动回滚至 ``last_good_commit``。
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_PLUGIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
_RESERVED_NAMES = frozenset(
    {
        "__init__",
        "self_upgrade_plugin",
        "program_manage",
        "_config",
        "_exporters",
        "_transport",
    }
)
_MAX_CODE_LINES = 450


@dataclass(slots=True)
class GateStepResult:
    name: str
    passed: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass(slots=True)
class UpgradeStageResult:
    plugin_name: str
    status: str  # "ready_for_approval" | "failed"
    worktree_path: str
    branch: str
    plugin_relpath: str
    test_relpath: str
    gates: list[GateStepResult] = field(default_factory=list)
    diff: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin_name": self.plugin_name,
            "status": self.status,
            "worktree_path": self.worktree_path,
            "branch": self.branch,
            "plugin_relpath": self.plugin_relpath,
            "test_relpath": self.test_relpath,
            "gates": [g.to_dict() for g in self.gates],
            "diff": self.diff,
            "error": self.error,
        }


def validate_plugin_name(plugin_name: str) -> str:
    """校验插件名，严格限制为合法模块标识符，阻断路径穿越与核心文件覆盖。"""
    cleaned = str(plugin_name or "").strip().lower()
    if not _PLUGIN_NAME_RE.match(cleaned):
        raise ValueError(
            f"非法 plugin_name '{plugin_name}'：仅允许小写字母开头、字母/数字/下划线，长度 2-48。"
        )
    if cleaned in _RESERVED_NAMES or cleaned.startswith("_"):
        raise ValueError(f"plugin_name '{cleaned}' 为保留名称，禁止覆盖。")
    return cleaned


def plugin_scaffold_template(plugin_name: str) -> dict[str, str]:
    """返回符合 LogSpecter BaseTool 规范的最小插件与单测模板。"""
    name = validate_plugin_name(plugin_name)
    cls_name = "".join(part.capitalize() for part in name.split("_")) + "Tool"
    plugin_code = f'''"""Auto-upgraded LogSpecter plugin: {name}."""

from __future__ import annotations

from typing import Any, ClassVar

from logspecter.platform.tools import BaseTool, ToolContext


class {cls_name}(BaseTool):
    name: ClassVar[str] = "{name}"
    category: ClassVar[str] = "utility"
    description: ClassVar[str] = "Describe what {name} does."
    description_zh: ClassVar[str] = "说明 {name} 的功能。"
    parameters: ClassVar[dict[str, Any]] = {{
        "type": "object",
        "properties": {{
            "input": {{
                "type": "string",
                "description": "Primary input parameter",
            }},
        }},
        "required": ["input"],
    }}

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        value = str(args.get("input") or "").strip()
        return {{"status": "success", "tool": self.name, "input": value}}

    def is_installed(self) -> bool:
        return True
'''
    test_code = f'''"""Unit tests for auto-upgraded plugin: {name}."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from logspecter.platform.tools_ext.{name} import {cls_name}


def test_{name}_basic(tmp_path: Path) -> None:
    tool = {cls_name}()
    assert tool.name == "{name}"
    assert tool.is_installed() is True
    schema = tool.to_openai_tool()
    assert schema["function"]["name"] == "{name}"
    ctx = SimpleNamespace(db=None, workspace_root=tmp_path)
    res = tool.run({{"input": "ok"}}, ctx)  # type: ignore[arg-type]
    assert res["status"] == "success"
'''
    return {
        "plugin_name": name,
        "plugin_relpath": f"src/logspecter/platform/tools_ext/{name}.py",
        "test_relpath": f"tests/test_plugin_{name}.py",
        "plugin_code": plugin_code,
        "test_code": test_code,
    }


class SelfUpgradeManager:
    """管理基于 Git Worktree 的受控插件自升级生命周期。"""

    def __init__(
        self,
        repo_root: Path | None = None,
        *,
        python_exe: str | None = None,
        worktree_base: Path | None = None,
    ) -> None:
        self.repo_root = (
            Path(repo_root).resolve()
            if repo_root is not None
            else Path(__file__).resolve().parents[3]
        )
        self.python_exe = python_exe or sys.executable
        self.worktree_base = (
            Path(worktree_base).resolve()
            if worktree_base is not None
            else self.repo_root.parent / ".logspecter-upgrade-worktrees"
        )
        self.state_file = self.worktree_base / "upgrade_state.json"

    def _run_cmd(
        self,
        args: list[str],
        *,
        cwd: Path,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def _load_state(self) -> dict[str, Any]:
        if not self.state_file.is_file():
            return {"staged": {}, "history": []}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("staged", {})
                data.setdefault("history", [])
                return data
        except (OSError, ValueError):
            pass
        return {"staged": {}, "history": []}

    def _save_state(self, state: dict[str, Any]) -> None:
        self.worktree_base.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(
            json.dumps(state, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def _allowed_paths(self, root: Path, plugin_name: str) -> tuple[Path, Path]:
        plugin_path = (
            root / "src" / "logspecter" / "platform" / "tools_ext" / f"{plugin_name}.py"
        ).resolve()
        test_path = (root / "tests" / f"test_plugin_{plugin_name}.py").resolve()
        ext_root = (root / "src" / "logspecter" / "platform" / "tools_ext").resolve()
        tests_root = (root / "tests").resolve()
        if plugin_path.parent != ext_root or test_path.parent != tests_root:
            raise ValueError("路径白名单校验失败。")
        return plugin_path, test_path

    def _ensure_worktree(self, plugin_name: str) -> tuple[Path, str]:
        branch = f"self-upgrade/{plugin_name}"
        wt_path = (self.worktree_base / plugin_name).resolve()
        self.worktree_base.mkdir(parents=True, exist_ok=True)

        if wt_path.exists():
            self._remove_worktree(plugin_name)

        # 清理任何仍占用该同名分支的历史 worktree（含跨目录残留）并删除旧分支
        wt_list = self._run_cmd(["git", "worktree", "list", "--porcelain"], cwd=self.repo_root)
        cur_wt = ""
        for line in (wt_list.stdout or "").splitlines():
            if line.startswith("worktree "):
                cur_wt = line[len("worktree ") :].strip()
            elif line.strip() == f"branch refs/heads/{branch}" and cur_wt:
                self._run_cmd(["git", "worktree", "remove", "--force", cur_wt], cwd=self.repo_root)
                cur_wt = ""
        self._run_cmd(["git", "worktree", "prune"], cwd=self.repo_root)
        self._run_cmd(["git", "branch", "-D", branch], cwd=self.repo_root)
        proc = self._run_cmd(
            ["git", "worktree", "add", "-b", branch, str(wt_path), "HEAD"],
            cwd=self.repo_root,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git worktree add 失败: {(proc.stderr or proc.stdout).strip()}")
        return wt_path, branch

    def _remove_worktree(self, plugin_name: str) -> None:
        wt_path = (self.worktree_base / plugin_name).resolve()
        if wt_path.exists():
            self._run_cmd(
                ["git", "worktree", "remove", "--force", str(wt_path)],
                cwd=self.repo_root,
            )
            if wt_path.exists():
                shutil.rmtree(wt_path, ignore_errors=True)
        self._run_cmd(["git", "worktree", "prune"], cwd=self.repo_root)

    def _run_gates(
        self,
        wt_path: Path,
        plugin_name: str,
        plugin_path: Path,
        test_path: Path,
    ) -> list[GateStepResult]:
        gates: list[GateStepResult] = []
        src_dir = wt_path / "src"

        # Gate 1: py_compile
        g1 = self._run_cmd(
            [self.python_exe, "-m", "py_compile", str(plugin_path), str(test_path)],
            cwd=wt_path,
            timeout=30,
        )
        gates.append(
            GateStepResult(
                name="py_compile",
                passed=g1.returncode == 0,
                detail=(g1.stderr or g1.stdout).strip()[:800] or "ok",
            )
        )
        if g1.returncode != 0:
            return gates

        # Gate 2: Plugin contract & isolated ToolRegistry discovery
        contract_script = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(src_dir)!r})\n"
            "from logspecter.platform.tools import build_default_registry\n"
            "reg = build_default_registry()\n"
            f"name = {plugin_name!r}\n"
            "if reg.load_errors:\n"
            "    print('LOAD_ERRORS:' + json.dumps(reg.load_errors, ensure_ascii=False))\n"
            "    sys.exit(2)\n"
            "tool = reg.get(name)\n"
            "if tool is None:\n"
            "    print(f'PLUGIN_NOT_REGISTERED:{name}')\n"
            "    sys.exit(3)\n"
            "schema = tool.to_openai_tool()\n"
            "assert schema.get('type') == 'function'\n"
            "assert schema['function']['name'] == name\n"
            "print(json.dumps({'tools_count': len(reg.list_tools()), 'registered': name}))\n"
        )
        g2 = self._run_cmd(
            [self.python_exe, "-c", contract_script],
            cwd=wt_path,
            timeout=45,
        )
        gates.append(
            GateStepResult(
                name="contract_and_registry",
                passed=g2.returncode == 0,
                detail=(g2.stdout or g2.stderr).strip()[:800],
            )
        )
        if g2.returncode != 0:
            return gates

        # Gate 3: pytest on plugin unit tests
        env_cmd = [
            self.python_exe,
            "-m",
            "pytest",
            "-q",
            str(test_path),
        ]
        # 注入 worktree/src 到 PYTHONPATH 以隔离测试新代码
        import os

        env = dict(os.environ)
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{prev_pp}" if prev_pp else str(src_dir)
        tmp_dir = (self.worktree_base / ".tmp").resolve()
        tmp_dir.mkdir(parents=True, exist_ok=True)
        env["TEMP"] = str(tmp_dir)
        env["TMP"] = str(tmp_dir)
        g3 = subprocess.run(
            env_cmd,
            cwd=str(wt_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            env=env,
            check=False,
        )
        gates.append(
            GateStepResult(
                name="pytest",
                passed=g3.returncode == 0,
                detail=(g3.stdout + "\n" + g3.stderr).strip()[-1200:],
            )
        )
        return gates

    def stage(
        self,
        plugin_name: str,
        plugin_code: str,
        test_code: str,
    ) -> UpgradeStageResult:
        """在独立 Worktree 写入插件和单测，执行全部门禁并产出审批 diff。"""
        name = validate_plugin_name(plugin_name)
        if not plugin_code.strip() or not test_code.strip():
            raise ValueError("plugin_code 与 test_code 均不能为空。")
        if len(plugin_code.splitlines()) > _MAX_CODE_LINES:
            raise ValueError(f"单插件代码超过行数上限 ({_MAX_CODE_LINES} 行)，请先拆模块。")

        wt_path, branch = self._ensure_worktree(name)
        plugin_path, test_path = self._allowed_paths(wt_path, name)
        plugin_rel = f"src/logspecter/platform/tools_ext/{name}.py"
        test_rel = f"tests/test_plugin_{name}.py"

        plugin_path.parent.mkdir(parents=True, exist_ok=True)
        test_path.parent.mkdir(parents=True, exist_ok=True)
        plugin_path.write_text(plugin_code.rstrip() + "\n", encoding="utf-8")
        test_path.write_text(test_code.rstrip() + "\n", encoding="utf-8")

        gates = self._run_gates(wt_path, name, plugin_path, test_path)
        all_passed = bool(gates) and all(g.passed for g in gates)

        self._run_cmd(["git", "add", plugin_rel, test_rel], cwd=wt_path)
        diff_proc = self._run_cmd(["git", "diff", "--cached"], cwd=wt_path)
        diff_text = diff_proc.stdout[:12000]

        status = "ready_for_approval" if all_passed else "failed"
        error_msg = (
            "" if all_passed else next((g.detail for g in gates if not g.passed), "gate failed")
        )

        result = UpgradeStageResult(
            plugin_name=name,
            status=status,
            worktree_path=str(wt_path),
            branch=branch,
            plugin_relpath=plugin_rel,
            test_relpath=test_rel,
            gates=gates,
            diff=diff_text,
            error=error_msg,
        )

        state = self._load_state()
        state["staged"][name] = {
            **result.to_dict(),
            "staged_at": datetime.now(timezone.utc).isoformat(),
        }
        self._save_state(state)
        return result

    def open_worktree(self, plugin_name: str, *, scaffold: bool = True) -> dict[str, Any]:
        """创建或复用指定插件的隔离 Worktree，可选自动写入最小脚手架。"""
        name = validate_plugin_name(plugin_name)
        wt_path = (self.worktree_base / name).resolve()
        branch = f"self-upgrade/{name}"
        created = False
        if not wt_path.exists():
            wt_path, branch = self._ensure_worktree(name)
            created = True

        plugin_path, test_path = self._allowed_paths(wt_path, name)
        plugin_rel = f"src/logspecter/platform/tools_ext/{name}.py"
        test_rel = f"tests/test_plugin_{name}.py"

        scaffolded = False
        if scaffold and not plugin_path.exists() and not test_path.exists():
            tpl = plugin_scaffold_template(name)
            plugin_path.parent.mkdir(parents=True, exist_ok=True)
            test_path.parent.mkdir(parents=True, exist_ok=True)
            plugin_path.write_text(tpl["plugin_code"].rstrip() + "\n", encoding="utf-8")
            test_path.write_text(tpl["test_code"].rstrip() + "\n", encoding="utf-8")
            scaffolded = True

        return {
            "status": "success",
            "plugin_name": name,
            "created": created,
            "scaffolded": scaffolded,
            "worktree_path": str(wt_path),
            "branch": branch,
            "plugin_relpath": plugin_rel,
            "test_relpath": test_rel,
        }

    def _require_existing_worktree(self, plugin_name: str) -> tuple[str, Path]:
        name = validate_plugin_name(plugin_name)
        wt_path = (self.worktree_base / name).resolve()
        if not wt_path.is_dir():
            raise FileNotFoundError(
                f"Worktree 不存在：{name}。请先调用 action='open' 初始化隔离工作区。"
            )
        return name, wt_path

    def read_worktree_file(
        self,
        plugin_name: str,
        relpath: str,
        *,
        start_line: int = 1,
        end_line: int = 200,
    ) -> dict[str, Any]:
        """只读查看 Worktree 内任意源码/测试文件（带行号，阻断越界路径）。"""
        name, wt_path = self._require_existing_worktree(plugin_name)
        rel = str(relpath or "").strip().lstrip("/\\")
        if not rel:
            raise ValueError("relpath 不能为空。")
        target = (wt_path / rel).resolve()
        try:
            target.relative_to(wt_path)
        except ValueError as exc:
            raise ValueError("禁止读取 Worktree 之外的路径。") from exc
        if not target.is_file():
            raise FileNotFoundError(f"文件不存在: {rel}")

        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        s = max(1, int(start_line or 1))
        e = min(len(lines), max(s, int(end_line or (s + 199))))
        numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(s, e + 1))
        return {
            "status": "success",
            "plugin_name": name,
            "relpath": rel,
            "start_line": s,
            "end_line": e,
            "total_lines": len(lines),
            "content": numbered[:12000],
        }

    def search_worktree(
        self,
        plugin_name: str,
        pattern: str,
        *,
        max_hits: int = 30,
    ) -> dict[str, Any]:
        """在 Worktree 的 src/ 与 tests/ 中检索正则或关键词。"""
        name, wt_path = self._require_existing_worktree(plugin_name)
        pat = str(pattern or "").strip()
        if not pat:
            raise ValueError("pattern 不能为空。")
        regex = re.compile(pat, re.IGNORECASE)
        hits: list[dict[str, Any]] = []
        limit = max(1, min(100, int(max_hits or 30)))

        for sub in ("src", "tests"):
            base = wt_path / sub
            if not base.is_dir():
                continue
            for py_file in sorted(base.rglob("*.py")):
                if "__pycache__" in py_file.parts:
                    continue
                try:
                    text = py_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rel = str(py_file.relative_to(wt_path)).replace("\\", "/")
                for lineno, line in enumerate(text.splitlines(), 1):
                    if regex.search(line):
                        hits.append({"file": rel, "line": lineno, "text": line.strip()[:180]})
                        if len(hits) >= limit:
                            return {
                                "status": "success",
                                "plugin_name": name,
                                "pattern": pat,
                                "truncated": True,
                                "hits": hits,
                            }
        return {
            "status": "success",
            "plugin_name": name,
            "pattern": pat,
            "truncated": False,
            "hits": hits,
        }

    def write_worktree_target(
        self,
        plugin_name: str,
        target: str,
        content: str,
    ) -> dict[str, Any]:
        """在白名单内单独写入 plugin 或 test 文件。"""
        name, wt_path = self._require_existing_worktree(plugin_name)
        plugin_path, test_path = self._allowed_paths(wt_path, name)
        t = str(target or "").strip().lower()
        if t == "plugin":
            if len(content.splitlines()) > _MAX_CODE_LINES:
                raise ValueError(f"单插件代码超过行数上限 ({_MAX_CODE_LINES} 行)。")
            dest = plugin_path
        elif t == "test":
            dest = test_path
        else:
            raise ValueError("target 仅允许 'plugin' 或 'test'。")
        if not content.strip():
            raise ValueError("content 不能为空。")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content.rstrip() + "\n", encoding="utf-8")
        return {
            "status": "success",
            "plugin_name": name,
            "target": t,
            "lines": len(content.splitlines()),
            "relpath": str(dest.relative_to(wt_path)).replace("\\", "/"),
        }

    def edit_worktree_target(
        self,
        plugin_name: str,
        target: str,
        old_text: str,
        new_text: str,
    ) -> dict[str, Any]:
        """在白名单内的 plugin 或 test 文件中执行精确局部替换。"""
        name, wt_path = self._require_existing_worktree(plugin_name)
        plugin_path, test_path = self._allowed_paths(wt_path, name)
        t = str(target or "").strip().lower()
        dest = plugin_path if t == "plugin" else test_path if t == "test" else None
        if dest is None:
            raise ValueError("target 仅允许 'plugin' 或 'test'。")
        if not dest.is_file():
            raise FileNotFoundError(f"{t} 文件尚未创建，请先调用 write 或 open(scaffold=true)。")
        if not old_text:
            raise ValueError("old_text 不能为空。")

        current = dest.read_text(encoding="utf-8")
        count = current.count(old_text)
        if count == 0:
            return {
                "status": "error",
                "plugin_name": name,
                "target": t,
                "error": "未找到完全匹配的 old_text，请先调用 action='read' 核对精确文本。",
            }
        updated = current.replace(old_text, new_text)
        if t == "plugin" and len(updated.splitlines()) > _MAX_CODE_LINES:
            raise ValueError(f"编辑后插件代码超过行数上限 ({_MAX_CODE_LINES} 行)。")
        dest.write_text(updated, encoding="utf-8")
        return {
            "status": "success",
            "plugin_name": name,
            "target": t,
            "replacements": count,
            "lines": len(updated.splitlines()),
        }

    def verify_worktree(self, plugin_name: str) -> UpgradeStageResult:
        """对当前 Worktree 内的插件与单测执行全量门禁，并更新审批暂存状态。"""
        name, wt_path = self._require_existing_worktree(plugin_name)
        branch = f"self-upgrade/{name}"
        plugin_path, test_path = self._allowed_paths(wt_path, name)
        plugin_rel = f"src/logspecter/platform/tools_ext/{name}.py"
        test_rel = f"tests/test_plugin_{name}.py"

        if not plugin_path.is_file() or not test_path.is_file():
            raise FileNotFoundError("plugin 或 test 文件缺失，无法执行 verify。")

        gates = self._run_gates(wt_path, name, plugin_path, test_path)
        all_passed = bool(gates) and all(g.passed for g in gates)

        self._run_cmd(["git", "add", plugin_rel, test_rel], cwd=wt_path)
        diff_proc = self._run_cmd(["git", "diff", "--cached"], cwd=wt_path)
        diff_text = diff_proc.stdout[:12000]

        status = "ready_for_approval" if all_passed else "failed"
        error_msg = (
            "" if all_passed else next((g.detail for g in gates if not g.passed), "gate failed")
        )

        result = UpgradeStageResult(
            plugin_name=name,
            status=status,
            worktree_path=str(wt_path),
            branch=branch,
            plugin_relpath=plugin_rel,
            test_relpath=test_rel,
            gates=gates,
            diff=diff_text,
            error=error_msg,
        )
        state = self._load_state()
        state["staged"][name] = {
            **result.to_dict(),
            "staged_at": datetime.now(timezone.utc).isoformat(),
        }
        self._save_state(state)
        return result

    def list_staged(self) -> dict[str, Any]:
        return self._load_state()

    def apply(
        self,
        plugin_name: str,
        *,
        confirm: bool = False,
        hot_reload: bool = True,
    ) -> dict[str, Any]:
        """审批合入：将通过门禁的插件复制到主仓库、记录回滚点并触发热加载。"""
        if not confirm:
            return {
                "status": "approval_required",
                "error": "apply 必须显式传入 confirm=True 确认人工审批后才能合入主目录。",
            }

        name = validate_plugin_name(plugin_name)
        state = self._load_state()
        entry = state["staged"].get(name)
        if not entry:
            return {"status": "error", "error": f"未找到已暂存的升级任务: {name}"}
        if entry.get("status") != "ready_for_approval":
            return {
                "status": "error",
                "error": f"升级任务 {name} 门禁未通过（status={entry.get('status')}），拒绝合入。",
            }

        wt_path = Path(entry["worktree_path"])
        wt_plugin, wt_test = self._allowed_paths(wt_path, name)
        if not wt_plugin.is_file() or not wt_test.is_file():
            return {"status": "error", "error": f"Worktree 文件缺失: {wt_path}"}

        main_plugin, main_test = self._allowed_paths(self.repo_root, name)
        backup_plugin = main_plugin.read_text(encoding="utf-8") if main_plugin.is_file() else None
        backup_test = main_test.read_text(encoding="utf-8") if main_test.is_file() else None

        head_proc = self._run_cmd(["git", "rev-parse", "HEAD"], cwd=self.repo_root)
        last_good_commit = head_proc.stdout.strip()

        shutil.copy2(wt_plugin, main_plugin)
        shutil.copy2(wt_test, main_test)

        reload_info: dict[str, Any] = {"reloaded": False}
        if hot_reload:
            from logspecter.platform.tools import DEFAULT_REGISTRY, reload_tools

            specs = reload_tools()
            if DEFAULT_REGISTRY.load_errors or DEFAULT_REGISTRY.get(name) is None:
                # 自动回滚
                err_snapshot = dict(DEFAULT_REGISTRY.load_errors)
                self._restore_files(main_plugin, backup_plugin, main_test, backup_test)
                reload_tools()
                return {
                    "status": "rolled_back",
                    "plugin_name": name,
                    "error": f"热加载检测到错误，已自动回滚: {err_snapshot}",
                }
            reload_info = {
                "reloaded": True,
                "tools_count": len(specs),
                "registered": name,
            }

        self._remove_worktree(name)
        state["staged"].pop(name, None)
        state["history"].append(
            {
                "plugin_name": name,
                "applied_at": datetime.now(timezone.utc).isoformat(),
                "last_good_commit": last_good_commit,
                "had_previous_plugin": backup_plugin is not None,
                "backup_plugin": backup_plugin,
                "backup_test": backup_test,
            }
        )
        self._save_state(state)

        return {
            "status": "applied",
            "plugin_name": name,
            "plugin_path": str(main_plugin),
            "test_path": str(main_test),
            "last_good_commit": last_good_commit,
            **reload_info,
        }

    def _restore_files(
        self,
        main_plugin: Path,
        backup_plugin: str | None,
        main_test: Path,
        backup_test: str | None,
    ) -> None:
        if backup_plugin is None:
            main_plugin.unlink(missing_ok=True)
        else:
            main_plugin.write_text(backup_plugin, encoding="utf-8")
        if backup_test is None:
            main_test.unlink(missing_ok=True)
        else:
            main_test.write_text(backup_test, encoding="utf-8")

    def rollback(self, plugin_name: str, *, hot_reload: bool = True) -> dict[str, Any]:
        """回滚最近一次合入的指定插件并热重载注册表。"""
        name = validate_plugin_name(plugin_name)
        state = self._load_state()
        history: list[dict[str, Any]] = state.get("history", [])
        idx = next(
            (i for i in range(len(history) - 1, -1, -1) if history[i].get("plugin_name") == name),
            None,
        )
        if idx is None:
            return {"status": "error", "error": f"未找到 {name} 的可回滚合入记录。"}

        rec = history.pop(idx)
        main_plugin, main_test = self._allowed_paths(self.repo_root, name)
        self._restore_files(
            main_plugin,
            rec.get("backup_plugin"),
            main_test,
            rec.get("backup_test"),
        )
        self._save_state(state)

        reload_info: dict[str, Any] = {"reloaded": False}
        if hot_reload:
            from logspecter.platform.tools import reload_tools

            specs = reload_tools()
            reload_info = {"reloaded": True, "tools_count": len(specs)}

        return {
            "status": "rolled_back",
            "plugin_name": name,
            "last_good_commit": rec.get("last_good_commit", ""),
            **reload_info,
        }

    def cleanup(self, plugin_name: str) -> dict[str, Any]:
        name = validate_plugin_name(plugin_name)
        self._remove_worktree(name)
        state = self._load_state()
        existed = state["staged"].pop(name, None) is not None
        self._save_state(state)
        return {"status": "cleaned", "plugin_name": name, "removed_staged": existed}
