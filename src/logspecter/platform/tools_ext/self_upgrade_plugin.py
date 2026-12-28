"""LogSpecter 受控自升级插件工具（支持增量 Worktree 编辑、检索、验证与原子回滚）。"""

from __future__ import annotations

from typing import Any, ClassVar

from logspecter.platform.self_upgrade import (
    SelfUpgradeManager,
    plugin_scaffold_template,
)
from logspecter.platform.tools import BaseTool, ToolContext


class SelfUpgradePluginTool(BaseTool):
    name: ClassVar[str] = "self_upgrade_plugin"
    category: ClassVar[str] = "workspace"
    description: ClassVar[str] = (
        "受控自升级工程工具：在独立 Git Worktree 中增量开发、单测验证并热加载 LogSpecter 新插件。"
        "仅允许写入 tools_ext/<plugin_name>.py 与 tests/test_plugin_<plugin_name>.py，严禁触碰核心代码。\n"
        "推荐工作流：open(初始化worktree+脚手架) -> read/search(查阅范例与代码) -> "
        "write/edit(分别写或局部改 plugin/test) -> verify(跑 py_compile + 契约校验 + pytest 并输出 diff) -> "
        "apply(人工 confirm=true 后合入并热加载) / rollback(一键回滚)。\n"
        "也兼容一次性 scaffold / stage / list / cleanup。"
    )
    description_zh: ClassVar[str] = (
        "受控自升级工程工具：支持 Worktree 隔离开发（open/read/search/write/edit/verify/apply/rollback/cleanup/list/scaffold/stage），"
        "通过三重门禁并经人工 confirm=true 后热加载，失败自动回滚。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "open",
                    "read",
                    "search",
                    "write",
                    "edit",
                    "verify",
                    "apply",
                    "rollback",
                    "cleanup",
                    "list",
                    "scaffold",
                    "stage",
                ],
                "description": "工程操作类型",
            },
            "plugin_name": {
                "type": "string",
                "default": "",
                "description": "插件名（小写字母、数字、下划线，如 sarif_importer）",
            },
            "scaffold": {
                "type": "boolean",
                "default": True,
                "description": "action=open 时是否自动生成最小 BaseTool + pytest 脚手架",
            },
            "relpath": {
                "type": "string",
                "default": "",
                "description": "action=read 时必填：Worktree 内相对路径（如 src/logspecter/platform/tools_ext/program_manage.py）",
            },
            "start_line": {
                "type": "integer",
                "default": 1,
                "description": "action=read 起始行号（1-indexed）",
            },
            "end_line": {
                "type": "integer",
                "default": 200,
                "description": "action=read 结束行号（1-indexed）",
            },
            "pattern": {
                "type": "string",
                "default": "",
                "description": "action=search 时的正则或关键词",
            },
            "target": {
                "type": "string",
                "enum": ["plugin", "test", ""],
                "default": "",
                "description": "action=write 或 edit 时必填：'plugin' 或 'test'",
            },
            "content": {
                "type": "string",
                "default": "",
                "description": "action=write 时的完整文件内容",
            },
            "old_text": {
                "type": "string",
                "default": "",
                "description": "action=edit 时要替换的精确原文本",
            },
            "new_text": {
                "type": "string",
                "default": "",
                "description": "action=edit 时的替换后新文本",
            },
            "plugin_code": {
                "type": "string",
                "default": "",
                "description": "action=stage 时必填：完整插件源码",
            },
            "test_code": {
                "type": "string",
                "default": "",
                "description": "action=stage 时必填：完整单测源码",
            },
            "confirm": {
                "type": "boolean",
                "default": False,
                "description": "action=apply 时必须为 true 才允许合入主目录并热加载",
            },
        },
        "required": ["action"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        action = str(args.get("action") or "").strip().lower()
        plugin_name = str(args.get("plugin_name") or "").strip()
        mgr = SelfUpgradeManager()

        try:
            if action == "open":
                return {
                    "tool": self.name,
                    **mgr.open_worktree(plugin_name, scaffold=bool(args.get("scaffold", True))),
                }

            if action == "read":
                return {
                    "tool": self.name,
                    **mgr.read_worktree_file(
                        plugin_name,
                        str(args.get("relpath") or ""),
                        start_line=int(args.get("start_line") or 1),
                        end_line=int(args.get("end_line") or 200),
                    ),
                }

            if action == "search":
                return {
                    "tool": self.name,
                    **mgr.search_worktree(plugin_name, str(args.get("pattern") or "")),
                }

            if action == "write":
                return {
                    "tool": self.name,
                    **mgr.write_worktree_target(
                        plugin_name,
                        str(args.get("target") or ""),
                        str(args.get("content") or ""),
                    ),
                }

            if action == "edit":
                return {
                    "tool": self.name,
                    **mgr.edit_worktree_target(
                        plugin_name,
                        str(args.get("target") or ""),
                        str(args.get("old_text") or ""),
                        str(args.get("new_text") or ""),
                    ),
                }

            if action == "verify":
                res = mgr.verify_worktree(plugin_name)
                return {"tool": self.name, **res.to_dict()}

            if action == "scaffold":
                return {
                    "status": "success",
                    "tool": self.name,
                    **plugin_scaffold_template(plugin_name),
                }

            if action == "list":
                return {"status": "success", "tool": self.name, **mgr.list_staged()}

            if action == "stage":
                res = mgr.stage(
                    plugin_name=plugin_name,
                    plugin_code=str(args.get("plugin_code") or ""),
                    test_code=str(args.get("test_code") or ""),
                )
                return {"tool": self.name, **res.to_dict()}

            if action == "apply":
                res = mgr.apply(
                    plugin_name=plugin_name,
                    confirm=bool(args.get("confirm", False)),
                    hot_reload=True,
                )
                return {"tool": self.name, **res}

            if action == "rollback":
                res = mgr.rollback(plugin_name=plugin_name, hot_reload=True)
                return {"tool": self.name, **res}

            if action == "cleanup":
                res = mgr.cleanup(plugin_name=plugin_name)
                return {"tool": self.name, **res}

            return {"status": "error", "tool": self.name, "error": f"未知 action: {action}"}
        except Exception as exc:
            return {"status": "error", "tool": self.name, "error": f"{type(exc).__name__}: {exc}"}

    def is_installed(self) -> bool:
        return True
