"""Agent-facing programme (company/client) management.

Each programme owns its own SQLite database, so different companies never share tables.
The agent uses this tool to see which companies exist, create one, or switch the active
one — the same operations the sidebar dropdown performs, but callable from a task.
"""

from __future__ import annotations

from typing import Any, ClassVar

from logspecter.platform.tools import BaseTool, ToolContext


class ProgramManageTool(BaseTool):
    name: ClassVar[str] = "program_manage"
    category: ClassVar[str] = "workspace"
    description: ClassVar[str] = (
        "管理「公司/项目」(programme)：每个公司一个独立数据库，数据互不可见。"
        "action=list 列出全部公司；action=create 新建公司并自动建独立库；"
        "action=select 切换当前公司（后续所有工具与查询都落到那个库）；"
        "action=status 看当前用的是哪个公司。"
    )
    description_zh: ClassVar[str] = (
        "管理「公司/项目」(programme)：每个公司一个独立数据库，数据互不可见。"
        "list 列出全部公司；create 新建公司并自动建独立库；select 切换当前公司；status 看当前。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["list", "create", "select", "status", "alias"],
                "default": "list",
                "description": (
                    "list=列出 / create=新建 / select=切换 / status=当前 / "
                    "alias=把自动推导的名字绑到已存在的正式公司"
                ),
            },
            "program": {
                "type": "string",
                "default": "",
                "description": "公司标识（英文数字，会成为数据库文件名），如 nasa-vdp",
            },
            "alias_of": {
                "type": "string",
                "default": "",
                "description": (
                    "action=alias 时必填：把 program 这个别名指向 alias_of 这个正式公司。"
                    "例如 program=ziffdavis, alias_of=ziffdavis-vdp"
                ),
            },
            "name": {
                "type": "string",
                "default": "",
                "description": "显示名，缺省与 program 相同",
            },
        },
        "required": ["action"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        registry = getattr(ctx.db, "registry", None)
        if registry is None:
            return {
                "status": "unavailable",
                "tool": self.name,
                "error": (
                    "当前服务以单库模式启动（--db-path 显式指定），多公司隔离未启用。"
                    "不带 --db-path 启动即可启用。"
                ),
            }

        action = str(args.get("action") or "list").strip().lower()
        program = str(args.get("program") or "").strip()
        name = str(args.get("name") or "").strip() or program

        if action == "list":
            return {
                "status": "success",
                "tool": self.name,
                "current": registry.current_id(),
                "programs": registry.list_programs(),
            }

        if action == "status":
            current = registry.current_id()
            meta = next(
                (p for p in registry.list_programs() if p["id"] == current), None
            )
            return {
                "status": "success",
                "tool": self.name,
                "current": current,
                "program": meta,
            }

        if action == "alias":
            alias_of = str(args.get("alias_of") or "").strip()
            if not program or not alias_of:
                return {
                    "status": "error",
                    "tool": self.name,
                    "error": "action=alias 需要 program（别名）和 alias_of（正式公司）",
                }
            try:
                info = registry.set_alias(program, alias_of)
            except ValueError as exc:
                return {"status": "error", "tool": self.name, "error": str(exc)}
            return {
                "status": "success",
                "tool": self.name,
                "action": "alias",
                "alias": info["alias"],
                "canonical": info["canonical"],
                "programs": registry.list_programs(),
            }

        if action in {"create", "select"}:
            if not program:
                return {
                    "status": "error",
                    "tool": self.name,
                    "error": "action=create/select 需要 program 参数",
                }
            meta = registry.ensure(program, name=name)
            if action == "select":
                registry.set_current(meta["id"])
            return {
                "status": "success",
                "tool": self.name,
                "action": action,
                "current": registry.current_id(),
                "program": meta,
            }

        return {"status": "error", "tool": self.name, "error": f"未知 action: {action}"}

    def is_installed(self) -> bool:
        return True
