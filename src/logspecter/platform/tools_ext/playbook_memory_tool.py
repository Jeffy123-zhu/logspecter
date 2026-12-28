"""跨项目脱敏经验蒸馏与召回工具（playbook_memory）。"""

from __future__ import annotations

from typing import Any, ClassVar

from logspecter.platform.playbook_memory import PlaybookMemoryStore
from logspecter.platform.tools import BaseTool, ToolContext


class PlaybookMemoryTool(BaseTool):
    name: ClassVar[str] = "playbook_memory"
    category: ClassVar[str] = "evidence"
    description: ClassVar[str] = (
        "跨项目脱敏经验蒸馏与记忆库工具（所有项目共享，自动抹去客户域名与密钥）。"
        "action=distill 从当前 engagement_id 已审核的假设/Finding 自动提炼可复用经验（成功检查项 + 误报排除项）；"
        "action=recall 按技术栈关键词（tech_stacks）召回历史高命中经验；"
        "action=add 手动沉淀一条脱敏经验卡片；action=list 查看全局经验库。"
    )
    description_zh: ClassVar[str] = (
        "跨项目脱敏经验库（distill 提炼 / recall 按技术栈召回 / add 沉淀 / list 查看），越跑越聪明越省 Token。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["distill", "recall", "add", "list"],
                "default": "recall",
                "description": "distill / recall / add / list",
            },
            "engagement_id": {
                "type": "string",
                "default": "",
                "description": "action=distill 时必填：来源评估任务 ID",
            },
            "tech_stack": {
                "type": "string",
                "default": "general",
                "description": "技术栈标签（如 symfony、dropzone、nextjs、spring、graphql）",
            },
            "tech_stacks": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "action=recall 时的技术栈关键词列表",
            },
            "kind": {
                "type": "string",
                "enum": ["check", "false_positive_skip", "architecture_note"],
                "default": "check",
                "description": "经验类别：check（有效检查点）/ false_positive_skip（误报跳过）/ architecture_note",
            },
            "title": {
                "type": "string",
                "default": "",
                "description": "action=add 时的经验标题",
            },
            "guidance": {
                "type": "string",
                "default": "",
                "description": "action=add 时的可执行经验说明（自动脱敏域名与密钥）",
            },
            "limit": {
                "type": "integer",
                "default": 10,
                "description": "返回条数上限",
            },
        },
        "required": ["action"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        action = str(args.get("action") or "recall").strip().lower()
        limit = max(1, min(50, int(args.get("limit") or 10)))
        store = PlaybookMemoryStore()
        try:
            if action == "list":
                items = store.list_all(limit=limit)
                return {
                    "status": "success",
                    "tool": self.name,
                    "count": len(items),
                    "lessons": items,
                }

            if action == "recall":
                stacks = list(args.get("tech_stacks") or [])
                single = str(args.get("tech_stack") or "").strip()
                if single and single != "general":
                    stacks.append(single)
                items = store.recall(stacks, limit=limit)
                return {
                    "status": "success",
                    "tool": self.name,
                    "query": stacks,
                    "count": len(items),
                    "lessons": items,
                }

            if action == "add":
                rec = store.upsert_lesson(
                    tech_stack=str(args.get("tech_stack") or "general"),
                    kind=str(args.get("kind") or "check"),
                    title=str(args.get("title") or ""),
                    guidance=str(args.get("guidance") or ""),
                )
                return {"status": "success", "tool": self.name, "lesson": rec}

            if action == "distill":
                eng_id = str(args.get("engagement_id") or "").strip()
                if not eng_id or ctx.db is None:
                    return {
                        "status": "error",
                        "tool": self.name,
                        "error": "action=distill 需要 engagement_id。",
                    }
                stack = str(args.get("tech_stack") or "general").strip() or "general"
                distilled: list[dict[str, Any]] = []
                hyps = ctx.db.list_hypotheses(engagement_id=eng_id, limit=200)
                for h in hyps:
                    st = str(h.get("status") or "").lower()
                    title = str(h.get("title") or "").strip()
                    reason = str(h.get("critic_reason") or h.get("description") or title).strip()
                    if not title:
                        continue
                    if st == "confirmed":
                        distilled.append(
                            store.upsert_lesson(
                                tech_stack=stack,
                                kind="check",
                                title=title,
                                guidance=reason,
                            )
                        )
                    elif st in {"ruled_out", "refuted", "false_positive"}:
                        distilled.append(
                            store.upsert_lesson(
                                tech_stack=stack,
                                kind="false_positive_skip",
                                title=title,
                                guidance=reason,
                            )
                        )
                return {
                    "status": "success",
                    "tool": self.name,
                    "engagement_id": eng_id,
                    "tech_stack": stack,
                    "distilled_count": len(distilled),
                    "lessons": distilled[:limit],
                }

            return {"status": "error", "tool": self.name, "error": f"未知 action: {action}"}
        except Exception as exc:
            return {"status": "error", "tool": self.name, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            store.close()

    def is_installed(self) -> bool:
        return True
