"""LogSpecter Platform —— 基于双图架构与智能体编排的云日志凭据检测研判平台。

借鉴 ARTEX 的 Planner + Specialized Workers + Dual-Graph + SSE 实时流架构，
底层复用 LogSpecter 确定性流式检测引擎，并在上层引入：
- 脱敏与提示词注入（Prompt Injection）防御层
- OpenAI 兼容接口智能研判（附带无密钥时的启发式降级策略）
- 资产/Schema 图谱与探索推理双图实时持久化
- 误报一键反馈与持久化抑制闭环
"""

from __future__ import annotations

__all__ = ["create_app"]


def create_app(db_path: str | None = None):
    """惰性创建 Starlette ASGI 应用。"""
    from logspecter.platform.server import create_app as _create_app

    return _create_app(db_path=db_path)
