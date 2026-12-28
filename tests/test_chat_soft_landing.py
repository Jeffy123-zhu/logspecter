"""Chat loop soft-landing and batch file reads."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from logspecter.platform.chat_agent import DEFAULT_MAX_TOOL_ROUNDS, ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolRunner


class _FakeLLM:
    enabled = True
    model = "fake"
    last_route = "DIRECT"

    def __init__(self) -> None:
        self.calls: list[tuple[list[dict], list]] = []

    async def chat_with_tools(self, messages, *, tools, conversation_id):
        self.calls.append((messages, tools))
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(content="1) 已确认 A\n2) 排除 B\n3) 下一步 C")
                )
            ],
            usage=SimpleNamespace(prompt_tokens=11, completion_tokens=7),
        )


def test_default_rounds_and_soft_landing_without_tools(tmp_path) -> None:
    assert DEFAULT_MAX_TOOL_ROUNDS == 8
    db = PlatformDB(tmp_path / "soft.db")
    try:
        runner = ToolRunner(db, tmp_path / "ws")
        agent = ChatAgent(db, runner)
        conv = db.create_conversation(title="soft")
        llm = _FakeLLM()
        text, in_tok, out_tok, route = asyncio.run(
            agent._soft_landing(conv["id"], llm, [{"role": "user", "content": "x"}])
        )
        assert "下一步 C" in text
        assert (in_tok, out_tok, route) == (11, 7, "DIRECT")
        messages, tools = llm.calls[0]
        assert tools == []
        assert "禁止再调用任何工具" in messages[-1]["content"]
        runner.shutdown()
    finally:
        db.close()


def test_read_workspace_file_batch_mode(tmp_path) -> None:
    db = PlatformDB(tmp_path / "batch.db")
    try:
        runner = ToolRunner(db, tmp_path / "ws")
        ws = tmp_path / "ws"
        (ws / "a.py").write_text("A = 1\n", encoding="utf-8")
        (ws / "b.py").write_text("B = 2\n", encoding="utf-8")
        res = asyncio.run(
            runner.execute(
                "read_workspace_file",
                {"paths": [str(ws / "a.py"), str(ws / "b.py")]},
            )
        )
        assert res["status"] == "success"
        assert res["files_count"] == 2
        assert {f["path"] for f in res["files"]} == {str(ws / "a.py"), str(ws / "b.py")}
        runner.shutdown()
    finally:
        db.close()
