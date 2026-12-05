"""异步事件总线：支持多订阅者的 SSE 实时遥测广播与 DB 持久化。"""

from __future__ import annotations

import asyncio
import contextlib
from collections import defaultdict
from collections.abc import AsyncIterator
from typing import Any

from logspecter.platform.db import PlatformDB


class EventBus:
    """按 engagement_id 隔离的事件广播器。"""

    def __init__(self, db: PlatformDB) -> None:
        self._db = db
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)

    def notify_subscribers(self, event: dict[str, Any]) -> None:
        """将已落库的事件实时推送给当前订阅该任务的 SSE 客户端（非阻塞，队满丢弃）。"""
        engagement_id = str(event.get("engagement_id") or "")
        queues = tuple(self._subscribers.get(engagement_id, ()))
        for queue in queues:
            with contextlib.suppress(asyncio.QueueFull, RuntimeError):
                queue.put_nowait(event)

    def notify_from_thread(
        self, loop: asyncio.AbstractEventLoop | None, event: dict[str, Any]
    ) -> None:
        """从同步工具线程非阻塞派发事件到事件循环（严禁阻塞等待 .result()）。"""
        if loop is None or loop.is_closed():
            return
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(self.notify_subscribers, event)

    async def publish(
        self,
        engagement_id: str,
        event_type: str,
        actor: str,
        message: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """写入数据库并实时推送给所有当前订阅的 SSE 客户端。"""
        event = self._db.add_event(
            engagement_id=engagement_id,
            event_type=event_type,
            actor=actor,
            message=message,
            payload=payload,
        )
        self.notify_subscribers(event)
        return event

    async def subscribe(
        self, engagement_id: str, *, after_id: int = 0
    ) -> AsyncIterator[dict[str, Any]]:
        """先回放历史事件，再持续消费实时事件，直到任务结束或断开。"""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=512)
        self._subscribers[engagement_id].add(queue)
        try:
            seen_id = after_id
            for past in self._db.list_events(engagement_id, after_id=after_id):
                seen_id = max(seen_id, int(past["id"]))
                yield past
                if past["event_type"] in {"engagement_complete", "engagement_failed"}:
                    return

            eng = self._db.get_engagement(engagement_id)
            if eng and eng["status"] in {"completed", "failed"}:
                return

            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield {
                        "id": seen_id,
                        "engagement_id": engagement_id,
                        "event_type": "heartbeat",
                        "actor": "SYSTEM",
                        "message": "keepalive",
                        "payload": {},
                        "created_at": "",
                    }
                    continue
                if int(event["id"]) <= seen_id:
                    continue
                seen_id = int(event["id"])
                yield event
                if event["event_type"] in {"engagement_complete", "engagement_failed"}:
                    return
        finally:
            subs = self._subscribers.get(engagement_id)
            if subs is not None:
                subs.discard(queue)
                if not subs:
                    self._subscribers.pop(engagement_id, None)
