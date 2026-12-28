"""Small runtime-compatibility helpers (Python 3.10+)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager


@asynccontextmanager
async def timeout_scope(seconds: float) -> AsyncIterator[None]:
    """Cancel the current task after ``seconds``; ``TimeoutError`` on expiry.

    ``asyncio.timeout`` only exists on Python 3.11+. On 3.10 we schedule a
    cancellation with ``call_later`` and translate our own cancellation into
    ``TimeoutError`` while leaving external cancellations untouched.
    """
    timeout_factory = getattr(asyncio, "timeout", None)
    if timeout_factory is not None:
        async with timeout_factory(seconds):
            yield
        return

    task = asyncio.current_task()
    if task is None:
        yield
        return
    loop = asyncio.get_running_loop()
    timed_out = False

    def _cancel() -> None:
        nonlocal timed_out
        timed_out = True
        task.cancel()

    handle = loop.call_later(max(0.0, float(seconds)), _cancel)
    try:
        yield
    except asyncio.CancelledError:  # NOSONAR
        if timed_out:
            raise asyncio.TimeoutError from None
        raise
    finally:
        handle.cancel()
