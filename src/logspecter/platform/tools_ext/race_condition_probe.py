"""Bounded synchronized race-condition probe (single batch, write_mode gated)."""

from __future__ import annotations

import asyncio
import time
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_float,
    clamp_int,
    header_names,
    http_exchange,
    record_weak_signal,
    redact_headers_for_output,
    valid_http_url,
)
from logspecter.platform.tools_ext.http_replay import load_httpx
from logspecter.platform.vault import APPROVALS

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


class RaceConditionProbeTool(BaseTool):
    name = "race_condition_probe"
    category = "dast"
    description = (
        "Synchronized concurrency probe for TOCTOU / single-use race conditions on ONE authorized "
        "endpoint. Sends one bounded batch of identical requests released together (asyncio event "
        "+ shared httpx connection pool; HTTP/1.1, not a raw HTTP/2 single-packet attack) and reports "
        "status distribution, distinct response signatures and whether successful responses exceed "
        "`expected_max_successes`. State-changing methods require write_mode=probe (body <=64 bytes) "
        "or write_mode=allow + one-time approval_token; default write_mode=block. Positive results "
        "are candidates only and must be confirmed by replay + Critic."
    )
    description_zh = (
        "单端点同步竞态探针：用 asyncio 事件屏障把一批相同请求同时释放，统计状态码/响应签名以及成功次数是否超过 "
        "expected_max_successes；写方法默认 write_mode=block，仅 probe（body<=64字节）或 allow+一次性审批令牌放行。"
        "命中只写弱信号候选，不直接宣布漏洞。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 45
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Single authorized http(s) endpoint"},
            "method": {"type": "string", "enum": sorted(_ALLOWED_METHODS), "default": "POST"},
            "headers": {
                "type": "object",
                "default": {},
                "description": "Request headers (values never echoed)",
            },
            "body": {"type": "string", "default": ""},
            "concurrency": {
                "type": "integer",
                "default": 8,
                "description": "Requests released together (2-10)",
            },
            "expected_max_successes": {"type": "integer", "default": 1},
            "success_statuses": {
                "type": "array",
                "items": {"type": "integer"},
                "default": [],
                "description": "Empty = all 2xx",
            },
            "success_body_contains": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "All substrings must appear for a response to count as success",
            },
            "write_mode": {
                "type": "string",
                "enum": ["block", "probe", "allow"],
                "default": "block",
            },
            "approval_token": {"type": "string", "default": ""},
            "timeout": {
                "type": "number",
                "default": 10.0,
                "description": "Per-request timeout (2-20s)",
            },
            "wall_timeout": {
                "type": "number",
                "default": 30.0,
                "description": "Whole batch wall-clock cap (5-40s)",
            },
            "baseline": {
                "type": "boolean",
                "default": True,
                "description": "For safe methods only: send one sequential baseline before the batch",
            },
        },
        "required": ["url"],
    }

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(
                connect=min(5.0, timeout), read=timeout, write=min(8.0, timeout), pool=timeout
            ),
            follow_redirects=False,
            trust_env=False,
            limits=httpx_mod.Limits(max_connections=20, max_keepalive_connections=20),
            headers={"User-Agent": "LogSpecter-RaceProbe/1.0"},
        )

    def _gate(
        self, method: str, body: str, args: dict[str, Any], ctx: ToolContext, url: str
    ) -> tuple[bool, str, str]:
        if method not in _WRITE_METHODS:
            return True, "", ""
        mode = str(args.get("write_mode") or "block").strip().lower()
        if mode == "block":
            return (
                False,
                "write_mode=block：写方法需用 write_mode=probe（body<=64字节）或人工审批 allow",
                "blocked_by_policy",
            )
        if mode == "probe":
            raw = body.encode("utf-8")
            if len(raw) > 64:
                return False, "write_mode=probe 只允许 <=64 字节的探针 body", "blocked_by_policy"
            if "{{vault:" in body or "{{" in body:
                return (
                    False,
                    "probe 模式不允许模板/vault 句柄，请使用真实短探针值",
                    "blocked_by_policy",
                )
            return True, "", ""
        if mode == "allow":
            token = str(args.get("approval_token") or "").strip()
            engagement_id = str(ctx.engagement_id or "")
            if not engagement_id:
                return (
                    False,
                    "write_mode=allow 必须绑定评估任务且提供一次性 approval_token",
                    "blocked_by_policy",
                )
            ok, reason = APPROVALS.verify(
                token, engagement_id=engagement_id, method=method, target=url
            )
            if not ok:
                return False, f"write_mode=allow 审批失败：{reason}", "blocked_by_policy"
            return True, "", ""
        return False, "非法 write_mode", "blocked_by_policy"

    async def _run_batch(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        method = str(args.get("method") or "POST").strip().upper()
        headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items() if v is not None}
        body = str(args.get("body") or "")
        concurrency = clamp_int(args.get("concurrency"), 8, 2, 10)
        expected_max = clamp_int(args.get("expected_max_successes"), 1, 0, concurrency)
        timeout = clamp_float(args.get("timeout"), 10.0, 2.0, 20.0)
        wall = clamp_float(args.get("wall_timeout"), 30.0, 5.0, 40.0)
        raw_statuses = args.get("success_statuses")
        success_statuses = (
            {int(x) for x in raw_statuses if str(x).lstrip("-").isdigit()}
            if isinstance(raw_statuses, list) and raw_statuses
            else set(range(200, 300))
        )
        contains = [str(x) for x in (args.get("success_body_contains") or []) if str(x)]
        content = (
            body.encode("utf-8") if body and method not in {"GET", "HEAD", "OPTIONS"} else None
        )

        def is_success(resp: dict[str, Any]) -> bool:
            if not resp.get("ok") or int(resp.get("status_code") or 0) not in success_statuses:
                return False
            text = str(resp.get("text") or "")
            return all(needle in text for needle in contains)

        started = time.perf_counter()
        baseline: dict[str, Any] | None = None
        async with self._build_client(timeout=timeout) as client:
            if method not in _WRITE_METHODS and bool(args.get("baseline", True)):
                b = await http_exchange(
                    client,
                    method,
                    url,
                    headers=headers,
                    content=content,
                    timeout=timeout,
                    max_bytes=65_536,
                )
                baseline = {
                    "ok": bool(b.get("ok")),
                    "status_code": int(b.get("status_code") or 0),
                    "body_sha256": b.get("body_sha256", ""),
                    "length": b.get("length", 0),
                    "elapsed_ms": b.get("elapsed_ms", 0),
                    "success": is_success(b),
                    "error": b.get("error", ""),
                }
            gate = asyncio.Event()

            async def worker() -> dict[str, Any]:
                await gate.wait()
                return await http_exchange(
                    client,
                    method,
                    url,
                    headers=headers,
                    content=content,
                    timeout=timeout,
                    max_bytes=32_768,
                )

            tasks = [asyncio.create_task(worker()) for _ in range(concurrency)]
            await asyncio.sleep(0)
            batch_started = time.perf_counter()
            gate.set()
            try:
                responses = await asyncio.wait_for(asyncio.gather(*tasks), timeout=wall)
            except asyncio.TimeoutError:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                raise
            batch_ms = int((time.perf_counter() - batch_started) * 1000)

        status_counts: dict[str, int] = {}
        sig_counts: dict[str, int] = {}
        rows: list[dict[str, Any]] = []
        for i, resp in enumerate(responses):
            st = int(resp.get("status_code") or 0) if resp.get("ok") else 0
            sig = (
                (str(st) + ":" + str(resp.get("body_sha256") or "")[:12])
                if resp.get("ok")
                else "error"
            )
            status_counts[str(st) if st else "error"] = (
                status_counts.get(str(st) if st else "error", 0) + 1
            )
            sig_counts[sig] = sig_counts.get(sig, 0) + 1
            rows.append(
                {
                    "index": i,
                    "status_code": st,
                    "ok": is_success(resp),
                    "body_sha256": resp.get("body_sha256", ""),
                    "length": resp.get("length", 0),
                    "elapsed_ms": resp.get("elapsed_ms", 0),
                    "headers": redact_headers_for_output(self.redact_text, resp.get("headers")),
                    "snippet": self.redact_text(str(resp.get("text") or "")[:240]),
                    "error": resp.get("error", ""),
                }
            )
        ok_rows = [r for r in rows if r["status_code"]]
        success_rows = [r for r in rows if r["ok"]]
        success_count = len(success_rows)
        candidate = bool(method in _WRITE_METHODS and ok_rows and success_count > expected_max)
        if not ok_rows:
            verdict = "inconclusive"
        elif candidate:
            verdict = "possible_race_condition_candidate"
        else:
            verdict = "no_race_observed"
        return {
            "url": url,
            "method": method,
            "baseline": baseline,
            "concurrency": concurrency,
            "batch_wall_ms": batch_ms,
            "total_elapsed_ms": int((time.perf_counter() - started) * 1000),
            "status_counts": status_counts,
            "distinct_response_signatures": len(sig_counts),
            "signature_counts": sig_counts,
            "responses_ok": len(ok_rows),
            "success_count": success_count,
            "expected_max_successes": expected_max,
            "candidate": candidate,
            "verdict": verdict,
            "responses": rows,
            "synchronization": "asyncio.Event barrier + httpx shared pool (HTTP/1.1); not single-packet H2",
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        if not valid_http_url(url):
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "url 必须是合法 http(s) 地址",
            }
        method = str(args.get("method") or "POST").strip().upper()
        if method not in _ALLOWED_METHODS:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"不支持的方法: {method}",
            }
        body = str(args.get("body") or "")
        allowed, reason, _blocked_status = self._gate(method, body, args, ctx, url)
        if not allowed:
            return {
                "status": "blocked_by_policy",
                "tool": self.name,
                "exit_code": 3,
                "blocked_by_policy": True,
                "reason": reason,
                "write_mode": str(args.get("write_mode") or "block"),
                "findings_count": 0,
            }
        try:
            result = asyncio.run(self._run_batch(args, ctx))
        except asyncio.TimeoutError:
            return {
                "status": "timeout",
                "tool": self.name,
                "exit_code": 124,
                "error": "竞态批次超过 wall_timeout，已中止",
                "findings_count": 0,
            }
        out = {
            "status": "success",
            "tool": self.name,
            **result,
            "write_mode": str(args.get("write_mode") or "block")
            if method in _WRITE_METHODS
            else "read_only",
            "header_names": header_names(args.get("headers")),
            "findings_count": 1 if result["candidate"] else 0,
        }
        if result["candidate"]:
            record_weak_signal(
                ctx,
                tool=self.name,
                signal_type="race_condition_candidate",
                location=url,
                summary=f"{method} {urlparse(url).path or '/'} -> {result['success_count']} successes in one synchronized batch (expected <= {result['expected_max_successes']})",
                evidence={
                    "method": method,
                    "url": url,
                    "concurrency": result["concurrency"],
                    "success_count": result["success_count"],
                    "status_counts": result["status_counts"],
                    "batch_wall_ms": result["batch_wall_ms"],
                },
            )
        out["next_tool_hints"] = [
            {
                "tool": "record_weak_signal" if not result["candidate"] else "update_hypothesis",
                "reason": "候选已写入弱信号时请把它转成可证伪假设；用更低并发重复单点确认业务不变量，再由 Critic 审核。",
            },
        ]
        return out
