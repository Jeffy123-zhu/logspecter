"""Headless browser XHR/Fetch capture for SPA route discovery."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.policy import blocked_result, policy_for_engagement, url_block_reason
from logspecter.platform.tools import BaseTool, ToolContext


class BrowserCaptureTool(BaseTool):
    name = "browser_capture"
    category = "web"
    description = (
        "Open a target page in headless Chromium and capture real XHR/Fetch/GraphQL requests "
        "(method, URL, headers, payload) that static JS regex misses. Persists endpoints into "
        "asset_inventory and returns http_replay-ready request templates."
    )
    description_zh = (
        "用无头 Chromium 打开目标页，捕获真实 XHR/Fetch/GraphQL 请求（方法、URL、Headers、Payload），"
        "补齐静态 JS 正则抓不到的 SPA 接口；结果自动落盘 asset_inventory，并给出可直接给 http_replay 的模板。"
    )
    binary = ""
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Authorized http(s) page URL"},
            "task_id": {"type": "string", "default": "", "description": "Optional engagement ID"},
            "wait_ms": {"type": "integer", "default": 2500},
            "max_requests": {"type": "integer", "default": 100},
            "headless": {"type": "boolean", "default": True},
        },
        "required": ["url"],
    }

    def is_installed(self) -> bool:
        try:
            import playwright  # noqa: F401
        except ImportError:
            return False
        return True

    @staticmethod
    def _clean_headers(headers: dict[str, str], redact) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for key, value in headers.items():
            low = key.lower()
            if low in {"authorization", "cookie", "set-cookie", "x-api-key", "x-csrf-token"}:
                cleaned[key] = "[REDACTED]"
            else:
                cleaned[key] = redact(str(value))[:500]
        return cleaned

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": "仅支持 http(s) URL"}
        policy = policy_for_engagement(ctx)
        reason = url_block_reason(policy, ctx.engagement_id, url)
        if reason:
            return blocked_result(self.name, reason, target=url)
        if not self.is_installed():
            return {
                "status": "unavailable",
                "tool": self.name,
                "exit_code": 127,
                "error": "Playwright 未安装；pip install playwright && playwright install chromium",
            }
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {"status": "unavailable", "tool": self.name, "exit_code": 127}

        captured: list[dict[str, Any]] = []
        seen: set[str] = set()
        max_requests = max(1, min(500, int(args.get("max_requests", 100) or 100)))
        wait_ms = max(500, min(15000, int(args.get("wait_ms", 2500) or 2500)))
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=bool(args.get("headless", True)))
            try:
                page = browser.new_page()

                def on_request(req: Any) -> None:
                    try:
                        resource = str(req.resource_type or "")
                        target_url = str(req.url or "")
                        if resource not in {"xhr", "fetch"} and "graphql" not in target_url.lower():
                            return
                        key = f"{req.method} {target_url.split('#', 1)[0]}"
                        if key in seen:
                            return
                        seen.add(key)
                        if len(captured) >= max_requests:
                            return
                        post = req.post_data
                        captured.append(
                            {
                                "method": str(req.method or "GET").upper(),
                                "url": self.redact_text(target_url),
                                "resource_type": resource,
                                "headers": self._clean_headers(
                                    dict(req.headers or {}), self.redact_text
                                ),
                                "body": self.redact_text(str(post or ""))[:4000],
                            }
                        )
                    except Exception:
                        return

                page.on("request", on_request)
                page.goto(url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(wait_ms)
            finally:
                browser.close()

        persisted = 0
        task_id = str(args.get("task_id") or ctx.engagement_id or "")
        if task_id and captured:
            assets = []
            for item in captured:
                item_url = str(item.get("url") or "")
                host = urlparse(item_url).hostname or ""
                assets.append(
                    {
                        "asset_type": "endpoint",
                        "value": item_url,
                        "status_code": 0,
                        "score": 150,
                        "source_tool": self.name,
                        "metadata": {
                            "method": item["method"],
                            "host": host,
                            "body": item.get("body") or "",
                            "source": "browser_xhr",
                        },
                    }
                )
            try:
                persisted = ctx.db.upsert_inventory_assets(
                    engagement_id=task_id,
                    root_domain=url,
                    assets=assets,
                    source_tool=self.name,
                )
            except Exception:
                persisted = 0

        return {
            "status": "success",
            "tool": self.name,
            "url": self.redact_text(url),
            "requests_count": len(captured),
            "assets_persisted": persisted,
            "requests": captured,
            "next_tool_hints": [
                {
                    "tool": "http_replay",
                    "reason": "用捕获到的真实 Method/URL/Headers/Payload 做单点复核，不要再用静态正则猜接口。",
                    "targets": [r["url"] for r in captured[:5]],
                }
            ]
            if captured
            else [],
            "note": (
                "headers/cookies/tokens 已脱敏为 [REDACTED]；真实值需在授权会话中提供，"
                "不要从模型上下文回填敏感凭证。"
            ),
        }
