"""Headless browser XHR/Fetch capture for SPA route discovery."""

from __future__ import annotations

import contextlib
import os
import tempfile
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.policy import blocked_result, policy_for_engagement, url_block_reason
from logspecter.platform.tools import BaseTool, ToolContext

#: 常见的 Chrome 远程调试端口。CDP 优先能避开 Chromium 冷启动不稳的问题，
#: 并且直接复用操作员已登录的会话，不用重新登录。
_CDP_PROBE_PORTS = (9222, 9223, 9224)


def find_local_cdp_url(timeout: float = 0.4) -> str:
    """探测本机是否已有开着调试端口的 Chrome，返回可用的 CDP 基址。

    命中条件是该端口返回合法 JSON 且带 ``webSocketDebuggerUrl`` —— 只看端口能不能连
    会把普通 HTTP 服务误判成 DevTools。
    """
    import json as _json
    import urllib.request

    for port in _CDP_PROBE_PORTS:
        url = f"http://127.0.0.1:{port}/json/version"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                data = _json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            continue
        if isinstance(data, dict) and data.get("webSocketDebuggerUrl"):
            return f"http://127.0.0.1:{port}"
    return ""


_PW_TEMP_CACHE: str = ""


def ensure_playwright_temp() -> str:
    """给 Playwright 指定一个确定可写的临时目录，返回该路径。

    Chromium 在 launch/connect 时会建临时 artifacts 目录，只读或受限的 %TEMP% 会让它
    抛 ``EPERM: mkdtemp``。

    **不要用 ``NamedTemporaryFile`` 去探测 %TEMP% 可写性** —— 在会拦截文件创建的受限
    环境里，这个"探测"本身就会阻塞住（实测挂死超过 100 秒），比原来的错误更难诊断。
    这里直接选一个必然可写的位置：优先 ``LOGSPECTER_BROWSER_TEMP``，否则工作目录下的
    ``.playwright-tmp``。

    另外必须清掉 ``tempfile.tempdir`` 的缓存（它是首次调用时算出来的），否则 Python 侧
    仍会去那个不可写的位置建目录。
    """
    global _PW_TEMP_CACHE
    if _PW_TEMP_CACHE:
        return _PW_TEMP_CACHE

    override = os.environ.get("LOGSPECTER_BROWSER_TEMP", "").strip()
    candidates: list[str] = []
    if override:
        candidates.append(override)
    # tempfile.gettempdir() 会实际验证候选目录可写（它会建一个测试文件），
    # 比手工探测更可靠，也不会像 NamedTemporaryFile 那样在受限环境里阻塞。
    with contextlib.suppress(FileNotFoundError, OSError):
        candidates.append(tempfile.gettempdir())
    candidates.append(os.path.join(os.getcwd(), ".playwright-tmp"))

    chosen = ""
    for cand in candidates:
        if not cand:
            continue
        try:
            os.makedirs(cand, exist_ok=True)
            chosen = cand
            break
        except OSError:
            continue
    if not chosen:
        raise RuntimeError(
            "找不到可写的临时目录供 Playwright 使用；请设置 LOGSPECTER_BROWSER_TEMP "
            "指向一个可写路径（例如仓库内的 artifacts/pw-tmp）"
        )

    private_dir = os.path.join(chosen, "logspecter-pw")
    with contextlib.suppress(OSError):
        os.makedirs(private_dir, mode=0o700, exist_ok=True)
        chosen = private_dir

    os.environ["TEMP"] = chosen  # NOSONAR: private per-tool Playwright temp dir (mode 0700)
    os.environ["TMP"] = chosen  # NOSONAR: private per-tool Playwright temp dir (mode 0700)
    tempfile.tempdir = chosen  # NOSONAR: private per-tool Playwright temp dir (mode 0700)
    _PW_TEMP_CACHE = chosen
    return chosen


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
            "cdp_url": {
                "type": "string",
                "default": "",
                "description": (
                    "Attach to an already-running Chrome over CDP instead of launching a fresh "
                    "browser, e.g. http://127.0.0.1:9222. Use this when the target needs a logged-in "
                    "session: the operator signs in once in their own browser, then this reuses that "
                    "profile's cookies and captures the authenticated XHR/Fetch/GraphQL traffic. "
                    "The operator's browser is left open. Leave empty to auto-probe 9222-9224 when "
                    "prefer_cdp is true."
                ),
            },
            "prefer_cdp": {
                "type": "boolean",
                "default": True,
                "description": (
                    "When cdp_url is empty, probe local ports 9222-9224 for a running Chrome "
                    "DevTools endpoint and attach to it before falling back to a headless launch. "
                    "CDP attach is the reliable path: it never cold-starts Chromium, and it reuses "
                    "the operator's existing login. Set false to force a fresh headless browser."
                ),
            },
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
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "仅支持 http(s) URL",
            }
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
        cdp_url = str(args.get("cdp_url") or "").strip()
        prefer_cdp = args.get("prefer_cdp")
        if prefer_cdp is None:
            prefer_cdp = True
        cdp_source = "explicit"
        if not cdp_url and prefer_cdp:
            cdp_url = find_local_cdp_url()
            cdp_source = "auto-probe" if cdp_url else ""
        attached = bool(cdp_url)
        page_created = None
        # 无论接管还是启动，Playwright 都会建 artifacts 临时目录，所以这一步不能跳过
        ensure_playwright_temp()
        with sync_playwright() as pw:
            if attached:
                # 复用操作员已登录的真实浏览器：cookie / storage / 2FA 后的会话都在里面，
                # 这正是匿名无头抓不到「登录后接口」的原因。
                browser = pw.chromium.connect_over_cdp(cdp_url)
            else:
                browser = pw.chromium.launch(headless=bool(args.get("headless", True)))
            try:
                if attached and browser.contexts:
                    context = browser.contexts[0]
                    page = context.new_page()
                else:
                    page = browser.new_page()
                page_created = page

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
                # 只关自己开的那个 tab；CDP 模式下绝不关操作员的浏览器
                if page_created is not None:
                    with contextlib.suppress(Exception):
                        page_created.close()
                if not attached:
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
            "session": "cdp-attached" if attached else "headless-launch",
            "cdp_source": cdp_source if attached else "",
            "cdp_url": self.redact_text(cdp_url) if cdp_url else "",
            "authenticated": attached,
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
