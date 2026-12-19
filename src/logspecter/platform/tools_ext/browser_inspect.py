"""基于 Playwright 的无头浏览器渲染与 SPA 网络遥测插件（browser_inspect）。

用于现代 Vue/React 等单页应用（SPA）的动态接口盘点：
- 使用无头 Chromium 渲染目标 URL（拦截 image/font/media 请求以加速，单页超时 <= 20s）；
- 捕获页面加载期间发出的全部 XHR/Fetch 请求（URL、Method、状态码及响应前 500 字符摘要）；
- 提取渲染后 DOM 中的 ``<form>``、``<input>`` 与 ``<a>`` 导航路由；
- 支持可选无害参数 ``echo_param`` / ``echo_value`` 的查询替换重载，检测该值在渲染 DOM 中的
  出现位置（文本节点 / 属性值 / 脚本块）及 HTML 编码转义状态。
"""

from __future__ import annotations

import asyncio
import html
import importlib.util
import secrets
from typing import Any, ClassVar
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from logspecter.platform.tools import BaseTool, ToolContext

_BLOCKED_RESOURCE_TYPES = frozenset({"image", "font", "media"})
_MAX_PAGE_TIMEOUT_S = 20.0
_MAX_RESPONSE_PREVIEW = 500
_ALLOWED_WAIT_UNTIL = {"networkidle", "load", "domcontentloaded"}
_SAFE_PARAM_RE_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.[]")

_DOM_EXTRACT_JS = """() => {
  const forms = [];
  for (const f of Array.from(document.querySelectorAll('form')).slice(0, 50)) {
    const fInputs = Array.from(f.querySelectorAll('input, select, textarea, button')).slice(0, 30).map(el => ({
      tag: el.tagName.toLowerCase(),
      name: el.getAttribute('name') || '',
      type: el.getAttribute('type') || '',
      id: el.getAttribute('id') || ''
    }));
    forms.push({
      action: f.getAttribute('action') || '',
      method: (f.getAttribute('method') || 'GET').toUpperCase(),
      id: f.getAttribute('id') || '',
      inputs: fInputs
    });
  }

  const inputs = Array.from(document.querySelectorAll('input, textarea, select')).slice(0, 100).map(el => ({
    tag: el.tagName.toLowerCase(),
    name: el.getAttribute('name') || '',
    type: el.getAttribute('type') || '',
    id: el.getAttribute('id') || '',
    placeholder: el.getAttribute('placeholder') || ''
  }));

  const linksSet = new Set();
  for (const a of Array.from(document.querySelectorAll('a[href]'))) {
    const href = a.href || a.getAttribute('href') || '';
    if (href && !href.startsWith('javascript:') && !href.startsWith('mailto:')) {
      linksSet.add(href);
    }
    if (linksSet.size >= 150) break;
  }

  return {
    title: document.title || '',
    final_url: window.location.href || '',
    forms,
    inputs,
    links: Array.from(linksSet)
  };
}"""

_ECHO_INSPECT_JS = """(needle) => {
  const out = {
    text_nodes: [],
    attributes: [],
    script_blocks: []
  };
  if (!needle) return out;

  const walker = document.createTreeWalker(document.documentElement || document.body, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walker.nextNode())) {
    const parentTag = node.parentElement ? node.parentElement.tagName.toLowerCase() : '';
    if (parentTag === 'script' || parentTag === 'style') continue;
    const text = node.nodeValue || '';
    if (text.includes(needle)) {
      out.text_nodes.push({
        tag: parentTag,
        snippet: text.trim().slice(0, 160)
      });
      if (out.text_nodes.length >= 20) break;
    }
  }

  for (const el of Array.from(document.querySelectorAll('*'))) {
    for (const attr of Array.from(el.attributes || [])) {
      if ((attr.value || '').includes(needle)) {
        out.attributes.push({
          tag: el.tagName.toLowerCase(),
          attr: attr.name,
          value_snippet: String(attr.value).slice(0, 160)
        });
        if (out.attributes.length >= 20) break;
      }
    }
    if (out.attributes.length >= 20) break;
  }

  for (const sc of Array.from(document.querySelectorAll('script'))) {
    const content = sc.textContent || '';
    if (content.includes(needle)) {
      const idx = content.indexOf(needle);
      const start = Math.max(0, idx - 40);
      out.script_blocks.push({
        src: sc.getAttribute('src') || 'inline',
        snippet: content.slice(start, idx + needle.length + 60).trim().slice(0, 180)
      });
      if (out.script_blocks.length >= 15) break;
    }
  }

  return out;
}"""


def _replace_query_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != param]
    pairs.append((param, value))
    new_query = urlencode(pairs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def _analyze_echo_reflection(
    *,
    echo_param: str,
    echo_value: str,
    echo_url: str,
    raw_html: str,
    rendered_html: str,
    dom_hits: dict[str, Any],
) -> dict[str, Any]:
    text_nodes = list(dom_hits.get("text_nodes") or [])
    attributes = list(dom_hits.get("attributes") or [])
    script_blocks = list(dom_hits.get("script_blocks") or [])
    contexts: list[str] = []
    if text_nodes:
        contexts.append("text_node")
    if attributes:
        contexts.append("attribute")
    if script_blocks:
        contexts.append("script_block")

    escaped_val = html.escape(echo_value, quote=True)
    raw_contains_value = echo_value in raw_html
    raw_contains_escaped = (escaped_val != echo_value) and (escaped_val in raw_html)
    rendered_contains = echo_value in rendered_html

    total_hits = len(text_nodes) + len(attributes) + len(script_blocks)
    if (
        total_hits == 0
        and not raw_contains_value
        and not raw_contains_escaped
        and not rendered_contains
    ):
        encoding_status = "not_reflected"
    elif script_blocks:
        encoding_status = "reflected_in_script"
    elif raw_contains_escaped and not raw_contains_value:
        encoding_status = "html_escaped"
    elif escaped_val != echo_value and raw_contains_value:
        encoding_status = "unescaped_reflection"
    else:
        encoding_status = "reflected_plain_token"

    return {
        "echo_param": echo_param,
        "echo_value": echo_value,
        "echo_url": echo_url,
        "reflected": encoding_status != "not_reflected",
        "encoding_status": encoding_status,
        "contexts": contexts,
        "occurrences_count": total_hits,
        "text_nodes": text_nodes[:10],
        "attributes": attributes[:10],
        "script_blocks": script_blocks[:10],
    }


def _resolve_cdp_url(args: dict[str, Any]) -> str:
    """显式 cdp_url 优先；否则（prefer_cdp 默认 true）自动探测本机 Chrome 调试端口。

    CDP 接管不冷启动 Chromium，因此在受限环境里比无头启动可靠得多，还能直接用操作员
    已登录的会话。
    """
    explicit = str(args.get("cdp_url") or "").strip()
    if explicit:
        return explicit
    prefer = args.get("prefer_cdp")
    if prefer is None:
        prefer = True
    if not prefer:
        return ""
    from logspecter.platform.tools_ext.browser_capture import find_local_cdp_url

    return find_local_cdp_url()


class BrowserInspectTool(BaseTool):
    name = "browser_inspect"
    category = "dast"
    description = (
        "Render modern SPA web apps (Vue/React) with headless Playwright Chromium (aborting images/fonts/media, "
        "20s page cap) to capture live XHR/Fetch API calls with 500-char previews, extract rendered DOM forms, "
        "inputs, and links, and optionally test harmless echo_param DOM reflection & HTML escaping. "
        "Trigger: call alongside url_harvest and js_api_extract on live Web/SPA targets; downstream: param_probe, http_replay."
    )
    description_zh = (
        "基于 Playwright 无头 Chromium 渲染现代 SPA 页面，捕获动态 XHR/Fetch 请求及响应摘要、"
        "提取渲染后 DOM 表单/输入/导航路由，并支持可选无害 echo_param 的 DOM 反射上下文与转义状态检测。"
    )
    binary = None
    python_module = "playwright"
    install_hint = "pip install playwright && playwright install chromium"
    timeout_seconds = 50
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "Target http(s):// URL to render and inspect",
            },
            "timeout": {
                "type": "number",
                "default": 20,
                "description": "Per-page load timeout in seconds (5-20)",
            },
            "wait_until": {
                "type": "string",
                "enum": ["networkidle", "load", "domcontentloaded"],
                "default": "networkidle",
                "description": "Playwright navigation wait condition",
            },
            "headers": {
                "type": "object",
                "default": {},
                "description": "Optional extra HTTP headers",
            },
            "echo_param": {
                "type": "string",
                "default": "",
                "description": "Optional query parameter name to check benign DOM reflection & HTML escaping",
            },
            "echo_value": {
                "type": "string",
                "default": "",
                "description": "Optional benign value for echo_param (auto-generates harmless lsprobe token if omitted)",
            },
            "max_requests": {
                "type": "integer",
                "default": 80,
                "description": "Maximum number of XHR/Fetch entries recorded (1-200)",
            },
            "cdp_url": {
                "type": "string",
                "default": "",
                "description": (
                    "Attach to an already-running Chrome over CDP (e.g. http://127.0.0.1:9222) "
                    "instead of launching a fresh headless browser. Use it when the target needs a "
                    "logged-in session: the operator signs in once, then this renders the page with "
                    "that profile's cookies. The operator's browser is left open. Leave empty to "
                    "auto-probe 9222-9224 when prefer_cdp is true."
                ),
            },
            "prefer_cdp": {
                "type": "boolean",
                "default": True,
                "description": (
                    "When cdp_url is empty, probe local ports 9222-9224 for a running Chrome "
                    "DevTools endpoint and attach before falling back to a headless launch. "
                    "CDP attach avoids cold-starting Chromium and reuses the operator's login."
                ),
            },
        },
        "required": ["url"],
    }

    def is_installed(self) -> bool:
        return importlib.util.find_spec("playwright") is not None

    @staticmethod
    def _validate_url(url: str) -> str | None:
        val = (url or "").strip()
        if not val:
            return "url 不能为空"
        parsed = urlparse(val)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return f"url 必须为合法 http(s):// 地址，收到: {val}"
        return None

    async def _run_browser_session(
        self,
        url: str,
        *,
        page_timeout_ms: int,
        wait_until: str,
        headers: dict[str, str],
        echo_param: str,
        echo_value: str,
        max_requests: int,
        cdp_url: str = "",
    ) -> dict[str, Any]:
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError
        from playwright.async_api import async_playwright

        xhr_records: list[dict[str, Any]] = []
        pending_reads: list[asyncio.Task[None]] = []
        nav_timed_out = False
        main_status: int | None = None
        attached = bool(cdp_url)

        # 无论接管还是启动，Playwright 都会建 artifacts 临时目录，所以这一步不能跳过
        from logspecter.platform.tools_ext.browser_capture import ensure_playwright_temp

        ensure_playwright_temp()

        async with async_playwright() as p:
            if attached:
                # 接管操作员已登录的浏览器：cookie / 登录态 / 2FA 后的会话都沿用，
                # 这是匿名无头渲染看不到「登录后接口」的根本原因。
                browser = await p.chromium.connect_over_cdp(cdp_url)
            else:
                browser = await p.chromium.launch(headless=True)
            try:
                if attached and browser.contexts:
                    # 已存在的 profile 上下文无法附加自定义 header，登录态优先
                    context = browser.contexts[0]
                else:
                    context = await browser.new_context(
                        ignore_https_errors=True,
                        extra_http_headers=headers or {},
                    )
                page = await context.new_page()

                async def _handle_route(route: Any) -> None:
                    if route.request.resource_type in _BLOCKED_RESOURCE_TYPES:
                        await route.abort()
                    else:
                        await route.continue_()

                await page.route("**/*", _handle_route)

                async def _capture_response(resp: Any) -> None:
                    req = resp.request
                    if req.resource_type not in {"xhr", "fetch"}:
                        return
                    if len(xhr_records) >= max_requests:
                        return
                    entry: dict[str, Any] = {
                        "url": self.redact_text(str(resp.url)),
                        "method": str(req.method or "GET").upper(),
                        "resource_type": str(req.resource_type),
                        "status": int(resp.status),
                        "content_type": str((resp.headers or {}).get("content-type") or ""),
                        "response_preview": "",
                    }
                    xhr_records.append(entry)
                    try:
                        body_text = await asyncio.wait_for(resp.text(), timeout=2.5)
                        entry["response_preview"] = self.redact_text(
                            body_text[:_MAX_RESPONSE_PREVIEW]
                        )
                    except Exception:
                        entry["response_preview"] = ""

                def _on_response(resp: Any) -> None:
                    if (
                        resp.request.resource_type in {"xhr", "fetch"}
                        and len(xhr_records) < max_requests
                    ):
                        pending_reads.append(asyncio.create_task(_capture_response(resp)))

                page.on("response", _on_response)

                try:
                    main_resp = await page.goto(url, wait_until=wait_until, timeout=page_timeout_ms)
                    if main_resp is not None:
                        main_status = int(main_resp.status)
                except PlaywrightTimeoutError:
                    nav_timed_out = True

                if pending_reads:
                    await asyncio.gather(*pending_reads, return_exceptions=True)

                dom_data = await page.evaluate(_DOM_EXTRACT_JS)

                echo_check: dict[str, Any] | None = None
                if echo_param:
                    echo_url = _replace_query_param(url, echo_param, echo_value)
                    echo_page = await context.new_page()
                    await echo_page.route("**/*", _handle_route)
                    raw_echo_html = ""
                    try:
                        echo_resp = await echo_page.goto(
                            echo_url, wait_until="domcontentloaded", timeout=page_timeout_ms
                        )
                        if echo_resp is not None:
                            try:
                                raw_echo_html = await asyncio.wait_for(
                                    echo_resp.text(), timeout=3.0
                                )
                            except Exception:
                                raw_echo_html = ""
                    except PlaywrightTimeoutError:
                        pass
                    rendered_echo_html = await echo_page.content()
                    dom_hits = await echo_page.evaluate(_ECHO_INSPECT_JS, echo_value)
                    echo_check = _analyze_echo_reflection(
                        echo_param=echo_param,
                        echo_value=echo_value,
                        echo_url=self.redact_text(echo_url),
                        raw_html=raw_echo_html,
                        rendered_html=rendered_echo_html,
                        dom_hits=dom_hits if isinstance(dom_hits, dict) else {},
                    )
                    await echo_page.close()

                # CDP 模式下 context 是操作员的真实 profile，关掉会带走他所有标签页
                if not attached:
                    await context.close()
            finally:
                # CDP 模式下 browser 是操作员的浏览器，关掉会连人家的窗口一起关；
                # 只断开 Playwright 侧的连接即可
                if not attached:
                    await browser.close()

        forms = list((dom_data or {}).get("forms") or [])
        inputs = list((dom_data or {}).get("inputs") or [])
        links = [self.redact_text(str(lk)) for lk in ((dom_data or {}).get("links") or []) if lk]

        return {
            "final_url": self.redact_text(str((dom_data or {}).get("final_url") or url)),
            "status_code": main_status,
            "page_title": self.redact_text(str((dom_data or {}).get("title") or "")),
            "navigation_timed_out": nav_timed_out,
            "xhr_fetch_requests": xhr_records,
            "forms": forms,
            "inputs": inputs,
            "links": links,
            "echo_check": echo_check,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        if not self.is_installed():
            return {
                "status": "unavailable",
                "tool": self.name,
                "exit_code": 127,
                "error": f"宿主机未安装 `playwright`，安装建议: {self.install_hint}",
            }

        url = str(args.get("url") or "").strip()
        err = self._validate_url(url)
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}

        try:
            page_timeout_s = max(
                5.0, min(_MAX_PAGE_TIMEOUT_S, float(args.get("timeout", _MAX_PAGE_TIMEOUT_S)))
            )
        except (TypeError, ValueError):
            page_timeout_s = _MAX_PAGE_TIMEOUT_S

        wait_until = str(args.get("wait_until") or "networkidle").strip().lower()
        if wait_until not in _ALLOWED_WAIT_UNTIL:
            wait_until = "networkidle"

        try:
            max_requests = max(1, min(200, int(args.get("max_requests", 80))))
        except (TypeError, ValueError):
            max_requests = 80

        raw_headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        headers = {str(k): str(v) for k, v in raw_headers.items() if v is not None}

        echo_param = str(args.get("echo_param") or "").strip()
        if echo_param and any(ch not in _SAFE_PARAM_RE_CHARS for ch in echo_param):
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": f"非法 echo_param 参数: {echo_param}",
            }
        echo_value = str(args.get("echo_value") or "").strip()
        if echo_param and not echo_value:
            echo_value = f"lsprobe_{secrets.token_hex(4)}"

        try:
            session_data = asyncio.run(
                self._run_browser_session(
                    url,
                    page_timeout_ms=int(page_timeout_s * 1000),
                    wait_until=wait_until,
                    headers=headers,
                    echo_param=echo_param,
                    echo_value=echo_value,
                    max_requests=max_requests,
                    cdp_url=_resolve_cdp_url(args),
                )
            )
        except Exception as exc:
            msg = str(exc)
            if "Executable doesn't exist" in msg or "playwright install" in msg:
                return {
                    "status": "unavailable",
                    "tool": self.name,
                    "exit_code": 127,
                    "error": f"Playwright Chromium 浏览器未就绪，请执行: {self.install_hint} ({msg[:200]})",
                }
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 1,
                "error": f"{type(exc).__name__}: {msg}",
            }

        xhr_list = list(session_data.get("xhr_fetch_requests") or [])
        forms = list(session_data.get("forms") or [])
        inputs = list(session_data.get("inputs") or [])
        links = list(session_data.get("links") or [])
        echo_check = session_data.get("echo_check")

        res: dict[str, Any] = {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "url": self.redact_text(url),
            "final_url": session_data.get("final_url", url),
            "status_code": session_data.get("status_code"),
            "page_title": session_data.get("page_title", ""),
            "navigation_timed_out": bool(session_data.get("navigation_timed_out", False)),
            "xhr_fetch_count": len(xhr_list),
            "xhr_fetch_requests": xhr_list,
            "forms_count": len(forms),
            "forms": forms,
            "inputs_count": len(inputs),
            "inputs": inputs,
            "links_count": len(links),
            "links": links,
            "echo_check": echo_check,
            "findings_count": len(xhr_list) + len(forms),
        }
        if xhr_list or links:
            res["next_tool_hints"] = [
                {
                    "tool": "http_replay",
                    "reason": (
                        "已捕获 SPA 动态 XHR/Fetch 接口与渲染后路由，可结合 js_api_extract 补全前端接口后，"
                        "通过 param_probe 做基线盘点，并用 http_replay 对具体接口做单点权限/状态核实。"
                    ),
                    "target": session_data.get("final_url", url),
                }
            ]
        return res
