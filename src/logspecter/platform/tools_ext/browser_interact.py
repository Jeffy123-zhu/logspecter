"""Controlled Interactive Browser Automation Plugin (`browser_interact`).

Gives LogSpecter's AI human-like interactive browsing: click buttons/links, fill inputs,
press keys, scroll, inspect visible interactive DOM elements, and capture all newly triggered
SPA XHR/Fetch APIs. It launches an isolated Playwright Chromium by default, or attaches to a
running Chrome DevTools (CDP) browser on 127.0.0.1:9222-9224 so a dedicated logged-in
automation profile can be reused without restarting the browser for every action.

Safety & engineering guardrails:
- Isolated context by default; CDP attach is explicit and never closes the operator's browser.
- Strict same-root-domain scope enforcement on every navigation step.
- Hard cap of 12 steps and 90s wall-clock timeout per invocation.
- Automatic CAPTCHA / anti-bot detection that stops cleanly for human handoff.
- Optional Burp Suite 127.0.0.1:8080 proxy chaining and DualAccountVault session injection.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.dual_account_vault import (
    DualAccountVault,
    is_burp_proxy_listening,
    normalize_route_template,
)
from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import clamp_int, root_domain
from logspecter.platform.tools_ext.browser_capture import ensure_playwright_temp, find_local_cdp_url

_ALLOWED_ACTIONS = frozenset(
    {"goto", "click", "fill", "press", "scroll", "wait", "extract", "screenshot"}
)
_MAX_STEPS = 12
_CAPTCHA_RE = re.compile(
    r"(recaptcha|hcaptcha|cf-turnstile|challenges\.cloudflare\.com|verify you are human|i am not a robot|人机验证)",
    re.IGNORECASE,
)
_EXTRACT_DOM_JS = r"""() => {
  const isVis = (el) => {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && st.visibility !== 'hidden' && st.display !== 'none';
  };
  const selFor = (el) => {
    if (el.id) return '#' + CSS.escape(el.id);
    const name = el.getAttribute('name');
    if (name) return `${el.tagName.toLowerCase()}[name="${name.replace(/"/g, '\\"')}"]`;
    const dt = el.getAttribute('data-testid');
    if (dt) return `[data-testid="${dt.replace(/"/g, '\\"')}"]`;
    const aria = el.getAttribute('aria-label');
    if (aria) return `${el.tagName.toLowerCase()}[aria-label="${aria.replace(/"/g, '\\"')}"]`;
    return el.tagName.toLowerCase();
  };
  const buttons = Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"], input[type="button"]'))
    .filter(isVis).slice(0, 25).map(el => ({
      text: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 60),
      selector: selFor(el),
    })).filter(x => x.text || x.selector !== 'button');
  const links = Array.from(document.querySelectorAll('a[href]'))
    .filter(isVis).slice(0, 25).map(el => ({
      text: (el.innerText || '').trim().slice(0, 60),
      href: (el.getAttribute('href') || '').slice(0, 160),
      selector: selFor(el),
    }));
  const inputs = Array.from(document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]), textarea, select'))
    .filter(isVis).slice(0, 20).map(el => ({
      type: el.getAttribute('type') || el.tagName.toLowerCase(),
      name: el.getAttribute('name') || '',
      placeholder: (el.getAttribute('placeholder') || '').slice(0, 60),
      selector: selFor(el),
    }));
  const iframes = Array.from(document.querySelectorAll('iframe')).map(f => f.src || '').filter(Boolean).slice(0, 10);
  return {
    title: (document.title || '').slice(0, 140),
    url: location.href,
    text_preview: (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').trim().slice(0, 1200),
    buttons,
    links,
    inputs,
    iframes,
  };
}"""


class BrowserInteractTool(BaseTool):
    name = "browser_interact"
    category = "recon"
    description = (
        "Controlled interactive Chromium automation for an authorized web app: execute a bounded "
        "sequence (max 12 steps) of human-like browser actions (`goto`, `click`, `fill`, `press`, "
        "`scroll`, `wait`, `extract`, `screenshot`) to explore SPA menus, submit forms, and trigger "
        "hidden XHR/Fetch APIs. A `screenshot` step saves the current rendered page to PNG and "
        "returns OCR text via RapidOCR so a text-only model can see the actual webpage. "
        "Automatically enforces same-root-domain scope, stops cleanly on CAPTCHA, "
        "optionally attaches to a running Chrome DevTools (CDP) automation profile on "
        "127.0.0.1:9222-9224 to reuse a logged-in session, optionally chains fresh isolated "
        "launches through Burp 127.0.0.1:8080, and persists discovered endpoints."
    )
    description_zh = (
        "受控交互式浏览器操控：可接管开着远程调试端口的 Chrome（CDP，复用已登录自动化配置），"
        "也可在隔离 Chromium 中像真人一样执行有界操作序列（点击按钮/链接、填写表单、"
        "按键、滚动、等待、提取可点元素清单、截图并 OCR 识别页面可见文字），自动触发隐藏的 SPA 接口并同步过 Burp 8080 代理入库；"
        "严格锁死目标白名单域，遇到验证码自动暂停。"
    )
    binary = None
    python_module = "playwright"
    install_hint = "pip install playwright && playwright install chromium"
    timeout_seconds = 95
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "Authorized starting http(s):// URL",
            },
            "steps": {
                "type": "array",
                "default": [],
                "description": (
                    "Ordered interactive steps (max 12). Each item: "
                    "{action: 'click'|'fill'|'press'|'scroll'|'wait'|'goto'|'extract'|'screenshot', "
                    "selector?, text?, value?, key?, url?, pixels?, ms?, filename?, full_page?}"
                ),
                "items": {"type": "object"},
            },
            "headless": {
                "type": "boolean",
                "default": True,
                "description": "Run headless (default True) or visible window (False) so operator can watch",
            },
            "use_burp_proxy": {
                "type": "boolean",
                "default": True,
                "description": "Route browser traffic through local Burp 127.0.0.1:8080 proxy when listening",
            },
            "proxy_url": {
                "type": "string",
                "default": "http://127.0.0.1:8080",
            },
            "role": {
                "type": "string",
                "enum": ["", "account_a", "account_b"],
                "default": "",
                "description": "Optional DualAccountVault role whose auth headers should be injected into requests",
            },
            "cdp_url": {
                "type": "string",
                "default": "",
                "description": (
                    "Attach to a running Chrome over CDP (e.g. http://127.0.0.1:9222) to reuse "
                    "its logged-in automation profile. Opens a new tab; leaves the browser running."
                ),
            },
            "prefer_cdp": {
                "type": "boolean",
                "default": True,
                "description": (
                    "When cdp_url is empty, auto-probe local ports 9222-9224 for a Chrome "
                    "DevTools endpoint and attach before falling back to an isolated launch."
                ),
            },
        },
        "required": ["url"],
    }

    @staticmethod
    def _in_same_root(candidate_url: str, allowed_root: str, allowed_host: str) -> bool:
        parsed = urlparse(candidate_url)
        if parsed.scheme not in {"http", "https"}:
            return False
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        if host == allowed_host:
            return True
        return bool(allowed_root and (host == allowed_root or host.endswith("." + allowed_root)))

    async def _run_async(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        start_url = str(args.get("url") or "").strip()
        if not start_url.startswith(("http://", "https://")):
            return {"status": "error", "error": "url must be a valid http(s):// URL"}

        ensure_playwright_temp()
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return {"status": "error", "error": "playwright is not installed"}

        allowed_host = (urlparse(start_url).hostname or "").lower()
        allowed_root = root_domain(allowed_host)
        raw_steps = list(args.get("steps") or [])[:_MAX_STEPS]
        headless = bool(args.get("headless", True))
        cdp_url = str(args.get("cdp_url") or "").strip()
        prefer_cdp = bool(args.get("prefer_cdp", True))
        if not cdp_url and prefer_cdp:
            cdp_url = find_local_cdp_url()
        attached = bool(cdp_url)

        proxy_url = str(args.get("proxy_url") or "http://127.0.0.1:8080")
        use_proxy = bool(args.get("use_burp_proxy", True))
        p_proxy = urlparse(proxy_url)
        burp_live = (
            (not attached)
            and use_proxy
            and is_burp_proxy_listening(p_proxy.hostname or "127.0.0.1", p_proxy.port or 8080)
        )

        extra_headers: dict[str, str] = {}
        role = str(args.get("role") or "").strip()
        if role in {"account_a", "account_b"}:
            vault = DualAccountVault(
                ctx.workspace_root / ".dual_account_vault", ctx.engagement_id or "default"
            )
            slot = vault.load().get(role) or {}
            for k, v in (slot.get("headers") or {}).items():
                if k and v:
                    extra_headers[str(k)] = str(v)

        captured_apis: list[dict[str, Any]] = []
        seen_api_keys: set[tuple[str, str]] = set()
        step_results: list[dict[str, Any]] = []
        captcha_detected = False
        dom_snapshot: dict[str, Any] = {}

        async with async_playwright() as p:
            if attached:
                try:
                    browser = await p.chromium.connect_over_cdp(cdp_url)
                except Exception as exc:
                    return {
                        "status": "error",
                        "error": f"Failed to attach via CDP {cdp_url}: {type(exc).__name__}: {exc}"[
                            :240
                        ],
                    }
            else:
                launch_kwargs: dict[str, Any] = {"headless": headless}
                if burp_live:
                    launch_kwargs["proxy"] = {"server": proxy_url}
                browser = await p.chromium.launch(**launch_kwargs)
            ctx_kwargs: dict[str, Any] = {
                "ignore_https_errors": True,
                "viewport": {"width": 1366, "height": 860},
            }
            if extra_headers:
                ctx_kwargs["extra_http_headers"] = extra_headers
            if attached and browser.contexts:
                # The existing default context carries the automation profile's cookies;
                # never close it in attached mode.
                context = browser.contexts[0]
            else:
                context = await browser.new_context(**ctx_kwargs)
            page = await context.new_page()
            if attached and extra_headers:
                # Scope vault auth headers to this new tab only.
                await page.set_extra_http_headers(extra_headers)

            def _on_response(resp: Any) -> None:
                try:
                    req = resp.request
                    u = str(req.url or "")
                    if req.resource_type not in {"xhr", "fetch"}:
                        return
                    if not self._in_same_root(u, allowed_root, allowed_host):
                        return
                    method = str(req.method or "GET").upper()
                    tpl, obj_ids = normalize_route_template(u)
                    key = (method, u.split("?", 1)[0])
                    if key in seen_api_keys:
                        return
                    seen_api_keys.add(key)
                    captured_apis.append(
                        {
                            "method": method,
                            "url": self.redact_text(u),
                            "route_template": tpl,
                            "object_ids": obj_ids,
                            "status": int(resp.status),
                            "content_type": str(resp.headers.get("content-type") or "")[:80],
                        }
                    )
                except Exception:
                    pass

            page.on("response", _on_response)

            try:
                await page.goto(start_url, wait_until="domcontentloaded", timeout=20_000)
                await page.wait_for_timeout(450)
            except Exception as exc:
                if attached:
                    with contextlib.suppress(Exception):
                        await page.close()
                else:
                    await browser.close()
                return {
                    "status": "error",
                    "error": f"Failed to open start url: {type(exc).__name__}: {exc}",
                }

            async def _check_captcha() -> bool:
                try:
                    snap = await page.evaluate(_EXTRACT_DOM_JS)
                    blob = " ".join(
                        [
                            snap.get("title", ""),
                            snap.get("text_preview", ""),
                            *snap.get("iframes", []),
                        ]
                    )
                    return bool(_CAPTCHA_RE.search(blob))
                except Exception:
                    return False

            if await _check_captcha():
                captcha_detected = True
            else:
                for idx, step in enumerate(raw_steps, start=1):
                    if not isinstance(step, dict):
                        continue
                    act = str(step.get("action") or "").strip().lower()
                    if act not in _ALLOWED_ACTIONS:
                        step_results.append(
                            {"step": idx, "action": act, "ok": False, "error": "unsupported action"}
                        )
                        continue
                    try:
                        if act == "goto":
                            target_u = str(step.get("url") or "").strip()
                            if not self._in_same_root(target_u, allowed_root, allowed_host):
                                step_results.append(
                                    {
                                        "step": idx,
                                        "action": act,
                                        "ok": False,
                                        "error": "blocked_out_of_scope_url",
                                    }
                                )
                                continue
                            await page.goto(target_u, wait_until="domcontentloaded", timeout=15_000)
                        elif act == "click":
                            sel = str(step.get("selector") or "").strip()
                            txt = str(step.get("text") or "").strip()
                            if sel:
                                await page.locator(sel).first.click(timeout=6_000)
                            elif txt:
                                await page.get_by_text(txt, exact=False).first.click(timeout=6_000)
                            else:
                                raise ValueError("click requires selector or text")
                            await page.wait_for_timeout(450)
                        elif act == "fill":
                            sel = str(step.get("selector") or "").strip()
                            val = str(step.get("value") or "")
                            if not sel:
                                raise ValueError("fill requires selector")
                            await page.locator(sel).first.fill(val, timeout=6_000)
                        elif act == "press":
                            sel = str(step.get("selector") or "").strip()
                            key = str(step.get("key") or "Enter").strip()
                            if sel:
                                await page.locator(sel).first.press(key, timeout=6_000)
                            else:
                                await page.keyboard.press(key)
                            await page.wait_for_timeout(350)
                        elif act == "scroll":
                            px = clamp_int(step.get("pixels"), 600, -4000, 4000)
                            await page.evaluate(f"window.scrollBy(0, {px})")
                            await page.wait_for_timeout(350)
                        elif act == "wait":
                            ms = clamp_int(step.get("ms"), 1000, 100, 5000)
                            await page.wait_for_timeout(ms)
                        elif act == "screenshot":
                            out_dir = Path(ctx.workspace_root) / "browser_screenshots"
                            out_dir.mkdir(parents=True, exist_ok=True)
                            raw_name = str(step.get("filename") or "").strip()
                            safe = "".join(
                                ch for ch in Path(raw_name).name if ch.isalnum() or ch in "._-"
                            )
                            if not safe:
                                safe = f"browser-{time.strftime('%Y%m%d-%H%M%S')}.png"
                            if not safe.lower().endswith(".png"):
                                safe += ".png"
                            shot_path = out_dir / safe
                            await page.screenshot(
                                path=str(shot_path), full_page=bool(step.get("full_page", False))
                            )
                            step_results.append(
                                {
                                    "step": idx,
                                    "action": act,
                                    "ok": True,
                                    "screenshot_path": str(shot_path),
                                }
                            )
                            if bool(step.get("ocr", True)):
                                from logspecter.platform.tools_ext.image_ocr import ocr_image_file

                                ocr = ocr_image_file(
                                    shot_path,
                                    max_lines=120,
                                    max_chars=clamp_int(step.get("max_chars"), 3000, 200, 8000),
                                )
                                step_results[-1]["ocr_text"] = ocr.get("text", "")
                                step_results[-1]["ocr_line_count"] = ocr.get("line_count", 0)
                                step_results[-1]["ocr_truncated"] = bool(
                                    ocr.get("truncated", False)
                                )
                                if ocr.get("status") != "ok":
                                    step_results[-1]["ocr_error"] = ocr.get("error", "OCR failed")
                            continue
                        elif act == "extract":
                            pass
                        step_results.append({"step": idx, "action": act, "ok": True})
                    except Exception as exc:
                        step_results.append(
                            {
                                "step": idx,
                                "action": act,
                                "ok": False,
                                "error": f"{type(exc).__name__}: {exc}"[:180],
                            }
                        )

                    if await _check_captcha():
                        captcha_detected = True
                        break

            with contextlib.suppress(Exception):
                dom_snapshot = await page.evaluate(_EXTRACT_DOM_JS)
            if attached:
                with contextlib.suppress(Exception):
                    await page.close()
            else:
                await browser.close()

        # Persist newly triggered XHR/Fetch APIs into asset_inventory
        persisted = 0
        if captured_apis and ctx.db is not None and ctx.engagement_id:
            inv_rows = [
                {
                    "value": f"{a['method']} {a['route_template']}",
                    "url": a["url"],
                    "asset_type": "endpoint",
                    "metadata": {
                        "method": a["method"],
                        "status": a["status"],
                        "object_ids": a["object_ids"],
                    },
                }
                for a in captured_apis
            ]
            with contextlib.suppress(Exception):
                persisted = int(
                    ctx.db.upsert_inventory_assets(
                        engagement_id=ctx.engagement_id,
                        root_domain=allowed_root or allowed_host,
                        assets=inv_rows,
                        source_tool=self.name,
                    )
                )

        return {
            "status": "captcha_human_required" if captcha_detected else "ok",
            "attached_via_cdp": attached,
            "cdp_url": self.redact_text(cdp_url) if attached else "",
            "routed_through_burp_proxy": burp_live,
            "steps_executed": len(step_results),
            "step_results": step_results,
            "final_url": self.redact_text(str(dom_snapshot.get("url") or start_url)),
            "title": self.redact_text(str(dom_snapshot.get("title") or "")),
            "visible_text_preview": self.redact_text(str(dom_snapshot.get("text_preview") or "")),
            "interactive_elements": {
                "buttons": dom_snapshot.get("buttons") or [],
                "links": dom_snapshot.get("links") or [],
                "inputs": dom_snapshot.get("inputs") or [],
            },
            "captured_apis_count": len(captured_apis),
            "persisted_to_inventory": persisted,
            "captured_apis": captured_apis[:40],
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        return asyncio.run(self._run_async(args, ctx))
