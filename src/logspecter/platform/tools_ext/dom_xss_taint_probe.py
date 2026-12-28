"""Playwright DOM-XSS taint probe: canary source -> instrumented sinks with JS stack traces."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import secrets
from typing import Any, ClassVar
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_int,
    record_weak_signal,
    valid_http_url,
)

_INIT_JS = r"""
(() => {
  const CANARY = __CANARY__;
  const H = { canary: CANARY, hits: [], sources: [], installed: [] };
  window.__LSPX = H;
  const stack = () => { try { return (new Error()).stack || ''; } catch (e) { return ''; } };
  const noteSource = (source, detail) => {
    if (H.sources.length >= 40) return;
    H.sources.push({ source, detail: String(detail || '').slice(0, 200), stack: stack().slice(0, 1200), at: Date.now() });
  };
  const scan = (sink, args) => {
    try {
      for (const a of args) {
        if (typeof a === 'string' && a.indexOf(CANARY) !== -1) {
          if (H.hits.length < 80) H.hits.push({ sink, snippet: a.slice(0, 600), stack: stack().slice(0, 1800), at: Date.now() });
          return true;
        }
      }
    } catch (e) {}
    return false;
  };
  const wrapMethod = (proto, name, sink, label) => {
    try {
      if (!proto || typeof proto[name] !== 'function') return;
      const orig = proto[name];
      if (orig.__lspx) return;
      const wrapped = function (...args) { scan(sink, args); return orig.apply(this, args); };
      wrapped.__lspx = true;
      try { Object.defineProperty(wrapped, 'name', { value: name }); } catch (e) {}
      proto[name] = wrapped;
      H.installed.push(label || sink);
    } catch (e) {}
  };
  for (const prop of ['innerHTML', 'outerHTML']) {
    try {
      const d = Object.getOwnPropertyDescriptor(Element.prototype, prop);
      if (d && d.set && !d.set.__lspx) {
        const origSet = d.set;
        const wrapped = function (v) { scan(prop, [v]); return origSet.call(this, v); };
        wrapped.__lspx = true;
        Object.defineProperty(Element.prototype, prop, { configurable: true, enumerable: d.enumerable, get: d.get, set: wrapped });
        H.installed.push(prop);
      }
    } catch (e) {}
  }
  wrapMethod(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML');
  wrapMethod(Range.prototype, 'createContextualFragment', 'createContextualFragment');
  wrapMethod(Document.prototype, 'write', 'document.write');
  wrapMethod(Document.prototype, 'writeln', 'document.writeln');
  // setAttribute: only executable-ish attributes are treated as sinks.
  try {
    const origSetAttr = Element.prototype.setAttribute;
    if (origSetAttr && !origSetAttr.__lspx) {
      const wrapped = function (name, value) {
        const n = String(name || '').toLowerCase();
        if (n.startsWith('on') || n === 'srcdoc' || n === 'href' || n === 'src' || n === 'formaction') scan('setAttribute:' + n, [value]);
        return origSetAttr.call(this, name, value);
      };
      wrapped.__lspx = true;
      Element.prototype.setAttribute = wrapped;
      H.installed.push('setAttribute');
    }
  } catch (e) {}
  try {
    const origEval = window.eval;
    window.eval = new Proxy(origEval, { apply(t, th, args) { scan('eval', args); return Reflect.apply(t, th, args); } });
    H.installed.push('eval');
  } catch (e) {}
  try {
    const OrigFunction = window.Function;
    window.Function = new Proxy(OrigFunction, {
      apply(t, th, args) { scan('Function', args); return Reflect.apply(t, th, args); },
      construct(t, args, nt) { scan('Function', args); return Reflect.construct(t, args, nt); }
    });
    H.installed.push('Function');
  } catch (e) {}
  for (const timer of ['setTimeout', 'setInterval']) {
    try {
      const orig = window[timer];
      window[timer] = new Proxy(orig, { apply(t, th, args) { if (typeof args[0] === 'string') scan(timer, [args[0]]); return Reflect.apply(t, th, args); } });
      H.installed.push(timer);
    } catch (e) {}
  }
  try {
    const origOpen = window.open;
    window.open = new Proxy(origOpen, { apply(t, th, args) { scan('window.open', args); return Reflect.apply(t, th, args); } });
    H.installed.push('window.open');
  } catch (e) {}
  for (const method of ['assign', 'replace']) {
    try {
      const orig = Location.prototype[method];
      if (typeof orig === 'function' && !orig.__lspx) {
        const wrapped = function (u) { scan('location.' + method, [u]); return orig.call(this, u); };
        wrapped.__lspx = true;
        Object.defineProperty(Location.prototype, method, { configurable: true, value: wrapped });
        H.installed.push('location.' + method);
      }
    } catch (e) {}
  }
  // Source hooks: record when the canary leaves common decoder/parser APIs.
  for (const name of ['get', 'getAll']) {
    try {
      const orig = URLSearchParams.prototype[name];
      const wrapped = function (...args) {
        const out = orig.apply(this, args);
        const vals = Array.isArray(out) ? out : [out];
        if (vals.some(v => typeof v === 'string' && v.indexOf(CANARY) !== -1)) noteSource('URLSearchParams.' + name, args[0]);
        return out;
      };
      wrapped.__lspx = true;
      URLSearchParams.prototype[name] = wrapped;
    } catch (e) {}
  }
  for (const name of ['decodeURIComponent', 'decodeURI', 'atob', 'unescape']) {
    try {
      const orig = window[name];
      if (typeof orig === 'function') {
        window[name] = new Proxy(orig, { apply(t, th, args) { const out = Reflect.apply(t, th, args); if (typeof out === 'string' && out.indexOf(CANARY) !== -1) noteSource(name, ''); return out; } });
      }
    } catch (e) {}
  }
  try {
    const origAdd = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = new Proxy(origAdd, {
      apply(t, th, args) {
        try {
          if (String(args[0]) === 'message' && typeof args[1] === 'function') {
            const fn = args[1];
            const wrapped = function (ev) { try { const d = ev && ev.data; if ((typeof d === 'string' && d.indexOf(CANARY) !== -1) || (d && typeof d === 'object' && JSON.stringify(d).indexOf(CANARY) !== -1)) noteSource('postMessage', typeof d === 'string' ? d.slice(0, 120) : 'object'); } catch (e) {} return fn.apply(this, arguments); };
            args = [args[0], wrapped, ...args.slice(2)];
          }
        } catch (e) {}
        return Reflect.apply(t, th, args);
      }
    });
  } catch (e) {}
})();
"""

_JQUERY_JS = r"""
(() => {
  try {
    const H = window.__LSPX;
    if (!H || !window.jQuery || !window.jQuery.fn) return [];
    const hooked = [];
    for (const prop of ['html', 'append', 'prepend', 'after', 'before', 'replaceWith', 'wrap']) {
      const orig = window.jQuery.fn[prop];
      if (typeof orig !== 'function' || orig.__lspx) continue;
      const wrapped = function (...args) {
        try {
          for (const a of args) {
            if (typeof a === 'string' && a.indexOf(H.canary) !== -1) {
              H.hits.push({ sink: 'jQuery.' + prop, snippet: a.slice(0, 600), stack: (new Error()).stack || '', at: Date.now() });
              break;
            }
          }
        } catch (e) {}
        return orig.apply(this, args);
      };
      wrapped.__lspx = true;
      window.jQuery.fn[prop] = wrapped;
      hooked.push('jQuery.' + prop);
    }
    return hooked;
  } catch (e) { return []; }
})();
"""


def build_init_script(canary: str) -> str:
    return _INIT_JS.replace("__CANARY__", json.dumps(canary))


class DomXssTaintProbeTool(BaseTool):
    name = "dom_xss_taint_probe"
    category = "dast"
    description = (
        "Dynamic DOM-XSS taint probe with Playwright Chromium. Injects a unique canary through an "
        "authorized URL query/hash parameter, installs pre-load hooks on innerHTML/outerHTML/"
        "insertAdjacentHTML/document.write/eval/Function/setTimeout/location/window.open/"
        "createContextualFragment/setAttribute(on*,srcdoc,href,src), captures JavaScript stack traces "
        "when the canary reaches a sink, optionally hooks jQuery html/append, and reports whether the "
        "default img onerror canary actually executed. Evidence only; confirmation via Critic."
    )
    description_zh = (
        "Playwright 动态 DOM XSS 污点探针：通过授权 URL 参数/片段注入 Canary，页面脚本执行前 Hook innerHTML/"
        "outerHTML/insertAdjacentHTML/document.write/eval/Function/定时器/location/window.open 等真实 sink，抓取到达栈；"
        "同时检测默认 img onerror 是否实际执行，并可选 Hook jQuery html/append。只产出证据与弱信号。"
    )
    binary = None
    python_module = "playwright"
    install_hint = "pip install playwright && playwright install chromium"
    timeout_seconds = 70
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "Authorized page URL"},
            "param": {
                "type": "string",
                "default": "lspx_canary",
                "description": "Query/hash parameter name receiving the payload",
            },
            "payload": {
                "type": "string",
                "default": "",
                "description": "Custom payload with {{CANARY}} placeholder; empty = <img src=x alt={{CANARY}} onerror=window.__LSPX_EXEC=1>",
            },
            "vector": {"type": "string", "enum": ["query", "hash"], "default": "query"},
            "headers": {"type": "object", "default": {}},
            "settle_ms": {
                "type": "integer",
                "default": 1500,
                "description": "Wait after DOMContentLoaded for async sinks (100-6000)",
            },
            "timeout_ms": {
                "type": "integer",
                "default": 15000,
                "description": "Navigation timeout (2000-30000)",
            },
            "cdp_url": {
                "type": "string",
                "default": "",
                "description": "Optional existing Chrome CDP endpoint; reuses its login profile",
            },
        },
        "required": ["url"],
    }

    @staticmethod
    def _injected_url(url: str, param: str, payload: str, vector: str) -> str:
        parts = urlsplit(url)
        if vector == "hash":
            return urlunsplit(
                (
                    parts.scheme,
                    parts.netloc,
                    parts.path or "/",
                    parts.query,
                    urlencode({param: payload}),
                )
            )
        pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
        pairs.append((param, payload))
        return urlunsplit(
            (parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), parts.fragment)
        )

    async def _run_browser(self, args: dict[str, Any]) -> dict[str, Any]:
        from playwright.async_api import async_playwright

        from logspecter.platform.tools_ext.browser_capture import ensure_playwright_temp

        ensure_playwright_temp()
        url = str(args.get("url") or "").strip()
        param = str(args.get("param") or "lspx_canary").strip() or "lspx_canary"
        canary = "LSPX" + secrets.token_hex(5)
        payload_template = (
            str(args.get("payload") or "").strip()
            or '<img src=x alt="{{CANARY}}" onerror="window.__LSPX_EXEC=(window.__LSPX_EXEC||0)+1">'
        )
        payload = payload_template.replace("{{CANARY}}", canary)
        vector = str(args.get("vector") or "query").lower()
        injected = self._injected_url(url, param, payload, vector)
        headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items() if v is not None}
        settle_ms = clamp_int(args.get("settle_ms"), 1500, 100, 6000)
        timeout_ms = clamp_int(args.get("timeout_ms"), 15000, 2000, 30000)
        cdp_url = str(args.get("cdp_url") or "").strip()
        page_errors: list[str] = []
        dialogs: list[str] = []
        nav_error = ""
        nav_status: int | None = None
        data: dict[str, Any] = {}
        jquery_hooked: list[str] = []
        installed: list[str] = []

        async with async_playwright() as p:
            attached = bool(cdp_url)
            browser = await (
                p.chromium.connect_over_cdp(cdp_url)
                if attached
                else p.chromium.launch(headless=True)
            )
            context = None
            page = None
            try:
                if attached and browser.contexts:
                    context = browser.contexts[0]
                else:
                    context = await browser.new_context(
                        ignore_https_errors=True, extra_http_headers=headers or {}
                    )
                page = await context.new_page()
                page.set_default_timeout(timeout_ms)

                async def on_dialog(dialog: Any) -> None:
                    dialogs.append(self.redact_text(str(dialog.message or ""))[:200])
                    with contextlib.suppress(Exception):
                        await dialog.dismiss()

                page.on("dialog", on_dialog)
                page.on(
                    "pageerror",
                    lambda err: (
                        page_errors.append(self.redact_text(str(err))[:300])
                        if len(page_errors) < 20
                        else None
                    ),
                )
                await page.add_init_script(script=build_init_script(canary))
                try:
                    resp = await page.goto(
                        injected, wait_until="domcontentloaded", timeout=timeout_ms
                    )
                    nav_status = int(resp.status) if resp is not None else None
                except Exception as exc:
                    nav_error = f"{type(exc).__name__}: {str(exc)[:200]}"
                await page.wait_for_timeout(settle_ms)
                try:
                    jquery_hooked = await page.evaluate(_JQUERY_JS) or []
                except Exception:
                    jquery_hooked = []
                await page.wait_for_timeout(min(800, settle_ms))
                data = await page.evaluate(
                    "() => ({hits: (window.__LSPX && window.__LSPX.hits) || [], sources: (window.__LSPX && window.__LSPX.sources) || [], installed: (window.__LSPX && window.__LSPX.installed) || [], executed: window.__LSPX_EXEC || 0, final_url: location.href, title: document.title || ''})"
                )
            finally:
                try:
                    if page is not None:
                        await page.close()
                except Exception:
                    pass
                if not attached:
                    with contextlib.suppress(Exception):
                        await context.close() if context is not None else None
                with contextlib.suppress(Exception):
                    await browser.close()

        raw_hits = data.get("hits") if isinstance(data.get("hits"), list) else []
        installed = data.get("installed") if isinstance(data.get("installed"), list) else []
        sources = data.get("sources") if isinstance(data.get("sources"), list) else []
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        for h in raw_hits[:60]:
            if not isinstance(h, dict):
                continue
            st = self.redact_text(str(h.get("stack") or ""))[:1400]
            sn = str(h.get("sink") or "")[:80]
            key = sn + ":" + hashlib.sha256(st.encode("utf-8", "replace")).hexdigest()[:12]
            if key in seen:
                continue
            seen.add(key)
            hits.append(
                {
                    "sink": sn,
                    "snippet": self.redact_text(str(h.get("snippet") or ""))[:400],
                    "stack": st,
                    "at_ms": h.get("at"),
                }
            )
        src_clean = [
            {
                "source": str(s.get("source") or "")[:60],
                "detail": self.redact_text(str(s.get("detail") or ""))[:160],
                "stack": self.redact_text(str(s.get("stack") or ""))[:800],
            }
            for s in sources[:20]
            if isinstance(s, dict)
        ]
        executed_raw = data.get("executed") or 0
        executed = (
            int(executed_raw)
            if isinstance(executed_raw, (int, float))
            else (1 if executed_raw else 0)
        )
        if executed > 0 and hits:
            verdict = "dom_xss_executed"
        elif hits:
            verdict = "sink_reached_no_exec"
        elif src_clean:
            verdict = "source_consumed_no_sink"
        else:
            verdict = "not_observed"
        return {
            "url": url,
            "injected_url": injected,
            "param": param,
            "vector": vector,
            "canary": canary,
            "payload": payload,
            "navigation_status": nav_status,
            "navigation_error": nav_error,
            "final_url": self.redact_text(str(data.get("final_url") or ""))[:500],
            "title": self.redact_text(str(data.get("title") or ""))[:200],
            "installed_hooks": [str(x) for x in installed[:30]],
            "jquery_hooked": [str(x) for x in jquery_hooked[:12]],
            "sink_hit_count": len(raw_hits),
            "sink_hits": hits[:25],
            "sources": src_clean,
            "execution_count": executed,
            "verdict": verdict,
            "page_errors": page_errors[:10],
            "dialogs": dialogs[:10],
            "evidence_strength": "strong"
            if verdict == "dom_xss_executed"
            else ("medium" if verdict == "sink_reached_no_exec" else "none"),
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
        try:
            result = asyncio.run(self._run_browser(args))
        except Exception as exc:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 1,
                "error": f"{type(exc).__name__}: {str(exc)[:240]}",
                "hint": "确认 playwright 与 Chromium 已安装: " + self.install_hint,
            }
        strong = result["verdict"] == "dom_xss_executed"
        reached = result["verdict"] in {"dom_xss_executed", "sink_reached_no_exec"}
        if reached:
            record_weak_signal(
                ctx,
                tool=self.name,
                signal_type="dom_xss_canary_executed" if strong else "dom_xss_canary_sink_reached",
                location=result["url"],
                summary=f"DOM canary {result['verdict']}: {', '.join(h['sink'] for h in result['sink_hits'][:5])}",
                evidence={
                    "injected_url": result["injected_url"],
                    "param": result["param"],
                    "verdict": result["verdict"],
                    "execution_count": result["execution_count"],
                    "sinks": [h["sink"] for h in result["sink_hits"][:8]],
                    "top_stack": (result["sink_hits"][0]["stack"] if result["sink_hits"] else "")[
                        :700
                    ],
                },
            )
        return {
            "status": "success",
            "tool": self.name,
            **result,
            "findings_count": 1 if strong else 0,
            "next_tool_hints": [
                {
                    "tool": "update_hypothesis",
                    "reason": "把 canary、注入 URL、sink 到达栈与实际执行计数写入假设证据；经 Critic 批准后再 report_finding。",
                },
            ],
        }
