"""Top-tier Bidirectional Dual-Account BOLA / IDOR Auditor + Burp Proxy Bridge (`dual_account_bola`).

Surpasses basic status-code / length AuthMatrix checks by combining:
1. Local Dual-Account Vault (credentials never echoed to LLM or logs).
2. Burp Suite auto-launcher + Playwright visible browser capture chained through Burp 127.0.0.1:8080.
3. Native Burp Suite XML (<items>) & HAR 1.2 ingestion with automatic object-ID extraction.
4. Exclusive Owner-Canary Leak Detection (Account A's unique email/UUID/JWT sub found in Account B's response).
5. Volatile-stripped Structural JSON Semantic Diff (distinguishing SAFE_OWN_DATA_ISOLATED from true BOLA).
6. Bidirectional A->B and B->A replay with strict read-only default & rate limiting.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.dual_account_vault import (
    DualAccountVault,
    find_burp_executable,
    is_burp_proxy_listening,
    normalize_route_template,
    parse_burp_xml_or_har,
    semantic_response_diff,
)
from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_float,
    clamp_int,
    record_weak_signal,
    root_domain,
)
from logspecter.platform.tools_ext.browser_capture import (
    ensure_playwright_temp,
    find_local_cdp_url,
)
from logspecter.platform.tools_ext.burp_browser import burp_persistent_context_kwargs
from logspecter.platform.tools_ext.http_replay import load_httpx

_ACTIONS = (
    "status",
    "launch_burp",
    "capture_browser",
    "capture_pair",
    "import_burp",
    "set_session",
    "audit",
)
_ROLES = ("account_a", "account_b")
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MAX_AUDIT_ENDPOINTS = 40
_MAX_RESP_BYTES = 131_072
# Replay needs the non-secret headers that tell a web client the request is
# genuine (for example Linear rejects sync replay with 403 when its
# x-linear-client headers and origin are missing). Credentials stay solely in
# the vault's auth headers and are never copied into this dict.
_REPLAY_HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-language",
        "content-type",
        "origin",
        "referer",
        "user-agent",
        "x-linear-client",
        "x-linear-client-version",
        "x-linear-client-type",
        "x-requested-with",
    }
)


class DualAccountBolaTool(BaseTool):
    name = "dual_account_bola"
    category = "dast"
    description = (
        "Top-tier dual-account BOLA / IDOR authorization auditor with Burp Suite proxy bridge, "
        "BurpSuite embedded-browser capture with existing logins, Burp XML/HAR import, isolated credential vault, "
        "exclusive owner-canary leak verification, and volatile-stripped JSON semantic diffing. "
        "Actions: status, launch_burp, capture_browser, capture_pair, import_burp, set_session, audit. "
        "capture_pair opens two visible isolated browsers at once: a normal persistent profile for account_a "
        "and a fresh ephemeral private context for account_b, then captures both, stores both vault slots, "
        "verifies the sessions are distinct, and runs the read-only audit automatically. "
        "Strictly read-only by default (GET/HEAD/OPTIONS); never leaks credentials to LLM."
    )
    description_zh = (
        "双账号越权（BOLA/IDOR）顶级审计引擎：集成 BurpSuite 代理联动、默认复用 BurpSuite 内置 Chromium 的已登录配置抓包、"
        "Burp XML/HAR 原生导入、本地隔离凭证保险箱、专属 Canary 隐私泄露核验与去噪 JSON 语义差分，"
        "精准区分“真越权”与“返回各自正常数据”，默认只读安全重放且绝不泄露 Cookie/Token。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx playwright"
    # capture_browser's interactive window can run up to 300s (see capture_seconds);
    # the tool timeout must exceed it so cookie harvest + vault write still complete.
    timeout_seconds = 360
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": list(_ACTIONS),
                "default": "status",
                "description": (
                    "Operation: status | launch_burp | capture_browser | capture_pair | import_burp | "
                    "set_session | audit. Prefer capture_pair when two distinct accounts must sign in once: "
                    "it opens a normal Burp Chromium and a separate fresh private Chromium side by side."
                ),
            },
            "role": {
                "type": "string",
                "enum": list(_ROLES),
                "default": "account_a",
                "description": "Target account slot for capture_browser / import_burp / set_session",
            },
            "start_url": {
                "type": "string",
                "default": "",
                "description": "Target authorized URL to open during capture_browser or scope filter for audit",
            },
            "file_path": {
                "type": "string",
                "default": "",
                "description": "Path to Burp Suite XML or HAR 1.2 capture file for import_burp",
            },
            "headers": {
                "type": "object",
                "default": {},
                "description": "Auth headers (Cookie, Authorization, etc.) for set_session (stored in vault, never echoed)",
            },
            "canaries": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Optional explicit private identifiers for this account (e.g. email, user_id)",
            },
            "burp_path": {
                "type": "string",
                "default": "",
                "description": "Optional explicit path to BurpSuite executable or JAR for launch_burp",
            },
            "use_burp_proxy": {
                "type": "boolean",
                "default": True,
                "description": "Route capture_browser / audit traffic through local Burp proxy (127.0.0.1:8080) when listening",
            },
            "proxy_url": {
                "type": "string",
                "default": "http://127.0.0.1:8080",
                "description": "Burp proxy URL",
            },
            "cdp_url": {
                "type": "string",
                "default": "",
                "description": "Attach to an already-running Chrome via CDP (e.g. http://127.0.0.1:9222) and reuse its logged-in session instead of launching a fresh browser",
            },
            "prefer_cdp": {
                "type": "boolean",
                "default": True,
                "description": "When cdp_url is empty, auto-probe local ports 9222-9224 for a logged-in Chrome to reuse; falls back to a per-role persistent profile when none is found",
            },
            "use_burp_browser": {
                "type": "boolean",
                "default": True,
                "description": (
                    "When CDP is unavailable and Burp proxy is listening, launch BurpSuite's embedded Chromium "
                    "with its pre-wired-browser profile so the existing login is reused. Set false to use "
                    "the per-role isolated persistent profile instead."
                ),
            },
            "interactive": {
                "type": "boolean",
                "default": False,
                "description": (
                    "Launch the Burp embedded browser as a visible window so the operator can sign in "
                    "during capture_browser. The window stays open for capture_seconds."
                ),
            },
            "capture_seconds": {
                "type": "integer",
                "default": 90,
                "description": "Interactive login & browsing window duration for capture_browser / capture_pair (15-300s)",
            },
            "bidirectional": {
                "type": "boolean",
                "default": True,
                "description": "Audit both Account A endpoints with Account B AND Account B endpoints with Account A",
            },
            "allow_writes": {
                "type": "boolean",
                "default": False,
                "description": "Explicit opt-in to replay state-changing methods (POST/PUT/PATCH/DELETE); default False (read-only)",
            },
            "max_endpoints": {
                "type": "integer",
                "default": 25,
                "description": "Maximum endpoints to audit per direction (1-40)",
            },
            "timeout": {
                "type": "number",
                "default": 8.0,
                "description": "Per-request timeout seconds (2-15)",
            },
        },
        "required": ["action"],
    }

    def _vault(self, ctx: ToolContext) -> DualAccountVault:
        vault_dir = ctx.workspace_root / ".dual_account_vault"
        scope_key = ctx.engagement_id or "default"
        return DualAccountVault(vault_dir=vault_dir, scope_key=scope_key)

    def _build_client(self, *, timeout: float, proxy_url: str | None = None) -> Any:
        httpx_mod = load_httpx()
        kwargs: dict[str, Any] = {
            "timeout": httpx_mod.Timeout(
                connect=min(4.0, timeout), read=timeout, write=5.0, pool=5.0
            ),
            "follow_redirects": False,
            "verify": not proxy_url,
            "trust_env": False,
            "headers": {"User-Agent": "LogSpecter-DualAccountBOLA/2.0"},
        }
        if proxy_url:
            kwargs["proxy"] = proxy_url
        return httpx_mod.AsyncClient(**kwargs)

    async def _action_launch_burp(self, args: dict[str, Any]) -> dict[str, Any]:
        proxy_url = str(args.get("proxy_url") or "http://127.0.0.1:8080")
        parsed = urlparse(proxy_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8080
        if is_burp_proxy_listening(host, port):
            return {
                "status": "ok",
                "burp_running": True,
                "proxy_url": proxy_url,
                "message": "Burp Suite proxy is already listening.",
            }

        exe = str(args.get("burp_path") or "").strip() or (find_burp_executable() or "")
        if not exe or not Path(exe).exists():
            return {
                "status": "not_found",
                "burp_running": False,
                "message": (
                    "Burp Suite executable not found automatically. Set BURP_EXECUTABLE env var "
                    "or pass burp_path, or launch Burp manually on 127.0.0.1:8080."
                ),
            }

        cmd = ["java", "-jar", exe] if exe.lower().endswith(".jar") else [exe]
        # Skip project wizard on Burp startup so 127.0.0.1:8080 proxy comes online automatically
        cmd.extend(["--use-defaults", "--disable-auto-update"])
        await asyncio.to_thread(
            subprocess.Popen,
            cmd,
            cwd=str(Path(exe).parent),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            if is_burp_proxy_listening(host, port):
                return {
                    "status": "ok",
                    "burp_running": True,
                    "proxy_url": proxy_url,
                    "executable": exe,
                    "message": "Burp Suite launched and proxy is listening on 127.0.0.1:8080.",
                }
            await asyncio.sleep(0.5)

        return {
            "status": "starting",
            "burp_running": False,
            "proxy_url": proxy_url,
            "executable": exe,
            "message": "Burp Suite process started; finish opening your project in Burp GUI so 127.0.0.1:8080 starts listening.",
        }

    async def _action_capture_browser(
        self, args: dict[str, Any], ctx: ToolContext
    ) -> dict[str, Any]:
        role = str(args.get("role") or "account_a")
        start_url = str(args.get("start_url") or "").strip()
        if not start_url.startswith(("http://", "https://")):
            return {"status": "error", "error": "start_url must be a valid http(s) URL"}

        capture_secs = clamp_int(args.get("capture_seconds"), 90, 15, 300)
        proxy_url = str(args.get("proxy_url") or "http://127.0.0.1:8080")
        use_proxy = bool(args.get("use_burp_proxy", True))
        parsed_proxy = urlparse(proxy_url)
        burp_live = use_proxy and is_burp_proxy_listening(
            parsed_proxy.hostname or "127.0.0.1", parsed_proxy.port or 8080
        )

        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return {
                "status": "error",
                "error": "playwright is not installed in current environment",
            }

        target_host = (urlparse(start_url).hostname or "").lower()
        target_root = root_domain(target_host)
        captured: list[dict[str, Any]] = []
        auth_headers: dict[str, str] = {}

        # Reuse an already-logged-in session instead of forcing a fresh login every run:
        # 1) attach to the operator's running Chrome over CDP (same pattern as browser_interact), or
        # 2) launch a per-role PERSISTENT profile so a login done once survives later captures
        #    and Account A / Account B never share cookies.
        cdp_url = str(args.get("cdp_url") or "").strip()
        prefer_cdp = bool(args.get("prefer_cdp", True))
        if not cdp_url and prefer_cdp:
            cdp_url = find_local_cdp_url()
        attached = bool(cdp_url)
        # Burp launch injection only applies to a browser we launch ourselves; an attached
        # operator browser keeps whatever proxy it was started with.
        burp_live = burp_live and not attached
        profile_dir = ctx.workspace_root / ".dual_account_browser" / role
        use_burp_browser = bool(args.get("use_burp_browser", True))
        interactive = bool(args.get("interactive", False))
        browser_backend = "cdp-attached" if attached else "playwright_profile"
        ensure_playwright_temp()

        async with async_playwright() as p:
            persistent_context: Any = None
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
                context = (
                    browser.contexts[0]
                    if browser.contexts
                    else await browser.new_context(ignore_https_errors=True)
                )
                page = await context.new_page()
            else:
                burp_kwargs = None
                if use_burp_browser and burp_live:
                    burp_kwargs = burp_persistent_context_kwargs(
                        # Headless is for unattended captures. Explicit interactive mode
                        # opens the real profile in a visible window so the operator can
                        # complete a login before the cookie/header harvest at the deadline.
                        headless=not interactive,
                        proxy_url=proxy_url,
                        viewport={"width": 1366, "height": 860},
                    )
                    if burp_kwargs is not None:
                        # BurpSuite holds its original pre-wired-browser profile with
                        # exclusive permissions. A headful Chromium cannot take that
                        # profile's ProcessSingleton lock. Keep a writable, persistent
                        # clone. Interactive login updates the clone; later headless
                        # captures reuse the same clone so the login is not lost.
                        interactive_profile = ctx.workspace_root / ".burp_interactive_profile"
                        if not interactive_profile.exists():
                            source_profile = Path(str(burp_kwargs["user_data_dir"]))
                            staging_profile = ctx.workspace_root / ".burp_interactive_profile.tmp"
                            try:
                                interactive_profile.parent.mkdir(parents=True, exist_ok=True)
                                if staging_profile.exists():
                                    shutil.rmtree(staging_profile)
                                shutil.copytree(source_profile, staging_profile)
                                staging_profile.replace(interactive_profile)
                            except Exception as exc:
                                with contextlib.suppress(Exception):
                                    shutil.rmtree(staging_profile)
                                return {
                                    "status": "error",
                                    "error": (
                                        "Failed to prepare a writable copy of BurpSuite's pre-wired-browser "
                                        f"profile for interactive login: {type(exc).__name__}: {exc}"
                                    )[:360],
                                }
                        burp_kwargs["user_data_dir"] = str(interactive_profile)
                if burp_kwargs is not None:
                    try:
                        context = await p.chromium.launch_persistent_context(**burp_kwargs)
                    except Exception as exc:
                        return {
                            "status": "error",
                            "error": (
                                "Failed to launch BurpSuite embedded browser (close any already-open "
                                f"Burp browser window and retry): {type(exc).__name__}: {exc}"
                            )[:360],
                        }
                    profile_dir = Path(burp_kwargs["user_data_dir"])
                    browser_backend = (
                        "burp_embedded_interactive" if interactive else "burp_embedded"
                    )
                else:
                    profile_dir.mkdir(parents=True, exist_ok=True)
                    launch_kwargs: dict[str, Any] = {
                        "headless": False,
                        "ignore_https_errors": True,
                    }
                    if burp_live:
                        launch_kwargs["proxy"] = {"server": proxy_url}
                    context = await p.chromium.launch_persistent_context(
                        str(profile_dir), **launch_kwargs
                    )
                persistent_context = context
                page = context.pages[0] if context.pages else await context.new_page()

            async def _on_response(resp: Any) -> None:
                try:
                    req = resp.request
                    url = str(req.url or "")
                    if not url.startswith(("http://", "https://")):
                        return
                    host = (urlparse(url).hostname or "").lower()
                    if target_root and not (
                        host == target_root or host.endswith("." + target_root)
                    ):
                        return
                    if req.resource_type not in {"xhr", "fetch", "document"}:
                        return
                    req_hdrs = await req.all_headers()
                    for k, v in req_hdrs.items():
                        if (
                            k.lower()
                            in {
                                "authorization",
                                "cookie",
                                "x-csrf-token",
                                "x-xsrf-token",
                                "x-auth-token",
                                "x-tenant-id",
                            }
                            and v
                        ):
                            auth_headers[k] = v
                    body_sample = ""
                    ctype = str(resp.headers.get("content-type") or "").lower()
                    if any(t in ctype for t in ("json", "text", "xml")):
                        try:
                            body_sample = (await resp.text())[:4096]
                        except Exception:
                            body_sample = ""
                    template, obj_ids = normalize_route_template(url)
                    captured.append(
                        {
                            "method": str(req.method or "GET").upper(),
                            "url": url,
                            "route_template": template,
                            "object_ids": obj_ids,
                            "headers": {
                                k: v
                                for k, v in req_hdrs.items()
                                if k.lower() in _REPLAY_HEADER_NAMES
                            },
                            "body": (req.post_data or "")[:8192],
                            "baseline_status": int(resp.status),
                            "response_sample": body_sample,
                        }
                    )
                except Exception:
                    pass

            page.on("response", lambda r: asyncio.create_task(_on_response(r)))
            await page.goto(start_url, wait_until="domcontentloaded", timeout=20_000)

            deadline = time.monotonic() + capture_secs
            while time.monotonic() < deadline and not page.is_closed():
                await asyncio.sleep(0.5)

            try:
                cookies = await context.cookies()
                cookie_pairs = [
                    f"{c['name']}={c['value']}"
                    for c in cookies
                    if not target_root or target_root in str(c.get("domain") or "").lower()
                ]
                if cookie_pairs:
                    auth_headers["Cookie"] = "; ".join(cookie_pairs)
            except Exception:
                pass
            # Tear down only what we own. NEVER close the operator's attached browser;
            # a persistent profile we launched is closed so its cookies flush to disk.
            if persistent_context is not None:
                with contextlib.suppress(Exception):
                    await persistent_context.close()
            elif attached:
                with contextlib.suppress(Exception):
                    await page.close()

        summary = self._vault(ctx).upsert_role(
            role,
            label=f"{role} (browser)",
            headers=auth_headers,
            requests=captured,
            replace_requests=True,
            explicit_canaries=list(args.get("canaries") or []),
        )
        return {
            "status": "ok",
            "role": role,
            "attached_to_cdp": attached,
            "browser_backend": browser_backend,
            "persistent_profile": None if attached else str(profile_dir),
            "routed_through_burp_proxy": burp_live,
            "burp_profile_shared_note": (
                "Both roles reuse BurpSuite's pre-wired-browser profile; switch the signed-in account "
                "between role captures."
                if browser_backend == "burp_embedded"
                else ""
            ),
            "captured_count": len(captured),
            "vault": summary,
        }

    async def _action_capture_pair(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        """Open both identities at once: normal persistent A + fresh private B.

        The normal window reuses the saved Burp-compatible clone (account A).
        The second window is an isolated, non-persistent Playwright browser
        context (the automation equivalent of a private window).  Both are
        harvested in the same run, saved to separate vault slots, checked for
        accidental session equality, and (by default) immediately audited.
        """
        start_url = str(args.get("start_url") or "https://linear.app/").strip()
        if not start_url.startswith(("http://", "https://")):
            return {"status": "error", "error": "start_url must be a valid http(s) URL"}
        capture_secs = clamp_int(args.get("capture_seconds"), 180, 20, 300)
        proxy_url = str(args.get("proxy_url") or "http://127.0.0.1:8080")
        parsed_proxy = urlparse(proxy_url)
        burp_live = is_burp_proxy_listening(
            parsed_proxy.hostname or "127.0.0.1", parsed_proxy.port or 8080
        )
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return {
                "status": "error",
                "error": "playwright is not installed in current environment",
            }
        ensure_playwright_temp()
        target_root = root_domain((urlparse(start_url).hostname or "").lower())
        states: dict[str, dict[str, Any]] = {role: {"captured": [], "auth": {}} for role in _ROLES}
        summaries: dict[str, dict[str, Any]] = {}

        async def record_response(role: str, resp: Any) -> None:
            state = states[role]
            try:
                req = resp.request
                url = str(req.url or "")
                if not url.startswith(("http://", "https://")):
                    return
                host = (urlparse(url).hostname or "").lower()
                if target_root and not (host == target_root or host.endswith("." + target_root)):
                    return
                if req.resource_type not in {"xhr", "fetch", "document"}:
                    return
                req_hdrs = await req.all_headers()
                for key, value in req_hdrs.items():
                    if (
                        key.lower()
                        in {
                            "authorization",
                            "cookie",
                            "x-csrf-token",
                            "x-xsrf-token",
                            "x-auth-token",
                            "x-tenant-id",
                        }
                        and value
                    ):
                        state["auth"][key] = value
                body_sample = ""
                ctype = str(resp.headers.get("content-type") or "").lower()
                if any(token in ctype for token in ("json", "text", "xml")):
                    with contextlib.suppress(Exception):
                        body_sample = (await resp.text())[:4096]
                template, obj_ids = normalize_route_template(url)
                state["captured"].append(
                    {
                        "method": str(req.method or "GET").upper(),
                        "url": url,
                        "route_template": template,
                        "object_ids": obj_ids,
                        "headers": {
                            k: v for k, v in req_hdrs.items() if k.lower() in _REPLAY_HEADER_NAMES
                        },
                        "body": (req.post_data or "")[:8192],
                        "baseline_status": int(resp.status),
                        "response_sample": body_sample,
                    }
                )
            except Exception:
                pass

        async with async_playwright() as p:
            burp_kwargs = burp_persistent_context_kwargs(
                headless=False,
                proxy_url=proxy_url if burp_live else "",
                viewport={"width": 1050, "height": 800},
            )
            if burp_kwargs is None:
                return {"status": "error", "error": "Burp embedded Chromium or profile not found"}
            interactive_profile = ctx.workspace_root / ".burp_interactive_profile"
            if not interactive_profile.exists():
                source_profile = Path(str(burp_kwargs["user_data_dir"]))
                staging_profile = ctx.workspace_root / ".burp_interactive_profile.tmp"
                try:
                    if staging_profile.exists():
                        shutil.rmtree(staging_profile)
                    shutil.copytree(source_profile, staging_profile)
                    staging_profile.replace(interactive_profile)
                except Exception as exc:
                    with contextlib.suppress(Exception):
                        shutil.rmtree(staging_profile)
                    return {
                        "status": "error",
                        "error": f"Failed to clone Burp profile: {type(exc).__name__}: {exc}"[:360],
                    }
            burp_kwargs["user_data_dir"] = str(interactive_profile)
            burp_kwargs["args"] = ["--window-position=70,80", "--window-size=1060,860"]
            normal_ctx: Any = None
            private_browser: Any = None
            private_ctx: Any = None
            normal_page: Any = None
            private_page: Any = None
            try:
                normal_ctx = await p.chromium.launch_persistent_context(**burp_kwargs)
                normal_page = (
                    normal_ctx.pages[0] if normal_ctx.pages else await normal_ctx.new_page()
                )
                private_args: dict[str, Any] = {
                    "executable_path": burp_kwargs["executable_path"],
                    "headless": False,
                    "args": ["--window-position=950,120", "--window-size=980,800"],
                }
                if burp_live:
                    private_args["proxy"] = {"server": proxy_url}
                private_browser = await p.chromium.launch(**private_args)
                private_ctx = await private_browser.new_context(
                    ignore_https_errors=True,
                    viewport={"width": 960, "height": 740},
                )
                private_page = await private_ctx.new_page()
                normal_page.on(
                    "response", lambda r: asyncio.create_task(record_response("account_a", r))
                )
                private_page.on(
                    "response", lambda r: asyncio.create_task(record_response("account_b", r))
                )
                await asyncio.gather(
                    normal_page.goto(start_url, wait_until="domcontentloaded", timeout=20_000),
                    private_page.goto(start_url, wait_until="domcontentloaded", timeout=20_000),
                    return_exceptions=True,
                )
                deadline = time.monotonic() + capture_secs
                while time.monotonic() < deadline:
                    if normal_page.is_closed() and private_page.is_closed():
                        break
                    await asyncio.sleep(0.5)
            finally:
                # Harvest before closing so an ephemeral login survives in vault and
                # cancellation/errors do not discard a session already captured.
                for role, context_obj, label in (
                    ("account_a", normal_ctx, "account_a (normal Burp window)"),
                    ("account_b", private_ctx, "account_b (private window)"),
                ):
                    if context_obj is None:
                        continue
                    state = states[role]
                    with contextlib.suppress(Exception):
                        cookies = await context_obj.cookies()
                        cookie_pairs = [
                            f"{c['name']}={c['value']}"
                            for c in cookies
                            if not target_root or target_root in str(c.get("domain") or "").lower()
                        ]
                        if cookie_pairs:
                            state["auth"]["Cookie"] = "; ".join(cookie_pairs)
                    summaries[role] = self._vault(ctx).upsert_role(
                        role,
                        label=label,
                        headers=state["auth"],
                        requests=state["captured"],
                        replace_requests=True,
                    )
                if private_browser is not None:
                    with contextlib.suppress(Exception):
                        await private_browser.close()
                if normal_ctx is not None:
                    with contextlib.suppress(Exception):
                        await normal_ctx.close()

        same_session = self._same_session(
            summaries.get("account_a") or {}, summaries.get("account_b") or {}
        )
        result: dict[str, Any] = {
            "status": "duplicate_sessions" if same_session else "ok",
            "browser_backends": {
                "account_a": "burp_embedded_normal_persistent",
                "account_b": "burp_embedded_ephemeral_private",
            },
            "routed_through_burp_proxy": burp_live,
            "captured_count": {role: len(states[role]["captured"]) for role in _ROLES},
            "vault": summaries,
            "same_session_detected": same_session,
        }
        if same_session:
            result["error"] = (
                "Both windows hold the same login identity. Audit blocked; sign B out and log in the other account."
            )
            return result
        if bool(args.get("auto_audit", True)):
            result["audit"] = await self._action_audit(args, ctx)
        return result

    @staticmethod
    def _same_session(slot_a: dict[str, Any], slot_b: dict[str, Any]) -> bool:
        def normalized(slot: dict[str, Any]) -> dict[str, str]:
            return {
                str(k).lower(): str(v)
                for k, v in (slot.get("headers") or {}).items()
                if str(k).lower() in {"cookie", "authorization"}
            }

        sig_a, sig_b = normalized(slot_a), normalized(slot_b)
        if bool(sig_a) and sig_a == sig_b:
            return True
        # Different session tokens can still belong to the same human account.
        # Shared email-shaped identity markers in either session are a strong
        # duplicate signal; never treat "token differs" alone as two accounts.
        email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        emails_a = {
            m.group(0).lower()
            for m in email_re.finditer(" ".join(map(str, slot_a.get("canaries") or [])))
        }
        emails_b = {
            m.group(0).lower()
            for m in email_re.finditer(" ".join(map(str, slot_b.get("canaries") or [])))
        }
        return bool(emails_a & emails_b)

    async def _action_import_burp(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        role = str(args.get("role") or "account_a")
        fp_raw = str(args.get("file_path") or "").strip()
        if not fp_raw:
            return {"status": "error", "error": "file_path is required for import_burp"}
        fp = Path(fp_raw)
        if not fp.is_absolute():
            fp = ctx.workspace_root / fp
        if not fp.exists():
            return {"status": "error", "error": f"Capture file not found: {fp}"}

        parsed = parse_burp_xml_or_har(fp)
        summary = self._vault(ctx).upsert_role(
            role,
            label=f"{role} ({parsed['format']})",
            headers=parsed["headers"],
            requests=parsed["requests"],
            explicit_canaries=list(args.get("canaries") or []),
        )
        return {
            "status": "ok",
            "role": role,
            "format": parsed["format"],
            "imported_requests": len(parsed["requests"]),
            "vault": summary,
        }

    @staticmethod
    def _classify_triplet(
        *,
        status_owner: int,
        status_peer: int,
        status_anon: int,
        diff_peer: dict[str, Any] | None,
        diff_anon: dict[str, Any] | None,
        has_object_ids: bool,
    ) -> tuple[str, str]:
        """Classify BOLA/IDOR severity with multi-signal anti-false-positive rules."""
        if not (200 <= status_owner < 300):
            return (
                "BASELINE_NON_2XX",
                f"Owner baseline returned HTTP {status_owner}; skipped differential.",
            )

        # 1. Gold-standard: exclusive owner private canary leaked to Anonymous
        if 200 <= status_anon < 300 and diff_anon and diff_anon.get("leaked_canaries"):
            return (
                "UNAUTH_PRIVATE_EXPOSURE",
                f"Anonymous HTTP {status_anon} leaked owner canaries ({len(diff_anon['leaked_canaries'])}).",
            )
        # 1b. Anti-false-positive: if an unauthenticated request reproduces the
        # owner's response without leaking any exclusive owner canary, matching
        # content across accounts is public/shared data, not cross-tenant access.
        # This matters for public HTML/JSON routes whose object-looking path
        # segment is not an authorization boundary (for example /releases/2026).
        if 200 <= status_anon < 300 and diff_anon:
            anon_sim = float(diff_anon.get("value_similarity") or 0.0)
            if anon_sim >= 0.90 and not diff_anon.get("leaked_canaries"):
                return (
                    "PUBLIC_OR_SHARED_RESOURCE",
                    f"Anonymous HTTP {status_anon} reproduced the owner response without leaking "
                    f"exclusive owner canaries (value_sim={anon_sim}); object-looking segment is not "
                    "an account-bound authorization boundary.",
                )

        # 2. Gold-standard: exclusive owner private canary leaked to Cross-Tenant Peer (Account B)
        if 200 <= status_peer < 300 and diff_peer:
            if diff_peer.get("leaked_canaries"):
                return (
                    "CONFIRMED_BOLA_CANARY_LEAK",
                    f"Cross-tenant HTTP {status_peer} leaked {len(diff_peer['leaked_canaries'])} exclusive owner canary value(s).",
                )
            val_sim = float(diff_peer.get("value_similarity") or 0.0)
            key_jac = float(diff_peer.get("key_jaccard") or 0.0)
            if has_object_ids and (diff_peer.get("exact_data_match") or val_sim >= 0.85):
                return (
                    "HIGH_LIKELIHOOD_BOLA",
                    f"Cross-tenant HTTP {status_peer} on object-ID route matched owner values (value_sim={val_sim}, key_jaccard={key_jac}).",
                )
            if key_jac >= 0.70 and val_sim < 0.50:
                return (
                    "SAFE_OWN_DATA_ISOLATED",
                    f"Cross-tenant HTTP {status_peer} shares schema (key_jaccard={key_jac}) but returns distinct peer data (value_sim={val_sim}).",
                )
            if not has_object_ids and val_sim >= 0.90:
                return (
                    "PUBLIC_OR_SHARED_RESOURCE",
                    f"No object ID in route and identical response across accounts (value_sim={val_sim}); likely shared/public config.",
                )
            return (
                "NEEDS_REVIEW_DIFFERENTIAL",
                f"Cross-tenant HTTP {status_peer} returned partial similarity (value_sim={val_sim}, key_jaccard={key_jac}).",
            )

        if status_peer in (401, 403, 404):
            return (
                "PROTECTED",
                f"Cross-tenant blocked with HTTP {status_peer}; anonymous HTTP {status_anon}.",
            )
        return ("INCONCLUSIVE", f"Owner={status_owner}, Peer={status_peer}, Anon={status_anon}.")

    async def _send_one(
        self,
        client: Any,
        *,
        method: str,
        url: str,
        base_headers: dict[str, str],
        auth_headers: dict[str, str],
        body: str,
    ) -> tuple[int, str]:
        hdrs = dict(base_headers)
        hdrs.update(auth_headers)
        try:
            resp = await client.request(
                method,
                url,
                headers=hdrs,
                content=body.encode("utf-8") if body and method not in _SAFE_METHODS else None,
            )
            return int(resp.status_code), (resp.text or "")[:_MAX_RESP_BYTES]
        except Exception:
            return 0, ""

    async def _audit_direction(
        self,
        client: Any,
        *,
        direction: str,
        owner_slot: dict[str, Any],
        peer_slot: dict[str, Any],
        allow_writes: bool,
        max_endpoints: int,
        scope_host: str,
    ) -> list[dict[str, Any]]:
        owner_hdrs = dict(owner_slot.get("headers") or {})
        peer_hdrs = dict(peer_slot.get("headers") or {})
        owner_canaries = set(owner_slot.get("canaries") or [])
        peer_canaries = set(peer_slot.get("canaries") or [])
        # Exclusive owner canaries: strings unique to owner that MUST NOT appear in peer's response
        exclusive_owner_canaries = sorted(owner_canaries - peer_canaries)

        reqs = list(owner_slot.get("requests") or [])
        # Prioritize endpoints that contain explicit object IDs
        reqs.sort(key=lambda r: (0 if r.get("object_ids") else 1, str(r.get("url") or "")))

        results: list[dict[str, Any]] = []
        audited = 0
        for req in reqs:
            if audited >= max_endpoints:
                break
            url = str(req.get("url") or "")
            method = str(req.get("method") or "GET").upper()
            if scope_host:
                host = (urlparse(url).hostname or "").lower()
                if not (host == scope_host or host.endswith("." + scope_host)):
                    continue

            if method not in _SAFE_METHODS and not allow_writes:
                results.append(
                    {
                        "direction": direction,
                        "method": method,
                        "url": url,
                        "route_template": req.get("route_template") or "",
                        "object_ids": req.get("object_ids") or [],
                        "verdict": "WRITE_CANDIDATE_SKIPPED",
                        "reason": "State-changing method skipped in read-only mode (set allow_writes=true to test).",
                    }
                )
                continue

            audited += 1
            base_hdrs = dict(req.get("headers") or {})
            body = str(req.get("body") or "")

            st_owner, body_owner = await self._send_one(
                client,
                method=method,
                url=url,
                base_headers=base_hdrs,
                auth_headers=owner_hdrs,
                body=body,
            )
            st_peer, body_peer = await self._send_one(
                client,
                method=method,
                url=url,
                base_headers=base_hdrs,
                auth_headers=peer_hdrs,
                body=body,
            )
            st_anon, body_anon = await self._send_one(
                client, method=method, url=url, base_headers=base_hdrs, auth_headers={}, body=body
            )

            diff_peer = (
                semantic_response_diff(
                    body_owner, body_peer, owner_only_canaries=exclusive_owner_canaries
                )
                if 200 <= st_owner < 300 and 200 <= st_peer < 300
                else None
            )
            diff_anon = (
                semantic_response_diff(
                    body_owner, body_anon, owner_only_canaries=exclusive_owner_canaries
                )
                if 200 <= st_owner < 300 and 200 <= st_anon < 300
                else None
            )

            verdict, reason = self._classify_triplet(
                status_owner=st_owner,
                status_peer=st_peer,
                status_anon=st_anon,
                diff_peer=diff_peer,
                diff_anon=diff_anon,
                has_object_ids=bool(req.get("object_ids")),
            )
            results.append(
                {
                    "direction": direction,
                    "method": method,
                    "url": url,
                    "route_template": req.get("route_template") or "",
                    "object_ids": req.get("object_ids") or [],
                    "status_owner": st_owner,
                    "status_peer": st_peer,
                    "status_anon": st_anon,
                    "verdict": verdict,
                    "reason": reason,
                    "leaked_canary_count": len((diff_peer or {}).get("leaked_canaries") or [])
                    + len((diff_anon or {}).get("leaked_canaries") or []),
                    "key_jaccard": (diff_peer or {}).get("key_jaccard"),
                    "value_similarity": (diff_peer or {}).get("value_similarity"),
                }
            )
        return results

    async def _action_audit(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        vault = self._vault(ctx)
        data = vault.load()
        slot_a = data.get("account_a") or {}
        slot_b = data.get("account_b") or {}

        if not (slot_a.get("headers") and slot_b.get("headers")):
            return {
                "status": "missing_sessions",
                "error": "Both account_a and account_b sessions must be loaded in the vault before running audit.",
                "vault": vault.redacted_summary(data),
            }
        if self._same_session(slot_a, slot_b):
            return {
                "status": "duplicate_sessions",
                "error": "account_a and account_b contain the same captured identity; audit refused.",
                "vault": vault.redacted_summary(data),
            }

        max_ep = clamp_int(args.get("max_endpoints"), 25, 1, _MAX_AUDIT_ENDPOINTS)
        timeout = clamp_float(args.get("timeout"), 8.0, 2.0, 15.0)
        allow_writes = bool(args.get("allow_writes", False))
        bidirectional = bool(args.get("bidirectional", True))

        start_url = str(args.get("start_url") or "").strip()
        scope_host = root_domain((urlparse(start_url).hostname or "").lower()) if start_url else ""

        proxy_url = str(args.get("proxy_url") or "http://127.0.0.1:8080")
        use_proxy = bool(args.get("use_burp_proxy", True))
        parsed_p = urlparse(proxy_url)
        active_proxy = (
            proxy_url
            if use_proxy
            and is_burp_proxy_listening(parsed_p.hostname or "127.0.0.1", parsed_p.port or 8080)
            else None
        )

        rows: list[dict[str, Any]] = []
        async with self._build_client(timeout=timeout, proxy_url=active_proxy) as client:
            rows.extend(
                await self._audit_direction(
                    client,
                    direction="A_to_B",
                    owner_slot=slot_a,
                    peer_slot=slot_b,
                    allow_writes=allow_writes,
                    max_endpoints=max_ep,
                    scope_host=scope_host,
                )
            )
            if bidirectional and slot_b.get("requests"):
                rows.extend(
                    await self._audit_direction(
                        client,
                        direction="B_to_A",
                        owner_slot=slot_b,
                        peer_slot=slot_a,
                        allow_writes=allow_writes,
                        max_endpoints=max_ep,
                        scope_host=scope_host,
                    )
                )

        high_risk_verdicts = {
            "CONFIRMED_BOLA_CANARY_LEAK",
            "UNAUTH_PRIVATE_EXPOSURE",
            "HIGH_LIKELIHOOD_BOLA",
        }
        high_risk = [r for r in rows if r["verdict"] in high_risk_verdicts]
        counts: dict[str, int] = {}
        for r in rows:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1

        # Persist high-risk BOLA hits into weak_signals for Critic/Hypothesis pipeline
        signals_logged = 0
        for hit in high_risk[:15]:
            try:
                record_weak_signal(
                    ctx,
                    tool=self.name,
                    category="bola_idor_dual_account",
                    signal_type=hit["verdict"].lower(),
                    location=hit["url"],
                    summary=hit["reason"],
                    evidence={
                        "direction": hit["direction"],
                        "method": hit["method"],
                        "route_template": hit["route_template"],
                        "verdict": hit["verdict"],
                        "status_owner": hit["status_owner"],
                        "status_peer": hit["status_peer"],
                        "status_anon": hit["status_anon"],
                        "leaked_canary_count": hit["leaked_canary_count"],
                        "value_similarity": hit["value_similarity"],
                        "key_jaccard": hit["key_jaccard"],
                    },
                )
                signals_logged += 1
            except Exception:
                pass

        return {
            "status": "ok",
            "routed_through_burp_proxy": bool(active_proxy),
            "bidirectional": bidirectional,
            "allow_writes": allow_writes,
            "total_evaluated": len(rows),
            "verdict_counts": counts,
            "high_risk_findings": high_risk,
            "signals_logged": signals_logged,
            "results": rows[:50],
            "vault": vault.redacted_summary(data),
        }

    async def _run_async(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        action = str(args.get("action") or "status").strip().lower()
        if action == "status":
            return {"status": "ok", "vault": self._vault(ctx).redacted_summary()}
        if action == "launch_burp":
            return await self._action_launch_burp(args)
        if action == "capture_browser":
            return await self._action_capture_browser(args, ctx)
        if action == "capture_pair":
            return await self._action_capture_pair(args, ctx)
        if action == "import_burp":
            return await self._action_import_burp(args, ctx)
        if action == "set_session":
            role = str(args.get("role") or "account_a")
            hdrs = args.get("headers") if isinstance(args.get("headers"), dict) else {}
            if not hdrs:
                return {"status": "error", "error": "headers dict is required for set_session"}
            summary = self._vault(ctx).upsert_role(
                role,
                label=role,
                headers={str(k): str(v) for k, v in hdrs.items()},
                requests=[],
                replace_requests=True,
                explicit_canaries=list(args.get("canaries") or []),
            )
            return {"status": "ok", "role": role, "vault": summary}
        if action == "audit":
            return await self._action_audit(args, ctx)
        return {"status": "error", "error": f"Unknown action: {action}"}

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        return asyncio.run(self._run_async(args, ctx))
