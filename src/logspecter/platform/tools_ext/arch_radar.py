"""架构边界与高危业务功能点轻量分类雷达插件（arch_radar）。

基于资产发现、路由提取、浏览器 DOM 表单与响应头信息执行语义分类：
1. 重点标记四类高价值架构接缝业务入口：
   - ``boundary_pdf_export``：文件/PDF 导出与报表生成；
   - ``boundary_webhook_fetch``：Webhook、回调与外部 URL 拉取/预览；
   - ``boundary_oauth_saml``：OAuth/OIDC/SAML/SSO 身份跳转与绑定；
   - ``boundary_file_upload``：文件上传、文档转换与 SVG/XML 解析接口；
2. 辅助标记多层反代/网关层指纹（``boundary_proxy_layer``）及配额/审批/资金类关键状态入口
   （``boundary_critical_state``），供人工做架构与并发锁设计评审；
3. 自动沉淀 ``cookie_scope`` / ``cors_wildcard`` / ``open_redirect`` 等结构化弱信号至 ``weak_signals`` 表。
"""

from __future__ import annotations

import json
import re
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlparse

from logspecter.platform.db import normalize_root_domain
from logspecter.platform.tools import BaseTool, ToolContext

_BOUNDARY_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "boundary_pdf_export",
        "文件/PDF 导出与文档渲染入口（重点核查服务端模板/HTML 渲染隔离与本地文件访问限制）",
        re.compile(
            r"(?:/|_|-|\b)(?:pdf|export|report|render|print|wkhtml\w*|html2pdf|weasyprint|"
            r"invoice/download|document/generate|docx|xlsx|csv/export)(?:\b|/|_|-|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "boundary_webhook_fetch",
        "Webhook 与外部 URL 拉取/预览入口（重点核查目标地址白名单、DNS 重绑定与出口网络隔离）",
        re.compile(
            r"(?:/|_|-|[?&]|=|\b)(?:webhooks?|callback_?url|fetch_?url|proxy_?url|preview|"
            r"unfurl|import_?url|remote_?url|avatar_?url|feed_?url|pingback|notify_?url|link_?preview)"
            r"(?:\b|/|_|-|=|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "boundary_oauth_saml",
        "OAuth/OIDC/SAML/SSO 身份跳转与绑定入口（重点核查 redirect_uri 精确白名单、state/PKCE 与租户隔离）",
        re.compile(
            r"(?:/|_|-|[?&]|=|\b)(?:oauth2?|oidc|saml|sso|authorize|acs|idp|"
            r"openid-configuration|jwks|login/external|redirect_uri|relaystate|bind_?account|merge_?account)"
            r"(?:\b|/|_|-|=|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "boundary_file_upload",
        "文件上传、解压与 SVG/XML/文档解析入口（重点核查 MIME/扩展名校验、XML 外部实体禁用与沙箱解析）",
        re.compile(
            r"(?:/|_|-|\b)(?:upload|attachments?|import_?file|svg|xml|unzip|extract|convert|"
            r"document/parse|file/parse|media/upload)(?:\b|/|_|-|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "boundary_critical_state",
        "配额/审批/资金/权限变更关键状态入口（建议人工评审分布式锁、幂等性校验与 Token 吊销时序）",
        re.compile(
            r"(?:/|_|-|\b)(?:billing|quota|credits?|coupons?|checkout|withdraw|transfer|"
            r"approve|approval|invite|roles?|permissions?|revoke|downgrade|upgrade)(?:\b|/|_|-|$)",
            re.IGNORECASE,
        ),
    ),
)

_REDIRECT_PARAM_NAMES = frozenset(
    {
        "redirect",
        "redirect_url",
        "redirect_uri",
        "return",
        "return_url",
        "returnto",
        "next",
        "next_url",
        "goto",
        "target",
        "dest",
        "destination",
        "continue",
        "callback",
        "url",
    }
)

_EDGE_PROXY_HEADERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-amz-cf-id": "CloudFront",
    "x-amz-cf-pop": "CloudFront",
    "x-envoy-upstream-service-time": "Envoy",
    "x-varnish": "Varnish",
    "x-served-by": "Fastly/CDN",
    "x-kong-upstream-latency": "Kong",
    "via": "Proxy/Via",
}
_BACKEND_CLUE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-runtime")


class ArchRadarTool(BaseTool):
    name = "arch_radar"
    category = "recon"
    description = (
        "Lightweight architecture-boundary & weak-signal classifier. Automatically inspects task assets, "
        "URLs, forms, and HTTP headers to tag 4 high-value business seams (file/PDF export, webhook/URL "
        "fetch, OAuth/SAML auth redirects, file upload/parsing) plus reverse-proxy layers and critical "
        "state workflows, persisting structured items into `weak_signals` for human review."
    )
    description_zh = (
        "架构边界与高危功能点轻量分类雷达：重点标记文件/PDF 导出、Webhook/外部 URL 拉取、"
        "OAuth/SAML 身份跳转、文件上传解析四类入口及反代指纹/弱信号，结构化落库至 weak_signals 供人工复核。"
    )
    binary = None
    install_hint = ""
    timeout_seconds = 30
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "task_id": {
                "type": "string",
                "default": "",
                "description": "Optional engagement ID to load discovered URLs, assets, and tool outputs",
            },
            "root_domain": {
                "type": "string",
                "default": "",
                "description": "Optional root domain override (auto-inferred if omitted)",
            },
            "auth_realm": {
                "type": "string",
                "default": "default",
                "description": "Unified auth realm label (e.g., sso.example.com)",
            },
            "urls": {
                "type": "array",
                "default": [],
                "description": "Additional URLs or API routes to classify",
                "items": {"type": "string"},
            },
            "headers": {
                "type": "object",
                "default": {},
                "description": "Observed HTTP response headers for proxy/cookie/CORS analysis",
            },
            "forms": {
                "type": "array",
                "default": [],
                "description": "Optional DOM forms captured by browser_inspect",
                "items": {"type": "object"},
            },
            "persist": {
                "type": "boolean",
                "default": True,
                "description": "Persist classified boundaries & weak signals into weak_signals table",
            },
        },
        "required": [],
    }

    @staticmethod
    def _collect_task_inputs(
        ctx: ToolContext, task_id: str
    ) -> tuple[list[str], list[dict[str, Any]], dict[str, str], str]:
        urls: list[str] = []
        forms: list[dict[str, Any]] = []
        headers: dict[str, str] = {}
        inferred_domain = ""

        if not task_id or getattr(ctx, "db", None) is None:
            return urls, forms, headers, inferred_domain

        eng = ctx.db.get_engagement(task_id)
        if eng:
            for tp in eng.get("target_paths") or []:
                val = str(tp or "").strip()
                if val:
                    urls.append(val)
                    if not inferred_domain:
                        inferred_domain = normalize_root_domain(val)

        graphs = ctx.db.get_graphs(task_id)
        for node in graphs.get("asset", {}).get("nodes", []):
            lbl = str(node.get("label") or "").strip()
            if lbl and lbl != "Assessment Scope":
                urls.append(lbl)

        execs = ctx.db.list_tool_executions(limit=40, task_id=task_id)
        for ex in execs:
            preview = str(ex.get("output_preview") or "").strip()
            if not preview.startswith("{"):
                continue
            try:
                data = json.loads(preview)
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            for key in (
                "parameterized_urls",
                "doc_and_config_paths",
                "api_path_prefixes",
                "sample_urls",
                "links",
            ):
                vals = data.get(key)
                if isinstance(vals, list):
                    urls.extend(str(v) for v in vals if v)
            for ep in data.get("endpoints") or []:
                if isinstance(ep, dict) and ep.get("endpoint"):
                    urls.append(str(ep["endpoint"]))
            for ep in data.get("discovered_endpoints") or []:
                if isinstance(ep, dict) and (ep.get("url") or ep.get("path")):
                    urls.append(str(ep.get("url") or ep.get("path")))
            for req in data.get("xhr_fetch_requests") or []:
                if isinstance(req, dict) and req.get("url"):
                    urls.append(str(req["url"]))
            for fm in data.get("forms") or []:
                if isinstance(fm, dict):
                    forms.append(fm)
            for resp_item in data.get("responses") or []:
                if isinstance(resp_item, dict) and isinstance(resp_item.get("headers"), dict):
                    for hk, hv in resp_item["headers"].items():
                        headers.setdefault(str(hk).lower(), str(hv))

        return urls, forms, headers, inferred_domain

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        task_id = str(args.get("task_id") or ctx.engagement_id or "").strip()
        auth_realm = str(args.get("auth_realm") or "default").strip().lower() or "default"
        persist = bool(args.get("persist", True))

        db_urls, db_forms, db_headers, db_domain = self._collect_task_inputs(ctx, task_id)

        all_urls: list[str] = []
        seen_u: set[str] = set()
        for raw_u in [*(args.get("urls") or []), *db_urls]:
            val = str(raw_u or "").strip()
            if val and val not in seen_u:
                seen_u.add(val)
                all_urls.append(val)

        all_forms: list[dict[str, Any]] = [
            f for f in [*(args.get("forms") or []), *db_forms] if isinstance(f, dict)
        ]

        merged_headers: dict[str, str] = dict(db_headers)
        raw_hdrs = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        for hk, hv in raw_hdrs.items():
            if hv is not None:
                merged_headers[str(hk).lower()] = str(hv)

        root_domain = (
            normalize_root_domain(str(args.get("root_domain") or "").strip())
            or db_domain
            or next((normalize_root_domain(u) for u in all_urls if normalize_root_domain(u)), "")
            or "workspace"
        )

        boundaries: dict[str, list[dict[str, Any]]] = {
            "boundary_pdf_export": [],
            "boundary_webhook_fetch": [],
            "boundary_oauth_saml": [],
            "boundary_file_upload": [],
            "boundary_proxy_layer": [],
            "boundary_critical_state": [],
        }
        weak_signals_found: list[dict[str, Any]] = []
        persisted_items: list[dict[str, Any]] = []

        # 1. URL / 路由边界与高危功能点分类 + 重定向参数弱信号
        seen_pair: set[tuple[str, str]] = set()
        for u in all_urls[:400]:
            cleaned_u = self.redact_text(u)
            for b_type, desc, pat in _BOUNDARY_RULES:
                if pat.search(cleaned_u) and (b_type, cleaned_u) not in seen_pair:
                    seen_pair.add((b_type, cleaned_u))
                    entry = {
                        "signal_type": b_type,
                        "location": cleaned_u,
                        "summary": desc,
                        "evidence": {"matched_route": cleaned_u},
                    }
                    boundaries[b_type].append(entry)

            parsed = urlparse(
                cleaned_u
                if "://" in cleaned_u
                else f"https://{root_domain}{cleaned_u if cleaned_u.startswith('/') else '/' + cleaned_u}"
            )
            qs = parse_qs(parsed.query, keep_blank_values=True)
            for p_name in qs:
                if (
                    p_name.lower() in _REDIRECT_PARAM_NAMES
                    and ("open_redirect", cleaned_u) not in seen_pair
                ):
                    seen_pair.add(("open_redirect", cleaned_u))
                    weak_signals_found.append(
                        {
                            "signal_type": "open_redirect",
                            "location": cleaned_u,
                            "summary": f"发现跳转/URL 类查询参数 `{p_name}`，建议核查目标域白名单校验。",
                            "evidence": {"param": p_name},
                        }
                    )

        # 2. DOM 表单文件上传识别
        for fm in all_forms[:100]:
            action = self.redact_text(str(fm.get("action") or "/"))
            inputs = fm.get("inputs") if isinstance(fm.get("inputs"), list) else []
            has_file = any(
                isinstance(inp, dict) and str(inp.get("type") or "").lower() == "file"
                for inp in inputs
            )
            if has_file and ("boundary_file_upload", action) not in seen_pair:
                seen_pair.add(("boundary_file_upload", action))
                boundaries["boundary_file_upload"].append(
                    {
                        "signal_type": "boundary_file_upload",
                        "location": action,
                        "summary": "DOM 表单包含 `<input type='file'>` 文件上传字段。",
                        "evidence": {"form_method": fm.get("method", "POST")},
                    }
                )

        # 3. 响应头分析：反代/网关层、Cookie 作用域、CORS 通配
        edge_proxies = sorted(
            {label for hdr, label in _EDGE_PROXY_HEADERS.items() if hdr in merged_headers}
        )
        backend_clues = {
            hdr: self.redact_text(merged_headers[hdr])[:120]
            for hdr in _BACKEND_CLUE_HEADERS
            if merged_headers.get(hdr)
        }
        if edge_proxies:
            boundaries["boundary_proxy_layer"].append(
                {
                    "signal_type": "boundary_proxy_layer",
                    "location": f"https://{root_domain}",
                    "summary": (
                        f"检测到多层代理/CDN 组件 ({', '.join(edge_proxies)})"
                        + (
                            f" 与后端指纹 ({', '.join(backend_clues.values())})"
                            if backend_clues
                            else ""
                        )
                        + "，建议人工核查路径规范化与代理透传头部一致性。"
                    ),
                    "evidence": {"edge_proxies": edge_proxies, "backend_clues": backend_clues},
                }
            )

        set_cookie = merged_headers.get("set-cookie", "")
        if set_cookie:
            sc_low = set_cookie.lower()
            issues: list[str] = []
            if "httponly" not in sc_low:
                issues.append("missing_httponly")
            if "samesite" not in sc_low:
                issues.append("missing_samesite")
            if f"domain=.{root_domain}" in sc_low:
                issues.append("wildcard_subdomain_scope")
            if issues:
                weak_signals_found.append(
                    {
                        "signal_type": "cookie_scope",
                        "location": f"https://{root_domain}",
                        "summary": f"Set-Cookie 属性存在宽松配置 ({', '.join(issues)})。",
                        "evidence": {"issues": issues},
                    }
                )

        acao = merged_headers.get("access-control-allow-origin", "").strip()
        acac = merged_headers.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*" or (acao and acac == "true"):
            weak_signals_found.append(
                {
                    "signal_type": "cors_wildcard",
                    "location": f"https://{root_domain}",
                    "summary": f"检测到宽松 CORS 响应头 (ACAO={acao}, ACAC={acac or 'unset'})。",
                    "evidence": {"acao": acao, "acac": acac},
                }
            )

        # 4. 结构化落库至 weak_signals（仅作架构边界/待研判线索，绝不写入 confirmed_vuln）
        if persist and getattr(ctx, "db", None) is not None:
            for b_list in boundaries.values():
                for item in b_list[:30]:
                    saved = ctx.db.upsert_weak_signal(
                        engagement_id=task_id,
                        root_domain=root_domain,
                        auth_realm=auth_realm,
                        signal_type=item["signal_type"],
                        category="arch_boundary",
                        source_tool=self.name,
                        location=item["location"],
                        summary=item["summary"],
                        evidence=item["evidence"],
                    )
                    persisted_items.append(saved)
            for ws in weak_signals_found[:40]:
                saved = ctx.db.upsert_weak_signal(
                    engagement_id=task_id,
                    root_domain=root_domain,
                    auth_realm=auth_realm,
                    signal_type=ws["signal_type"],
                    category="weak_signal",
                    source_tool=self.name,
                    location=ws["location"],
                    summary=ws["summary"],
                    evidence=ws["evidence"],
                )
                persisted_items.append(saved)

            if task_id and ctx.db.get_engagement(task_id) is not None:
                summary_counts = {k: len(v) for k, v in boundaries.items() if v}
                ctx.db.upsert_graph_node(
                    task_id,
                    "exploration",
                    "radar:boundaries",
                    node_type="fact",
                    label=f"Arch Radar: {sum(summary_counts.values())} boundaries, {len(weak_signals_found)} signals",
                    status="active",
                    metadata={
                        "root_domain": root_domain,
                        "auth_realm": auth_realm,
                        "boundary_counts": summary_counts,
                    },
                )

        boundary_counts = {k: len(v) for k, v in boundaries.items()}
        total_boundaries = sum(boundary_counts.values())
        review_shortlist = [
            {
                "signal_type": item["signal_type"],
                "location": item["location"],
                "summary": item["summary"],
            }
            for k in (
                "boundary_oauth_saml",
                "boundary_webhook_fetch",
                "boundary_pdf_export",
                "boundary_file_upload",
                "boundary_critical_state",
                "boundary_proxy_layer",
            )
            for item in boundaries[k][:5]
        ]

        res: dict[str, Any] = {
            "status": "success",
            "tool": self.name,
            "exit_code": 0,
            "task_id": task_id,
            "root_domain": root_domain,
            "auth_realm": auth_realm,
            "urls_inspected": len(all_urls),
            "boundary_counts": boundary_counts,
            "boundaries": boundaries,
            "weak_signals_count": len(weak_signals_found),
            "weak_signals_detected": weak_signals_found,
            "persisted_count": len(persisted_items),
            "review_shortlist": review_shortlist,
            "findings_count": total_boundaries + len(weak_signals_found),
        }
        if total_boundaries or weak_signals_found:
            res["next_tool_hints"] = [
                {
                    "tool": "list_weak_signals",
                    "reason": (
                        "已将架构边界入口与弱信号结构化落库，可调用 list_weak_signals 按根域名与认证体系"
                        "汇总输出待研判线索清单，或对单点接口使用 http_replay 复核。"
                    ),
                    "root_domain": root_domain,
                }
            ]
        return res
