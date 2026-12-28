"""OpenAPI / GraphQL Schema 契约解析插件（schema_parse）。

`param_probe` / `url_harvest` 只能告诉我们“文档端点在不在”，本插件继续向下拆解：

- OpenAPI 2/3（JSON 或 YAML）：接口路径、HTTP 方法、参数名/位置/类型、请求体媒体类型、
  安全声明（securitySchemes）与响应码；
- GraphQL：向后端发送**只读** introspection 查询，解析 Query/Mutation 字段与参数类型；
- 输出结构化接口清单，供 ``auth_matrix`` 做权限矩阵、``arch_radar`` 标记边界、
  ``create_hypothesis`` 生成可验证假设。

安全约束：仅允许 http(s)、单响应流式上限 2 MiB、总墙钟上限 30s、``trust_env=False``，
不执行任何子进程；输出统一脱敏。
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, ClassVar
from urllib.parse import urljoin, urlparse

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext.http_replay import load_httpx

_MAX_DOC_BYTES = 2 * 1024 * 1024
_MAX_ENDPOINTS = 1000
_MAX_WALL_TIMEOUT = 30.0
_PER_REQ_TIMEOUT = 12.0
_GRAPHQL_INTROSPECTION = (
    "query LogSpecterIntrospection { __schema { queryType { name } mutationType { name } "
    "types { name kind fields { name args { name type { name kind ofType { name kind } } } "
    "type { name kind ofType { name kind } } } } } }"
)
_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_SENSITIVE_HEADERS = {"authorization", "cookie", "x-api-key", "proxy-authorization"}


class SchemaParseTool(BaseTool):
    name = "schema_parse"
    category = "dast"
    description = (
        "Parse OpenAPI/Swagger (JSON/YAML) or GraphQL introspection contracts discovered during "
        "recon. Returns endpoints with methods, parameter names/locations/types, request-body media "
        "types, security schemes and response codes, turning 'a docs URL exists' into an actionable "
        "API contract inventory. Downstream: auth_matrix for identity-vs-endpoint permission "
        "matrices, arch_radar / create_hypothesis for boundaries."
    )
    description_zh = (
        "解析侦察阶段发现的 OpenAPI/Swagger（JSON/YAML）或 GraphQL introspection 契约，"
        "输出接口路径、方法、参数名/位置/类型、请求体媒体类型、安全声明与响应码，"
        "把“文档端点存在”推进为可执行的 API 契约清单；下游接 auth_matrix 权限矩阵与 create_hypothesis。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 45
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "API doc URL (e.g. https://app.example.com/openapi.json) or GraphQL endpoint",
            },
            "doc_type": {
                "type": "string",
                "enum": ["auto", "openapi", "graphql"],
                "default": "auto",
                "description": "Force a parser; auto detects from content",
            },
            "headers": {"type": "object", "default": {}, "description": "Optional HTTP headers"},
            "timeout": {
                "type": "number",
                "default": 20.0,
                "description": "Total wall-clock timeout in seconds (5-30)",
            },
            "max_endpoints": {
                "type": "integer",
                "default": 500,
                "description": "Maximum endpoints/schema fields returned (1-1000)",
            },
        },
        "required": ["url"],
    }

    def is_installed(self) -> bool:
        return load_httpx() is not None

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _validate_url(raw: str) -> tuple[str, str | None]:
        val = (raw or "").strip()
        if not val:
            return "", "url 不能为空"
        parsed = urlparse(val)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "", f"url 必须为合法 http(s):// 地址，收到: {val}"
        return val, None

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        rt = max(1.0, min(_PER_REQ_TIMEOUT, float(timeout)))
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(connect=min(5.0, rt), read=rt, write=8.0, pool=5.0),
            follow_redirects=True,
            trust_env=False,
            transport=httpx_mod.AsyncHTTPTransport(retries=0),
        )

    async def _fetch(
        self,
        client: Any,
        url: str,
        headers: dict[str, str],
        *,
        method: str = "GET",
        body: Any = None,
    ) -> dict[str, Any]:
        try:
            async with client.stream(
                method,
                url,
                headers={"User-Agent": "LogSpecter-SchemaParse/1.0", **headers},
                json=body if method != "GET" else None,
            ) as resp:
                chunks = bytearray()
                async for chunk in resp.aiter_bytes():
                    remaining = _MAX_DOC_BYTES - len(chunks)
                    if remaining <= 0:
                        break
                    chunks.extend(chunk[:remaining])
                return {
                    "ok": True,
                    "status_code": int(resp.status_code),
                    "content_type": str(resp.headers.get("content-type") or ""),
                    "text": bytes(chunks).decode("utf-8", errors="replace"),
                }
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    @staticmethod
    def _load_structured(text: str) -> dict[str, Any] | None:
        stripped = (text or "").strip()
        if not stripped:
            return None
        try:
            data = json.loads(stripped)
            return data if isinstance(data, dict) else None
        except ValueError:
            pass
        try:
            import yaml

            data = yaml.safe_load(stripped)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    # ---------------------------------------------------------------- parsers
    def _parse_openapi(self, spec: dict[str, Any], base_url: str, limit: int) -> dict[str, Any]:
        version = str(spec.get("openapi") or spec.get("swagger") or "").strip()
        info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
        servers_raw = spec.get("servers")
        servers: list[str] = []
        if isinstance(servers_raw, list):
            for entry in servers_raw:
                if isinstance(entry, dict) and entry.get("url"):
                    servers.append(str(entry["url"]))
        if not servers:
            host = spec.get("host")
            base_path = spec.get("basePath") or ""
            if host:
                scheme = (spec.get("schemes") or ["https"])[0]
                servers.append(f"{scheme}://{host}{base_path}")
            else:
                servers.append(base_url)

        schemes_raw = (
            (
                (spec.get("components") or {}).get("securitySchemes")
                if isinstance(spec.get("components"), dict)
                else None
            )
            or spec.get("securityDefinitions")
            or {}
        )
        auth_schemes: dict[str, Any] = {}
        if isinstance(schemes_raw, dict):
            for name, value in schemes_raw.items():
                if not isinstance(value, dict):
                    continue
                auth_schemes[str(name)] = {
                    "type": str(value.get("type") or ""),
                    "scheme": str(value.get("scheme") or ""),
                    "in": str(value.get("in") or ""),
                    "name": str(value.get("name") or ""),
                }

        global_security = spec.get("security") if isinstance(spec.get("security"), list) else []
        endpoints: list[dict[str, Any]] = []
        total_operations = 0
        paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
        for path, node in paths.items():
            if not isinstance(node, dict):
                continue
            shared_params = (
                node.get("parameters") if isinstance(node.get("parameters"), list) else []
            )
            for method in _HTTP_METHODS:
                operation = node.get(method)
                if not isinstance(operation, dict):
                    continue
                total_operations += 1
                if len(endpoints) >= limit:
                    continue
                params: list[dict[str, Any]] = []
                for raw in [*shared_params, *(operation.get("parameters") or [])]:
                    if not isinstance(raw, dict):
                        continue
                    schema = raw.get("schema") if isinstance(raw.get("schema"), dict) else {}
                    params.append(
                        {
                            "name": str(raw.get("name") or ""),
                            "in": str(raw.get("in") or ""),
                            "required": bool(raw.get("required")),
                            "type": str(schema.get("type") or raw.get("type") or ""),
                        }
                    )
                request_body = operation.get("requestBody")
                body_types: list[str] = []
                if isinstance(request_body, dict):
                    content = request_body.get("content")
                    if isinstance(content, dict):
                        body_types = [str(k) for k in content][:8]
                elif isinstance(operation.get("consumes"), list):
                    body_types = [str(x) for x in operation["consumes"]][:8]

                # 严格区分 OpenAPI / Swagger 2.0 三态：
                # 1) 显式 "security": [] -> 覆盖全局鉴权，真正允许匿名访问 (anonymous_explicit)
                # 2) 省略 "security" 且存在全局 security -> 继承全局认证 (inherited_global)
                # 3) 显式指定非空 security -> 显式鉴权方案 (explicit_scheme)
                has_op_security = "security" in operation and isinstance(
                    operation.get("security"), list
                )
                if has_op_security and len(operation["security"]) == 0:
                    auth_mode = "anonymous_explicit"
                    effective_security: list[Any] = []
                elif has_op_security:
                    auth_mode = "explicit_scheme"
                    effective_security = operation["security"]
                elif global_security:
                    auth_mode = "inherited_global"
                    effective_security = global_security
                else:
                    auth_mode = "none_declared"
                    effective_security = []

                endpoints.append(
                    {
                        "path": str(path),
                        "method": method.upper(),
                        "operation_id": str(operation.get("operationId") or ""),
                        "summary": self.redact_text(str(operation.get("summary") or ""))[:300],
                        "tags": [str(t) for t in (operation.get("tags") or [])][:10],
                        "params": params[:40],
                        "request_body_types": body_types,
                        "auth_mode": auth_mode,
                        "security": effective_security,
                        "responses": sorted(str(k) for k in (operation.get("responses") or {}))[
                            :12
                        ],
                    }
                )
        anon_eps = [
            f"{e['method']} {e['path']}"
            for e in endpoints
            if e.get("auth_mode") == "anonymous_explicit"
        ]
        inherited_count = sum(1 for e in endpoints if e.get("auth_mode") == "inherited_global")
        return {
            "schema_type": "openapi",
            "version": version,
            "title": self.redact_text(str(info.get("title") or ""))[:200],
            "description": self.redact_text(str(info.get("description") or ""))[:500],
            "servers": [self.redact_text(s) for s in servers[:10]],
            "auth_schemes": auth_schemes,
            "global_security": global_security,
            "anonymous_endpoints_count": len(anon_eps),
            "anonymous_endpoints": anon_eps[:80],
            "inherited_auth_count": inherited_count,
            "total_operations_in_spec": total_operations,
            "truncated": total_operations > len(endpoints),
            "endpoints": endpoints,
            "endpoints_count": len(endpoints),
        }

    def _parse_graphql(self, payload: dict[str, Any], limit: int) -> dict[str, Any]:
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        schema = data.get("__schema") if isinstance(data, dict) else None
        if not isinstance(schema, dict):
            return {"schema_type": "graphql", "error": "GraphQL introspection 返回中没有 __schema"}
        query_type = str((schema.get("queryType") or {}).get("name") or "Query")
        mutation_type = str((schema.get("mutationType") or {}).get("name") or "Mutation")
        fields: list[dict[str, Any]] = []
        types = schema.get("types") if isinstance(schema.get("types"), list) else []
        for type_node in types:
            if not isinstance(type_node, dict):
                continue
            type_name = str(type_node.get("name") or "")
            if type_name in {query_type, mutation_type}:
                kind = "query" if type_name == query_type else "mutation"
                for field in type_node.get("fields") or []:
                    if not isinstance(field, dict):
                        continue
                    args = []
                    for arg in field.get("args") or []:
                        if not isinstance(arg, dict):
                            continue
                        type_info = arg.get("type") if isinstance(arg.get("type"), dict) else {}
                        args.append(
                            {
                                "name": str(arg.get("name") or ""),
                                "type": str(type_info.get("name") or type_info.get("kind") or ""),
                            }
                        )
                    return_type = field.get("type") if isinstance(field.get("type"), dict) else {}
                    fields.append(
                        {
                            "path": f"{kind}:{field.get('name')}",
                            "method": "POST",
                            "operation_id": str(field.get("name") or ""),
                            "kind": kind,
                            "args": args[:20],
                            "return_type": str(
                                return_type.get("name") or return_type.get("kind") or ""
                            ),
                        }
                    )
                    if len(fields) >= limit:
                        break
            if len(fields) >= limit:
                break
        return {
            "schema_type": "graphql",
            "version": "introspection",
            "title": "GraphQL schema",
            "query_type": query_type,
            "mutation_type": mutation_type,
            "endpoints": fields,
            "endpoints_count": len(fields),
        }

    # ------------------------------------------------------------------- run
    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        url, err = self._validate_url(str(args.get("url") or ""))
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}
        doc_type = str(args.get("doc_type") or "auto").strip().lower()
        if doc_type not in {"auto", "openapi", "graphql"}:
            doc_type = "auto"
        raw_headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        headers = {str(k): str(v) for k, v in raw_headers.items() if v is not None}
        try:
            wall_timeout = max(5.0, min(_MAX_WALL_TIMEOUT, float(args.get("timeout", 20.0))))
        except (TypeError, ValueError):
            wall_timeout = 20.0
        try:
            limit = max(1, min(_MAX_ENDPOINTS, int(args.get("max_endpoints", 500))))
        except (TypeError, ValueError):
            limit = 500

        async def _run() -> dict[str, Any]:
            started = time.monotonic()
            deadline = started + wall_timeout
            async with self._build_client(timeout=wall_timeout) as client:
                doc_type_local = doc_type
                parsed: dict[str, Any] | None = None
                warnings: list[str] = []
                if doc_type_local in {"auto", "openapi"}:
                    fetched = await self._fetch(client, url, headers)
                    if not fetched.get("ok"):
                        return {
                            "status": "error",
                            "tool": self.name,
                            "exit_code": 1,
                            "error": f"文档抓取失败: {fetched.get('error')}",
                        }
                    if int(fetched.get("status_code") or 0) >= 400:
                        warnings.append(f"文档端点返回 HTTP {fetched['status_code']}")
                    spec = self._load_structured(str(fetched.get("text") or ""))
                    if spec is not None and (
                        "paths" in spec or "openapi" in spec or "swagger" in spec
                    ):
                        parsed = self._parse_openapi(spec, url, limit)
                    elif doc_type_local == "openapi":
                        return {
                            "status": "error",
                            "tool": self.name,
                            "exit_code": 1,
                            "error": "响应不是合法的 OpenAPI/Swagger 文档（JSON/YAML 解析失败）",
                        }
                if parsed is None and doc_type_local in {"auto", "graphql"}:
                    if time.monotonic() >= deadline:
                        warnings.append("总耗时预算耗尽，未执行 GraphQL introspection")
                    else:
                        gql_headers = {**headers, "content-type": "application/json"}
                        gql = await self._fetch(
                            client,
                            url,
                            gql_headers,
                            method="POST",
                            body={"query": _GRAPHQL_INTROSPECTION},
                        )
                        if gql.get("ok"):
                            payload = self._load_structured(str(gql.get("text") or "")) or {}
                            candidate = self._parse_graphql(payload, limit)
                            if "error" not in candidate:
                                parsed = candidate
                            elif doc_type_local == "graphql":
                                warnings.append(str(candidate.get("error")))
                        else:
                            warnings.append(f"GraphQL introspection 失败: {gql.get('error')}")
                if parsed is None:
                    return {
                        "status": "success",
                        "tool": self.name,
                        "exit_code": 0,
                        "schema_type": "unknown",
                        "endpoints_count": 0,
                        "endpoints": [],
                        "warnings": [*warnings, "未识别为 OpenAPI/Swagger 或 GraphQL schema"],
                        "findings_count": 0,
                    }
                parsed["warnings"] = warnings
                parsed["status"] = "success"
                parsed["tool"] = self.name
                parsed["exit_code"] = 0
                parsed["doc_url"] = self.redact_text(url)
                parsed["findings_count"] = int(parsed.get("endpoints_count") or 0)
                parsed["duration_ms"] = int((time.monotonic() - started) * 1000)
                endpoints = parsed.get("endpoints") or []
                persisted_endpoints = 0
                if endpoints and ctx.db is not None and ctx.engagement_id:
                    base_srv = (parsed.get("servers") or [url])[0]
                    root_dom = (urlparse(base_srv).hostname or urlparse(url).hostname or "").lower()
                    inv_rows: list[dict[str, Any]] = []
                    for ep in endpoints[:_MAX_ENDPOINTS]:
                        ep_path = str(ep.get("path") or "").strip()
                        if not ep_path.startswith("/"):
                            continue
                        ep_method = str(ep.get("method") or "GET").upper()
                        ep_url = urljoin(base_srv.rstrip("/") + "/", ep_path.lstrip("/"))
                        inv_rows.append(
                            {
                                "value": f"{ep_method} {ep_path}",
                                "url": ep_url,
                                "asset_type": "endpoint",
                                "title": str(ep.get("summary") or "")[:120],
                                "metadata": {
                                    "method": ep_method,
                                    "path": ep_path,
                                    "auth_mode": ep.get("auth_mode") or "",
                                    "params": [
                                        p.get("name") for p in (ep.get("params") or [])[:12]
                                    ],
                                },
                            }
                        )
                    if inv_rows:
                        try:
                            persisted_endpoints = int(
                                ctx.db.upsert_inventory_assets(
                                    engagement_id=ctx.engagement_id,
                                    root_domain=root_dom,
                                    assets=inv_rows,
                                    source_tool=self.name,
                                )
                            )
                        except Exception:
                            persisted_endpoints = 0
                parsed["persisted_to_inventory"] = persisted_endpoints
                if endpoints:
                    targets = [
                        urljoin(url, str(e.get("path") or ""))
                        for e in endpoints[:5]
                        if str(e.get("path") or "").startswith("/")
                    ] or [url]
                    parsed["next_tool_hints"] = [
                        {
                            "tool": "auth_matrix",
                            "reason": (
                                "已获得接口契约，请用 auth_matrix 对敏感接口做匿名/已认证身份的"
                                "权限矩阵比对（只读单点，不触碰多步业务状态机）。"
                            ),
                            "targets": self.redact_text_list(targets),
                        },
                        {
                            "tool": "create_hypothesis",
                            "reason": (
                                "将无 security 声明或声明与实现不一致的接口沉降为 authz_boundary / "
                                "schema_contract 假设，交由 VerifyWorker 单点验证。"
                            ),
                            "targets": targets[:3],
                        },
                    ]
                return parsed

        return asyncio.run(_run())

    def redact_text_list(self, values: list[str]) -> list[str]:
        return [self.redact_text(str(v)) for v in values if str(v).strip()][:10]
