"""Read-only passive cyberspace asset intelligence (FOFA / Shodan / Quake)."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import os
import re
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import clamp_float, clamp_int, root_domain
from logspecter.platform.tools_ext.http_replay import load_httpx

_SOURCES = ("fofa", "shodan", "quake")
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


class PassiveAssetIntelTool(BaseTool):
    name = "passive_asset_intel"
    category = "recon"
    description = (
        "Read-only passive cyberspace asset mapping via FOFA, Shodan, and 360 Quake APIs "
        "for an authorized domain or IP/CIDR. Reads API credentials exclusively from environment "
        "variables (FOFA_EMAIL/FOFA_KEY, SHODAN_API_KEY, QUAKE_API_KEY), deduplicates discovered "
        "hosts/ports/services, and persists assets into the active engagement inventory."
    )
    description_zh = (
        "被动空间测绘情报：通过 FOFA / Shodan / 360 Quake 只读查询授权域名或 IP/网段的暴露主机、端口、"
        "标题与服务指纹；凭证仅从环境变量读取（不落盘、不回显），自动去重并写入当前任务资产库。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 35
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "domain": {"type": "string", "description": "Authorized root domain, e.g. example.com"},
            "ip": {
                "type": "string",
                "description": "Authorized IPv4/IPv6 address or CIDR, e.g. 1.2.3.4",
            },
            "sources": {
                "type": "array",
                "items": {"type": "string", "enum": list(_SOURCES)},
                "default": list(_SOURCES),
                "description": "Cyberspace search engines to query",
            },
            "max_results": {
                "type": "integer",
                "default": 50,
                "description": "Maximum results per source (1-200)",
            },
            "timeout": {
                "type": "number",
                "default": 10.0,
                "description": "Per-API request timeout seconds (2-15)",
            },
        },
        "required": [],
    }

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(connect=min(5.0, timeout), read=timeout, write=5.0, pool=5.0),
            follow_redirects=False,
            trust_env=True,
            headers={
                "User-Agent": "LogSpecter-PassiveAssetIntel/1.0",
                "Accept": "application/json",
            },
        )

    @staticmethod
    def _normalize_target(domain_raw: str, ip_raw: str) -> tuple[str, str]:
        domain = str(domain_raw or "").strip().lower()
        if "://" in domain:
            domain = (urlparse(domain).hostname or "").lower()
        domain = domain.strip(".")
        if domain and not _DOMAIN_RE.match(domain):
            domain = ""

        ip_str = str(ip_raw or "").strip()
        if ip_str:
            try:
                ipaddress.ip_network(ip_str, strict=False)
            except ValueError:
                ip_str = ""
        return domain, ip_str

    @staticmethod
    def _coerce_port(raw: Any) -> int:
        try:
            port = int(raw)
            return port if 0 < port <= 65535 else 0
        except (TypeError, ValueError):
            return 0

    async def _query_fofa(
        self, client: Any, *, domain: str, ip_str: str, limit: int
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        email = os.environ.get("FOFA_EMAIL", "").strip()
        key = os.environ.get("FOFA_KEY", "").strip()
        if not key:
            return (
                {
                    "status": "unconfigured",
                    "hint": "Set FOFA_KEY (and optional FOFA_EMAIL) in environment",
                },
                [],
            )
        query = f'domain="{domain}"' if domain else f'ip="{ip_str}"'
        qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
        params: dict[str, Any] = {
            "key": key,
            "qbase64": qbase64,
            "size": limit,
            "fields": "host,ip,port,protocol,title,server",
        }
        if email:
            params["email"] = email
        resp = await client.get("https://fofa.info/api/v1/search/all", params=params)
        if resp.status_code != 200:
            return ({"status": "error", "http_status": resp.status_code}, [])
        data = resp.json()
        if data.get("error"):
            return (
                {"status": "error", "message": str(data.get("errmsg") or "fofa error")[:160]},
                [],
            )
        records: list[dict[str, Any]] = []
        for row in data.get("results") or []:
            if not isinstance(row, list) or len(row) < 3:
                continue
            host_raw = str(row[0] or "").strip()
            host = (urlparse(host_raw).hostname or host_raw.split(":")[0]).lower()
            records.append(
                {
                    "host": host,
                    "ip": str(row[1] or "").strip(),
                    "port": self._coerce_port(row[2]),
                    "protocol": str(row[3] if len(row) > 3 else "").strip().lower(),
                    "title": str(row[4] if len(row) > 4 else "").strip()[:120],
                    "server": str(row[5] if len(row) > 5 else "").strip()[:80],
                    "source": "fofa",
                }
            )
        return (
            {
                "status": "ok",
                "total": int(data.get("size") or len(records)),
                "returned": len(records),
            },
            records,
        )

    async def _query_shodan(
        self, client: Any, *, domain: str, ip_str: str, limit: int
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        key = os.environ.get("SHODAN_API_KEY", "").strip()
        if not key:
            return ({"status": "unconfigured", "hint": "Set SHODAN_API_KEY in environment"}, [])
        query = (
            f"hostname:{domain}" if domain else f"net:{ip_str}" if "/" in ip_str else f"ip:{ip_str}"
        )
        resp = await client.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": key, "query": query},
        )
        if resp.status_code != 200:
            return ({"status": "error", "http_status": resp.status_code}, [])
        data = resp.json()
        matches = list(data.get("matches") or [])[:limit]
        records: list[dict[str, Any]] = []
        for item in matches:
            if not isinstance(item, dict):
                continue
            hostnames = item.get("hostnames") or []
            host = str(hostnames[0] if hostnames else item.get("ip_str") or "").strip().lower()
            http_info = item.get("http") if isinstance(item.get("http"), dict) else {}
            records.append(
                {
                    "host": host,
                    "ip": str(item.get("ip_str") or "").strip(),
                    "port": self._coerce_port(item.get("port")),
                    "protocol": str(
                        item.get("_shodan", {}).get("module") or item.get("transport") or ""
                    ).lower(),
                    "title": str(http_info.get("title") or "").strip()[:120],
                    "server": str(item.get("product") or http_info.get("server") or "").strip()[
                        :80
                    ],
                    "source": "shodan",
                }
            )
        return (
            {
                "status": "ok",
                "total": int(data.get("total") or len(records)),
                "returned": len(records),
            },
            records,
        )

    async def _query_quake(
        self, client: Any, *, domain: str, ip_str: str, limit: int
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        key = os.environ.get("QUAKE_API_KEY", "").strip()
        if not key:
            return ({"status": "unconfigured", "hint": "Set QUAKE_API_KEY in environment"}, [])
        query = f'domain:"{domain}"' if domain else f'ip:"{ip_str}"'
        resp = await client.post(
            "https://quake.360.net/api/v3/search/quake_service",
            headers={"X-QuakeToken": key, "Content-Type": "application/json"},
            json={"query": query, "start": 0, "size": limit},
        )
        if resp.status_code != 200:
            return ({"status": "error", "http_status": resp.status_code}, [])
        data = resp.json()
        if data.get("code") not in (0, "0", None):
            return (
                {"status": "error", "message": str(data.get("message") or "quake error")[:160]},
                [],
            )
        items = list(data.get("data") or [])[:limit]
        records: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            svc = item.get("service") if isinstance(item.get("service"), dict) else {}
            http_svc = svc.get("http") if isinstance(svc.get("http"), dict) else {}
            host = (
                str(http_svc.get("host") or item.get("hostname") or item.get("ip") or "")
                .strip()
                .lower()
            )
            records.append(
                {
                    "host": host,
                    "ip": str(item.get("ip") or "").strip(),
                    "port": self._coerce_port(item.get("port")),
                    "protocol": str(svc.get("name") or "").strip().lower(),
                    "title": str(http_svc.get("title") or "").strip()[:120],
                    "server": str(http_svc.get("server") or "").strip()[:80],
                    "source": "quake",
                }
            )
        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        total = int((meta.get("pagination") or {}).get("total") or len(records))
        return ({"status": "ok", "total": total, "returned": len(records)}, records)

    async def _run_async(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        domain, ip_str = self._normalize_target(
            str(args.get("domain") or ""),
            str(args.get("ip") or ""),
        )
        if not domain and not ip_str:
            return {"status": "error", "error": "Provide a valid authorized domain or ip/cidr"}

        raw_sources = args.get("sources") or list(_SOURCES)
        sources = [s for s in raw_sources if s in _SOURCES] or list(_SOURCES)
        limit = clamp_int(args.get("max_results"), 50, 1, 200)
        timeout = clamp_float(args.get("timeout"), 10.0, 2.0, 15.0)

        source_status: dict[str, Any] = {}
        raw_records: list[dict[str, Any]] = []

        async with self._build_client(timeout=timeout) as client:
            for src in sources:
                try:
                    if src == "fofa":
                        meta, rows = await self._query_fofa(
                            client, domain=domain, ip_str=ip_str, limit=limit
                        )
                    elif src == "shodan":
                        meta, rows = await self._query_shodan(
                            client, domain=domain, ip_str=ip_str, limit=limit
                        )
                    else:
                        meta, rows = await self._query_quake(
                            client, domain=domain, ip_str=ip_str, limit=limit
                        )
                    source_status[src] = meta
                    raw_records.extend(rows)
                except Exception as exc:
                    source_status[src] = {
                        "status": "error",
                        "message": f"{type(exc).__name__}: {exc}"[:160],
                    }

        # Deduplicate by (host, ip, port) while merging sources
        dedup: dict[tuple[str, str, int], dict[str, Any]] = {}
        for rec in raw_records:
            key = (rec["host"], rec["ip"], rec["port"])
            existing = dedup.get(key)
            if existing is None:
                dedup[key] = {
                    **rec,
                    "sources": [rec["source"]],
                }
            else:
                if rec["source"] not in existing["sources"]:
                    existing["sources"].append(rec["source"])
                if not existing["title"] and rec["title"]:
                    existing["title"] = rec["title"]
                if not existing["server"] and rec["server"]:
                    existing["server"] = rec["server"]

        assets = list(dedup.values())
        persisted = 0
        if ctx.db is not None and ctx.engagement_id and assets:
            root = root_domain(domain) if domain else ip_str
            inventory_rows: list[dict[str, Any]] = []
            for item in assets:
                host = item["host"] or item["ip"]
                if not host:
                    continue
                port = item["port"]
                proto = item["protocol"] or ("https" if port == 443 else "http")
                url = f"{proto}://{host}" if port in (0, 80, 443) else f"{proto}://{host}:{port}"
                inventory_rows.append(
                    {
                        "value": host,
                        "url": url,
                        "asset_type": "host" if domain else "ip",
                        "title": item["title"],
                        "tech": [item["server"]] if item["server"] else [],
                        "metadata": {
                            "ip": item["ip"],
                            "port": port,
                            "protocol": proto,
                            "sources": item["sources"],
                        },
                    }
                )
            if inventory_rows:
                try:
                    persisted = int(
                        ctx.db.upsert_inventory_assets(
                            engagement_id=ctx.engagement_id,
                            root_domain=root,
                            assets=inventory_rows,
                            source_tool="passive_asset_intel",
                        )
                    )
                except Exception:
                    persisted = 0

        all_unconfigured = all(v.get("status") == "unconfigured" for v in source_status.values())
        return {
            "status": "unconfigured" if all_unconfigured else "ok",
            "target": domain or ip_str,
            "sources": source_status,
            "total_unique_assets": len(assets),
            "persisted_to_inventory": persisted,
            "assets": assets[:60],
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        return asyncio.run(self._run_async(args, ctx))
