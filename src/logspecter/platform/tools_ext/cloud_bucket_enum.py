"""Read-only public cloud storage enumeration (S3 / GCS / Azure Blob / Aliyun OSS)."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, ClassVar
from urllib.parse import quote

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_float,
    clamp_int,
    record_weak_signal,
    redact_headers_for_output,
    root_domain,
)
from logspecter.platform.tools_ext.http_replay import load_httpx

_NAME_RE = re.compile(r"[^a-z0-9-]+")
_PROVIDERS = ("s3", "gcs", "azure", "oss")
_SUFFIXES = (
    "dev",
    "test",
    "staging",
    "stage",
    "uat",
    "prod",
    "backup",
    "backups",
    "data",
    "files",
    "uploads",
    "static",
    "assets",
    "logs",
    "media",
    "public",
    "download",
    "cdn",
    "internal",
)


class CloudBucketEnumTool(BaseTool):
    name = "cloud_bucket_enum"
    category = "recon"
    description = (
        "Read-only cloud object storage enumeration for an authorized root domain. Generates "
        "bounded bucket/container name candidates and probes AWS S3, Google Cloud Storage, "
        "Azure Blob and Aliyun OSS anonymous list APIs. Reports publicly listable buckets and "
        "a few redacted sample object keys with evidence; never performs PUT/DELETE or writes."
    )
    description_zh = (
        "只读云存储枚举：基于授权根域/关键词生成有界桶名，匿名探测 AWS S3 / GCP GCS / Azure Blob / "
        "阿里云 OSS 的公开列目录接口，输出可公开列出对象的桶、脱敏样本 Key 与证据；绝不执行写入/删除。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 55
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "domain": {"type": "string", "description": "Authorized root domain, e.g. example.com"},
            "keywords": {"type": "array", "items": {"type": "string"}, "default": []},
            "extra_names": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Additional bucket name candidates (authorized scope only)",
            },
            "providers": {
                "type": "array",
                "items": {"type": "string", "enum": list(_PROVIDERS)},
                "default": list(_PROVIDERS),
            },
            "max_candidates": {
                "type": "integer",
                "default": 48,
                "description": "Total HTTP probes cap (1-160)",
            },
            "concurrency": {
                "type": "integer",
                "default": 4,
                "description": "Concurrent probes (1-8)",
            },
            "timeout": {
                "type": "number",
                "default": 6.0,
                "description": "Per-request timeout seconds (1-12)",
            },
            "azure_containers": {
                "type": "array",
                "items": {"type": "string"},
                "default": ["public", "data", "files"],
            },
            "oss_region": {"type": "string", "default": "cn-hangzhou"},
        },
        "required": ["domain"],
    }

    def _build_client(self, *, timeout: float) -> Any:
        httpx_mod = load_httpx()
        return httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(connect=min(4.0, timeout), read=timeout, write=4.0, pool=4.0),
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": "LogSpecter-CloudBucketEnum/1.0", "Accept": "*/*"},
        )

    @staticmethod
    def _clean_name(raw: str, *, hyphen: bool = True) -> str:
        text = str(raw or "").strip().lower()
        text = _NAME_RE.sub("-" if hyphen else "", text).strip("-")
        return text[:40]

    def _candidate_names(self, args: dict[str, Any]) -> list[str]:
        domain = str(args.get("domain") or "").strip()
        root = root_domain(domain)
        base = self._clean_name((root or domain).split(".")[0])
        names: list[str] = []
        for raw in list(args.get("extra_names") or []) + list(args.get("keywords") or []):
            n = self._clean_name(str(raw))
            if 3 <= len(n) <= 40 and n not in names:
                names.append(n)
        for n in (base, self._clean_name(domain.replace(".", "-"))):
            if 3 <= len(n) <= 40 and n not in names:
                names.append(n)
        for suffix in _SUFFIXES:
            for cand in (f"{base}-{suffix}", f"{base}{suffix}"):
                if 3 <= len(cand) <= 40 and cand not in names:
                    names.append(cand)
        return names

    def _build_candidates(self, args: dict[str, Any]) -> list[dict[str, str]]:
        try:
            providers = [str(p).lower() for p in (args.get("providers") or _PROVIDERS)]
        except TypeError:
            providers = list(_PROVIDERS)
        providers = [p for p in providers if p in _PROVIDERS] or list(_PROVIDERS)
        names = self._candidate_names(args)
        containers = [
            self._clean_name(str(c))
            for c in (args.get("azure_containers") or ["public", "data", "files"])
        ]
        containers = [c for c in containers if 3 <= len(c) <= 63] or ["public"]
        region = self._clean_name(str(args.get("oss_region") or "cn-hangzhou"))
        cands: list[dict[str, str]] = []
        # Interleave providers/names so a low cap still covers every provider.
        for idx, name in enumerate(names):
            for provider in providers:
                if provider == "s3":
                    cands.append(
                        {
                            "provider": "s3",
                            "bucket": name,
                            "url": f"https://{name}.s3.amazonaws.com/?list-type=2&max-keys=10",
                        }
                    )
                elif provider == "gcs":
                    cands.append(
                        {
                            "provider": "gcs",
                            "bucket": name,
                            "url": f"https://storage.googleapis.com/storage/v1/b/{quote(name)}/o?maxResults=10",
                        }
                    )
                elif provider == "oss":
                    cands.append(
                        {
                            "provider": "oss",
                            "bucket": name,
                            "url": f"https://{name}.oss-{region}.aliyuncs.com/?max-keys=10",
                        }
                    )
                elif provider == "azure" and 3 <= len(name.replace("-", "")) <= 24:
                    for container in containers if idx < 4 else containers[:1]:
                        cands.append(
                            {
                                "provider": "azure",
                                "bucket": name.replace("-", ""),
                                "container": container,
                                "url": f"https://{name.replace('-', '')}.blob.core.windows.net/{quote(container)}?restype=container&comp=list&maxresults=10",
                            }
                        )
        return cands

    @staticmethod
    def _xml_keys(text: str) -> list[str]:
        keys = re.findall(r"<(?:Key|Name)>(.*?)</(?:Key|Name)>", text, re.S)
        return [k.strip()[:200] for k in keys if k.strip()][:10]

    @staticmethod
    def _xml_listing(text: str, root_marker: str) -> bool:
        return f"<{root_marker}" in text and ("</" in text)

    def _classify(self, provider: str, exchange: dict[str, Any]) -> tuple[str, bool, list[str]]:
        if not exchange.get("ok"):
            return "unreachable", False, []
        status = int(exchange.get("status_code") or 0)
        text = str(exchange.get("text") or "")
        low = text.lower()
        if provider in {"s3", "oss"}:
            listing = status == 200 and self._xml_listing(text, "ListBucketResult")
            if listing:
                keys = list(self._xml_keys(text))
                return "public_listing", True, keys
            if status in {401, 403}:
                return "private_or_denied", False, []
            if status == 404 or "nosuchbucket" in low or "nosuchkey" in low:
                return "not_found", False, []
            return f"http_{status}", False, []
        if provider == "gcs":
            if status == 200:
                try:
                    obj = json.loads(text)
                except ValueError:
                    obj = {}
                is_listing = isinstance(obj, dict) and (
                    "storage#objects" in str(obj.get("kind") or "")
                    or "items" in obj
                    or "prefixes" in obj
                )
                if is_listing:
                    keys = [
                        str(it.get("name") or "")[:200]
                        for it in (obj.get("items") or [])
                        if isinstance(it, dict) and it.get("name")
                    ]
                    return "public_listing", True, keys[:10]
                if isinstance(obj, dict) and "error" in obj:
                    return "private_or_denied", False, []
            if status in {401, 403}:
                return "private_or_denied", False, []
            if status == 404:
                return "not_found", False, []
            return f"http_{status}", False, []
        # azure
        if status == 200 and self._xml_listing(text, "EnumerationResults"):
            blobs = re.findall(r"<Blob>\s*<Name>([^<]*)</Name>", text)
            return "public_listing", True, [b.strip()[:200] for b in blobs if b.strip()][:10]
        if status in {401, 403}:
            return "private_or_denied", False, []
        if status == 404:
            return "not_found", False, []
        if status == 400 and ("containernotfound" in low or "invalid" in low):
            return "not_found_or_invalid", False, []
        return f"http_{status}", False, []

    async def _probe_all(
        self, candidates: list[dict[str, str]], *, concurrency: int, timeout: float
    ) -> list[dict[str, Any]]:
        from logspecter.platform.tools_ext._probe_common import http_exchange

        sem = asyncio.Semaphore(concurrency)
        async with self._build_client(timeout=timeout) as client:

            async def one(cand: dict[str, str]) -> dict[str, Any]:
                async with sem:
                    ex = await http_exchange(client, "GET", cand["url"], timeout=timeout)
                outcome, public, keys = self._classify(cand["provider"], ex)
                row: dict[str, Any] = {
                    **cand,
                    "outcome": outcome,
                    "public_listing": public,
                    "http_status": int(ex.get("status_code") or 0),
                    "sample_keys": [self.redact_text(k)[:120] for k in keys],
                    "response": {
                        "headers": redact_headers_for_output(self.redact_text, ex.get("headers")),
                        "body_sha256": ex.get("body_sha256", ""),
                        "sample": self.redact_text(str(ex.get("text") or "")[:240]),
                    },
                    "error": ex.get("error", ""),
                }
                return row

            return await asyncio.gather(*(one(c) for c in candidates))

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        domain = str(args.get("domain") or "").strip()
        if not domain or "." not in domain:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "domain（授权根域）必填",
            }
        max_candidates = clamp_int(args.get("max_candidates"), 48, 1, 160)
        concurrency = clamp_int(args.get("concurrency"), 4, 1, 8)
        timeout = clamp_float(args.get("timeout"), 6.0, 1.0, 12.0)
        candidates = self._build_candidates(args)[:max_candidates]
        if not candidates:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "无法从输入生成合法桶名候选",
            }
        rows = asyncio.run(self._probe_all(candidates, concurrency=concurrency, timeout=timeout))
        public_rows = [r for r in rows if r["public_listing"]]
        counts: dict[str, int] = {}
        for r in rows:
            counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
        for row in public_rows:
            record_weak_signal(
                ctx,
                tool=self.name,
                signal_type="cloud_public_bucket",
                location=row["url"],
                summary=f"Public {row['provider']} listing: {row['bucket']}"
                + (f"/{row.get('container')}" if row.get("container") else ""),
                evidence={
                    "provider": row["provider"],
                    "bucket": row["bucket"],
                    "container": row.get("container", ""),
                    "http_status": row["http_status"],
                    "sample_keys": row["sample_keys"][:5],
                    "body_sha256": row["response"]["body_sha256"],
                },
            )
        return {
            "status": "success",
            "tool": self.name,
            "domain": domain,
            "providers": sorted({r["provider"] for r in rows}),
            "candidates_checked": len(rows),
            "counts": counts,
            "public_count": len(public_rows),
            "findings_count": len(public_rows),
            "public_buckets": public_rows,
            "candidates": rows
            if len(rows) <= 60
            else [r for r in rows if r["outcome"] not in {"not_found", "unreachable"}][:60],
            "limits": {
                "max_candidates": max_candidates,
                "concurrency": concurrency,
                "timeout": timeout,
                "writes_performed": 0,
            },
            "next_tool_hints": [
                {
                    "tool": "http_replay",
                    "reason": "用单点 GET 复核公开列目录响应并留存证据；禁止尝试写入/删除。",
                },
                {
                    "tool": "create_hypothesis",
                    "reason": "将公开可列目录的敏感桶转化为可证伪假设，再交 Verify/Critic。",
                },
            ],
        }
