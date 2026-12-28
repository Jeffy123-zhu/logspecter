"""Dangling-CNAME subdomain takeover verifier (CNAME fingerprint + HTTP body dual check)."""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any, ClassVar

from logspecter.platform.tools import BaseTool, ToolContext
from logspecter.platform.tools_ext._probe_common import (
    clamp_float,
    host_of,
    record_weak_signal,
)
from logspecter.platform.tools_ext.http_replay import load_httpx

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.I,
)

# (provider, cname suffixes, body fingerprints). Fingerprints are provider-specific
# "unclaimed resource" strings, never generic 404 phrases, to keep false positives low.
_PROVIDERS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "aws-s3",
        ("s3.amazonaws.com", "s3-website", "s3.dualstack", "s3-accelerate.amazonaws.com"),
        ("nosuchbucket", "the specified bucket does not exist"),
    ),
    (
        "github-pages",
        ("github.io",),
        (
            "there isn't a github pages site here",
            "for root urls (like http://example.com) using a cname record",
        ),
    ),
    (
        "heroku",
        ("herokuapp.com", "herokudns.com", "herokuapp.com."),
        ("no such app", "heroku | no such app", "there is no app configured at that hostname"),
    ),
    ("shopify", ("myshopify.com",), ("sorry, this shop is currently unavailable",)),
    ("zendesk", ("zendesk.com",), ("help center closed",)),
    ("fastly", ("fastly.net",), ("fastly error: unknown domain",)),
    (
        "azure-app",
        ("azurewebsites.net", "cloudapp.azure.com", "cloudapp.net", "trafficmanager.net"),
        ("error 404 - web app not found", "no such host is known"),
    ),
    ("netlify", ("netlify.app", "netlify.com"), ("not found - request id",)),
    (
        "vercel",
        ("vercel.app", "vercel-dns.com", "now.sh"),
        ("deployment_not_found", "the deployment could not be found"),
    ),
    ("surge", ("surge.sh",), ("project not found",)),
    ("bitbucket-pages", ("bitbucket.io",), ("repository not found",)),
    ("ghost", ("ghost.io",), ("site not found",)),
    ("pantheon", ("pantheonsite.io",), ("the gods are wise",)),
    ("readme", ("readme.io",), ("project doesn't exist",)),
    ("tumblr", ("tumblr.com",), ("there's nothing here.",)),
    (
        "wordpress",
        ("wordpress.com",),
        ("doesn’t exist. the wordpress.com site", "doesn't exist. the wordpress.com site"),
    ),
)


class SubdomainTakeoverCheckTool(BaseTool):
    name = "subdomain_takeover_check"
    category = "recon"
    description = (
        "Check authorized subdomains for dangling-CNAME takeover. Resolves the CNAME chain, "
        "matches the target against a provider suffix table (S3, GitHub Pages, Heroku, Shopify, "
        "Azure, Netlify, Vercel, ...), then verifies the provider-specific unclaimed-resource "
        "fingerprint in the HTTP response before reporting a high-confidence candidate. Records "
        "weak signals only; confirmation still goes through hypothesis + Critic."
    )
    description_zh = (
        "子域接管检查：解析 CNAME 链，匹配云服务商后缀表，再用该服务商专属的“资源未认领”响应指纹做双重验证；"
        "只有 CNAME 指向该服务商且响应体命中指纹才标记 vulnerable_dangling_cname 并写入弱信号。"
    )
    binary = None
    python_module = "httpx"
    install_hint = "pip install httpx"
    timeout_seconds = 70
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "hosts": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "Authorized subdomains (max 50)",
            },
            "host": {"type": "string", "default": "", "description": "Single authorized subdomain"},
            "timeout": {
                "type": "number",
                "default": 8.0,
                "description": "Per-host DNS/HTTP timeout (2-12s)",
            },
            "try_http_fallback": {"type": "boolean", "default": True},
        },
        "required": [],
    }

    # ------------------------------------------------------------------ DNS
    def _lookup_cname(self, host: str, timeout: float) -> dict[str, Any]:
        """Return {'cname': str, 'chain': [...], 'error': str}. Optional dnspython, else nslookup."""
        try:
            import dns.resolver  # type: ignore

            resolver = dns.resolver.Resolver()
            resolver.lifetime = timeout
            chain: list[str] = []
            current = host.rstrip(".") + "."
            for _ in range(8):
                try:
                    ans = resolver.resolve(current, "CNAME")
                except Exception:
                    break
                target = str(ans[0].target).rstrip(".").lower()
                if not target or target in chain:
                    break
                chain.append(target)
                current = target + "."
            return {"cname": chain[-1] if chain else "", "chain": chain, "error": ""}
        except Exception:
            pass
        binary = shutil.which("nslookup")
        if not binary:
            return {
                "cname": "",
                "chain": [],
                "error": "nslookup not installed and dnspython unavailable",
            }
        try:
            proc = subprocess.run(
                [binary, "-type=CNAME", host],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout + 2,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"cname": "", "chain": [], "error": f"{type(exc).__name__}: {exc}"}
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        targets: list[str] = []
        for line in out.splitlines():
            m = re.search(r"canonical name\s*=\s*([^\s]+)", line, re.I)
            if not m:
                m = re.search(r"\sCNAME\s+([^\s]+)", line, re.I)
            if m:
                target = m.group(1).rstrip(".").lower()
                if target and target not in targets:
                    targets.append(target)
        return {
            "cname": targets[-1] if targets else "",
            "chain": targets,
            "error": "" if targets or proc.returncode == 0 else f"nslookup rc={proc.returncode}",
        }

    # ----------------------------------------------------------------- HTTP
    def _fetch_http(self, url: str, *, timeout: float) -> dict[str, Any]:
        httpx_mod = load_httpx()
        out: dict[str, Any] = {
            "status_code": 0,
            "headers": {},
            "text": "",
            "final_url": url,
            "error": "",
        }
        try:
            with (
                httpx_mod.Client(
                    timeout=httpx_mod.Timeout(
                        connect=min(5.0, timeout), read=timeout, write=5.0, pool=5.0
                    ),
                    follow_redirects=False,
                    verify=False,
                    trust_env=False,
                    headers={
                        "User-Agent": "Mozilla/5.0 (compatible; LogSpecter-TakeoverCheck/1.0)",
                        "Accept": "text/html,*/*",
                    },
                ) as client,
                client.stream("GET", url) as resp,
            ):
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    remaining = 65_536 - len(buf)
                    if remaining <= 0:
                        break
                    buf.extend(chunk[:remaining])
                out.update(
                    {
                        "status_code": int(resp.status_code),
                        "headers": {str(k).lower(): str(v) for k, v in resp.headers.items()},
                        "text": bytes(buf).decode("utf-8", errors="replace"),
                        "final_url": str(resp.url),
                    }
                )
        except Exception as exc:
            out["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return out

    @staticmethod
    def _match_provider(cname: str) -> tuple[str, tuple[str, ...]] | None:
        target = cname.rstrip(".").lower()
        for provider, suffixes, fingerprints in _PROVIDERS:
            if any(
                target == s.rstrip(".") or target.endswith("." + s.rstrip(".")) for s in suffixes
            ):
                return provider, fingerprints
        return None

    def _evaluate(self, host: str, timeout: float, try_http_fallback: bool) -> dict[str, Any]:
        row: dict[str, Any] = {
            "host": host,
            "cname": "",
            "cname_chain": [],
            "provider": "",
            "status": "no_cname",
            "confidence": "none",
            "http": {},
            "error": "",
        }
        dns = self._lookup_cname(host, timeout)
        row["cname_chain"] = dns.get("chain") or []
        row["cname"] = str(dns.get("cname") or "")
        if dns.get("error") and not row["cname"]:
            row["status"] = "dns_error"
            row["error"] = str(dns["error"])
            return row
        if not row["cname"]:
            return row
        match = self._match_provider(row["cname"])
        if match is None:
            row["status"] = "cname_to_unknown_provider"
            row["confidence"] = "none"
            return row
        provider, fingerprints = match
        row["provider"] = provider
        schemes = ["https"] + (["http"] if try_http_fallback else [])
        attempts: list[dict[str, Any]] = []
        for scheme in schemes:
            url = f"{scheme}://{host}/"
            http = self._fetch_http(url, timeout=timeout)
            low = str(http.get("text") or "").lower()
            marker = next((fp for fp in fingerprints if fp in low), "")
            attempt = {
                "url": url,
                "status_code": http.get("status_code", 0),
                "error": http.get("error", ""),
                "matched_fingerprint": marker,
                "server": str((http.get("headers") or {}).get("server") or "")[:120],
                "body_sample": self.redact_text(str(http.get("text") or "")[:300]),
                "body_sha256_of_capture": "",
            }
            attempts.append(attempt)
            if marker:
                row["status"] = "vulnerable_dangling_cname"
                row["confidence"] = "high"
                row["matched_fingerprint"] = marker
                row["evidence_url"] = url
                break
            if http.get("status_code", 0) and not http.get("error"):
                row["confidence"] = "low"
                row["status"] = "cname_to_provider_unconfirmed"
                # HTTPS reachable without the unclaimed fingerprint: only try HTTP fallback
                # when HTTPS itself failed at TLS/connection level, not when it answered.
                if not http.get("error"):
                    break
        row["http"] = attempts[0] if len(attempts) == 1 else {"attempts": attempts}
        if row["status"] == "cname_to_provider_unconfirmed":
            row["http_attempts"] = attempts
            row["http"] = attempts[0]
        elif row["status"] == "no_cname":
            row["status"] = "cname_to_provider_unreachable"
            row["http_attempts"] = attempts
            row["http"] = attempts[0] if attempts else {}
        return row

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw: list[str] = []
        for key in ("hosts", "host"):
            val = args.get(key)
            if isinstance(val, list):
                raw.extend(str(x).strip() for x in val if str(x).strip())
            elif isinstance(val, str) and val.strip():
                raw.append(val.strip())
        hosts: list[str] = []
        invalid: list[str] = []
        for item in raw:
            host = host_of(item)
            if not host or not _HOST_RE.match(host):
                invalid.append(item[:120])
                continue
            if host not in hosts:
                hosts.append(host)
        if not hosts:
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "hosts/host 至少需要一个合法子域",
                "invalid": invalid,
            }
        hosts = hosts[:50]
        timeout = clamp_float(args.get("timeout"), 8.0, 2.0, 12.0)
        fallback = bool(args.get("try_http_fallback", True))
        rows = [self._evaluate(host, timeout, fallback) for host in hosts]
        vulnerable = [r for r in rows if r["status"] == "vulnerable_dangling_cname"]
        for row in vulnerable:
            record_weak_signal(
                ctx,
                tool=self.name,
                signal_type="subdomain_takeover",
                location=f"https://{row['host']}/",
                summary=f"{row['host']} -> {row['cname']} ({row['provider']} unclaimed fingerprint)",
                evidence={
                    "host": row["host"],
                    "cname": row["cname"],
                    "provider": row["provider"],
                    "matched_fingerprint": row.get("matched_fingerprint", ""),
                    "http_status": row["http"].get("status_code", 0),
                },
            )
        counts: dict[str, int] = {}
        for r in rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        return {
            "status": "success",
            "tool": self.name,
            "checked": len(rows),
            "cname_found": sum(1 for r in rows if r["cname"]),
            "vulnerable_count": len(vulnerable),
            "findings_count": len(vulnerable),
            "counts": counts,
            "vulnerable": vulnerable,
            "results": rows,
            "invalid": invalid[:20],
            "next_tool_hints": [
                {
                    "tool": "http_replay",
                    "reason": "对 vulnerable 候选抓取一次可复核的 CNAME + HTTP 指纹证据。",
                },
                {
                    "tool": "create_hypothesis",
                    "reason": "把接管候选写入假设板并交独立 Critic；不要直接宣布 confirmed_vuln。",
                },
            ],
        }
