"""Subfinder + alterx + dnsx/puredns + HTTPX èµ„äº§å‘çŽ°ä¸Žæ·±åº¦æµ‹ç»˜æ’ä»¶ã€‚

æµæ°´çº¿ï¼ˆ``deep_mode=true`` æ—¶å¯ç”¨å‰ä¸‰æ®µï¼‰ï¼š

1. ``subfinder`` è¢«åŠ¨æ”¶é›†åˆå§‹ç§å­å­åŸŸï¼ˆå¯åŠ è½½ ``provider-config.yaml`` å¤šæº API Keyï¼‰ï¼›
2. ``alterx`` åŸºäºŽç§å­å­åŸŸç‰¹å¾ç”Ÿæˆé«˜æ¦‚çŽ‡æŽ’åˆ—å˜ä½“ï¼ˆ``-limit`` å— ``max_permutations`` çº¦æŸï¼‰ï¼›
3. ``dnsx``ï¼ˆé»˜è®¤ï¼‰æˆ– ``puredns`` + å¯ä¿¡ resolvers åšæ‰¹é‡ A/AAAA/CNAME è§£æžï¼Œ
   å¹¶é€šè¿‡éšæœºå­åŸŸæŽ¢æµ‹åšæ³›è§£æžï¼ˆWildcardï¼‰è¿‡æ»¤ï¼›
4. ``httpx`` å¯¹è§£æžå­˜æ´»åŸŸååš HTTP æŽ¢æ´»ã€çŠ¶æ€ç ã€æ ‡é¢˜ä¸ŽæŠ€æœ¯æ ˆæŒ‡çº¹è¯†åˆ«ã€‚

è®¾è®¡çº¦æŸï¼š

- æ¯æ®µå­è¿›ç¨‹éƒ½æœ‰ç‹¬ç«‹è¶…æ—¶ï¼Œä¸”å…±äº«æ€»é¢„ç®—ï¼›å¯é€‰é˜¶æ®µå¤±è´¥ä»…é™çº§ï¼ˆ``pipeline[].status``ï¼‰ä¸å½±å“ä¸»æµç¨‹ï¼›
- æ‰€æœ‰å‚æ•°åŒ–è°ƒç”¨ ``shell=False``ï¼ŒåŸŸå/ç«¯å£/è·¯å¾„å‡åšç™½åå•æ ¡éªŒï¼›
- è¾“å‡ºç»Ÿä¸€ç» ``logspecter_redact`` è„±æ•åŽæˆªæ–­ã€‚
"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, ClassVar

from logspecter.platform.policy import (
    PARKED,
    blocked_result,
    policy_for_engagement,
)
from logspecter.platform.tools import BaseCLITool, ToolContext
from logspecter.platform.tools_ext._config import (
    get_section,
    load_toolchain_config,
    resolve_binary,
    resolve_config_path,
    tool_tempdir,
)

_SAFE_DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9*._-]{1,253}$")
_SAFE_PORTS_RE = re.compile(r"^[0-9,-]+$")
_EDGE_HOST_KEYWORDS = (
    "dev",
    "test",
    "uat",
    "staging",
    "stage",
    "stg",
    "api",
    "sbx",
    "sandbox",
    "portal",
    "admin",
    "internal",
    "beta",
    "pre",
    "qa",
    "console",
    "gateway",
    "auth",
    "sso",
    "app",
)
# 用于排序：越靠前越可能是有油水的入口
_HIGH_VALUE_TOKENS = (
    "api",
    "dev",
    "develop",
    "stg",
    "staging",
    "stage",
    "test",
    "testing",
    "uat",
    "qa",
    "preprod",
    "pre",
    "beta",
    "sandbox",
    "sbx",
    "auth",
    "sso",
    "oauth",
    "login",
    "admin",
    "internal",
    "upload",
    "portal",
    "console",
    "gateway",
    "graphql",
    "swagger",
    "openapi",
)
_TECH_SIGNALS = (
    "graphql",
    "swagger",
    "openapi",
    "spring",
    "actuator",
    "jenkins",
    "gitlab",
    "jira",
    "kibana",
    "grafana",
    "prometheus",
    "iis",
    "tomcat",
)


def host_priority(host: str) -> int:
    """Deterministic high-value score for a hostname (independent of discovery order)."""
    text = (host or "").strip().lower()
    if not text:
        return 0
    labels = [label for label in text.split(".") if label]
    score = 0
    for token in _HIGH_VALUE_TOKENS:
        if any(
            token == label or label.startswith(token + "-") or label.endswith("-" + token)
            for label in labels
        ):
            score += 120
        elif token in text:
            score += 25
    if len(labels) >= 4:
        score += 15
    if len(labels) <= 2:
        score += 5
    return score


def rank_hosts(hosts: list[str]) -> list[str]:
    """Stable high-value-first ordering (keeps discovery order for equal scores)."""
    indexed = list(enumerate(hosts))
    indexed.sort(key=lambda pair: (-host_priority(pair[1]), pair[0]))
    return [host for _, host in indexed]


def _asset_host(item: dict[str, Any]) -> str:
    raw = str(item.get("url") or item.get("input") or item.get("host") or "").strip()
    if "://" in raw:
        from urllib.parse import urlparse

        try:
            return (urlparse(raw).hostname or "").lower()
        except ValueError:
            return ""
    return raw.split("/")[0].split(":")[0].lower()


def collapse_wildcard_clusters(
    assets: list[dict[str, Any]], *, threshold: int = 5
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """折叠通配泛解析造成的重复资产。

    典型污染：``beta.myvipre.com`` 开了 ``*.beta.myvipre.com`` 通配，alterx 的排列
    （``admin-www.wildcard.beta…``、``admin.www.beta…``、``dev.admin.beta…``）全部解析
    成功、全部返回同一个 "VIPRE Cloud" 页面，于是几十个副本都被当成独立高价值资产、
    还都拿了最高分。

    注意不能用「直接父域」分组 —— 这些主机的父域分别是 ``wildcard.beta…`` /
    ``www.beta…`` / ``admin.beta…``，各不相同。真正的信号是：**相同 (status_code, title)
    的一组主机共享同一个后缀区**，那个后缀就是泛解析的基底。

    返回 (保留的资产, 被折叠的资产)；代表的 ``wildcard_parent`` 给出泛解析基底，
    ``wildcard_cluster`` 给出被折掉的副本数。
    """
    # 1) 按 (status, title) 分组，跳过没有标题的（无法判定是同一个页面）
    groups: dict[tuple[int, str], list[tuple[int, dict[str, Any], str]]] = {}
    for idx, item in enumerate(assets):
        host = _asset_host(item)
        title = str(item.get("title") or "").strip().lower()
        if not host or len(title) < 3:
            continue
        groups.setdefault((int(item.get("status_code") or 0), title), []).append((idx, item, host))

    folded_idx: dict[int, str] = {}
    for (_status, _title), members in groups.items():
        if len(members) < threshold:
            continue
        # 2) 找出被 >= threshold 台主机共享的最长后缀 —— 那就是泛解析基底
        suffix_count: dict[str, int] = {}
        for _idx, _item, host in members:
            labels = host.split(".")
            for i in range(1, len(labels)):
                suffix_count[".".join(labels[i:])] = suffix_count.get(".".join(labels[i:]), 0) + 1
        bases = [s for s, n in suffix_count.items() if n >= threshold]
        if not bases:
            continue
        base = max(bases, key=lambda s: (len(s), suffix_count[s]))

        cluster = [m for m in members if m[2].endswith("." + base) or m[2] == base]
        if len(cluster) < threshold:
            continue
        # 3) 代表：标签数最少、名字最短的那个（最接近基底的真实入口）
        cluster.sort(key=lambda m: (m[2].count("."), len(m[2]), m[2]))
        _keeper_idx, keeper, keeper_host = cluster[0]
        for idx, _item, _host in cluster[1:]:
            folded_idx[idx] = keeper_host
        if isinstance(keeper, dict):
            keeper["wildcard_cluster"] = len(cluster) - 1
            keeper["wildcard_parent"] = base

    kept: list[dict[str, Any]] = []
    folded: list[dict[str, Any]] = []
    for idx, item in enumerate(assets):
        if idx in folded_idx:
            clone = dict(item)
            clone["wildcard_of"] = folded_idx[idx]
            folded.append(clone)
        else:
            kept.append(item)
    return kept, folded


def rank_live_assets(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank live HTTP assets: high-value host/path/status/tech first."""

    def score(item: dict[str, Any]) -> int:
        raw = str(item.get("url") or item.get("input") or item.get("host") or "")
        host = raw
        if "://" in raw:
            try:
                from urllib.parse import urlparse

                host = urlparse(raw).hostname or ""
            except ValueError:
                host = ""
        value = host_priority(host)
        status = int(item.get("status_code") or 0)
        if status in {200, 201, 401, 403}:
            value += 50
        elif 300 <= status < 400:
            value += 25
        elif status >= 500:
            value += 10
        elif status == 404:
            value -= 60
        tech = " ".join(str(t) for t in (item.get("tech") or [])).lower()
        for signal in _TECH_SIGNALS:
            if signal in tech:
                value += 20
        title = str(item.get("title") or "").lower()
        if any(token in title for token in ("admin", "dashboard", "console", "login", "swagger")):
            value += 10
        return value

    indexed = list(enumerate(assets))
    indexed.sort(key=lambda pair: (-score(pair[1]), pair[0]))
    return [item for _, item in indexed]


_STAGE_TIMEOUTS = {"subfinder": 90, "alterx": 45, "dnsx": 120, "puredns": 120, "httpx": 120}
_MAX_DNS_RECORDS_IN_OUTPUT = 50


def _host_only(raw: str) -> str:
    line = (raw or "").strip()
    if not line or " " in line:
        return ""
    if "://" in line:
        line = line.split("://", 1)[1]
    line = line.split("/", 1)[0].split("?", 1)[0].strip()
    if line.startswith("*."):
        line = line[2:]
    if ":" in line and not line.count(":") > 1:
        line = line.split(":", 1)[0]
    return line.lower().strip(".")


class AssetDiscoverTool(BaseCLITool):
    name = "asset_discover"
    category = "recon"
    description = (
        "Deep asset discovery: subfinder passive enumeration -> alterx permutation expansion -> "
        "dnsx/puredns wildcard-filtered A/AAAA/CNAME resolution -> httpx live HTTP probe "
        "(status/title/tech). Call right after create_assessment_task in Web/SRC black-box recon. "
        "Set deep_mode=true (or asset_discover.deep_mode_default) to surface hidden dev/test/staging "
        "edge assets that passive enumeration alone misses. Downstream: MUST prioritize "
        "js_api_extract on live edge hosts (do NOT skip straight to http_replay guessing paths), "
        "then param_probe deep_scan / nuclei_targeted, and supplement with nmap_scan on suspected "
        "non-CDN hosts."
    )
    description_zh = (
        "æ·±åº¦èµ„äº§å‘çŽ°ï¼šsubfinder è¢«åŠ¨æžšä¸¾ â†’ alterx æŽ’åˆ—æ‰©é¢ â†’ dnsx/puredns æ³›è§£æžè¿‡æ»¤ä¸Ž "
        "A/AAAA/CNAME è§£æž â†’ httpx å­˜æ´»ä¸ŽæŒ‡çº¹è¯†åˆ«ï¼›deep_mode=true å¯æŒ–æŽ˜ä»…é è¢«åŠ¨æžšä¸¾é—æ¼çš„ "
        "dev/test/staging è¾¹ç¼˜èµ„äº§ã€‚ä¸‹æ¸¸ä¼˜å…ˆ js_api_extractï¼Œå† param_probe æ·±åº¦æµ‹ç»˜ã€‚"
    )
    binary = "subfinder"
    secondary_binary = "httpx"
    install_hint = (
        "Install subfinder / httpx / alterx / dnsx / (optional puredns+massdns): "
        "https://github.com/projectdiscovery/subfinder, https://github.com/projectdiscovery/httpx, "
        "https://github.com/projectdiscovery/alterx, https://github.com/projectdiscovery/dnsx, "
        "https://github.com/d3mondev/puredns"
    )
    timeout_seconds = 240
    success_exit_codes = (0,)
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "domain": {
                "type": "string",
                "description": "Authorized root domain to enumerate (e.g., example.com)",
            },
            "probe_http": {
                "type": "boolean",
                "default": True,
                "description": "Probe discovered subdomains for live HTTP/HTTPS services via httpx",
            },
            "deep_mode": {
                "type": "boolean",
                "default": False,
                "description": (
                    "Enable permutation + active DNS resolution pipeline (subfinder -> alterx -> "
                    "dnsx/puredns -> httpx). Auto-degrades if optional binaries are missing."
                ),
            },
            "resolver_tool": {
                "type": "string",
                "enum": ["auto", "dnsx", "puredns", "none"],
                "default": "auto",
                "description": "Active resolver backend for deep_mode (auto prefers dnsx)",
            },
            "provider_config": {
                "type": "string",
                "default": "",
                "description": "Path to subfinder provider-config.yaml holding multi-source API keys",
            },
            "resolvers": {
                "type": "string",
                "default": "",
                "description": "Optional resolver list file for dnsx/puredns",
            },
            "ports": {
                "type": "string",
                "default": "",
                "description": "Optional comma-separated ports for httpx (-p)",
            },
            "max_hosts": {
                "type": "integer",
                "default": 1000,
                "description": "HTTP probe batch size passed to httpx (1-2000); DNS resolution is not limited by this",
            },
            "max_dns_hosts": {
                "type": "integer",
                "default": 25000,
                "description": "Max hosts passed to dnsx/puredns after subfinder/alterx (1-50000); dead domains are filtered here",
            },
            "probe_offset": {
                "type": "integer",
                "default": 0,
                "description": "Offset into the priority-sorted resolved host list for the httpx batch",
            },
            "probe_from_inventory": {
                "type": "boolean",
                "default": False,
                "description": "Skip subfinder/dnsx; probe resolved hosts already persisted in asset_inventory",
            },
            "probe_unprobed": {
                "type": "boolean",
                "default": True,
                "description": "With probe_from_inventory=true, only select hosts that have not been HTTP-probed",
            },
            "min_probe_score": {
                "type": "integer",
                "default": 100,
                "description": "With probe_from_inventory=true, skip low-value generated hostnames below this priority score",
            },
            "max_permutations": {
                "type": "integer",
                "default": 2000,
                "description": "Maximum alterx permutations kept (1-10000)",
            },
            "wildcard_filter": {
                "type": "boolean",
                "default": True,
                "description": "Drop wildcard-resolved hosts via random-subdomain baseline",
            },
            "timeout": {
                "type": "integer",
                "default": 240,
                "description": "Overall pipeline wall-clock budget in seconds (10-600)",
            },
        },
        "required": ["domain"],
    }

    # ------------------------------------------------------------------ binary
    def _bin(self, name: str) -> str | None:
        return resolve_binary(name)

    def missing_binaries(self) -> list[str]:
        missing: list[str] = []
        if self._bin(self.binary) is None:
            missing.append(self.binary)
        if self._bin(self.secondary_binary) is None:
            missing.append(self.secondary_binary)
        return missing

    def is_installed(self) -> bool:
        return not self.missing_binaries()

    def validate_args(self, args: dict[str, Any], ctx: ToolContext) -> str | None:
        domain = str(args.get("domain") or "").strip().lower()
        if not domain:
            return "domain ä¸èƒ½ä¸ºç©º"
        if domain.startswith("-") or not _SAFE_DOMAIN_RE.match(domain):
            return f"éžæ³• domain å‚æ•°: {domain}"
        ports = str(args.get("ports") or "").strip()
        if ports and (ports.startswith("-") or not _SAFE_PORTS_RE.match(ports)):
            return f"éžæ³• ports å‚æ•°: {ports}"
        cfg = load_toolchain_config(ctx)
        provider = str(args.get("provider_config") or "").strip() or str(
            get_section(cfg, "subfinder").get("provider_config") or ""
        )
        if provider and resolve_config_path(provider, ctx=ctx) is None:
            return f"provider_config æ–‡ä»¶ä¸å­˜åœ¨: {provider}"
        resolvers = str(args.get("resolvers") or "").strip()
        if resolvers and resolve_config_path(resolvers, ctx=ctx) is None:
            return f"resolvers æ–‡ä»¶ä¸å­˜åœ¨: {resolvers}"
        return None

    # ---------------------------------------------------------------- commands
    def build_command(self, args: dict[str, Any], ctx: ToolContext) -> list[str]:
        domain = str(args.get("domain") or "").strip().lower()
        cfg = load_toolchain_config(ctx)
        sub_cfg = get_section(cfg, "subfinder")
        cmd = ["-d", domain, "-silent", "-duc"]
        provider = str(args.get("provider_config") or "").strip() or str(
            sub_cfg.get("provider_config") or ""
        )
        provider_path = resolve_config_path(provider, ctx=ctx) if provider else None
        if provider_path is not None:
            cmd.extend(["-pc", str(provider_path)])
        if bool(sub_cfg.get("all_sources") or args.get("all_sources")):
            cmd.append("-all")
        try:
            rate = int(sub_cfg.get("rate_limit") or 0)
            if rate > 0:
                cmd.extend(["-rl", str(rate)])
        except (TypeError, ValueError):
            pass
        try:
            sub_timeout = int(sub_cfg.get("timeout") or 0)
            if sub_timeout > 0:
                cmd.extend(["-timeout", str(sub_timeout)])
        except (TypeError, ValueError):
            pass
        return self.resolve_binary_cmd(cmd)

    def build_httpx_command(
        self, args: dict[str, Any], ctx: ToolContext | None = None
    ) -> list[str]:
        cfg = load_toolchain_config(ctx)
        http_cfg = get_section(cfg, "httpx")
        httpx_bin = self._bin(self.secondary_binary) or self.secondary_binary
        cmd = [
            httpx_bin,
            "-silent",
            "-json",
            "-status-code",
            "-title",
            "-tech-detect",
            "-ip",
            "-cname",
            "-duc",
        ]
        try:
            rate = max(1, min(300, int(http_cfg.get("rate_limit") or 100)))
            cmd.extend(["-rl", str(rate)])
        except (TypeError, ValueError):
            pass
        ports = str(args.get("ports") or "").strip()
        if ports:
            cmd.extend(["-p", ports])
        return cmd

    def build_alterx_command(self, seeds_file: Path, limit: int, ctx: ToolContext) -> list[str]:
        cfg = load_toolchain_config(ctx)
        alt_cfg = get_section(cfg, "alterx")
        alterx_bin = self._bin("alterx") or "alterx"
        cmd = [
            alterx_bin,
            "-silent",
            "-duc",
            "-l",
            str(seeds_file),
            "-limit",
            str(limit),
        ]
        patterns = str(alt_cfg.get("patterns") or "").strip()
        if patterns:
            pattern_path = resolve_config_path(patterns, ctx=ctx)
            if pattern_path is not None:
                cmd.extend(["-ac", str(pattern_path)])
        return cmd

    def build_dnsx_command(
        self, hosts_file: Path, args: dict[str, Any], ctx: ToolContext
    ) -> list[str]:
        cfg = load_toolchain_config(ctx)
        dns_cfg = get_section(cfg, "dnsx")
        dnsx_bin = self._bin("dnsx") or "dnsx"
        try:
            rate = max(1, min(1000, int(dns_cfg.get("rate_limit") or 150)))
        except (TypeError, ValueError):
            rate = 150
        try:
            threads = max(1, min(500, int(dns_cfg.get("threads") or 50)))
        except (TypeError, ValueError):
            threads = 50
        cmd = [
            dnsx_bin,
            "-silent",
            "-json",
            "-a",
            "-aaaa",
            "-cname",
            "-resp",
            "-duc",
            "-l",
            str(hosts_file),
            "-rl",
            str(rate),
            "-t",
            str(threads),
        ]
        resolvers = str(args.get("resolvers") or "").strip() or str(dns_cfg.get("resolvers") or "")
        resolver_path = resolve_config_path(resolvers, ctx=ctx) if resolvers else None
        if resolver_path is not None:
            cmd.extend(["-r", str(resolver_path)])
        return cmd

    def build_puredns_command(
        self, hosts_file: Path, out_file: Path, args: dict[str, Any], ctx: ToolContext
    ) -> list[str]:
        cfg = load_toolchain_config(ctx)
        puredns_cfg = get_section(cfg, "puredns")
        puredns_bin = self._bin("puredns") or "puredns"
        cmd = [
            puredns_bin,
            "resolve",
            str(hosts_file),
            "-w",
            str(out_file),
            "-q",
        ]
        try:
            rate = max(0, min(1000, int(puredns_cfg.get("rate_limit") or 150)))
            cmd.extend(["--rate-limit", str(rate)])
        except (TypeError, ValueError):
            pass
        resolvers = (
            str(args.get("resolvers") or "").strip()
            or str(puredns_cfg.get("resolvers") or "")
            or "~/.config/puredns/resolvers.txt"
        )
        resolver_path = resolve_config_path(resolvers, ctx=ctx)
        if resolver_path is not None:
            cmd.extend(["-r", str(resolver_path)])
        massdns = str(puredns_cfg.get("massdns_path") or "").strip()
        massdns_bin = resolve_binary("massdns") or (
            str(resolve_config_path(massdns, ctx=ctx)) if massdns else ""
        )
        if massdns_bin:
            cmd.extend(["-b", massdns_bin])
        return cmd

    # ------------------------------------------------------------------ stages
    def _stage(
        self,
        name: str,
        cmd: list[str],
        timeout: float,
        *,
        input_text: str | None = None,
    ) -> tuple[int, str, str, dict[str, Any]]:
        started = time.perf_counter()
        meta: dict[str, Any] = {"stage": name, "status": "ok"}
        try:
            code, out, err = self.run_subprocess(
                cmd, timeout=max(5, int(timeout)), input_text=input_text
            )
        except subprocess.TimeoutExpired:
            meta.update(status="timeout", duration_ms=int(timeout * 1000))
            meta["error"] = f"{name} 阶段超时（>{int(timeout)}s）"
            return 124, "", "", meta
        except (OSError, ValueError) as exc:
            meta.update(status="error", duration_ms=int((time.perf_counter() - started) * 1000))
            meta["error"] = f"{type(exc).__name__}: {exc}"
            return 1, "", "", meta
        meta["duration_ms"] = int((time.perf_counter() - started) * 1000)
        meta["exit_code"] = code
        if code not in self.success_exit_codes:
            meta["status"] = "error"
            meta["error"] = (err or out).strip()[:400]
        return code, out, err, meta

    def _redact_asset(self, item: dict[str, Any]) -> dict[str, Any]:
        cleaned: dict[str, Any] = {}
        for key, value in item.items():
            if isinstance(value, str):
                cleaned[key] = self.redact_text(value)[:1000]
            elif isinstance(value, list):
                cleaned[key] = [
                    self.redact_text(str(x))[:200] if isinstance(x, (str, int, float)) else x
                    for x in value[:20]
                ]
            elif isinstance(value, dict):
                cleaned[key] = {
                    str(k): self.redact_text(str(v))[:300] for k, v in list(value.items())[:20]
                }
            else:
                cleaned[key] = value
        return cleaned

    @staticmethod
    def _read_stage_file(path: Path, fallback: str) -> str:
        """Read a tool's ``-o`` output file in full (never stdout-truncated)."""
        try:
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
                if text.strip():
                    return text
        except OSError:
            pass
        return fallback

    @staticmethod
    def _unique_lines(text: str) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for line in (text or "").splitlines():
            stripped = line.strip()
            if not stripped or stripped in seen:
                continue
            seen.add(stripped)
            result.append(stripped)
        return result

    def _parse_dnsx_jsonl(self, text: str) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for line in (text or "").splitlines():
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                obj = json.loads(stripped)
            except (ValueError, TypeError):
                continue
            if not isinstance(obj, dict):
                continue
            host = _host_only(str(obj.get("host") or obj.get("input") or ""))
            if not host:
                continue
            a = [str(x) for x in (obj.get("a") or []) if x]
            aaaa = [str(x) for x in (obj.get("aaaa") or []) if x]
            cname = [str(x).rstrip(".") for x in (obj.get("cname") or []) if x]
            if not (a or aaaa or cname):
                continue
            records.append(
                {
                    "host": host,
                    "a": a[:8],
                    "aaaa": aaaa[:4],
                    "cname": cname[:4],
                    "status_code": str(obj.get("status_code") or ""),
                }
            )
        return records

    def _parse_plain_hosts(self, text: str, domain: str) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for line in self._unique_lines(text):
            host = _host_only(line)
            if not host or not host.endswith(domain):
                continue
            records.append({"host": host, "a": [], "aaaa": [], "cname": [], "status_code": ""})
        return records

    def _wildcard_ips(self, domain: str, args: dict[str, Any], ctx: ToolContext) -> set[str]:
        """è§£æž 2 ä¸ªéšæœºä¸å­˜åœ¨å­åŸŸï¼Œæ”¶é›†æ³›è§£æž baseline IPã€‚"""
        if self._bin("dnsx") is None:
            return set()
        names = [f"_ls-wc-{secrets.token_hex(5)}.{domain}" for _ in range(2)]
        with tool_tempdir(ctx, prefix="wc-") as tmp:
            hosts_file = Path(tmp) / "wildcard.txt"
            out_file = Path(tmp) / "wildcard.jsonl"
            hosts_file.write_text("\n".join(names) + "\n", encoding="utf-8")
            cmd = self.build_dnsx_command(hosts_file, args, ctx)
            cmd.extend(["-o", str(out_file)])
            _, out, _, meta = self._stage("dnsx-wildcard", cmd, _STAGE_TIMEOUTS["dnsx"] / 3)
            out = self._read_stage_file(out_file, out)
            if meta["status"] != "ok":
                return set()
        ips: set[str] = set()
        for record in self._parse_dnsx_jsonl(out):
            ips.update(record["a"])
            ips.update(record["aaaa"])
        return ips

    def _run_alterx(
        self,
        domain: str,
        seeds: list[str],
        max_permutations: int,
        deadline: float,
        ctx: ToolContext,
        pipeline: list[dict[str, Any]],
        warnings: list[str],
    ) -> list[str]:
        if self._bin("alterx") is None:
            warnings.append(
                "alterx æœªå®‰è£…ï¼Œè·³è¿‡æŽ’åˆ—æ‰©é¢ï¼ˆdeep_mode é™çº§ä¸ºè¢«åŠ¨æžšä¸¾ + DNS è§£æžï¼‰"
            )
            pipeline.append({"stage": "alterx", "status": "skipped", "reason": "binary_missing"})
            return []
        budget = min(_STAGE_TIMEOUTS["alterx"], deadline - time.monotonic())
        if budget <= 5:
            pipeline.append({"stage": "alterx", "status": "skipped", "reason": "budget_exhausted"})
            return []
        with tool_tempdir(ctx, prefix="alterx-") as tmp:
            seeds_file = Path(tmp) / "seeds.txt"
            out_file = Path(tmp) / "permutations.txt"
            seeds_file.write_text("\n".join(seeds) + "\n", encoding="utf-8")
            cmd = self.build_alterx_command(seeds_file, max_permutations, ctx)
            cmd.extend(["-o", str(out_file)])
            code, out, _, meta = self._stage("alterx", cmd, budget)
            out = self._read_stage_file(out_file, out)
        pipeline.append(meta)
        if code not in self.success_exit_codes:
            warnings.append(
                f"alterx æŽ’åˆ—ç”Ÿæˆå¤±è´¥ï¼ˆexit={code}ï¼‰ï¼Œå·²å›žé€€ä»…ä½¿ç”¨è¢«åŠ¨æžšä¸¾ç§å­"
            )
            return []
        domain_suffix = f".{domain}"
        results: list[str] = []
        seen: set[str] = set()
        for line in self._unique_lines(out):
            host = _host_only(line)
            if not host or not _SAFE_HOST_RE.match(host) or " " in host:
                continue
            if domain_suffix and not host.endswith(domain_suffix):
                continue
            if host in seen:
                continue
            seen.add(host)
            results.append(host)
            if len(results) >= max_permutations:
                break
        meta["count"] = len(results)
        return results

    def _resolve_hosts(
        self,
        domain: str,
        candidates: list[str],
        args: dict[str, Any],
        ctx: ToolContext,
        deadline: float,
        pipeline: list[dict[str, Any]],
        warnings: list[str],
    ) -> tuple[list[str], list[dict[str, Any]]]:
        cfg = load_toolchain_config(ctx)
        requested = (
            str(
                args.get("resolver_tool")
                or get_section(cfg, "asset_discover").get("resolver_tool")
                or "auto"
            )
            .strip()
            .lower()
        )
        if requested not in {"auto", "dnsx", "puredns", "none"}:
            requested = "auto"
        if requested == "none" or not candidates:
            pipeline.append({"stage": "dns", "status": "skipped", "reason": "disabled"})
            return candidates, []

        use_puredns = requested == "puredns"
        if requested == "auto":
            use_puredns = self._bin("dnsx") is None and self._bin("puredns") is not None

        wildcard_ips: set[str] = set()
        if bool(args.get("wildcard_filter", True)) and not use_puredns:
            wildcard_ips = self._wildcard_ips(domain, args, ctx)

        if not use_puredns:
            if self._bin("dnsx") is None:
                if self._bin("puredns") is None:
                    warnings.append(
                        "dnsx/puredns å‡æœªå®‰è£…ï¼Œè·³è¿‡ä¸»åŠ¨è§£æžï¼ˆdeep_mode ä»…åšæŽ’åˆ—æ‰©é¢ï¼‰"
                    )
                    pipeline.append(
                        {"stage": "dnsx", "status": "skipped", "reason": "binary_missing"}
                    )
                    return candidates, []
                use_puredns = True
            else:
                budget = min(_STAGE_TIMEOUTS["dnsx"], deadline - time.monotonic())
                if budget <= 5:
                    pipeline.append(
                        {"stage": "dnsx", "status": "skipped", "reason": "budget_exhausted"}
                    )
                    return candidates, []
                with tool_tempdir(ctx, prefix="dnsx-") as tmp:
                    hosts_file = Path(tmp) / "hosts.txt"
                    out_file = Path(tmp) / "dnsx.jsonl"
                    hosts_file.write_text("\n".join(candidates) + "\n", encoding="utf-8")
                    cmd = self.build_dnsx_command(hosts_file, args, ctx)
                    cmd.extend(["-o", str(out_file)])
                    code, out, _, meta = self._stage("dnsx", cmd, budget)
                    out = self._read_stage_file(out_file, out)
                records = self._parse_dnsx_jsonl(out) if code in self.success_exit_codes else []
                if code not in self.success_exit_codes:
                    warnings.append(
                        f"dnsx è§£æžå¤±è´¥ï¼ˆexit={code}ï¼‰ï¼Œå·²å›žé€€æœªè§£æžå€™é€‰åˆ—è¡¨"
                    )
                    pipeline.append(meta)
                    return candidates, []
                filtered: list[dict[str, Any]] = []
                wildcard_dropped = 0
                for record in records:
                    ips = set(record["a"]) | set(record["aaaa"])
                    if wildcard_ips and ips and not record["cname"] and ips.issubset(wildcard_ips):
                        wildcard_dropped += 1
                        continue
                    filtered.append(record)
                meta["count"] = len(filtered)
                meta["wildcard_filtered"] = wildcard_dropped
                meta["wildcard_baseline_ips"] = len(wildcard_ips)
                pipeline.append(meta)
                return [r["host"] for r in filtered], filtered

        # puredns 分支
        if self._bin("puredns") is None:
            warnings.append("puredns æœªå®‰è£…ï¼Œè·³è¿‡ä¸»åŠ¨è§£æž")
            pipeline.append({"stage": "puredns", "status": "skipped", "reason": "binary_missing"})
            return candidates, []
        if (
            resolve_binary("massdns") is None
            and not str(get_section(cfg, "puredns").get("massdns_path") or "").strip()
        ):
            if self._bin("dnsx") is None:
                warnings.append(
                    "puredns ç¼ºå°‘ massdns ä¾èµ–ä¸” dnsx ä¸å¯ç”¨ï¼Œè·³è¿‡ä¸»åŠ¨è§£æžï¼ˆå¯é…ç½® puredns.massdns_pathï¼‰"
                )
                pipeline.append(
                    {"stage": "puredns", "status": "skipped", "reason": "massdns_missing"}
                )
                return candidates, []
            warnings.append(
                "puredns å·²å®‰è£…ä½†ç¼ºå°‘ massdns ä¾èµ–ï¼ˆWindows éœ€æ‰‹åŠ¨æž„å»ºï¼‰ï¼Œå·²è‡ªåŠ¨å›žé€€ dnsx"
            )
            args = dict(args)
            args["resolver_tool"] = "dnsx"
            return self._resolve_hosts(domain, candidates, args, ctx, deadline, pipeline, warnings)

        budget = min(_STAGE_TIMEOUTS["puredns"], deadline - time.monotonic())
        if budget <= 5:
            pipeline.append({"stage": "puredns", "status": "skipped", "reason": "budget_exhausted"})
            return candidates, []
        with tool_tempdir(ctx, prefix="puredns-") as tmp:
            hosts_file = Path(tmp) / "hosts.txt"
            out_file = Path(tmp) / "resolved.txt"
            hosts_file.write_text("\n".join(candidates) + "\n", encoding="utf-8")
            cmd = self.build_puredns_command(hosts_file, out_file, args, ctx)
            code, out, _, meta = self._stage("puredns", cmd, budget)
            resolved_text = (
                out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else out
            )
        if code not in self.success_exit_codes:
            warnings.append(f"puredns è§£æžå¤±è´¥ï¼ˆexit={code}ï¼‰ï¼Œå·²å›žé€€æœªè§£æžå€™é€‰åˆ—è¡¨")
            pipeline.append(meta)
            return candidates, []
        records = self._parse_plain_hosts(resolved_text, domain)
        meta["count"] = len(records)
        pipeline.append(meta)
        return [r["host"] for r in records], records

    def _probe_http_batch(
        self,
        *,
        args: dict[str, Any],
        ctx: ToolContext,
        domain: str,
        probe_hosts: list[str],
        probe_total: int,
        probe_offset: int,
        all_seeds: list[str],
        all_resolved: list[str],
        base_res: dict[str, Any],
        pipeline: list[dict[str, Any]],
        deadline: float,
    ) -> dict[str, Any]:
        base_res["probe_offset"] = probe_offset
        base_res["probe_total"] = probe_total
        base_res["probe_returned"] = len(probe_hosts)
        base_res["probe_next_offset"] = probe_offset + len(probe_hosts)
        base_res["probe_has_more"] = probe_offset + len(probe_hosts) < probe_total
        if not probe_hosts:
            base_res.update(
                {
                    "live_count": 0,
                    "live_assets": [],
                    "findings_count": 0,
                    "assets_persisted": self._persist_inventory(
                        ctx, domain, all_seeds, all_resolved, []
                    ),
                    "note": "probe_offset 已超过已解析主机总数，无待探测主机",
                }
            )
            return base_res

        budget = min(_STAGE_TIMEOUTS["httpx"], deadline - time.monotonic())
        if budget <= 5:
            pipeline.append({"stage": "httpx", "status": "skipped", "reason": "budget_exhausted"})
            persisted = self._persist_inventory(ctx, domain, all_seeds, all_resolved, [])
            base_res.update(
                {
                    "live_count": 0,
                    "live_assets": [],
                    "findings_count": 0,
                    "assets_persisted": persisted,
                }
            )
            return base_res

        with tool_tempdir(ctx, prefix="httpx-") as tmp:
            httpx_out = Path(tmp) / "httpx.jsonl"
            httpx_cmd = self.build_httpx_command(args, ctx)
            httpx_cmd.extend(["-o", str(httpx_out)])
            code2, out2, err2, meta2 = self._stage(
                "httpx",
                httpx_cmd,
                budget,
                input_text="\n".join(probe_hosts) + "\n",
            )
            out2 = self._read_stage_file(httpx_out, out2)
        parsed = self.parse_jsonl_output(code2, out2, err2, limit=100000)
        all_live = [self._redact_asset(item) for item in parsed.get("findings", [])]
        # 通配泛解析会制造几十上百个同页面"资产"，先折叠再排名和落库
        all_live, wildcard_folded = collapse_wildcard_clusters(all_live)
        meta2["wildcard_folded"] = len(wildcard_folded)
        live_total = len(all_live)
        ranked_live = rank_live_assets(all_live)
        live_assets = ranked_live[:50]
        meta2["count"] = live_total
        pipeline.append(meta2)

        persisted = self._persist_inventory(ctx, domain, all_seeds, all_resolved, all_live)
        # 只有「真的拿到 HTTP 响应」的主机才能标 live。
        # 旧实现用的是聚合值 `live_total`：只要这一批里有一台活，整批 probe_hosts 都被
        # 写成 probe_status=live —— 超时（exit 124）或部分失败时，几千条从未发过请求的
        # 主机就这样被标成"已探活"，之后 probe_from_inventory 的 eligible 判定也跟着失真。
        if ctx.engagement_id and probe_hosts:
            live_hosts_now = {_asset_host(item) for item in all_live if _asset_host(item)}
            probed_live = [h for h in probe_hosts if h in live_hosts_now]
            probed_dead = [h for h in probe_hosts if h not in live_hosts_now]
            completed = code2 in self.success_exit_codes
            with contextlib.suppress(sqlite3.Error):
                if probed_live:
                    ctx.db.mark_hosts_probed(
                        engagement_id=ctx.engagement_id,
                        hosts=probed_live,
                        probe_status="live",
                    )
                # 超时/失败时其余主机保持"未探测"，不要伪造成 no_http，更不要写 live
                if completed and probed_dead:
                    ctx.db.mark_hosts_probed(
                        engagement_id=ctx.engagement_id,
                        hosts=probed_dead,
                        probe_status="no_http",
                    )
            meta2["probe_status_assigned"] = {
                "live": len(probed_live),
                "no_http": len(probed_dead) if completed else 0,
                "left_unprobed": 0 if completed else len(probed_dead),
            }

        res: dict[str, Any] = dict(base_res)
        res.update(
            {
                "status": parsed["status"],
                "exit_code": code2,
                "live_count": live_total,
                "live_assets_total": live_total,
                "live_assets": live_assets,
                "live_assets_truncated": live_total > len(live_assets),
                "findings_count": live_total,
                "assets_persisted": persisted,
                "pipeline": pipeline,
            }
        )
        if parsed.get("output"):
            res["output"] = parsed["output"]
        if parsed["status"] == "success" and live_assets:
            hint_targets = self._prioritize_edge_targets(live_assets)
            if hint_targets:
                res["next_tool_hints"] = [
                    {
                        "tool": "js_api_extract",
                        "reason": (
                            "检测到存活 Web/边缘主机，请优先对高价值边缘主机执行 js_api_extract "
                            "提取前端 .js/.map 中的真实路由与硬编码配置，避免直接用 http_replay 瞎猜路径。"
                        ),
                        "targets": hint_targets,
                    },
                    {
                        "tool": "param_probe",
                        "reason": (
                            "对已存活资产启用 param_probe(deep_scan=true) 做 ffuf 路径测绘与 arjun "
                            "隐藏参数发现，可覆盖 JS 中未引用的真实 API 端点。"
                        ),
                        "targets": hint_targets[:3],
                    },
                ]
        return res

    # --------------------------------------------------------------------- run
    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        err = self.validate_args(args, ctx)
        if err:
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": err}

        cfg = load_toolchain_config(ctx)
        asset_cfg = get_section(cfg, "asset_discover")
        domain = str(args.get("domain") or "").strip().lower()
        policy = policy_for_engagement(ctx)
        if policy.host_excluded(domain):
            return blocked_result(
                self.name,
                f"excluded host: {domain}",
                domain=domain,
                engagement_id=ctx.engagement_id,
            )
        probe_http = bool(args.get("probe_http", True))
        deep_mode = bool(args.get("deep_mode", asset_cfg.get("deep_mode_default", False)))
        try:
            max_hosts = max(1, min(2000, int(args.get("max_hosts", 1000))))
        except (TypeError, ValueError):
            max_hosts = 1000
        try:
            max_dns_hosts = max(1, min(50000, int(args.get("max_dns_hosts", 25000))))
        except (TypeError, ValueError):
            max_dns_hosts = 25000
        try:
            probe_offset = max(0, min(50000, int(args.get("probe_offset", 0))))
        except (TypeError, ValueError):
            probe_offset = 0
        probe_from_inventory = bool(args.get("probe_from_inventory", False))
        probe_unprobed = bool(args.get("probe_unprobed", True))
        try:
            min_probe_score = max(-100, min(1000, int(args.get("min_probe_score", 100))))
        except (TypeError, ValueError):
            min_probe_score = 100
        try:
            max_permutations = max(
                1,
                min(
                    10000,
                    int(args.get("max_permutations", asset_cfg.get("max_permutations", 2000))),
                ),
            )
        except (TypeError, ValueError):
            max_permutations = 2000
        timeout = self.get_timeout(args)
        deadline = time.monotonic() + timeout

        pipeline: list[dict[str, Any]] = []
        warnings: list[str] = []

        if probe_from_inventory:
            if not ctx.engagement_id:
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error": "probe_from_inventory 需要 engagement_id（先跑一次 asset_discover 落盘）",
                }
            try:
                rows, total = ctx.db.list_probe_hosts(
                    engagement_id=ctx.engagement_id,
                    root_domain=domain,
                    offset=probe_offset,
                    limit=max_hosts,
                    unprobed_only=probe_unprobed,
                    min_score=min_probe_score,
                )
            except sqlite3.Error as exc:
                return {
                    "status": "error",
                    "tool": self.name,
                    "exit_code": 2,
                    "error": f"读取 asset_inventory 失败: {exc}",
                }
            probe_hosts = [
                str(row["value"])
                for row in rows
                if not policy.host_excluded(str(row["value"]))
                and not PARKED.is_parked(ctx.engagement_id, str(row["value"]))
            ]
            pipeline.append(
                {
                    "stage": "inventory",
                    "status": "ok",
                    "offset": probe_offset,
                    "count": len(probe_hosts),
                    "eligible_total": total,
                    "unprobed_only": probe_unprobed,
                }
            )
            base_res: dict[str, Any] = {
                "status": "success",
                "tool": self.name,
                "domain": domain,
                "mode": "inventory_probe",
                "deep_mode": False,
                "exit_code": 0,
                "seeds_count": 0,
                "seeds_total": 0,
                "permutations_count": 0,
                "resolved_count": total,
                "subdomains_count": total,
                "subdomains": [],
                "subdomains_truncated": total > 100,
                "pipeline": pipeline,
                "warnings": warnings,
            }
            result = self._probe_http_batch(
                args=args,
                ctx=ctx,
                domain=domain,
                probe_hosts=probe_hosts,
                probe_total=total,
                probe_offset=probe_offset,
                all_seeds=[],
                all_resolved=probe_hosts,
                base_res=base_res,
                pipeline=pipeline,
                deadline=deadline,
            )
            # inventory 模式每次只取“尚未探测”的下一批，下一批仍从 offset=0 开始
            result["probe_next_offset"] = 0
            return result

        with tool_tempdir(ctx, prefix="subfinder-") as tmp:
            subfinder_out = Path(tmp) / "subdomains.txt"
            subfinder_cmd = self.build_command(args, ctx)
            subfinder_cmd.extend(["-o", str(subfinder_out)])
            code1, out1, err1, meta1 = self._stage(
                "subfinder", subfinder_cmd, min(_STAGE_TIMEOUTS["subfinder"], timeout)
            )
            out1 = self._read_stage_file(subfinder_out, out1)
        pipeline.append(meta1)
        if code1 not in self.success_exit_codes:
            return {
                "status": "error",
                "tool": self.name,
                "stage": "subfinder",
                "domain": domain,
                "exit_code": code1,
                "output": "\n".join(t.strip() for t in self._unique_lines(f"{out1}\n{err1}"))[
                    : self.max_output_chars
                ],
                "pipeline": pipeline,
            }

        seeds: list[str] = []
        seen_seeds: set[str] = set()
        for line in self._unique_lines(out1):
            host = _host_only(line)
            if not host or not _SAFE_HOST_RE.match(host):
                continue
            if host in seen_seeds:
                continue
            seen_seeds.add(host)
            seeds.append(host)
        meta1["count"] = len(seeds)
        policy_excluded_seeds = 0
        if policy.enabled:
            kept_seeds: list[str] = []
            for host in seeds:
                if policy.host_excluded(host):
                    policy_excluded_seeds += 1
                    continue
                kept_seeds.append(host)
            seeds = kept_seeds
        all_seeds = list(seeds)
        seeds = rank_hosts(all_seeds)[:max_dns_hosts]
        pipeline[0]["seeds_kept"] = len(seeds)
        pipeline[0]["seeds_total"] = len(all_seeds)
        pipeline[0]["max_dns_hosts"] = max_dns_hosts

        permutations: list[str] = []
        dns_records: list[dict[str, Any]] = []
        resolved_hosts: list[str] = list(seeds)
        if deep_mode and seeds:
            permutations = self._run_alterx(
                domain, seeds, max_permutations, deadline, ctx, pipeline, warnings
            )
            candidates: list[str] = []
            seen: set[str] = set()
            for host in [*seeds, *permutations]:
                if host and host not in seen:
                    seen.add(host)
                    candidates.append(host)
            candidates = candidates[:max_dns_hosts]
            resolved, dns_records = self._resolve_hosts(
                domain, candidates, args, ctx, deadline, pipeline, warnings
            )
            if resolved:
                resolved_hosts = [h for h in dict.fromkeys(resolved) if h]
            else:
                warnings.append("ä¸»åŠ¨è§£æžæœªè¿”å›žå­˜æ´»åŸŸåï¼Œå·²å›žé€€ä»…æŽ¢æµ‹è¢«åŠ¨æžšä¸¾ç§å­")
                resolved_hosts = list(seeds)

        all_resolved = rank_hosts(list(dict.fromkeys(resolved_hosts)))
        probe_hosts = all_resolved[probe_offset : probe_offset + max_hosts]

        base_res: dict[str, Any] = {
            "status": "success",
            "tool": self.name,
            "domain": domain,
            "deep_mode": deep_mode,
            "exit_code": 0,
            "seeds_count": len(seeds),
            "seeds_total": len(all_seeds),
            "seeds_truncated": len(all_seeds) > len(seeds),
            "max_dns_hosts": max_dns_hosts,
            "policy_excluded_seeds": policy_excluded_seeds,
            "permutations_count": len(permutations),
            "resolved_count": sum(
                1 for r in dns_records if r.get("a") or r.get("aaaa") or r.get("cname")
            ),
            "subdomains_count": len(all_resolved),
            "subdomains": all_resolved[:100],
            "subdomains_truncated": len(all_resolved) > 100,
            "pipeline": pipeline,
            "warnings": warnings,
        }
        if dns_records:
            base_res["dns_records"] = dns_records[:_MAX_DNS_RECORDS_IN_OUTPUT]
            base_res["dns_records_truncated"] = len(dns_records) > _MAX_DNS_RECORDS_IN_OUTPUT

        if not probe_http or not all_resolved:
            persisted = self._persist_inventory(ctx, domain, all_seeds, all_resolved, [])
            base_res.update(
                {
                    "live_count": 0,
                    "live_assets": [],
                    "findings_count": len(all_resolved),
                    "assets_persisted": persisted,
                    "probe_offset": probe_offset,
                    "probe_total": len(all_resolved),
                    "probe_returned": 0,
                    "probe_next_offset": probe_offset,
                    "probe_has_more": False,
                }
            )
            if not all_resolved:
                base_res["status"] = "success"
                base_res["note"] = "未发现可探测主机（被动枚举与主动解析均为空）"
            return base_res

        return self._probe_http_batch(
            args=args,
            ctx=ctx,
            domain=domain,
            probe_hosts=probe_hosts,
            probe_total=len(all_resolved),
            probe_offset=probe_offset,
            all_seeds=all_seeds,
            all_resolved=all_resolved,
            base_res=base_res,
            pipeline=pipeline,
            deadline=deadline,
        )

    def _persist_inventory(
        self,
        ctx: ToolContext,
        domain: str,
        seed_hosts: list[str],
        resolved_hosts: list[str],
        live_assets: list[dict[str, Any]],
    ) -> int:
        """Persist ALL discovered hosts/live assets (not just the top 50 display), for paging."""
        if not ctx.engagement_id:
            return 0
        assets: list[dict[str, Any]] = []
        for host in seed_hosts:
            assets.append(
                {
                    "asset_type": "host",
                    "value": host,
                    "score": host_priority(host),
                    "source_tool": self.name,
                    "metadata": {"kind": "discovered"},
                }
            )
        for host in resolved_hosts:
            assets.append(
                {
                    "asset_type": "host",
                    "value": host,
                    "resolved": True,
                    "score": host_priority(host),
                    "source_tool": self.name,
                    "metadata": {"kind": "resolved"},
                }
            )
        for item in live_assets:
            url = str(item.get("url") or item.get("input") or "").strip()
            if not url:
                continue
            host = str(item.get("host") or "")
            status = int(item.get("status_code") or 0)
            score = host_priority(host or url)
            if status in {200, 201, 401, 403}:
                score += 50
            elif 300 <= status < 400:
                score += 25
            assets.append(
                {
                    "asset_type": "url",
                    "value": url,
                    "status_code": status,
                    "title": item.get("title") or "",
                    "tech": item.get("tech") or [],
                    "score": score,
                    "source_tool": self.name,
                    "metadata": {
                        "host": host,
                        "ip": item.get("ip") or "",
                        "cname": item.get("cname") or "",
                    },
                }
            )
        try:
            return ctx.db.upsert_inventory_assets(
                engagement_id=ctx.engagement_id,
                root_domain=domain,
                assets=assets,
                source_tool=self.name,
            )
        except (sqlite3.Error, ValueError):
            return 0

    def _prioritize_edge_targets(self, live_assets: list[dict[str, Any]]) -> list[str]:
        all_urls: list[str] = []
        edge_urls: list[str] = []
        for item in live_assets:
            if not isinstance(item, dict):
                continue
            raw_val = str(item.get("url") or item.get("input") or item.get("host") or "").strip()
            if not raw_val:
                continue
            cleaned = self.redact_text(raw_val)
            if not cleaned:
                continue
            if cleaned not in all_urls:
                all_urls.append(cleaned)
            low = cleaned.lower()
            if any(kw in low for kw in _EDGE_HOST_KEYWORDS) and cleaned not in edge_urls:
                edge_urls.append(cleaned)
        ordered = edge_urls + [u for u in all_urls if u not in edge_urls]
        return ordered[:5]
