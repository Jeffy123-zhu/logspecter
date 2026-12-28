"""Batch subdomain enumeration and httpx ingestion.

Why this exists
---------------
Per-domain scanning is the slow path: one cold start per root, and the HTTP prober ends up
spending almost all of its time on names that do not resolve. The fast path is a single
pipeline over the whole root list, with a **DNS resolution stage in the middle** so the HTTP
prober only ever sees hosts that actually exist.

    subfinder  (one run, all roots)
        -> dnsx  (bulk resolve; drops NXDOMAIN — this is the 10-50x speedup)
        -> httpx (only resolvable hosts, filtered status codes)
        -> asset_inventory (wildcard-catch-all collapsing applied)

Every stage is a plain CLI so it can be resumed or swapped; nothing here reimplements the
probers.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

#: 常见多段公共后缀，避免 co.uk / com.au 之类被当成根域
_TWO_LABEL_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "or.jp",
    "co.nz",
    "com.br",
    "com.cn",
    "com.hk",
    "co.in",
    "com.sg",
    "com.mx",
    "co.za",
    "com.tr",
    "com.tw",
    "co.kr",
}

#: 值得保留的响应码：401/403 说明有鉴权面，301/302 说明有跳转面，404 只会制造噪声
DEFAULT_MATCH_CODES = "200,201,202,204,301,302,307,401,403,405,500"


def registrable(host: str) -> str:
    labels = [p for p in (host or "").lower().strip(".").split(".") if p]
    if len(labels) < 2:
        return host or ""
    if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def which(binary: str) -> str | None:
    found = shutil.which(binary)
    if found:
        return found
    # Go 安装的二进制默认落在 ~/go/bin
    candidate = Path.home() / "go" / "bin" / (binary + (".exe" if sys.platform == "win32" else ""))
    return str(candidate) if candidate.exists() else None


def _run(
    cmd: list[str], *, label: str, timeout: int | None = None, tmpdir: Path | None = None
) -> int:
    printable = " ".join(cmd[:6]) + (" ..." if len(cmd) > 6 else "")
    print(f"  [{label}] {printable}")
    started = time.time()
    env = dict(os.environ)
    # 沙箱/受限环境里 %TEMP% 可能不可写，projectdiscovery 的工具会在里面建工作目录并直接失败
    # （dnsx: "mkdir %TEMP%\dnsx...: Access is denied"）。统一指到本次 workdir 下。
    if tmpdir is not None:
        try:
            tmpdir.mkdir(parents=True, exist_ok=True)
            env["TEMP"] = str(tmpdir)
            env["TMP"] = str(tmpdir)
            env["TMPDIR"] = str(tmpdir)
        except OSError:
            pass
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, errors="replace", env=env
        )
    except subprocess.TimeoutExpired:
        print(f"  [{label}] TIMEOUT after {timeout}s")
        return 124
    if proc.returncode not in (0,):
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-2:]
        print(f"  [{label}] exit={proc.returncode} {tail}")
    print(f"  [{label}] done in {time.time() - started:.1f}s")
    return proc.returncode


def count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return sum(1 for line in fh if line.strip())


def seed_domains(path: Path, roots: list[str]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    clean = sorted({r.strip().lower() for r in roots if r.strip()})
    path.write_text("\n".join(clean) + "\n", encoding="utf-8")
    return len(clean)


def import_httpx_jsonl(
    jsonl: Path,
    db_path: Path,
    engagement_id: str,
    *,
    apply: bool = False,
    threshold: int = 5,
) -> dict[str, Any]:
    """把 httpx `-json` 输出写进 asset_inventory，含通配 catch-all 折叠。"""
    from logspecter.platform.tools_ext.asset_discover import (
        collapse_wildcard_clusters,
        host_priority,
    )

    rows: list[dict[str, Any]] = []
    for line in jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)

    assets: list[dict[str, Any]] = []
    for obj in rows:
        url = str(obj.get("url") or obj.get("input") or "").strip()
        host = str(obj.get("host") or "").strip().lower()
        if not host:
            raw = url.split("://")[-1] if "://" in url else url
            host = raw.split("/")[0].split(":")[0].lower()
        if not host:
            continue
        status = int(obj.get("status_code") or 0)
        score = host_priority(host)
        if status in {200, 201, 401, 403}:
            score += 50
        elif 300 <= status < 400:
            score += 25
        elif status >= 500:
            score += 10
        assets.append(
            {
                "asset_type": "url" if url else "host",
                "value": url or host,
                "host": host,
                "status_code": status,
                "title": obj.get("title") or "",
                "tech": obj.get("tech") or [],
                "score": score,
                "metadata": {
                    "host": host,
                    "ip": obj.get("host_ip") or "",
                    "cname": obj.get("cname") or "",
                    "cdn_name": obj.get("cdn_name") or "",
                    "webserver": obj.get("webserver") or "",
                    "source": "httpx-import",
                },
            }
        )

    prepared = [
        {"url": a["value"], "status_code": a["status_code"], "title": a["title"]} for a in assets
    ]
    kept, folded = collapse_wildcard_clusters(prepared, threshold=threshold)
    keep_vals = {(k.get("url") or "").lower() for k in kept}
    after = [a for a in assets if a["value"].lower() in keep_vals]

    summary: dict[str, Any] = {
        "parsed": len(rows),
        "usable": len(assets),
        "after_wildcard": len(after),
        "wildcard_folded": len(folded),
        "distinct_roots": len({registrable(a["host"]) for a in after}),
        "written": 0,
    }
    if not apply:
        return summary

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA temp_store=MEMORY")
    written = 0
    for a in after:
        try:
            conn.execute(
                """INSERT INTO asset_inventory
                   (engagement_id, root_domain, asset_type, value, status_code, title,
                    tech_json, source_tool, score, metadata_json, resolved, probe_status,
                    created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,1,'live',datetime('now'),datetime('now'))
                   ON CONFLICT(engagement_id, asset_type, value) DO UPDATE SET
                     status_code=excluded.status_code,
                     title=excluded.title,
                     tech_json=excluded.tech_json,
                     score=excluded.score,
                     metadata_json=excluded.metadata_json,
                     probe_status='live',
                     updated_at=excluded.updated_at""",
                (
                    engagement_id,
                    registrable(a["host"]),
                    a["asset_type"],
                    a["value"],
                    a["status_code"],
                    a["title"],
                    json.dumps(a["tech"], ensure_ascii=False),
                    "httpx-import",
                    a["score"],
                    json.dumps(a["metadata"], ensure_ascii=False),
                ),
            )
            written += 1
        except sqlite3.Error:
            continue
    conn.commit()
    summary["written"] = written
    summary["engagement_total"] = conn.execute(
        "SELECT COUNT(*) FROM asset_inventory WHERE engagement_id = ?", (engagement_id,)
    ).fetchone()[0]
    conn.close()
    return summary


def dns_wildcard_filter(
    resolved_file: Path,
    workdir: Path,
    roots: list[str],
    *,
    probes_per_root: int = 3,
    hosts_out: Path | None = None,
) -> tuple[int, int]:
    """剔除通配 DNS 造成的假解析。

    这是批量提速的真正关键，不是 httpx 参数。nasa.gov 这类根域开了 ``*.nasa.gov``，
    随便编一个名字都能解析，于是 dnsx 报出十几万「已解析」主机，httpx 只能一台台等超时。

    做法：对每个根域各编 ``probes_per_root`` 个必然不存在的随机名，解析出它们的 IP 集合
    作为通配基线；凡是 IP 集合落在基线里的主机一律丢弃。

    返回 (保留数, 丢弃数)。
    """
    dnsx = which("dnsx")
    if not dnsx:
        return count_lines(resolved_file), 0

    import secrets

    probe_file = workdir / "wildcard_probes.txt"
    probe_out = workdir / "wildcard_probes.out"
    probes = []
    for root in roots:
        for _ in range(probes_per_root):
            probes.append(f"_lswc-{secrets.token_hex(6)}.{root.strip().lower()}")
    probe_file.write_text("\n".join(probes) + "\n", encoding="utf-8")

    _run(
        [dnsx, "-l", str(probe_file), "-silent", "-a", "-resp", "-o", str(probe_out)],
        label="dnsx-wildcard",
        timeout=300,
        tmpdir=workdir / ".tmp",
    )

    wildcard_ips: set[str] = set()
    if probe_out.exists():
        for line in probe_out.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            wildcard_ips.update(parts[1:])
    print(f"wildcard baseline: {len(wildcard_ips)} IPs from {len(probes)} random probes")
    if not wildcard_ips:
        return count_lines(resolved_file), 0

    # 需要每个主机的 IP 才能判断，重新用 -resp 跑一遍太贵；直接用第一次 dnsx 的
    # resolved.txt —— 它本身就是 -a -resp 输出（host IP...）。
    kept: list[str] = []
    dropped = 0
    for line in resolved_file.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if not parts:
            continue
        host, ips = parts[0], set(parts[1:])
        if ips and ips <= wildcard_ips:
            dropped += 1
            continue
        kept.append(host)
    resolved_file.write_text("\n".join(sorted(set(kept))) + "\n", encoding="utf-8")
    if hosts_out is not None and hosts_out.resolve() != resolved_file.resolve():
        hosts_out.write_text("\n".join(sorted(set(kept))) + "\n", encoding="utf-8")
    return len(set(kept)), dropped


#: 这些命名模式几乎从不开 HTTP，探活纯属浪费时间。实测 nasa.gov + smtp.com 的
#: 90,891 个已解析主机里，邮件投递面 12,064 + 动态反解 25,488 = 41.3%。
_NON_WEB_PATTERNS = (
    r"^(mailer|gate|mx|mail|smtpin|relay)\d*[.\-]",
    r"^[a-z0-9-]+\.(rs|sl)\.",
    r"^(dyn-|wcne-|wydn-|dhcp-|ppp-|dsl-|cpe-|static-?pool)",
    r"^(manzanita|garland|n1123535|10dlc)",
    r"^\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}",
)


def prune_non_web(hosts_file: Path, *, keep_all: bool = False) -> tuple[int, int]:
    """剔除几乎确定不开 HTTP 的主机，返回 (保留数, 丢弃数)。

    这是批量跑得快的最有效手段：不是调 httpx 参数，而是别把邮件节点和反解主机送进去。
    """
    if keep_all or not hosts_file.exists():
        return count_lines(hosts_file), 0
    import re

    patterns = [re.compile(p, re.IGNORECASE) for p in _NON_WEB_PATTERNS]
    kept: list[str] = []
    dropped = 0
    for line in hosts_file.read_text(encoding="utf-8", errors="replace").splitlines():
        host = line.strip()
        if not host:
            continue
        if any(p.search(host) for p in patterns):
            dropped += 1
            continue
        kept.append(host)
    hosts_file.write_text("\n".join(sorted(set(kept))) + "\n", encoding="utf-8")
    return len(set(kept)), dropped


def run_batch(
    roots: list[str],
    workdir: Path,
    *,
    db_path: Path | None = None,
    engagement_id: str = "",
    apply: bool = False,
    threads: int = 150,
    rate_limit: int = 600,
    timeout: int = 6,
    match_codes: str = DEFAULT_MATCH_CODES,
    skip_subfinder: bool = False,
) -> dict[str, Any]:
    """跑完整批量管线，返回各阶段计数。"""
    workdir.mkdir(parents=True, exist_ok=True)
    domains_file = workdir / "domains.txt"
    subs_file = workdir / "subs.txt"
    resolved_file = workdir / "resolved.txt"
    live_file = workdir / "live.jsonl"

    n_roots = seed_domains(domains_file, roots)
    print(f"roots            : {n_roots}")

    subfinder = which("subfinder")
    dnsx = which("dnsx")
    httpx = which("httpx")
    for name, path in (("subfinder", subfinder), ("dnsx", dnsx), ("httpx", httpx)):
        print(f"  {name:10s} {'OK' if path else 'MISSING'}  {path or ''}")
    if not httpx:
        raise SystemExit("httpx is required")

    if not skip_subfinder:
        if not subfinder:
            raise SystemExit(
                "subfinder missing (or pass --skip-subfinder with an existing subs.txt)"
            )
        _run(
            [subfinder, "-dL", str(domains_file), "-silent", "-o", str(subs_file)],
            label="subfinder",
            timeout=7200,
            tmpdir=workdir / ".tmp",
        )
    n_subs = count_lines(subs_file)
    print(f"subdomains       : {n_subs}")

    # 关键提速：先批量 DNS，只有解析成功的才交给 httpx
    raw_file = workdir / "resolved_raw.txt"  # dnsx -resp 原始输出（host + IP），通配过滤要用
    hosts_file = workdir / "resolved.txt"  # 纯主机名，喂给 httpx
    if dnsx and n_subs:
        _run(
            [dnsx, "-l", str(subs_file), "-silent", "-a", "-resp", "-o", str(raw_file)],
            label="dnsx",
            timeout=3600,
            tmpdir=workdir / ".tmp",
        )
        hosts = []
        for line in raw_file.read_text(encoding="utf-8", errors="replace").splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            if token:
                hosts.append(token)
        hosts_file.write_text("\n".join(sorted(set(hosts))) + "\n", encoding="utf-8")
        n_resolved = len(set(hosts))
        resolved_file = hosts_file
    else:
        print("  dnsx MISSING -> httpx will waste time on NXDOMAIN (expect 10-30x slower)")
        shutil.copyfile(subs_file, resolved_file)
        n_resolved = n_subs
    # 通配 DNS 过滤：这是提速的关键，不是 httpx 参数。
    # 必须基于 dnsx -resp 的原始输出（含 IP），纯主机名列表无法判断通配。
    n_kept, n_dropped = dns_wildcard_filter(
        raw_file if raw_file.exists() else resolved_file, workdir, roots, hosts_out=resolved_file
    )
    if n_dropped:
        print(f"wildcard-dropped : {n_dropped}  (kept {n_kept})")
        n_resolved = n_kept

    # 预筛：邮件节点与反解主机几乎不开 HTTP，送进 httpx 只是等超时
    n_kept2, n_pruned = prune_non_web(resolved_file)
    if n_pruned:
        print(f"non-web pruned   : {n_pruned}  (kept {n_kept2})")
        n_resolved = n_kept2
    print(f"resolvable       : {n_resolved}")

    if n_resolved:
        # 两阶段：先只做存活判定（不指纹、不 CDN 识别）。-tech-detect 和 -cdn 每台主机要发
        # 额外请求，在几万个大多超时的解析结果上这是主要成本。先廉价筛一遍，再只对活着的
        # 主机做指纹增强。
        fast_file = workdir / "live_fast.jsonl"
        _run(
            [
                httpx,
                "-l",
                str(resolved_file),
                "-silent",
                "-json",
                "-status-code",
                "-title",
                "-mc",
                match_codes,
                "-threads",
                str(threads),
                "-rate-limit",
                str(rate_limit),
                "-timeout",
                str(timeout),
                "-retries",
                "0",
                "-o",
                str(fast_file),
            ],
            label="httpx-fast",
            timeout=7200,
            tmpdir=workdir / ".tmp",
        )
        n_fast = count_lines(fast_file)
        print(f"alive (fast)     : {n_fast}")

        # 第二阶段：对活主机补指纹/CDN（数量已从数万降到数百，成本可忽略）
        alive_hosts = workdir / "alive.txt"
        seen: set[str] = set()
        for line in fast_file.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(obj.get("host") or obj.get("input") or "").strip()
            if host:
                seen.add(host)
        alive_hosts.write_text("\n".join(sorted(seen)) + "\n", encoding="utf-8")
        if seen:
            _run(
                [
                    httpx,
                    "-l",
                    str(alive_hosts),
                    "-silent",
                    "-json",
                    "-status-code",
                    "-title",
                    "-tech-detect",
                    "-cdn",
                    "-threads",
                    "50",
                    "-timeout",
                    str(timeout),
                    "-retries",
                    "1",
                    "-o",
                    str(live_file),
                ],
                label="httpx-enrich",
                timeout=3600,
                tmpdir=workdir / ".tmp",
            )
        else:
            live_file.write_text("", encoding="utf-8")
    n_live = count_lines(live_file)
    print(f"live responses   : {n_live}")

    result = {
        "roots": n_roots,
        "subdomains": n_subs,
        "resolvable": n_resolved,
        "live": n_live,
        "workdir": str(workdir),
    }
    if db_path and engagement_id and live_file.exists():
        summary = import_httpx_jsonl(live_file, db_path, engagement_id, apply=apply)
        result["import"] = summary
        print(f"import           : {json.dumps(summary, ensure_ascii=False)}")
    return result
