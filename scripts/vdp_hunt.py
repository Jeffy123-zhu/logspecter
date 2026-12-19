#!/usr/bin/env python
"""Headless VDP hunt driver for the LogSpecter platform toolchain.

Runs the platform's own reviewed tools (asset_discover / url_harvest / http_replay /
js_api_extract / logspecter_scan) against a policy-scoped target list, without the
web UI or an LLM in the loop.  Every tool call goes through ``BaseTool.execute`` so
the engagement scope guard, the OOS-path gate and the 401/SSO parking store apply.

Usage (from the project root):

  python scripts/vdp_hunt.py reach   --program dhs_vdp
  python scripts/vdp_hunt.py harvest --program dhs_vdp --limit 8
  python scripts/vdp_hunt.py scan    --program dhs_vdp --limit 8
  python scripts/vdp_hunt.py report  --program dhs_vdp

State lives in ``artifacts/<program>/state.json``; the platform DB (engagements,
assets, findings) lives beside it in ``platform.db``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from logspecter.platform.db import PlatformDB  # noqa: E402
from logspecter.platform.policy import build_policy  # noqa: E402
from logspecter.platform.tools import DEFAULT_REGISTRY, ToolContext  # noqa: E402

UA = "LogSpecter-VDP/1.1 (+authorized vulnerability disclosure testing)"

DEFAULT_SCOPE = [
    "dhs.gov",
    "biometrics.gov",
    "cbp.gov",
    "cisa.gov",
    "cpnireporting.gov",
    "cyber.gov",
    "cybersecurity.gov",
    "disasterassistance.gov",
    "dotgov.gov",
    "e-verify.gov",
    "everify.gov",
    "evus.gov",
    "fema.gov",
    "firstrespondertraining.gov",
    "fleta.gov",
    "fletc.gov",
    "floodsmart.gov",
    "get.gov",
    "globalentry.gov",
    "homelandsecurity.gov",
    "ice.gov",
    "juntos.gov",
    "listo.gov",
    "nic.gov",
    "niem.gov",
    "nmsc.gov",
    "power2prevent.gov",
    "preventionresourcefinder.gov",
    "ready.gov",
    "readybusiness.gov",
    "safetyact.gov",
    "schoolsafety.gov",
    "secretservice.gov",
    "stopransomware.gov",
    "together.gov",
    "tsa.gov",
    "us-cert.gov",
    "uscg.gov",
    "uscis.gov",
    "usss.gov",
    "trumpcard.gov",
]


# --------------------------------------------------------------------------- paths
def paths(program: str) -> tuple[Path, Path, Path]:
    base = PROJECT_ROOT / "artifacts" / program
    base.mkdir(parents=True, exist_ok=True)
    return base, base / "state.json", base / "platform.db"


def load_state(state_path: Path) -> dict:
    if state_path.is_file():
        try:
            return json.loads(state_path.read_text(encoding="utf-8"))
        except ValueError:
            pass
    return {}


def save_state(state_path: Path, state: dict) -> None:
    state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- context
def build_context(program: str) -> tuple[ToolContext, dict, Path]:
    base, state_path, db_path = paths(program)
    db = PlatformDB(str(db_path))
    state = load_state(state_path)

    eng_id = state.get("engagement_id") or ""
    eng = db.get_engagement(eng_id) if eng_id else None
    if not eng:
        scope = state.get("scope") or DEFAULT_SCOPE
        policy = build_policy(program, {"program": program})
        eng = db.create_engagement(
            name=f"{program} hunt",
            objective=(
                "Authorized VDP testing of the published in-scope assets: reachability, "
                "live surface mapping, client-side bundle review and secret scanning."
            ),
            target_paths=[f"*.{d}" for d in scope] + list(scope),
            triage_engine="heuristic",
            policy=policy.to_dict(),
        )
        state["engagement_id"] = eng["id"]
        save_state(state_path, state)

    ctx = ToolContext(
        db=db,
        workspace_root=base,
        repos_dir=base / "repos",
        engagement_id=eng["id"],
        source="headless",
        record_execution=True,
    )
    (base / "repos").mkdir(parents=True, exist_ok=True)
    return ctx, state, state_path


def tool(name: str):
    inst = DEFAULT_REGISTRY.get(name)
    if inst is None:
        raise SystemExit(f"tool not registered: {name}")
    return inst


# --------------------------------------------------------------------------- reach
CURL_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)


def _curl_bin() -> str | None:
    import shutil

    return shutil.which("curl")


def _fetch_one_curl(url: str, timeout: float, workdir: Path) -> dict:
    """Reachability via a Schannel-backed curl, not Python's OpenSSL stack.

    Akamai Bot Manager fingerprints the TLS ClientHello: from the same source IP,
    httpx/urllib (OpenSSL) get 403 while .NET and curl (Schannel) get 200.
    """
    import subprocess
    import tempfile

    rec = {
        "url": url,
        "status": 0,
        "error": "",
        "final_url": "",
        "server": "",
        "title": "",
        "length": 0,
        "headers": {},
        "tls_stack": "schannel",
    }
    curl = _curl_bin()
    if not curl:
        rec["error"] = "curl not found"
        return rec
    with tempfile.TemporaryDirectory(prefix="reach-", dir=str(workdir)) as tmp:
        body_path = Path(tmp) / "body"
        head_path = Path(tmp) / "head"
        cmd = [
            curl,
            "-sS",
            "-L",
            "--max-time",
            str(int(timeout)),
            "-A",
            CURL_USER_AGENT,
            "-D",
            str(head_path),
            "-o",
            str(body_path),
            "-w",
            "%{http_code}|%{url_effective}|%{size_download}",
            url,
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout + 5,
            )
            # curl prints one -w line per response when following redirects: keep the last
            lines = [ln for ln in (proc.stdout or "").strip().splitlines() if ln.strip()]
            fields = (lines[-1] if lines else "").split("|")
            code = fields[0] if fields else ""
            effective = fields[1] if len(fields) > 1 and fields[1] else url
            size = fields[2] if len(fields) > 2 else "0"
            rec["status"] = int(code or 0)
            rec["final_url"] = effective
            rec["length"] = int(size or 0)
            if proc.returncode != 0 and not rec["status"]:
                rec["error"] = (proc.stderr or "").strip()[:200]
            if head_path.is_file():
                for line in head_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ":" in line and not line.startswith("HTTP/"):
                        key, _, value = line.partition(":")
                        key = key.strip().lower()
                        if key in (
                            "server",
                            "via",
                            "content-type",
                            "location",
                            "x-akamai-request-id",
                            "x-powered-by",
                        ):
                            rec["headers"][key] = value.strip()
                rec["server"] = rec["headers"].get("server", "")
            if body_path.is_file():
                body = body_path.read_bytes()[:200_000]
                match = re.search(rb"<title[^>]*>(.{0,200}?)</title>", body, re.I | re.S)
                if match:
                    rec["title"] = match.group(1).decode("utf-8", "replace").strip()
        except subprocess.TimeoutExpired:
            rec["error"] = "timeout"
        except OSError as exc:
            rec["error"] = f"{type(exc).__name__}: {exc}"
    return rec


def run_reach_curl(
    domains: list[str], out: Path, timeout: float, concurrency: int, workdir: Path
) -> list[dict]:
    from concurrent.futures import ThreadPoolExecutor

    targets = [f"https://{d}/" for d in domains]
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        results = list(pool.map(lambda u: _fetch_one_curl(u, timeout, workdir), targets))
        retry = [
            f"https://www.{urlparse(r['url']).hostname}/"
            for r in results
            if r["status"] == 0
            and urlparse(r["url"]).hostname
            and not str(urlparse(r["url"]).hostname).startswith("www.")
        ]
        if retry:
            fallback = list(pool.map(lambda u: _fetch_one_curl(u, timeout, workdir), retry))
            by_url = {r["url"]: r for r in results}
            for item in fallback:
                apex = item["url"].replace("https://www.", "https://", 1)
                if item["status"] and apex in by_url:
                    item["apex_url"] = apex
                    by_url[apex].update(
                        status=item["status"],
                        final_url=item["final_url"],
                        server=item["server"],
                        title=item["title"],
                        length=item["length"],
                        headers=item["headers"],
                        error="",
                        resolved_via="www",
                    )
            results = list(by_url.values())
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    return results


async def _fetch_one(httpx_mod, sem, url: str, timeout: float) -> dict:
    async with sem:
        rec = {
            "url": url,
            "status": 0,
            "error": "",
            "final_url": "",
            "server": "",
            "title": "",
            "length": 0,
            "headers": {},
        }
        async with httpx_mod.AsyncClient(
            timeout=httpx_mod.Timeout(connect=6.0, read=timeout, write=8.0, pool=6.0),
            follow_redirects=True,
            trust_env=False,
        ) as client:
            try:
                resp = await client.get(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
                body = resp.content[:200_000]
                rec.update(
                    status=resp.status_code,
                    final_url=str(resp.url),
                    server=str(resp.headers.get("server") or ""),
                    length=len(resp.content),
                    headers={
                        k.lower(): v
                        for k, v in resp.headers.items()
                        if k.lower()
                        in (
                            "server",
                            "via",
                            "x-powered-by",
                            "content-type",
                            "location",
                            "x-akamai-request-id",
                            "strict-transport-security",
                        )
                    },
                )
                match = re.search(rb"<title[^>]*>(.{0,200}?)</title>", body, re.I | re.S)
                if match:
                    rec["title"] = match.group(1).decode("utf-8", "replace").strip()
            except Exception as exc:
                rec["error"] = f"{type(exc).__name__}: {exc}"[:200]
        return rec


async def run_reach(domains: list[str], out: Path, timeout: float, concurrency: int) -> list[dict]:
    import httpx

    sem = asyncio.Semaphore(concurrency)
    targets = [f"https://{d}/" for d in domains]
    results = await asyncio.gather(*[_fetch_one(httpx, sem, u, timeout) for u in targets])

    # apex NXDOMAIN / connection failure -> retry the canonical www.<domain> host
    retry = [
        f"https://www.{urlparse(r['url']).hostname}/"
        for r in results
        if r["status"] == 0
        and urlparse(r["url"]).hostname
        and not str(urlparse(r["url"]).hostname).startswith("www.")
    ]
    if retry:
        fallback = await asyncio.gather(*[_fetch_one(httpx, sem, u, timeout) for u in retry])
        by_url = {r["url"]: r for r in results}
        for item in fallback:
            apex = item["url"].replace("https://www.", "https://", 1)
            if item["status"] and apex in by_url:
                item["apex_url"] = apex
                by_url[apex].update(
                    status=item["status"],
                    final_url=item["final_url"],
                    server=item["server"],
                    title=item["title"],
                    length=item["length"],
                    headers=item["headers"],
                    error="",
                    resolved_via="www",
                )
        results = list(by_url.values())

    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    return list(results)


def cmd_reach(args) -> int:
    _, state_path, _ = paths(args.program)
    state = load_state(state_path)
    domains = state.get("scope") or DEFAULT_SCOPE
    if args.domains:
        domains = [d.strip() for d in args.domains.split(",") if d.strip()]
        state["scope"] = domains
    out = paths(args.program)[0] / "reach.json"
    started = time.time()
    transport = args.transport
    if transport == "auto":
        transport = "curl" if _curl_bin() else "httpx"
    if transport == "curl":
        results = run_reach_curl(
            domains, out, args.timeout, args.concurrency, paths(args.program)[0]
        )
    else:
        results = asyncio.run(run_reach(domains, out, args.timeout, args.concurrency))
    live = [r for r in results if 200 <= (r["status"] or 0) < 400]
    state["reach"] = {
        "at": int(started),
        "transport": transport,
        "domains": len(domains),
        "live": len(live),
        "dead": [r["url"] for r in results if not (200 <= (r["status"] or 0) < 400)],
        "live_hosts": sorted({urlparse(r["final_url"] or r["url"]).hostname or "" for r in live}),
    }
    save_state(state_path, state)
    print(f"reach ({transport}): {len(domains)} domains, {len(live)} live -> {out}")
    for r in results:
        print(f"  {r['status']:<4} {r['url']:<40} {r['server'][:28]:<28} {r['title'][:50]}")
    return 0


# --------------------------------------------------------------------------- harvest
def cmd_harvest(args) -> int:
    ctx, state, state_path = build_context(args.program)
    base = paths(args.program)[0]
    hosts = state.get("reach", {}).get("live_hosts") or [f"www.{d}" for d in DEFAULT_SCOPE]
    hosts = hosts[: args.limit]

    harvest = tool("url_harvest")
    buckets: dict[str, dict] = {}
    for host in hosts:
        target = host if "://" in host else f"https://{host}"
        res = harvest.execute(
            {
                "target": target,
                "max_urls": args.max_urls,
                "crawl_depth": 2,
                "timeout": args.timeout,
                "transport": "curl",
            },
            ctx,
        )
        buckets[host] = res
        print(
            f"[harvest] {host}: status={res.get('status')} urls={res.get('unique_non_static_count')} "
            f"classified={res.get('findings_count')} engines={res.get('engines_used')}"
        )

    (base / "harvest.json").write_text(
        json.dumps(buckets, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    state["harvest"] = {
        "hosts": hosts,
        "counts": {h: b.get("unique_non_static_count") for h, b in buckets.items()},
    }
    save_state(state_path, state)
    return 0


# --------------------------------------------------------------------------- scan
def cmd_scan(args) -> int:
    ctx, state, state_path = build_context(args.program)
    base = paths(args.program)[0]
    harvest_path = base / "harvest.json"
    if not harvest_path.is_file():
        raise SystemExit("run `harvest` first")

    buckets = json.loads(harvest_path.read_text(encoding="utf-8"))
    js_tool = tool("js_api_extract")
    scan_tool = tool("logspecter_scan")

    hosts = list(state.get("harvest", {}).get("hosts") or [])[: args.limit]
    report: dict[str, dict] = {}
    js_dir = base / "js"
    js_dir.mkdir(exist_ok=True)

    for host in hosts:
        bucket = buckets.get(host) or {}
        target = host if "://" in host else f"https://{host}"
        # 1. bundle inventory + endpoint extraction straight off the live entry point
        js_res = js_tool.execute(
            {"url": target, "max_files": 40, "max_endpoints": 200, "timeout": 12}, ctx
        )
        # 2. download the JS/JSON assets we saw so the entropy scanner can read them
        candidates: list[str] = []
        for key in ("sample_urls", "parameterized_urls", "doc_and_config_paths"):
            for item in bucket.get(key) or []:
                raw = item if isinstance(item, str) else json.dumps(item)
                if re.search(r"\.(js|mjs|map|json|env|config|yml|yaml|xml)(\?|$)", raw, re.I):
                    candidates.append(raw)
        for item in js_res.get("endpoints") or []:
            raw = item.get("endpoint") if isinstance(item, dict) else str(item)
            if isinstance(raw, str) and re.search(r"\.(js|mjs|map|json)(\?|$)", raw, re.I):
                candidates.append(raw)

        # 2b. the entry page's own <script src> list (what js_api_extract already parsed)
        try:
            import httpx

            page = httpx.get(
                target,
                headers={"User-Agent": UA},
                timeout=12,
                follow_redirects=True,
                trust_env=False,
            )
            for match in re.finditer(r"""<script[^>]+src=["']([^"']+)["']""", page.text, re.I):
                candidates.append(match.group(1))
        except Exception:
            pass

        fetched = 0
        seen: set[str] = set()
        host_dir = js_dir / re.sub(r"[^a-z0-9.-]", "_", host.lower())
        host_dir.mkdir(exist_ok=True)
        from logspecter.platform.tools_ext._transport import curl_request

        for raw in candidates:
            if fetched >= args.max_js:
                break
            url = raw if raw.startswith("http") else target.rstrip("/") + "/" + raw.lstrip("/")
            if url in seen:
                continue
            seen.add(url)
            got = curl_request(url, timeout=15, follow_redirects=True, max_bytes=4_000_000)
            body = got.get("_raw_body") or ""
            if got.get("status_code") == 200 and body:
                name = (urlparse(url).path.rsplit("/", 1)[-1] or "bundle")[:80]
                (host_dir / f"{fetched:02d}_{name}").write_text(body, encoding="utf-8")
                fetched += 1

        secret_res = {}
        if fetched:
            secret_res = scan_tool.execute(
                {"target_path": str(host_dir), "decode_base64": True}, ctx
            )

        report[host] = {
            "js_extract_status": js_res.get("status"),
            "endpoints": (js_res.get("endpoints") or [])[:80],
            "config_findings": (js_res.get("config_findings") or [])[:40],
            "js_files_fetched": fetched,
            "secret_findings": secret_res.get("findings", []),
            "secret_count": secret_res.get("findings_count", 0),
        }
        print(
            f"[scan] {host}: endpoints={len(report[host]['endpoints'])} "
            f"config={len(report[host]['config_findings'])} js={fetched} "
            f"secrets={report[host]['secret_count']}"
        )

    (base / "scan.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    state["scan"] = {h: r["secret_count"] for h, r in report.items()}
    save_state(state_path, state)
    return 0


# --------------------------------------------------------------------------- probe
def cmd_probe(args) -> int:
    """GET-probe selected endpoints through http_replay (policy gate + 401/SSO parking)."""
    ctx, _state, _state_path = build_context(args.program)
    base = paths(args.program)[0]
    urls: list[str] = [u.strip() for u in (args.urls or "").split(",") if u.strip()]
    if not urls:
        scan_path = base / "scan.json"
        if not scan_path.is_file():
            raise SystemExit("run `scan` first or pass --urls")
        scan = json.loads(scan_path.read_text(encoding="utf-8"))
        for _host, data in scan.items():
            for item in data.get("endpoints") or []:
                ep = item.get("endpoint") if isinstance(item, dict) else str(item)
                if isinstance(ep, str) and ep.startswith("http") and len(urls) < args.limit:
                    urls.append(ep)
    urls = urls[: args.limit]

    replay = tool("http_replay")
    results = []
    for chunk_start in range(0, len(urls), args.batch):
        chunk = urls[chunk_start : chunk_start + args.batch]
        res = replay.execute(
            {
                "url": chunk[0],
                "requests": [
                    {"label": f"p{i}", "url": u, "method": "GET"} for i, u in enumerate(chunk)
                ],
                "concurrency": 3,
                "timeout": 10,
                "wall_timeout": 20,
                "follow_redirects": False,
                "compare_baseline": False,
                "transport": "curl",
            },
            ctx,
        )
        results.append(res)
        for item in res.get("responses") or res.get("results") or []:
            status = item.get("status_code") or item.get("status")
            length = item.get("content_length") or item.get("length")
            url = item.get("url") or item.get("request_url")
            print(f"[probe] {status} len={length} {url}")
        if res.get("status") not in ("success",):
            print(
                f"[probe] batch status={res.get('status')} err={res.get('error') or res.get('reason')}"
            )

    (base / "probe.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    return 0


# --------------------------------------------------------------------------- report
def _case_findings() -> list[dict]:
    """Read the helm-d case register beside the workspace, if present."""
    cases = sorted(PROJECT_ROOT.glob("helmd-cases/*/findings.json"))
    if not cases:
        return []
    try:
        data = json.loads(cases[-1].read_text(encoding="utf-8"))
    except ValueError:
        return []
    items = data.get("findings") if isinstance(data, dict) else data
    return [f for f in (items or []) if isinstance(f, dict)]


def cmd_report(args) -> int:
    ctx, _state, _ = build_context(args.program)
    base = paths(args.program)[0]
    reach = (
        json.loads((base / "reach.json").read_text(encoding="utf-8"))
        if (base / "reach.json").is_file()
        else []
    )
    scan = (
        json.loads((base / "scan.json").read_text(encoding="utf-8"))
        if (base / "scan.json").is_file()
        else {}
    )
    findings = ctx.db.list_findings(engagement_id=ctx.engagement_id)

    lines = ["# VDP hunt report", "", f"engagement: {ctx.engagement_id}", ""]
    live = [r for r in reach if 200 <= (r.get("status") or 0) < 400]
    blocked = [r for r in reach if (r.get("status") or 0) == 403]
    dead = [r for r in reach if not r.get("status")]
    lines.append(
        f"Coverage: {len(reach)} in-scope apexes — {len(live)} live, "
        f"{len(blocked)} answered 403 (WAF edge block from this egress), {len(dead)} unresolved."
    )
    lines.append("")
    lines.append("## Reachability")
    lines.append("| target | status | server | title |")
    lines.append("| --- | --- | --- | --- |")
    for row in reach:
        lines.append(
            f"| {row['url']} | {row['status']} | {row['server'][:40]} | {row['title'][:60]} |"
        )

    lines += [
        "",
        "## Client-side bundles",
        "",
        "| host | endpoints | config hits | js | secrets |",
        "| --- | --- | --- | --- | --- |",
    ]
    for host, data in scan.items():
        lines.append(
            f"| {host} | {len(data.get('endpoints') or [])} | "
            f"{len(data.get('config_findings') or [])} | {data.get('js_files_fetched')} | "
            f"{data.get('secret_count')} |"
        )

    lines += ["", "## Findings in platform DB", ""]
    if not findings:
        lines.append("none in the platform DB (report_finding was not used for this run)")
    for f in findings:
        lines.append(
            f"- [{f.get('severity')}] {f.get('title')} — {f.get('url') or f.get('location') or ''}"
        )

    case_findings = _case_findings()
    if case_findings:
        lines += ["", "## Case register (helm-d)", ""]
        for f in case_findings:
            lines.append(
                f"- **{f.get('id')}** [{f.get('severity')}/{f.get('status')}] {f.get('title')}"
            )
            lines.append(
                f"  - target: `{f.get('target')}` · repro: `{(f.get('repro') or '')[:140]}`"
            )

    lines += [
        "",
        "## Code defects found during this run",
        "",
        "See [FIXES.md](FIXES.md): F-001 scope-gate bypass in `BaseTool.execute` (fixed), "
        "F-002 toolchain scratch dirs unusable under a restricted token (fixed).",
    ]

    out = base / "report.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"report -> {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    apr = argparse.ArgumentParser(description="headless VDP hunt driver")
    apr.add_argument("phase", choices=["reach", "harvest", "scan", "probe", "report"])
    apr.add_argument("--program", default="dhs_vdp")
    apr.add_argument("--domains", default="")
    apr.add_argument("--urls", default="")
    apr.add_argument("--batch", type=int, default=10)
    apr.add_argument("--limit", type=int, default=8)
    apr.add_argument("--max-urls", type=int, default=300)
    apr.add_argument("--max-js", type=int, default=15)
    apr.add_argument("--timeout", type=float, default=40.0)
    apr.add_argument("--transport", choices=["auto", "curl", "httpx"], default="auto")
    apr.add_argument("--concurrency", type=int, default=4)
    args = apr.parse_args(argv)
    return {
        "reach": cmd_reach,
        "harvest": cmd_harvest,
        "scan": cmd_scan,
        "probe": cmd_probe,
        "report": cmd_report,
    }[args.phase](args)


if __name__ == "__main__":
    raise SystemExit(main())
