"""Offline + local-loopback regression tests for the 8 new LogSpecter tools and no-LLM prescreen."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.server
import json
import plistlib
import socketserver
import struct
import threading
import zipfile
from pathlib import Path

import pytest

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolRunner
from logspecter.platform.tools_ext import cloud_bucket_enum as cbe
from logspecter.platform.tools_ext import injection_diff_probe as inj
from logspecter.platform.tools_ext import race_condition_probe as race
from logspecter.platform.tools_ext import retest_findings as retest
from logspecter.platform.tools_ext import subdomain_takeover_check as takeover
from logspecter.platform.tools_ext import ws_probe as wsp
from logspecter.platform.tools_ext.http_replay import load_httpx


def _runner(tmp_path: Path, name: str = "phase.db"):
    db = PlatformDB(tmp_path / name)
    return db, ToolRunner(db, tmp_path / "ws")


def test_cloud_bucket_enum_public_private_and_readonly(tmp_path, monkeypatch) -> None:
    httpx = load_httpx()
    methods: list[str] = []

    def handler(request):
        methods.append(request.method)
        host = request.url.host
        if host == "acme-public.s3.amazonaws.com":
            return httpx.Response(
                200,
                text="<?xml version='1.0'?><ListBucketResult><Name>acme-public</Name><Contents><Key>customers/demo.csv</Key></Contents><Contents><Key>backup/db.sql</Key></Contents></ListBucketResult>",
            )
        if host == "storage.googleapis.com" and "/b/acme-public/o" in str(request.url):
            return httpx.Response(
                200, json={"kind": "storage#objects", "items": [{"name": "public/hello.txt"}]}
            )
        if host == "acmepublic.blob.core.windows.net" and request.url.path.startswith("/public"):
            return httpx.Response(
                200,
                text="<EnumerationResults><Blobs><Blob><Name>reports/q1.pdf</Name></Blob></Blobs></EnumerationResults>",
            )
        if host == "acme-public.oss-cn-hangzhou.aliyuncs.com":
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
        return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

    monkeypatch.setattr(
        cbe.CloudBucketEnumTool,
        "_build_client",
        lambda self, *, timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=False
        ),
    )
    db, runner = _runner(tmp_path, "cloud.db")
    try:
        res = asyncio.run(
            runner.execute(
                "cloud_bucket_enum",
                {
                    "domain": "acme.com",
                    "extra_names": ["acme-public"],
                    "providers": ["s3", "gcs", "azure", "oss"],
                    "max_candidates": 12,
                    "timeout": 1,
                },
            )
        )
        assert res["status"] == "success", res
        assert res["public_count"] == 3, res.get("counts")
        assert {r["provider"] for r in res["public_buckets"]} == {"s3", "gcs", "azure"}
        s3 = next(r for r in res["public_buckets"] if r["provider"] == "s3")
        assert "customers/demo.csv" in s3["sample_keys"]
        assert res["limits"]["writes_performed"] == 0
        assert set(methods) == {"GET"}
    finally:
        runner.shutdown()
        db.close()


def test_subdomain_takeover_dual_fingerprint(tmp_path, monkeypatch) -> None:
    mapping = {
        "vuln.acme.com": "old-bucket.s3.amazonaws.com",
        "claimed.acme.com": "app.herokuapp.com",
        "unknown.acme.com": "edge.cloudflare.net",
        "plain.acme.com": "",
    }

    def fake_dns(self, host, timeout):
        return {
            "cname": mapping.get(host, ""),
            "chain": [mapping[host]] if mapping.get(host) else [],
            "error": "",
        }

    def fake_http(self, url, *, timeout):
        if "vuln.acme.com" in url:
            return {
                "status_code": 404,
                "headers": {"server": "AmazonS3"},
                "text": "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>",
                "final_url": url,
                "error": "",
            }
        if "claimed.acme.com" in url:
            return {
                "status_code": 200,
                "headers": {},
                "text": "<html>my real app</html>",
                "final_url": url,
                "error": "",
            }
        return {"status_code": 0, "headers": {}, "text": "", "final_url": url, "error": "unused"}

    monkeypatch.setattr(takeover.SubdomainTakeoverCheckTool, "_lookup_cname", fake_dns)
    monkeypatch.setattr(takeover.SubdomainTakeoverCheckTool, "_fetch_http", fake_http)
    db, runner = _runner(tmp_path, "takeover.db")
    try:
        eng = db.create_engagement(name="tk", objective="test", target_paths=["acme.com"])
        res = asyncio.run(
            runner.execute(
                "subdomain_takeover_check", {"hosts": list(mapping)}, engagement_id=eng["id"]
            )
        )
        assert res["status"] == "success", res
        assert res["vulnerable_count"] == 1, res["counts"]
        assert res["vulnerable"][0]["host"] == "vuln.acme.com"
        status = {r["host"]: r["status"] for r in res["results"]}
        assert status["claimed.acme.com"] == "cname_to_provider_unconfirmed"
        assert status["unknown.acme.com"] == "cname_to_unknown_provider"
        assert status["plain.acme.com"] == "no_cname"
        assert db.list_weak_signals(engagement_id=eng["id"], signal_type="subdomain_takeover")
    finally:
        runner.shutdown()
        db.close()


def test_race_condition_probe_write_gate_and_candidate(tmp_path, monkeypatch) -> None:
    httpx = load_httpx()
    state = {"mode": "vuln", "calls": 0}

    async def handler(request):
        state["calls"] += 1
        if state["mode"] == "vuln":
            return httpx.Response(200, text="coupon redeemed: OK")
        return (
            httpx.Response(200, text="coupon redeemed: OK")
            if state["calls"] == 1
            else httpx.Response(409, text="already used")
        )

    monkeypatch.setattr(
        race.RaceConditionProbeTool,
        "_build_client",
        lambda self, *, timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=False
        ),
    )
    db, runner = _runner(tmp_path, "race.db")
    try:
        args = {
            "url": "https://shop.acme.com/api/redeem",
            "method": "POST",
            "body": "code=RACE-1",
            "concurrency": 6,
        }
        blocked = asyncio.run(runner.execute("race_condition_probe", args))
        assert blocked["status"] == "blocked_by_policy" and state["calls"] == 0
        vuln = asyncio.run(runner.execute("race_condition_probe", {**args, "write_mode": "probe"}))
        assert vuln["status"] == "success", vuln
        assert vuln["candidate"] is True and vuln["success_count"] == 6
        assert vuln["verdict"] == "possible_race_condition_candidate"
        state["mode"] = "fixed"
        state["calls"] = 0
        fixed = asyncio.run(runner.execute("race_condition_probe", {**args, "write_mode": "probe"}))
        assert fixed["candidate"] is False and fixed["success_count"] == 1, fixed
        assert fixed["verdict"] == "no_race_observed"
    finally:
        runner.shutdown()
        db.close()


class _WSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1")
        lines = head.split("\r\n")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        origin = headers.get("origin", "")
        self.server.origins.append(origin)  # type: ignore[attr-defined]
        expected = f"http://127.0.0.1:{self.server.server_address[1]}"
        if self.server.require_origin and origin != expected:  # type: ignore[attr-defined]
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        key = headers.get("sec-websocket-key", "")
        accept = base64.b64encode(hashlib.sha1((key + wsp._GUID).encode()).digest()).decode()
        self.request.sendall(
            (
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                + accept
                + "\r\n\r\n"
            ).encode()
        )
        try:
            while True:
                h = self.request.recv(2)
                if len(h) < 2:
                    return
                op = h[0] & 0x0F
                ln = h[1] & 0x7F
                if ln == 126:
                    ln = struct.unpack("!H", self.request.recv(2))[0]
                mask = self.request.recv(4)
                payload = bytearray()
                while len(payload) < ln:
                    c = self.request.recv(ln - len(payload))
                    if not c:
                        return
                    payload.extend(c)
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                if op == 8:
                    return
                if op == 1:
                    out = b"echo:" + data
                    self.request.sendall(bytes([0x81, len(out)]) + out)
        except (TimeoutError, OSError):
            return


def _ws_server(require_origin: bool):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _WSHandler)
    server.daemon_threads = True
    server.require_origin = require_origin  # type: ignore[attr-defined]
    server.origins = []  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_ws_probe_origin_enforcement_and_subscription(tmp_path) -> None:
    db, runner = _runner(tmp_path, "ws.db")
    vuln = _ws_server(False)
    fixed = _ws_server(True)
    try:
        port = vuln.server_address[1]
        res = asyncio.run(
            runner.execute(
                "ws_probe",
                {
                    "url": f"ws://127.0.0.1:{port}/socket",
                    "headers": {"Cookie": "session=supersecret"},
                    "messages": ["subscribe:public"],
                    "allow_send": True,
                    "wait_seconds": 0.25,
                    "timeout": 3,
                },
            )
        )
        assert res["status"] == "success", res
        assert res["candidate_cswsh"] is True and res["baseline"]["accepted"] is True
        assert res["data_received_with_foreign_origin"] is True
        assert res["confidence"] == "high"
        assert "supersecret" not in json.dumps(res, ensure_ascii=False)
        assert "cookie" in res["credential_header_names"]

        denied = asyncio.run(
            runner.execute(
                "ws_probe",
                {
                    "url": f"ws://127.0.0.1:{fixed.server_address[1]}/socket",
                    "wait_seconds": 0.2,
                    "timeout": 3,
                },
            )
        )
        assert denied["baseline"]["accepted"] is True
        assert denied["candidate_cswsh"] is False
    finally:
        vuln.shutdown()
        vuln.server_close()
        fixed.shutdown()
        fixed.server_close()
        runner.shutdown()
        db.close()


def test_injection_diff_boolean_error_ssti_and_timing(tmp_path, monkeypatch) -> None:
    httpx = load_httpx()
    warm = "result " + ("row " * 30)

    async def handler(request):
        q = request.url.params.get("q", "")
        if "SLEEP(" in q:
            await asyncio.sleep(0.25)
            return httpx.Response(200, text="slow ok")
        if q == "'":
            return httpx.Response(
                200,
                text="You have an error in your SQL syntax; check the manual near 'x' at line 1",
            )
        if "{{7*7919}}" in q:
            return httpx.Response(200, text="computed 55433")
        if q == "' AND '1'='1":
            return httpx.Response(200, text=warm)
        if q == "' AND '1'='2":
            return httpx.Response(200, text="no rows")
        return httpx.Response(200, text=warm)

    monkeypatch.setattr(
        inj.InjectionDiffProbeTool,
        "_build_client",
        lambda self, *, timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=False
        ),
    )
    db, runner = _runner(tmp_path, "inject.db")
    try:
        url = "https://app.acme.com/search?q=hello"
        res = asyncio.run(
            runner.execute(
                "injection_diff_probe",
                {"url": url, "checks": ["boolean", "error", "ssti"], "max_params": 1},
            )
        )
        assert res["status"] == "success", res
        kinds = {c["check"] for c in res["candidates"]}
        assert {"boolean", "error", "ssti"} <= kinds, kinds
        assert any(c["check"] == "ssti" and c["confidence"] == "high" for c in res["candidates"])

        timing = asyncio.run(
            runner.execute(
                "injection_diff_probe",
                {
                    "url": url,
                    "checks": ["timing"],
                    "max_params": 1,
                    "timing_engines": ["mysql"],
                    "timing_samples": 3,
                    "time_delay": 0.2,
                },
            )
        )
        assert timing["status"] == "success", timing
        assert any(c["check"] == "timing" for c in timing["candidates"]), timing["params_tested"]
        assert timing["params_tested"][0]["checks"]["timing"]["samples"] == 3
    finally:
        runner.shutdown()
        db.close()


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/vuln":
            body = "<html><body><div id='out'></div><script>var p=new URLSearchParams(location.search).get('lspx_canary')||'';document.getElementById('out').innerHTML=p;</script></body></html>"
        elif path == "/safe":
            body = "<html><body><div id='out'></div><script>var p=new URLSearchParams(location.search).get('lspx_canary')||'';document.getElementById('out').textContent=p;</script></body></html>"
        else:
            body = "not found"
        raw = body.encode()
        self.send_response(200 if path in {"/vuln", "/safe"} else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def _chromium_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as pw:
            return Path(pw.chromium.executable_path).exists()
    except Exception:
        return False


@pytest.mark.skipif(
    not _chromium_available(), reason="Playwright Chromium browser is not installed"
)
def test_dom_xss_taint_probe_real_chromium(tmp_path) -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    db, runner = _runner(tmp_path, "dom.db")
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        res = asyncio.run(
            runner.execute(
                "dom_xss_taint_probe",
                {"url": base + "/vuln", "settle_ms": 500, "timeout_ms": 10000},
            )
        )
        assert res["status"] == "success", res
        assert res["verdict"] in {"dom_xss_executed", "sink_reached_no_exec"}, res
        assert any(h["sink"] == "innerHTML" for h in res["sink_hits"]), res["sink_hits"]
        assert any("innerHTML" in h["stack"] or "vuln" in h["stack"] for h in res["sink_hits"])
        safe = asyncio.run(
            runner.execute(
                "dom_xss_taint_probe",
                {"url": base + "/safe", "settle_ms": 300, "timeout_ms": 10000},
            )
        )
        assert safe["status"] == "success" and safe["verdict"] in {
            "not_observed",
            "source_consumed_no_sink",
        }, safe
    finally:
        server.shutdown()
        server.server_close()
        runner.shutdown()
        db.close()


def test_retest_findings_classification_and_scope(tmp_path, monkeypatch) -> None:
    db, runner = _runner(tmp_path, "retest.db")
    eng = db.create_engagement(
        name="retest", objective="test", target_paths=["https://app.acme.com"]
    )
    eid = eng["id"]

    def add(source: str, verdict: str, rule: str) -> str:
        row = db.insert_finding(
            {
                "engagement_id": eid,
                "fingerprint": hashlib.sha256(source.encode()).hexdigest()[:16],
                "rule_id": rule,
                "rule_name": rule,
                "severity": "high",
                "confidence": "high",
                "confidence_score": 0.9,
                "source": source,
                "line": 1,
                "secret_masked": "redacted",
                "verdict": verdict,
                "finding_type": "confirmed_vuln" if verdict == "CONFIRMED_VULN" else "recon_note",
            }
        )
        return row["id"]

    f_still = add("https://app.acme.com/api/users?id=1", "CONFIRMED_VULN", "sqli")
    f_fixed = add("https://app.acme.com/api/fixed", "CONFIRMED_VULN", "sqli-fixed")
    f_reg = add("https://app.acme.com/api/regressed", "FALSE_POSITIVE", "xss-regressed")
    f_scope = add("https://app.acme.com/api/scope", "CONFIRMED_VULN", "scope-test")

    def fake_http(self, method, url, headers, body, timeout):
        if "users" in url:
            text = "SQL syntax error near x"
        elif "fixed" in url:
            text = "patched ok"
        else:
            text = "vulnerable marker"
        return {
            "ok": True,
            "status_code": 200,
            "headers": {"server": "test"},
            "text": text,
            "length": len(text),
            "body_sha256": hashlib.sha256(text.encode()).hexdigest()[:16],
            "error": "",
        }

    monkeypatch.setattr(retest.RetestFindingsTool, "_http_request", fake_http)
    probes = [
        {
            "finding_id": f_still,
            "url": "https://app.acme.com/api/users?id=1",
            "expect": {"status_codes": [200], "body_contains": ["SQL syntax"]},
        },
        {
            "finding_id": f_fixed,
            "url": "https://app.acme.com/api/fixed",
            "expect": {"status_codes": [200], "body_contains": ["SQL syntax"]},
        },
        {
            "finding_id": f_reg,
            "url": "https://app.acme.com/api/regressed",
            "expect": {"status_codes": [200], "body_contains": ["vulnerable marker"]},
        },
        {
            "finding_id": f_scope,
            "url": "https://evil.example.net/steal",
            "expect": {"status_codes": [200]},
        },
    ]
    try:
        res = asyncio.run(
            runner.execute(
                "retest_findings", {"probes": probes, "apply_feedback": True}, engagement_id=eid
            )
        )
        assert res["status"] == "success", res
        statuses = {r["finding_id"] + "@" + r.get("url", ""): r["status"] for r in res["results"]}
        assert statuses[f_still + "@https://app.acme.com/api/users?id=1"] == "STILL_VULNERABLE"
        assert statuses[f_fixed + "@https://app.acme.com/api/fixed"] == "FIXED"
        assert statuses[f_reg + "@https://app.acme.com/api/regressed"] == "REGRESSED"
        assert statuses[f_scope + "@https://evil.example.net/steal"] == "SKIPPED"
        assert res["verdict_mutated"] is False
        assert db.get_finding(f_still)["verdict"] == "CONFIRMED_VULN"
        assert "STILL_VULNERABLE" in db.get_finding(f_still)["user_feedback"]
    finally:
        runner.shutdown()
        db.close()


def _fake_dex(strings: list[str]) -> bytes:
    header = bytearray(112)
    header[:8] = b"dex\n035\x00"
    table = 112
    struct.pack_into("<II", header, 56, len(strings), table)
    ids = bytearray()
    data = bytearray()
    base = table + 4 * len(strings)
    for s in strings:
        ids.extend(struct.pack("<I", base + len(data)))
        raw = s.encode("utf-8")
        # short strings only: one-byte uleb128 length
        data.append(len(s))
        data.extend(raw)
        data.append(0)
    return bytes(header) + bytes(ids) + bytes(data)


def test_mobile_static_audit_apk_and_ipa(tmp_path) -> None:
    apk = tmp_path / "demo.apk"
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app"><uses-permission android:name="android.permission.INTERNET"/><application><activity android:name=".MainActivity" android:exported="true"><intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="acme" android:host="app.acme.com"/></intent-filter></activity><service android:name=".SyncService" android:exported="false"/><provider android:name=".DataProvider" android:exported="true" android:authorities="com.acme.app.data"/></application></manifest>"""
    secret_google = "AIza" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7" * 2)[:35]
    dex = _fake_dex(
        [
            "https://api.acme.com/v2/login",
            secret_google,
            "addJavascriptInterface",
            'password = "S3cr3tP@ssw0rd!"',
        ]
    )
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex)
    ipa = tmp_path / "demo.ipa"
    info = {
        "CFBundleIdentifier": "com.acme.demo",
        "CFBundleShortVersionString": "1.2",
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["acmedemo"]}],
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
    }
    binary = (
        b"\xcf\xfa\xed\xfe"
        + b"\x00" * 32
        + b"https://hidden-api.acme.com/graphql\x00WKWebView\x00JSBridge\x00"
    )
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
        zf.writestr("Payload/Demo.app/Demo", binary)
    db, runner = _runner(tmp_path, "mobile.db")
    try:
        a = asyncio.run(runner.execute("mobile_static_audit", {"path": str(apk)}))
        assert a["status"] == "success", a
        assert a["package_type"] == "apk" and a["manifest"]["package"] == "com.acme.app"
        assert any(c["name"] == ".MainActivity" for c in a["manifest"]["exported_components"])
        assert a["manifest"]["deep_links"][0]["scheme"] == "acme"
        types = {s["type"] for s in a["secrets"]}
        assert "google_api_key" in types and "generic_secret_assignment" in types, types
        assert "api.acme.com" in a["api_hosts"]
        assert "addJavascriptInterface" in a["webview_indicators"]
        assert "S3cr3tP@ssw0rd!" not in json.dumps(a, ensure_ascii=False)
        i = asyncio.run(runner.execute("mobile_static_audit", {"path": str(ipa)}))
        assert i["status"] == "success" and i["package_type"] == "ipa"
        assert i["plist"]["bundle_id"] == "com.acme.demo" and i["plist"]["url_schemes"] == [
            "acmedemo"
        ]
        assert i["plist"]["ats"]["NSAllowsArbitraryLoads"] is True
        assert "hidden-api.acme.com" in i["api_hosts"]
        assert "WKWebView" in i["webview_indicators"]
    finally:
        runner.shutdown()
        db.close()


def test_prescreen_returns_only_top_n_without_llm(tmp_path) -> None:
    from logspecter.platform.orchestra import WebAuditSupervisor

    db = PlatformDB(tmp_path / "pre.db")
    eng = db.create_engagement(
        name="pre", objective="prescreen", target_paths=["https://app.acme.com"]
    )
    calls: list[str] = []

    class FakeRunner:
        async def execute(self, tool, args, **kwargs):
            calls.append(tool)
            if tool == "cloud_bucket_enum":
                return {
                    "status": "success",
                    "public_buckets": [
                        {
                            "url": "https://acme-public.s3.amazonaws.com/?list-type=2",
                            "provider": "s3",
                            "bucket": "acme-public",
                            "http_status": 200,
                            "sample_keys": ["a.txt"],
                        }
                    ],
                }
            if tool == "subdomain_takeover_check":
                return {
                    "status": "success",
                    "vulnerable": [
                        {
                            "host": "old.acme.com",
                            "cname": "old.s3.amazonaws.com",
                            "provider": "aws-s3",
                            "matched_fingerprint": "nosuchbucket",
                        }
                    ],
                }
            if tool == "nuclei_targeted":
                return {
                    "status": "success",
                    "candidates": [
                        {
                            "severity": "high",
                            "matched_at": "https://app.acme.com/swagger.json",
                            "template_id": "swagger-api",
                            "name": "Swagger exposed",
                        },
                        {
                            "severity": "low",
                            "matched_at": "https://app.acme.com/x",
                            "template_id": "low-info",
                            "name": "low info",
                        },
                    ],
                }
            return {"status": "success"}

    try:
        sup = WebAuditSupervisor(db, FakeRunner(), prescreen=True, prescreen_top_n=2)
        res = asyncio.run(sup._prescreen(eng["id"], ["https://app.acme.com"]))
        assert res["enabled"] is True
        assert set(res["executed"]) >= {
            "cloud_bucket_enum",
            "subdomain_takeover_check",
            "nuclei_targeted",
        }, res
        assert res["hits_total"] == 4, res
        assert len(res["top_hits"]) == 2
        assert [h["kind"] for h in res["top_hits"]] == ["subdomain_takeover", "nuclei_candidate"]
        assert res["top_hits"][1]["severity"] == "high"
        assert db.list_weak_signals(engagement_id=eng["id"], signal_type="nuclei_candidate")
    finally:
        db.close()
