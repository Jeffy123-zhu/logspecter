"""tools_ext æ–°å¢ž DAST èƒ½åŠ›çš„ç¦»çº¿å•å…ƒæµ‹è¯•ï¼ˆå…¨éƒ¨ Mock å­è¿›ç¨‹ / httpx transportï¼‰ã€‚

覆盖：

- ``_config``ï¼šé…ç½®æ·±åˆå¹¶ã€çŽ¯å¢ƒå˜é‡è¦†ç›–ã€``bin_dir`` äºŒè¿›åˆ¶è§£æžï¼›
- ``asset_discover`` æ·±åº¦æµæ°´çº¿ï¼šalterx æŽ’åˆ—æ‰©é¢ â†’ dnsx æ³›è§£æžè¿‡æ»¤ â†’ httpx æŽ¢æ´»ï¼›
- ``oast_observer``ï¼šä¼šè¯æ³¨å†Œã€å›žè°ƒåœ°å€ç”Ÿæˆã€å¼‚æ­¥äº¤äº’è½®è¯¢ä¸Žè„±æ•ï¼›
- ``param_probe``ï¼šå¤–éƒ¨ä¸šåŠ¡å­—å…¸ + ffuf è·¯å¾„æµ‹ç»˜ + arjun éšè—å‚æ•°æµ‹ç»˜ï¼›
- ``nuclei_targeted``ï¼š``custom_templates_dir`` è‡ªå®šä¹‰æ¨¡æ¿ç›®å½•ï¼ˆå‚æ•° / çŽ¯å¢ƒå˜é‡ / éžæ³•è·¯å¾„ï¼‰ï¼›
- ``http_replay`` / ``weak_signals``：cURL 命令与 HAR 1.2 文件导出。
"""

from __future__ import annotations

import asyncio
import io
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolRunner
from logspecter.platform.tools_ext import _config
from logspecter.platform.tools_ext import asset_discover as ad_mod
from logspecter.platform.tools_ext import http_replay as hr_mod
from logspecter.platform.tools_ext import oast_observer as oast_mod
from logspecter.platform.tools_ext import param_probe as pp_mod
from logspecter.platform.tools_ext.http_replay import load_httpx

_STAGING_SECRET = "_".join(["sk", "live", "51H8xQ2eZvKYlo2C9pQrStUvW"])


def _runner(tmp_path: Path, name: str = "t.db") -> tuple[PlatformDB, ToolRunner]:
    db = PlatformDB(tmp_path / name)
    return db, ToolRunner(db, tmp_path / "ws")


def _fake_which(mapping: dict[str, str]):
    def _which(binary: str) -> str | None:
        return mapping.get(binary)

    return _which


def test_toolchain_config_deep_merge_env_override_and_binary_resolution(
    tmp_path: Path, monkeypatch
) -> None:
    bin_dir = tmp_path / "custom-bin"
    bin_dir.mkdir()
    (bin_dir / "dnsx.exe").write_text("", encoding="utf-8")

    cfg_file = tmp_path / "toolchain.json"
    cfg_file.write_text(
        json.dumps(
            {
                "bin_dir": str(bin_dir),
                "dnsx": {"rate_limit": 42},
                "interactsh": {"server": "https://oast.example.test", "token": "secret-token"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(_config.CONFIG_ENV_VAR, str(cfg_file))
    monkeypatch.setenv("LOGSPECTER_FFUF_WORDLIST", str(tmp_path / "api.txt"))
    monkeypatch.delenv("LOGSPECTER_BIN_DIR", raising=False)

    cfg = _config.load_toolchain_config()
    assert cfg["dnsx"]["rate_limit"] == 42
    assert cfg["dnsx"]["threads"] == 50  # ä¿ç•™åŒ…å†…é»˜è®¤å€¼
    assert cfg["interactsh"]["server"] == "https://oast.example.test"
    assert cfg["ffuf"]["wordlist"].endswith("api.txt")

    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert _config.resolve_binary("dnsx") == str(bin_dir / "dnsx.exe")
    assert _config.resolve_binary("not-a-real-tool") is None

    wordlist = tmp_path / "words.txt"
    wordlist.write_text("/admin\n", encoding="utf-8")
    assert _config.resolve_config_path(str(wordlist)) == wordlist.resolve()
    assert _config.resolve_config_path(str(tmp_path / "missing.txt")) is None


def test_asset_discover_deep_pipeline_alterx_dnsx_wildcard_and_httpx(
    tmp_path: Path, monkeypatch
) -> None:
    db, runner = _runner(tmp_path, "asset_deep.db")
    seen_inputs: list[str] = []
    seen_cmds: list[list[str]] = []

    monkeypatch.setattr(
        shutil,
        "which",
        _fake_which(
            {
                "subfinder": "/usr/bin/subfinder",
                "alterx": "/usr/bin/alterx",
                "dnsx": "/usr/bin/dnsx",
                "httpx": "/usr/bin/httpx",
            }
        ),
    )

    def fake_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        assert kwargs["shell"] is False
        exe = Path(cmd[0]).name.lower().removesuffix(".exe")
        if exe == "subfinder":
            return subprocess.CompletedProcess(
                cmd, 0, stdout="api.example.com\nwww.example.com\n", stderr=""
            )
        if exe == "alterx":
            list_file = Path(cmd[cmd.index("-l") + 1])
            assert set(list_file.read_text(encoding="utf-8").split()) == {
                "api.example.com",
                "www.example.com",
            }
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "api-dev.example.com\n"
                    "api.example.com\n"
                    "evil.other-domain.test\n"
                    "www.example.com\n"
                ),
                stderr="",
            )
        if exe == "dnsx":
            hosts_file = Path(cmd[cmd.index("-l") + 1])
            hosts = hosts_file.read_text(encoding="utf-8").split()
            if hosts and hosts[0].startswith("_ls-wc-"):
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(
                        {
                            "host": hosts[0],
                            "a": ["10.0.0.9"],
                            "status_code": "NOERROR",
                        }
                    )
                    + "\n",
                    stderr="",
                )
            records = [
                {"host": "api.example.com", "a": ["1.2.3.4"], "status_code": "NOERROR"},
                {"host": "api-dev.example.com", "a": ["10.0.0.9"], "status_code": "NOERROR"},
                {
                    "host": "www.example.com",
                    "a": ["10.0.0.9"],
                    "cname": ["edge.cdn.test"],
                    "status_code": "NOERROR",
                },
            ]
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="\n".join(json.dumps(r) for r in records) + "\n",
                stderr="",
            )
        if exe == "httpx":
            seen_inputs.append(str(kwargs.get("input") or ""))
            payload = "\n".join(
                [
                    json.dumps(
                        {
                            "url": "https://api.example.com",
                            "status_code": 200,
                            "title": f"API {_STAGING_SECRET}",
                            "tech": ["Nginx"],
                        }
                    ),
                    json.dumps(
                        {"url": "https://www.example.com", "status_code": 200, "title": "WWW"}
                    ),
                ]
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=payload + "\n", stderr="")
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)

    res = asyncio.run(
        runner.execute(
            "asset_discover",
            {
                "domain": "example.com",
                "deep_mode": True,
                "probe_http": True,
                "max_permutations": 100,
            },
        )
    )
    try:
        assert res["status"] == "success"
        assert res["deep_mode"] is True
        assert res["seeds_count"] == 2
        # alterx è¾“å‡ºä¸­ evil.other-domain.test è¢«æ ¹åŸŸåŽç¼€è¿‡æ»¤ï¼ˆç§å­è‡ªèº«é‡å¤é¡¹ç”±å€™é€‰é›†åˆåŽ»é‡ï¼‰
        assert res["permutations_count"] == 3
        stages = {item["stage"]: item for item in res["pipeline"]}
        assert stages["subfinder"]["status"] == "ok"
        assert stages["alterx"]["status"] == "ok"
        assert stages["dnsx"]["status"] == "ok"
        assert stages["dnsx"]["wildcard_filtered"] == 1
        assert stages["httpx"]["count"] == 2
        assert res["live_count"] == 2
        assert set(res["subdomains"]) == {"api.example.com", "www.example.com"}
        assert "api-dev.example.com" not in seen_inputs[0]
        assert "evil.other-domain.test" not in seen_inputs[0]
        assert _STAGING_SECRET not in json.dumps(res)
        assert res["next_tool_hints"][0]["tool"] == "js_api_extract"
        # æ¯ä¸ªé˜¶æ®µéƒ½æœ‰ç‹¬ç«‹è¶…æ—¶ï¼Œä¸” alterx é™æµä¸Šé™è¢«ä¼ å…¥
        assert any("-limit" in cmd for cmd in seen_cmds)
    finally:
        runner.shutdown()
        db.close()


def test_asset_discover_reads_full_subfinder_output_file_not_truncated_stdout(
    tmp_path: Path, monkeypatch
) -> None:
    db, runner = _runner(tmp_path, "asset_file.db")
    hosts = [f"host-{i:04d}.example.com" for i in range(600)]

    monkeypatch.setattr(
        shutil,
        "which",
        _fake_which({"subfinder": "/usr/bin/subfinder", "httpx": "/usr/bin/httpx"}),
    )

    def fake_run(cmd, **kwargs):
        exe = Path(cmd[0]).name.lower().removesuffix(".exe")
        if exe == "subfinder":
            out_file = Path(cmd[cmd.index("-o") + 1])
            out_file.write_text("\n".join(hosts) + "\n", encoding="utf-8")
            # stdout 故意只给一小段，模拟通用执行器的 12000 字符截断
            return subprocess.CompletedProcess(
                cmd, 0, stdout="\n".join(hosts[:5]) + "\n", stderr=""
            )
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    try:
        res = asyncio.run(
            runner.execute(
                "asset_discover",
                {
                    "domain": "example.com",
                    "probe_http": False,
                    "max_hosts": 1000,
                },
                engagement_id="",
            )
        )
        assert res["status"] == "success"
        assert res["seeds_count"] == 600
        assert res["subdomains_count"] == 600
        assert res["subdomains_truncated"] is True
        assert len(res["subdomains"]) == 100
        assert res["findings_count"] == 600
    finally:
        runner.shutdown()
        db.close()


def test_asset_discover_dns_limit_separate_from_http_batch_offset(
    tmp_path: Path, monkeypatch
) -> None:
    db, runner = _runner(tmp_path, "dns_split.db")
    hosts = [f"h{i}.example.com" for i in range(5)]
    seen_http_input: list[str] = []

    monkeypatch.setattr(
        shutil,
        "which",
        _fake_which({"subfinder": "/usr/bin/subfinder", "httpx": "/usr/bin/httpx"}),
    )

    def fake_run(cmd, **kwargs):
        exe = Path(cmd[0]).name.lower().removesuffix(".exe")
        if exe == "subfinder":
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(hosts) + "\n", stderr="")
        if exe == "httpx":
            seen_http_input.append(str(kwargs.get("input") or ""))
            lines = [
                json.dumps({"url": f"http://{h}/", "input": h, "status_code": 200})
                for h in hosts[2:4]
            ]
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(lines) + "\n", stderr="")
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    try:
        res = asyncio.run(
            runner.execute(
                "asset_discover",
                {
                    "domain": "example.com",
                    "max_hosts": 2,
                    "max_dns_hosts": 5,
                    "probe_offset": 2,
                },
                engagement_id="",
            )
        )
        assert res["status"] == "success"
        # max_hosts 只限制 httpx，不再限制 seeds/dns
        assert res["seeds_count"] == 5
        assert res["subdomains_count"] == 5
        assert res["probe_total"] == 5
        assert res["probe_offset"] == 2
        assert res["probe_returned"] == 2
        assert res["probe_next_offset"] == 4
        assert res["probe_has_more"] is True
        assert res["live_count"] == 2
        assert seen_http_input and seen_http_input[0].split() == hosts[2:4]
    finally:
        runner.shutdown()
        db.close()


def test_asset_discover_probe_from_inventory_pages_unprobed_hosts(
    tmp_path: Path, monkeypatch
) -> None:
    db, runner = _runner(tmp_path, "inventory_probe.db")
    hosts = ["admin.example.com", "api.example.com", "www.example.com"]
    seen_inputs: list[list[str]] = []
    monkeypatch.setattr(
        shutil, "which", _fake_which({"subfinder": "/usr/bin/subfinder", "httpx": "/usr/bin/httpx"})
    )

    def fake_run(cmd, **kwargs):
        if Path(cmd[0]).name.lower().removesuffix(".exe") != "httpx":
            raise AssertionError(f"unexpected command: {cmd}")
        input_hosts = str(kwargs.get("input") or "").split()
        seen_inputs.append(input_hosts)
        lines = [
            json.dumps({"url": f"http://{h}/", "input": h, "status_code": 200}) for h in input_hosts
        ]
        return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(lines) + "\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    try:
        eng = db.create_engagement(name="Probe", objective="t", target_paths=["example.com"])
        eid = eng["id"]
        db.upsert_inventory_assets(
            engagement_id=eid,
            root_domain="example.com",
            source_tool="test",
            assets=[
                {"asset_type": "host", "value": host, "resolved": True, "score": 100}
                for host in hosts
            ],
        )
        first = asyncio.run(
            runner.execute(
                "asset_discover",
                {
                    "domain": "example.com",
                    "probe_from_inventory": True,
                    "max_hosts": 2,
                },
                engagement_id=eid,
            )
        )
        assert first["status"] == "success"
        assert first["mode"] == "inventory_probe"
        assert first["probe_total"] == 3
        assert first["probe_returned"] == 2
        assert first["probe_has_more"] is True
        assert first["probe_next_offset"] == 0

        second = asyncio.run(
            runner.execute(
                "asset_discover",
                {
                    "domain": "example.com",
                    "probe_from_inventory": True,
                    "max_hosts": 2,
                },
                engagement_id=eid,
            )
        )
        assert second["probe_total"] == 1
        assert second["probe_returned"] == 1
        assert second["probe_has_more"] is False
        assert len(seen_inputs) == 2
        assert set(seen_inputs[0]) | set(seen_inputs[1]) == set(hosts)
    finally:
        runner.shutdown()
        db.close()


def test_asset_discover_deep_mode_degrades_without_optional_binaries(
    tmp_path: Path, monkeypatch
) -> None:
    db, runner = _runner(tmp_path, "asset_degraded.db")
    monkeypatch.setattr(
        ad_mod,
        "resolve_binary",
        lambda name, **kwargs: {
            "subfinder": "/usr/bin/subfinder",
            "httpx": "/usr/bin/httpx",
        }.get(name),
    )

    def fake_run(cmd, **kwargs):
        exe = Path(cmd[0]).name.lower().removesuffix(".exe")
        if exe == "subfinder":
            return subprocess.CompletedProcess(cmd, 0, stdout="api.example.com\n", stderr="")
        if exe == "httpx":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"url": "https://api.example.com", "status_code": 200}) + "\n",
                stderr="",
            )
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    res = asyncio.run(
        runner.execute("asset_discover", {"domain": "example.com", "deep_mode": True})
    )
    try:
        assert res["status"] == "success"
        assert res["live_count"] == 1
        stages = {item["stage"]: item for item in res["pipeline"]}
        assert stages["alterx"]["status"] == "skipped"
        assert stages["dnsx"]["status"] == "skipped"
        assert any("alterx" in w for w in res["warnings"])
    finally:
        runner.shutdown()
        db.close()


class _FakeInteractshProc:
    """æœ€å° interactsh-client è¿›ç¨‹æ›¿èº«ï¼ˆä¾›ç¦»çº¿ä¼šè¯æµ‹è¯•æ³¨å…¥ï¼‰ã€‚"""

    def __init__(self, lines: list[str]) -> None:
        self.stdout = io.StringIO("\n".join(lines) + "\n")
        self.terminated = False

    def poll(self) -> None:
        return None

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        self.terminated = True


def test_oast_observer_callback_generation_polling_and_redaction(
    tmp_path: Path, monkeypatch
) -> None:
    oast_mod.reset_manager()
    proc = _FakeInteractshProc(["[INF] abcdefghijklmnopqrst.oast.pro"])
    monkeypatch.setattr(oast_mod, "_spawn_client", lambda cmd: proc)
    monkeypatch.setattr(oast_mod, "resolve_binary", lambda *args, **kwargs: "interactsh-client")
    monkeypatch.setattr(oast_mod.OastObserverTool, "is_installed", lambda self: True)
    monkeypatch.setattr(oast_mod.OastObserverTool, "missing_binaries", lambda self: [])

    db, runner = _runner(tmp_path, "oast.db")
    try:
        started = asyncio.run(
            runner.execute("oast_observer", {"action": "start_session", "wait_seconds": 3})
        )
        assert started["status"] == "success", started
        session_id = started["session_id"]
        assert started["base_url"].startswith("https://abcdefghijklmnopqrst.oast.pro")

        cb = asyncio.run(
            runner.execute(
                "oast_observer",
                {"action": "generate_callback", "tag": "SSRF Avatar URL", "session_id": session_id},
            )
        )
        assert cb["status"] == "success"
        assert cb["callback_url"].startswith(started["base_url"] + "/ssrf-avatar-url-")
        assert cb["correlation_token"] in cb["callback_url"]

        manager = oast_mod.get_manager()
        session = manager._sessions[session_id]
        manager._ingest_line(
            session,
            json.dumps(
                {
                    "protocol": "http",
                    "full-id": f"{session.seq + 1:04d}abcdef.oast.pro",
                    "remote-address": "203.0.113.7:46112",
                    "timestamp": "2026-12-04T23:10:00Z",
                    "raw-request": (
                        f"GET /ssrf-avatar-url-{cb['correlation_token']} HTTP/1.1\r\n"
                        f"Host: {cb['callback_url']}\r\n"
                        f"Authorization: Bearer {_STAGING_SECRET}\r\n\r\n"
                    ),
                }
            ),
        )
        polled = asyncio.run(
            runner.execute(
                "oast_observer",
                {"action": "poll", "session_id": session_id, "wait_seconds": 0},
            )
        )
        assert polled["status"] == "success"
        assert polled["findings_count"] == 1
        item = polled["interactions"][0]
        assert item["protocol"] == "http"
        assert item["remote_address"] == "203.0.113.7:46112"
        assert item["timestamp"] == "2026-12-04T23:10:00Z"
        assert "ssrf-avatar-url" in item["tags"]
        assert _STAGING_SECRET not in json.dumps(polled)
        assert polled["next_tool_hints"][0]["tool"] == "record_weak_signal"

        stopped = asyncio.run(
            runner.execute("oast_observer", {"action": "stop_session", "session_id": session_id})
        )
        assert stopped["status"] == "success"
        assert stopped["alive"] is False
        assert proc.terminated is True
    finally:
        oast_mod.reset_manager()
        runner.shutdown()
        db.close()


def test_param_probe_adaptive_throttle_on_429(tmp_path, monkeypatch) -> None:
    httpx_mod = load_httpx()
    calls = {"health": 0}

    def handler(request: Any) -> Any:
        if request.url.path == "/health":
            calls["health"] += 1
            if calls["health"] == 1:
                return httpx_mod.Response(429, text="slow down")
            return httpx_mod.Response(200, json={"status": "ok"})
        return httpx_mod.Response(404, text="not found")

    transport = httpx_mod.MockTransport(handler)
    monkeypatch.setattr(
        pp_mod.ParamProbeTool,
        "_build_async_client",
        lambda self, *, timeout: httpx_mod.AsyncClient(transport=transport, follow_redirects=False),
    )

    db, runner = _runner(tmp_path, "pp_throttle.db")
    try:
        res = asyncio.run(
            runner.execute(
                "param_probe",
                {
                    "url": "https://api.example.com",
                    "categories": ["health_metrics"],
                    "rate_limit": 30.0,
                    "timeout": 20.0,
                },
            )
        )
        assert res["status"] == "success"
        assert res["rate_limit_rps"] == 15.0  # 超过配置上限被夹紧
        assert res["throttle_events"] >= 1
        assert res["effective_rate"] < res["rate_limit_rps"]
    finally:
        runner.shutdown()
        db.close()


def test_param_probe_external_wordlist_ffuf_paths_and_arjun_params(
    tmp_path: Path, monkeypatch
) -> None:
    httpx_mod = load_httpx()
    spa = "<html><head><title>App Shell</title></head><body>app</body></html>"

    def handler(request: Any) -> Any:
        path = request.url.path
        if path == "/openapi.json":
            return httpx_mod.Response(
                200, headers={"content-type": "application/json"}, text='{"openapi":"3.0.1"}'
            )
        return httpx_mod.Response(200, headers={"content-type": "text/html"}, text=spa)

    transport = httpx_mod.MockTransport(handler)
    monkeypatch.setattr(
        pp_mod.ParamProbeTool,
        "_build_async_client",
        lambda self, *, timeout: httpx_mod.AsyncClient(transport=transport, follow_redirects=False),
    )

    wordlist = tmp_path / "assetnote-api.txt"
    wordlist.write_text("/api/v2/admin\n# comment\n/health\n/admin/export\n", encoding="utf-8")

    fake_ffuf = tmp_path / "ffuf.bin"
    fake_arjun = tmp_path / "arjun.bin"
    monkeypatch.setattr(
        pp_mod,
        "resolve_binary",
        lambda name, **kwargs: str(fake_ffuf) if name == "ffuf" else str(fake_arjun),
    )

    captured: dict[str, list[str]] = {}
    arjun_calls: list[str] = []
    admin_url = "https://api.example.com/api/v2/admin"

    def fake_run(cmd, **kwargs):
        captured[Path(cmd[0]).name] = list(cmd)
        if "ffuf" in str(cmd[0]):
            out_file = Path(cmd[cmd.index("-o") + 1])
            out_file.write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "url": "https://api.example.com/api/v2/admin",
                                "status": 200,
                                "length": 42,
                                "content_type": "application/json",
                            },
                            {
                                "url": "https://api.example.com/soft404",
                                "status": 200,
                                "length": len(spa),
                                "content_type": "text/html",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "arjun" in str(cmd[0]):
            method = cmd[cmd.index("-m") + 1]
            arjun_calls.append(method)
            captured["arjun_cmd"] = list(cmd)
            out_file = Path(cmd[cmd.index("-oJ") + 1])
            found = {
                "GET": ["debug", "role"],
                "POST": ["internal_flag"],
                "JSON": ["trace_id"],
            }.get(method, [])
            out_file.write_text(
                json.dumps(
                    {
                        admin_url: {
                            "params": found,
                            "method": method,
                            "headers": {"Content-Type": "application/json"},
                        }
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(subprocess, "run", fake_run)

    db, runner = _runner(tmp_path, "pp_deep.db")
    try:
        res = asyncio.run(
            runner.execute(
                "param_probe",
                {
                    "url": "https://api.example.com",
                    "wordlist": str(wordlist),
                    "deep_scan": True,
                },
            )
        )
        assert res["status"] == "success"
        assert res["rate_limit_rps"] == 15.0
        assert (
            res["external_wordlist"]["loaded"] == 2
        )  # /api/v2/adminã€/admin/exportï¼ˆ/health å·²è¢«å†…ç½®å­—å…¸è¦†ç›–ï¼‰
        assert res["dictionary_size"] == 152
        deep = res["deep_scan"]
        assert deep["enabled"] is True
        assert deep["ffuf"]["status"] == "ok"
        assert deep["ffuf"]["rate"] == 50
        assert deep["ffuf"]["new_endpoints"] == 1
        endpoints = {d["path"]: d for d in res["discovered_endpoints"]}
        assert "/api/v2/admin" in endpoints
        assert "/soft404" not in endpoints  # 软 404 被基线长度过滤
        assert endpoints["/api/v2/admin"]["category"] == "ffuf_discovered"
        assert endpoints["/api/v2/admin"]["params"] == [
            "debug",
            "role",
            "internal_flag",
            "trace_id",
        ]
        assert res["params_discovered_count"] >= 4
        admin_route = next(r for r in res["route_context"] if r["url"].endswith("/api/v2/admin"))
        assert admin_route["param_methods"]["GET"] == ["debug", "role"]
        assert admin_route["param_methods"]["POST"] == ["internal_flag"]
        assert admin_route["param_methods"]["JSON"] == ["trace_id"]
        ffuf_cmd = next(v for k, v in captured.items() if "ffuf" in k)
        arjun_cmd = captured["arjun_cmd"]
        assert (
            "-ac" in ffuf_cmd
            and "-of" in ffuf_cmd
            and ffuf_cmd[ffuf_cmd.index("-of") + 1] == "json"
        )
        assert "-rate" in ffuf_cmd and ffuf_cmd[ffuf_cmd.index("-rate") + 1] == "50"
        assert "-oJ" in arjun_cmd and "-m" in arjun_cmd
        # 每个方法必须独立运行（arjun 的 -m 只接受单个方法）；2 个端点 × 3 方法
        assert arjun_calls == ["GET", "POST", "JSON", "GET", "POST", "JSON"]
        assert "GET,POST,JSON" not in arjun_cmd
        assert "--rate-limit" in arjun_cmd
    finally:
        runner.shutdown()
        db.close()


def test_nuclei_targeted_custom_templates_dir_argument_env_and_validation(
    tmp_path: Path, monkeypatch
) -> None:
    from logspecter.platform.tools_ext import nuclei_targeted as nt_mod

    templates_dir = tmp_path / "private-templates"
    templates_dir.mkdir()
    (templates_dir / "internal-idor.yaml").write_text("id: internal-idor\n", encoding="utf-8")

    monkeypatch.setattr(nt_mod, "_find_nuclei_binary", lambda: "/usr/bin/nuclei")
    captured: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        captured.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    db, runner = _runner(tmp_path, "nt_custom.db")
    try:
        res = asyncio.run(
            runner.execute(
                "nuclei_targeted",
                {
                    "target": "https://example.com",
                    "tags": "swagger",
                    "custom_templates_dir": str(templates_dir),
                },
            )
        )
        assert res["status"] == "success"
        cmd = captured[-1]
        assert "-t" in cmd and str(templates_dir.resolve()) in cmd
        assert "-tags" in cmd and cmd[cmd.index("-tags") + 1] == "swagger"
        assert "-rl" in cmd and cmd[cmd.index("-rl") + 1] == "10"
        assert res["custom_templates_dir"] == str(templates_dir.resolve())

        # ä»… custom_templates_dirï¼ˆæ—  tags/templatesï¼‰ä¹Ÿè§†ä¸ºåˆæ³•è¿‡æ»¤æ¡ä»¶
        only_dir = asyncio.run(
            runner.execute(
                "nuclei_targeted",
                {"target": "https://example.com", "custom_templates_dir": str(templates_dir)},
            )
        )
        assert only_dir["status"] == "success"

        # çŽ¯å¢ƒå˜é‡å…œåº•é…ç½®
        monkeypatch.setenv("LOGSPECTER_NUCLEI_CUSTOM_TEMPLATES", str(templates_dir))
        env_res = asyncio.run(runner.execute("nuclei_targeted", {"target": "https://example.com"}))
        assert env_res["status"] == "success"
        assert str(templates_dir.resolve()) in captured[-1]

        # éžæ³• / ä¸å­˜åœ¨çš„ç›®å½•å¿…é¡»æ‹’ç»
        bad = asyncio.run(
            runner.execute(
                "nuclei_targeted",
                {
                    "target": "https://example.com",
                    "tags": "swagger",
                    "custom_templates_dir": str(tmp_path / "nope"),
                },
            )
        )
        assert bad["status"] == "error"
        assert "custom_templates_dir" in bad["error"]
    finally:
        runner.shutdown()
        db.close()


def test_http_replay_curl_har_export_and_oast_placeholder(tmp_path: Path, monkeypatch) -> None:
    httpx_mod = load_httpx()
    seen_hosts: list[str] = []

    def handler(request: Any) -> Any:
        seen_hosts.append(str(request.url))
        return httpx_mod.Response(
            200, headers={"content-type": "application/json"}, text='{"ok":true}'
        )

    transport = httpx_mod.MockTransport(handler)
    monkeypatch.setattr(
        hr_mod.HttpReplayTool,
        "_build_client",
        lambda self, *, timeout, follow_redirects: httpx_mod.AsyncClient(
            transport=transport, follow_redirects=follow_redirects
        ),
    )

    def fake_callback(tag: str, ctx: Any = None, session_id: str = "") -> dict[str, Any]:
        return {
            "status": "success",
            "session_id": "oast-test",
            "correlation_token": "deadbeef",
            "callback_url": f"https://deadbeef.oast.pro/{tag}",
        }

    monkeypatch.setattr(oast_mod, "generate_callback_for_tool", fake_callback)

    db, runner = _runner(tmp_path, "hr_export.db")
    try:
        res = asyncio.run(
            runner.execute(
                "http_replay",
                {
                    "url": "https://api.example.com/api/me?next={{OAST_URL}}",
                    "headers": {"Authorization": f"Bearer {_STAGING_SECRET}", "X-Trace": "abc"},
                    "body": '{"avatar":"{{OAST_URL}}"}',
                    "method": "POST",
                    "oast_tag": "ssrf-avatar",
                    "export_format": "both",
                    "export_name": "demo-export",
                },
            )
        )
        assert res["status"] == "success"
        assert res["oast"]["status"] == "success"
        assert res["oast"]["placeholders_replaced"] >= 2
        assert any("https://deadbeef.oast.pro/ssrf-avatar" in h for h in seen_hosts)

        exports = res["exports"]
        assert exports["format"] == "both"
        command = exports["curl_commands"][0]["command"]
        assert command.startswith("curl")
        assert "-X POST" in command
        assert "Authorization: <REDACTED_HEADER>" in command
        assert _STAGING_SECRET not in command
        assert "deadbeef.oast.pro" in command

        har_info = exports["har"]
        har_path = Path(har_info["path"])
        assert har_path.is_file()
        assert har_path.name == "demo-export.har"
        har = json.loads(har_path.read_text(encoding="utf-8"))
        assert har["log"]["version"] == "1.2"
        assert len(har["log"]["entries"]) == 1
        entry = har["log"]["entries"][0]
        assert entry["request"]["method"] == "POST"
        assert "deadbeef.oast.pro" in entry["request"]["url"]
        assert _STAGING_SECRET not in har_path.read_text(encoding="utf-8")
        assert any(h["name"].lower() == "authorization" for h in entry["request"]["headers"])
    finally:
        runner.shutdown()
        db.close()


def test_weak_signals_curl_and_har_export(tmp_path: Path) -> None:
    db, runner = _runner(tmp_path, "weak_export.db")
    try:
        eng = db.create_engagement(name="Weak export", objective="test", target_paths=[])
        eid = eng["id"]
        rec = asyncio.run(
            runner.execute(
                "record_weak_signal",
                {
                    "task_id": eid,
                    "root_domain": "example.com",
                    "signal_type": "boundary_webhook_fetch",
                    "category": "arch_boundary",
                    "location": "https://app.example.com/api/webhooks/test",
                    "summary": "Webhook fetch boundary",
                    "evidence": {
                        "method": "POST",
                        "headers": {"Content-Type": "application/json"},
                        "body": '{"callback":"https://attacker.test/x"}',
                    },
                    "export_format": "both",
                },
            )
        )
        assert rec["status"] == "success"
        assert rec["exports"]["curl_commands"][0]["command"].startswith("curl -i -sS -X POST")
        assert Path(rec["exports"]["har"]["path"]).is_file()

        listed = asyncio.run(
            runner.execute(
                "list_weak_signals",
                {
                    "task_id": eid,
                    "export_format": "both",
                    "export_name": "weak-list",
                },
            )
        )
        assert listed["status"] == "success"
        assert listed["exports"]["curl_commands"][0]["url"] == (
            "https://app.example.com/api/webhooks/test"
        )
        har_path = Path(listed["exports"]["har"]["path"])
        assert har_path.name == "weak-list.har"
        har = json.loads(har_path.read_text(encoding="utf-8"))
        assert har["log"]["entries"][0]["request"]["postData"]["text"].startswith('{"callback"')
    finally:
        runner.shutdown()
        db.close()


def test_registry_contains_oast_observer_and_new_params() -> None:
    from logspecter.platform.tools import DEFAULT_REGISTRY

    tool = DEFAULT_REGISTRY.get("oast_observer")
    assert tool is not None
    assert tool.source == "plugin"
    assert {"start_session", "generate_callback", "poll"} <= set(
        tool.parameters["properties"]["action"]["enum"]
    )
    for name in ("asset_discover", "param_probe", "nuclei_targeted", "http_replay"):
        spec = DEFAULT_REGISTRY.get(name)
        assert spec is not None
    assert "deep_mode" in DEFAULT_REGISTRY.get("asset_discover").parameters["properties"]
    assert "deep_scan" in DEFAULT_REGISTRY.get("param_probe").parameters["properties"]
    assert (
        "custom_templates_dir" in DEFAULT_REGISTRY.get("nuclei_targeted").parameters["properties"]
    )
    assert "export_format" in DEFAULT_REGISTRY.get("http_replay").parameters["properties"]
