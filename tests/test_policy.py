"""EngagementPolicy gates: request, assets, parking, findings and whitebox."""

from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from logspecter.platform.db import PlatformDB
from logspecter.platform.policy import (
    PARKED,
    EngagementPolicy,
    build_policy,
    host_in_scope,
    load_profile,
    tool_scope_reason,
    url_block_reason,
)
from logspecter.platform.tools import ToolRunner


def _runner(tmp_path: Path, name: str) -> tuple[PlatformDB, ToolRunner]:
    db = PlatformDB(tmp_path / name)
    return db, ToolRunner(db, tmp_path / "ws")


def _task(runner: ToolRunner, target: str, profile: str = "nasa_vdp") -> str:
    res = asyncio.run(
        runner.execute(
            "create_assessment_task",
            {"name": "Policy test", "target": target, "policy_profile": profile},
        )
    )
    assert res["status"] == "success", res
    return str(res["task_id"])


def test_policy_profiles_matching_scope_and_block_reasons() -> None:
    nasa = EngagementPolicy.from_dict(load_profile("nasa_vdp"))
    dhs = EngagementPolicy.from_dict(load_profile("dhs_vdp"))
    assert nasa.program == "nasa_vdp"
    assert dhs.program == "dhs_vdp"
    assert nasa.host_excluded("luna.nasa.gov")
    assert nasa.host_excluded("sub.luna.nasa.gov")
    assert not nasa.host_excluded("stage.nasa.gov")
    assert nasa.path_oos("/xmlrpc.php")
    assert nasa.path_oos("https://x.nasa.gov/wp-json/wp/v2/users?x=1")
    assert nasa.category_oos("missing_security_headers")
    assert not nasa.category_oos("sql_injection")
    assert nasa.internal_sso("https://auth.launchpad.nasa.gov/login?kc_idp_hint=nasa-entra")
    assert host_in_scope("stage.nasa.gov", ["nasa.gov"])
    assert not host_in_scope("evil.example", ["nasa.gov"])
    assert url_block_reason(nasa, "eng-x", "https://luna.nasa.gov/") == "excluded host: luna.nasa.gov"
    assert "OOS endpoint" in url_block_reason(nasa, "eng-x", "https://nasa.gov/xmlrpc.php")

    try:
        build_policy("../../etc/passwd")
    except ValueError:
        pass
    else:
        raise AssertionError("illegal profile name must be rejected")


def test_tool_scope_guard_rejects_cross_project_hosts(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "scope_guard.db")
    try:
        eng = db.create_engagement(
            name="Scope", objective="t", target_paths=["https://a.example"]
        )
        ctx = SimpleNamespace(engagement_id=eng["id"], db=db)
        assert tool_scope_reason("http_replay", {"url": "https://b.example/x"}, ctx)
        assert not tool_scope_reason(
            "http_replay", {"url": "https://app.a.example/x"}, ctx
        )
        assert not tool_scope_reason(
            "http_replay", {"url": "http://127.0.0.1:8000/sandbox"}, ctx
        )
    finally:
        db.close()


def test_runtime_parking_after_four_distinct_auth_walls() -> None:
    policy = EngagementPolicy(
        program="test", auth_mode="unauthenticated_only", max_consecutive_401_per_host=4
    )
    eid = "eng-park-unit"
    PARKED.clear(eid)
    try:
        for i in range(3):
            event = PARKED.observe_response(
                policy, eid, f"https://app.example.com/p{i}", 401, {}
            )
            assert event.get("auth_wall_count") == i + 1
            assert not PARKED.is_parked(eid, "app.example.com")
        event = PARKED.observe_response(
            policy, eid, "https://app.example.com/p3", 403, {}
        )
        assert event.get("host_parked") is True
        assert PARKED.is_parked(eid, "app.example.com")
        assert "parked" in url_block_reason(policy, eid, "https://app.example.com/x")
    finally:
        PARKED.clear(eid)


def test_http_replay_param_probe_and_report_finding_are_blocked(tmp_path: Path) -> None:
    db, runner = _runner(tmp_path, "policy_gate.db")
    try:
        eid = _task(runner, "nasa.gov")
        for url in (
            "https://luna.nasa.gov/",
            "https://nasa.gov/xmlrpc.php",
            "https://nasa.gov/wp-json/wp/v2/users",
        ):
            res = asyncio.run(
                runner.execute("http_replay", {"url": url}, engagement_id=eid)
            )
            assert res["status"] == "blocked_by_policy", res
            assert res.get("blocked_by_policy") is True

        param = asyncio.run(
            runner.execute(
                "param_probe", {"url": "https://luna.nasa.gov/"}, engagement_id=eid
            )
        )
        assert param["status"] == "blocked_by_policy", param

        asset = asyncio.run(
            runner.execute(
                "asset_discover",
                {"domain": "luna.nasa.gov", "probe_http": False},
                engagement_id=eid,
            )
        )
        assert asset["status"] == "blocked_by_policy", asset

        finding = asyncio.run(
            runner.execute(
                "report_finding",
                {
                    "task_id": eid,
                    "rule_id": "xmlrpc-enabled",
                    "severity": "medium",
                    "title": "xmlrpc",
                    "location": "https://nasa.gov/xmlrpc.php",
                    "evidence": "enabled",
                },
                engagement_id=eid,
            )
        )
        assert finding["status"] == "blocked_by_policy", finding

        low = asyncio.run(
            runner.execute(
                "report_finding",
                {
                    "task_id": eid,
                    "rule_id": "missing-security-headers",
                    "severity": "low",
                    "title": "headers",
                    "location": "https://nasa.gov/",
                    "evidence": "missing",
                },
                engagement_id=eid,
            )
        )
        assert low["status"] == "blocked_by_policy", low
    finally:
        PARKED.clear(eid)
        runner.shutdown()
        db.close()


def test_list_assets_hides_excluded_and_parked_hosts(tmp_path: Path) -> None:
    db, runner = _runner(tmp_path, "policy_assets.db")
    try:
        eid = _task(runner, "nasa.gov")
        PARKED.park(eid, "db.nasa.gov", "hard 401/403 wall")
        db.upsert_inventory_assets(
            engagement_id=eid,
            root_domain="nasa.gov",
            assets=[
                {"asset_type": "host", "value": "luna.nasa.gov", "resolved": True},
                {"asset_type": "host", "value": "db.nasa.gov", "resolved": True},
                {"asset_type": "host", "value": "stage.nasa.gov", "resolved": True},
            ],
        )
        res = asyncio.run(
            runner.execute("list_assets", {"task_id": eid, "limit": 20}, engagement_id=eid)
        )
        values = [i["value"] for i in res["items"]]
        assert "luna.nasa.gov" not in values
        assert "db.nasa.gov" not in values
        assert "stage.nasa.gov" in values
        assert res["policy_filtered"] == 2

        included = asyncio.run(
            runner.execute(
                "list_assets",
                {"task_id": eid, "limit": 20, "include_policy_excluded": True},
                engagement_id=eid,
            )
        )
        assert len(included["items"]) >= 3
        assert included["policy_filtered"] == 0
    finally:
        PARKED.clear(eid)
        runner.shutdown()
        db.close()


class _RedirectHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "https://auth.launchpad.nasa.gov/login?kc_idp_hint=nasa-entra")
        self.send_header("Content-Length", "0")
        self.end_headers()


def test_http_replay_parks_internal_sso_host_and_blocks_next_request(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    db, runner = _runner(tmp_path, "policy_park.db")
    eid = ""
    try:
        eid = _task(runner, "127.0.0.1", profile="")
        db.update_engagement(
            eid,
            policy={
                "program": "test",
                "auth_mode": "unauthenticated_only",
                "internal_sso_markers": ["auth.launchpad.nasa.gov"],
            },
        )
        first = asyncio.run(
            runner.execute(
                "http_replay",
                {"url": f"http://127.0.0.1:{port}/", "follow_redirects": False},
                engagement_id=eid,
            )
        )
        assert first["status"] == "success", first
        assert first.get("host_parked") is True
        assert PARKED.is_parked(eid, "127.0.0.1")

        second = asyncio.run(
            runner.execute(
                "http_replay",
                {"url": f"http://127.0.0.1:{port}/other"},
                engagement_id=eid,
            )
        )
        assert second["status"] == "blocked_by_policy", second
    finally:
        if eid:
            PARKED.clear(eid)
        server.shutdown()
        server.server_close()
        runner.shutdown()
        db.close()


def test_whitebox_git_clone_requires_in_scope_mapped_live_host(tmp_path: Path) -> None:
    db, runner = _runner(tmp_path, "policy_git.db")
    try:
        eid = _task(runner, "nasa.gov")
        no_map = asyncio.run(
            runner.execute(
                "git_clone_repo",
                {"repo_url": "https://github.com/example/repo"},
                engagement_id=eid,
            )
        )
        assert no_map["status"] == "blocked_by_policy", no_map

        outside = asyncio.run(
            runner.execute(
                "git_clone_repo",
                {
                    "repo_url": "https://github.com/example/repo",
                    "mapped_live_host": "evil.example.com",
                },
                engagement_id=eid,
            )
        )
        assert outside["status"] == "blocked_by_policy", outside
    finally:
        runner.shutdown()
        db.close()


def test_critic_rejects_oos_hypothesis(tmp_path: Path) -> None:
    db, runner = _runner(tmp_path, "policy_critic.db")
    try:
        eid = _task(runner, "nasa.gov")
        hyp = db.upsert_hypothesis(
            engagement_id=eid,
            hypothesis_type="config_exposure",
            title="xmlrpc enabled",
            location="https://nasa.gov/xmlrpc.php",
            root_domain="nasa.gov",
            confidence=50,
        )
        res = asyncio.run(
            runner.execute(
                "critic_review",
                {"hypothesis_id": hyp["id"]},
                engagement_id=eid,
            )
        )
        assert res["status"] == "success", res
        assert res.get("policy_blocked") is True
        assert res["decision"]["verdict"] == "rejected"
        assert "EngagementPolicy" in res["decision"]["reason"]
    finally:
        runner.shutdown()
        db.close()
