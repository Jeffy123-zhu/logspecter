"""Asset inventory: full-result persistence, priority ranking and paged queries."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolRunner
from logspecter.platform.tools_ext.asset_discover import (
    host_priority,
    rank_hosts,
    rank_live_assets,
)


def test_host_and_live_asset_ranking_prioritizes_high_value_targets() -> None:
    ranked = rank_hosts(
        ["www.example.com", "api.example.com", "admin.example.com", "dev.staging.example.com"]
    )
    assert ranked[-1] == "www.example.com"
    assert {"api.example.com", "admin.example.com", "dev.staging.example.com"} <= set(ranked[:3])
    assert host_priority("admin.example.com") > host_priority("www.example.com")

    assets = [
        {"url": "https://www.example.com/", "status_code": 404, "title": "Not Found"},
        {"url": "https://api.example.com/", "status_code": 200, "tech": ["Nginx"]},
        {
            "url": "https://admin.example.com/",
            "status_code": 200,
            "title": "Admin Console",
            "tech": ["GraphQL"],
        },
    ]
    ranked_assets = rank_live_assets(assets)
    assert ranked_assets[0]["url"] == "https://admin.example.com/"
    assert ranked_assets[-1]["url"] == "https://www.example.com/"


def test_inventory_upsert_query_pagination_and_stats(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "inventory.db")
    try:
        eng = db.create_engagement(name="Inv", objective="t", target_paths=["example.com"])
        eid = eng["id"]
        assert (
            db.upsert_inventory_assets(
                engagement_id=eid,
                root_domain="example.com",
                source_tool="test",
                assets=[
                    {"asset_type": "host", "value": "api.example.com", "score": 120},
                    {"asset_type": "host", "value": "www.example.com", "score": 0},
                    {
                        "asset_type": "url",
                        "value": "https://admin.example.com/",
                        "status_code": 200,
                        "title": "Admin",
                        "tech": ["GraphQL"],
                        "score": 200,
                    },
                ],
            )
            == 3
        )
        # 去重并保留更高分
        db.upsert_inventory_assets(
            engagement_id=eid,
            assets=[{"asset_type": "host", "value": "api.example.com", "score": 150}],
            source_tool="test2",
        )
        assert db.count_inventory_assets(engagement_id=eid) == 3
        admin = db.list_inventory_assets(engagement_id=eid, query="admin")
        assert len(admin) == 1 and admin[0]["value"].startswith("https://admin")
        page1 = db.list_inventory_assets(engagement_id=eid, limit=1, offset=0)
        page2 = db.list_inventory_assets(engagement_id=eid, limit=1, offset=1)
        assert page1[0]["id"] != page2[0]["id"]
        api = db.list_inventory_assets(engagement_id=eid, query="api.example.com")
        assert api[0]["score"] == 150
        stats = db.inventory_stats(eid)
        assert stats["by_type"] == {"host": 2, "url": 1}
    finally:
        db.close()


def test_asset_discover_persists_full_inventory_and_ranks_before_cap(
    tmp_path: Path, monkeypatch
) -> None:
    db = PlatformDB(tmp_path / "asset_inv.db")
    runner = ToolRunner(db, tmp_path / "ws")
    try:
        eng = db.create_engagement(name="Recon", objective="t", target_paths=["example.com"])
        eid = eng["id"]
        monkeypatch.setattr(
            shutil,
            "which",
            lambda b: "/usr/bin/subfinder" if b == "subfinder" else None,
        )

        def fake_run(cmd, **kwargs):
            if Path(cmd[0]).name.lower().removesuffix(".exe") == "subfinder":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=(
                        "www.example.com\n"
                        "api.example.com\n"
                        "admin.example.com\n"
                        "static.example.com\n"
                    ),
                    stderr="",
                )
            raise AssertionError(f"unexpected command: {cmd}")

        monkeypatch.setattr(subprocess, "run", fake_run)
        res = asyncio.run(
            runner.execute(
                "asset_discover",
                {
                    "domain": "example.com",
                    "probe_http": False,
                    "max_dns_hosts": 2,
                },
                engagement_id=eid,
            )
        )
        assert res["status"] == "success"
        assert res["seeds_count"] == 2
        # 原始 4 条种子全部落盘（即使只有 2 条进入 max_dns_hosts）
        assert res["assets_persisted"] == 4
        # 高价值 admin/api 先于 www/static 进入 max_dns_hosts
        assert "admin.example.com" in res["subdomains"]
        assert "api.example.com" in res["subdomains"]
        assert "www.example.com" not in res["subdomains"]

        listed = asyncio.run(
            runner.execute(
                "list_assets",
                {"task_id": eid, "query": "admin", "limit": 10},
                engagement_id=eid,
            )
        )
        assert listed["status"] == "success"
        assert listed["total"] == 1
        assert listed["items"][0]["value"] == "admin.example.com"

        paged = asyncio.run(
            runner.execute(
                "list_assets",
                {"task_id": eid, "limit": 1, "offset": 0},
                engagement_id=eid,
            )
        )
        assert paged["total"] == 4
        assert paged["returned"] == 1
        assert paged["has_more"] is True
        assert paged["stats"]["by_type"]["host"] == 4
    finally:
        runner.shutdown()
        db.close()
