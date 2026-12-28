"""Tests for NucleiTargetedTool fingerprint auto-tagging, WAF 429 safe mode, and recent CVE filtering."""

from __future__ import annotations

from pathlib import Path

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolContext
from logspecter.platform.tools_ext.nuclei_targeted import NucleiTargetedTool


def test_nuclei_auto_tags_and_waf_safe_mode_from_inventory(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "nuc.db")
    eng = db.create_engagement(
        name="WAF Target",
        objective="nuclei auto tags test",
        target_paths=["app.example.com"],
        triage_engine="web_audit",
    )
    db.upsert_inventory_assets(
        engagement_id=eng["id"],
        root_domain="example.com",
        assets=[
            {
                "value": "app.example.com",
                "url": "https://app.example.com",
                "asset_type": "host",
                "tech": ["Symfony", "ZcbModSec4"],
                "title": "Grafana Portal",
            }
        ],
        source_tool="asset_discover",
    )
    ctx = ToolContext(
        db=db, workspace_root=tmp_path, repos_dir=tmp_path / "repos", engagement_id=eng["id"]
    )
    tool = NucleiTargetedTool()

    # Even without explicit tags, inventory fingerprint auto-populates tags & passes validation
    assert tool.validate_args({"target": "https://app.example.com"}, ctx) is None

    cmd = tool.build_command({"target": "https://app.example.com", "recent_cves_only": True}, ctx)
    tags_val = cmd[cmd.index("-tags") + 1]
    assert "symfony" in tags_val
    assert "grafana" in tags_val
    assert "cve2026" in tags_val or "cve2025" in tags_val
    # ZcbModSec4 triggers automatic WAF safe mode (-rl 3 -c 2 -mhe 12)
    assert cmd[cmd.index("-rl") + 1] == "3"
    assert cmd[cmd.index("-c") + 1] == "2"
    assert cmd[cmd.index("-mhe") + 1] == "12"
    assert cmd[cmd.index("-severity") + 1] == "high,critical"


def test_nuclei_still_rejects_unfiltered_scan_when_inventory_empty(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "nuc_empty.db")
    ctx = ToolContext(db=db, workspace_root=tmp_path, repos_dir=tmp_path / "repos")
    tool = NucleiTargetedTool()
    err = tool.validate_args({"target": "https://unknown.example.com"}, ctx)
    assert err is not None and "禁止无过滤全量运行" in err
