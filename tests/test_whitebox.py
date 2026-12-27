"""White-box helpers: route map, symbol trace, clone defaults and sourcemaps."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolContext, ToolRunner


def _runner(tmp_path: Path) -> tuple[PlatformDB, ToolRunner]:
    db = PlatformDB(tmp_path / "whitebox.db")
    return db, ToolRunner(db, tmp_path / "ws")


def test_code_route_map_and_symbol_trace(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "api.py").write_text(
        """
from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/api/public")
def public():
    return {}

@app.post("/api/admin")
def admin(token=Depends(get_current_user)):
    return {}
""",
        encoding="utf-8",
    )
    (repo / "server.js").write_text(
        """
app.get('/health', (req, res) => res.send('ok'));
router.post('/admin/users', requireAuth, handler);
""",
        encoding="utf-8",
    )
    (repo / "next").mkdir()
    (repo / "next" / "pages").mkdir()
    (repo / "next" / "pages" / "api").mkdir()
    (repo / "next" / "pages" / "api" / "users.ts").write_text(
        "export default function handler(req, res) { res.json({}); }\n",
        encoding="utf-8",
    )
    (repo / "lib.py").write_text(
        "def build_query(token):\n    return token\n\nresult = build_query('x')\n",
        encoding="utf-8",
    )
    db, runner = _runner(tmp_path)
    try:
        routes = asyncio.run(
            runner.execute("code_route_map", {"repo_path": str(repo), "max_routes": 50})
        )
        assert routes["status"] == "success", routes
        values = {(r["method"], r["path"], r["anonymous_candidate"]) for r in routes["routes"]}
        assert ("GET", "/api/public", True) in values
        assert ("POST", "/api/admin", False) in values
        assert ("GET", "/health", True) in values
        assert any(r["path"] == "/api/users" for r in routes["routes"])

        trace = asyncio.run(
            runner.execute(
                "code_symbol_trace",
                {"repo_path": str(repo), "symbol": "build_query"},
            )
        )
        assert trace["status"] == "success", trace
        assert trace["definitions_count"] >= 1
        assert trace["references_count"] >= 1
    finally:
        runner.shutdown()
        db.close()


def test_git_clone_defaults_to_history_and_full_history_flag(tmp_path: Path) -> None:
    db, runner = _runner(tmp_path)
    try:
        tool = runner.registry.get("git_clone_repo")
        ctx = ToolContext(db=db, workspace_root=tmp_path / "ws", repos_dir=tmp_path / "ws/repos")
        cmd = tool.build_command({"repo_url": "https://github.com/org/repo"}, ctx)
        assert "--depth" in cmd
        assert cmd[cmd.index("--depth") + 1] == "50"
        full = tool.build_command(
            {"repo_url": "https://github.com/org/repo", "full_history": True}, ctx
        )
        assert "--depth" not in full
        no_checkout = tool.build_command(
            {"repo_url": "https://github.com/org/repo", "no_checkout": True}, ctx
        )
        assert "--no-checkout" in no_checkout
        assert "--filter=blob:none" in no_checkout
    finally:
        runner.shutdown()
        db.close()


def test_js_api_extract_restores_sources_and_config_keys(tmp_path: Path) -> None:
    repo = tmp_path / "frontend"
    repo.mkdir()
    sourcemap = {
        "version": 3,
        "sources": ["src/config.js", "src/api.js"],
        "sourcesContent": [
            "const BYPASS_ENABLED = true;\nconst API_BASE = '/api';\n",
            "export const endpoint = '/api/admin/export';\n",
        ],
    }
    (repo / "bundle.js.map").write_text(json.dumps(sourcemap), encoding="utf-8")
    db, runner = _runner(tmp_path)
    try:
        res = asyncio.run(
            runner.execute(
                "js_api_extract",
                {"target_path": str(repo), "include_maps": True},
            )
        )
        assert res["status"] == "success", res
        assert res["sources_written"] >= 2
        extract_dir = Path(res["source_extract_dir"])
        assert (extract_dir / "bundle.js.map" / "src" / "config.js").is_file()
        assert any(hit["key"] == "BYPASS" for hit in res["config_findings"])

        (repo / "broken.js.map").write_text("{not-json", encoding="utf-8")
        broken = asyncio.run(
            runner.execute("js_api_extract", {"target_path": str(repo), "include_maps": True})
        )
        assert broken["status"] == "success"
        assert any(e["file"] == "broken.js.map" for e in broken["parse_errors"])
    finally:
        runner.shutdown()
        db.close()
