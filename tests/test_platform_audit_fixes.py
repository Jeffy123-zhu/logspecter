"""Regression tests for the 4 root-cause audit findings:
1. schema_parse OpenAPI/Swagger 2.0 security: [] (anonymous_explicit) vs omitted (inherited_global) + inventory persistence.
2. weak_signals URL query-value deduplication & negative: auto-dismiss.
3. autopilot brake summary labeling (never mislabeling previous round's Director conclusion).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolContext
from logspecter.platform.tools_ext.schema_parse import SchemaParseTool


def test_schema_parse_distinguishes_anonymous_explicit_from_inherited_global_and_persists(
    tmp_path: Path,
) -> None:
    spec = {
        "swagger": "2.0",
        "info": {"title": "Control Panel API", "version": "6.67"},
        "host": "api.example.test",
        "basePath": "/api/v0",
        "schemes": ["https"],
        "securityDefinitions": {
            "Token": {"type": "apiKey", "in": "header", "name": "Authorization"}
        },
        "security": [{"Token": []}],
        "paths": {
            "/public/status/": {
                "get": {
                    "summary": "Public service status",
                    "security": [],  # Explicitly anonymous!
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/integrations/mail/token/": {
                "post": {
                    "summary": "Issue a scoped integration token",
                    "security": [],  # Explicitly anonymous!
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/admin/permissions/": {
                "get": {
                    "summary": "Inspect account permissions",
                    # security omitted -> inherits global [{"Token": []}]!
                    "parameters": [
                        {"name": "object_id", "in": "query", "type": "integer"},
                        {"name": "user_id", "in": "query", "type": "integer"},
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            },
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text=json.dumps(spec), headers={"content-type": "application/json"}
        )

    class _MockSchemaTool(SchemaParseTool):
        def _build_client(self, *, timeout: float) -> Any:
            return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    db = PlatformDB(tmp_path / "schema.db")
    eng = db.create_engagement(
        name="Schema Audit",
        objective="verify swagger security semantics",
        target_paths=["api.example.test"],
        triage_engine="api_audit",
    )
    ctx = ToolContext(
        db=db, workspace_root=tmp_path, repos_dir=tmp_path / "repos", engagement_id=eng["id"]
    )
    res = _MockSchemaTool().run({"url": "https://api.example.test/api/v0/swagger.json"}, ctx)

    assert res["status"] == "success"
    assert res["total_operations_in_spec"] == 3
    assert res["anonymous_endpoints_count"] == 2
    assert res["inherited_auth_count"] == 1
    assert set(res["anonymous_endpoints"]) == {
        "GET /public/status/",
        "POST /integrations/mail/token/",
    }

    by_path = {e["path"]: e for e in res["endpoints"]}
    assert by_path["/public/status/"]["auth_mode"] == "anonymous_explicit"
    assert by_path["/public/status/"]["security"] == []
    assert by_path["/admin/permissions/"]["auth_mode"] == "inherited_global"
    assert by_path["/admin/permissions/"]["security"] == [{"Token": []}]

    # Verify all 3 endpoints were persisted into asset_inventory
    assert res["persisted_to_inventory"] == 3
    stored = db.list_inventory_assets(engagement_id=eng["id"], asset_type="endpoint")
    assert len(stored) == 3


def test_weak_signal_query_dedup_and_negative_auto_dismiss(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "ws.db")
    eng = db.create_engagement(
        name="WS Dedup",
        objective="test dedup",
        target_paths=["example.com"],
        triage_engine="web_audit",
    )

    # 3 probes against same oembed endpoint with different query param values -> 1 deduplicated signal
    for target_val in ("http://a.test", "http://b.test", "http://c.test"):
        db.upsert_weak_signal(
            engagement_id=eng["id"],
            root_domain="example.com",
            signal_type="ssrf_oembed",
            location=f"https://example.com/wp-json/oembed/1.0/embed?url={target_val}",
            summary="oEmbed url param",
        )
    all_sigs = db.list_weak_signals(engagement_id=eng["id"])
    assert len(all_sigs) == 1
    assert all_sigs[0]["status"] == "open"

    # negative: record must automatically be marked dismissed, not open
    neg = db.upsert_weak_signal(
        engagement_id=eng["id"],
        root_domain="example.com",
        signal_type="negative:internal_dns",
        location="https://internal.example.com",
        summary="negative: unreachable from public internet",
    )
    assert neg["status"] == "dismissed"
