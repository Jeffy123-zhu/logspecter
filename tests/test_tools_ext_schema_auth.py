"""schema_parse / auth_matrix 的离线单元测试（MockTransport，不触网）。"""

from __future__ import annotations

import asyncio
import json

from logspecter.platform.db import PlatformDB
from logspecter.platform.tools import ToolRunner
from logspecter.platform.tools_ext import auth_matrix as am_mod
from logspecter.platform.tools_ext import schema_parse as sp_mod
from logspecter.platform.tools_ext.http_replay import load_httpx

OPENAPI_SPEC = {
    "openapi": "3.0.1",
    "info": {"title": "Demo API", "description": "internal api"},
    "servers": [{"url": "https://api.example.com"}],
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
            "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        }
    },
    "paths": {
        "/api/users": {
            "get": {
                "operationId": "listUsers",
                "summary": "List users",
                "tags": ["users"],
                "parameters": [
                    {
                        "name": "page",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "integer"},
                    },
                    {
                        "name": "tenant",
                        "in": "header",
                        "required": True,
                        "schema": {"type": "string"},
                    },
                ],
                "responses": {"200": {"description": "ok"}, "403": {"description": "denied"}},
            }
        },
        "/api/login": {
            "post": {
                "operationId": "login",
                "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                "security": [],
            }
        },
    },
}

GRAPHQL_SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {
                    "name": "Query",
                    "kind": "OBJECT",
                    "fields": [
                        {
                            "name": "me",
                            "args": [],
                            "type": {"name": "User", "kind": "OBJECT"},
                        },
                        {
                            "name": "user",
                            "args": [{"name": "id", "type": {"name": "ID", "kind": "SCALAR"}}],
                            "type": {"name": "User", "kind": "OBJECT"},
                        },
                    ],
                },
                {
                    "name": "Mutation",
                    "kind": "OBJECT",
                    "fields": [
                        {
                            "name": "deleteUser",
                            "args": [{"name": "id", "type": {"name": "ID", "kind": "SCALAR"}}],
                            "type": {"name": "Boolean", "kind": "SCALAR"},
                        }
                    ],
                },
            ],
        }
    }
}


def _runner(tmp_path) -> tuple[PlatformDB, ToolRunner]:
    db = PlatformDB(tmp_path / "schema.db")
    return db, ToolRunner(db, tmp_path / "ws")


def test_schema_parse_openapi_and_graphql(tmp_path, monkeypatch) -> None:
    httpx_mod = load_httpx()

    def handler(request) -> object:
        if request.url.path == "/nope":
            return httpx_mod.Response(200, text="plain text, not a schema")
        if request.method == "POST":
            return httpx_mod.Response(200, json=GRAPHQL_SCHEMA)
        if request.url.path == "/openapi.json":
            return httpx_mod.Response(
                200, headers={"content-type": "application/json"}, json=OPENAPI_SPEC
            )
        return httpx_mod.Response(404, text="not found")

    transport = httpx_mod.MockTransport(handler)
    monkeypatch.setattr(
        sp_mod.SchemaParseTool,
        "_build_client",
        lambda self, *, timeout: httpx_mod.AsyncClient(transport=transport, follow_redirects=True),
    )

    db, runner = _runner(tmp_path)
    try:
        res = asyncio.run(
            runner.execute(
                "schema_parse",
                {"url": "https://api.example.com/openapi.json", "doc_type": "openapi"},
            )
        )
        assert res["status"] == "success"
        assert res["schema_type"] == "openapi"
        assert res["endpoints_count"] == 2
        endpoints = {(e["path"], e["method"]): e for e in res["endpoints"]}
        get_users = endpoints[("/api/users", "GET")]
        assert [p["name"] for p in get_users["params"]] == ["page", "tenant"]
        assert get_users["params"][1]["in"] == "header"
        assert endpoints[("/api/login", "POST")]["request_body_types"] == ["application/json"]
        assert res["auth_schemes"]["bearerAuth"]["scheme"] == "bearer"
        assert res["auth_schemes"]["apiKeyAuth"]["in"] == "header"
        assert res["next_tool_hints"][0]["tool"] == "auth_matrix"

        gql = asyncio.run(
            runner.execute(
                "schema_parse",
                {"url": "https://api.example.com/graphql", "doc_type": "graphql"},
            )
        )
        assert gql["status"] == "success"
        assert gql["schema_type"] == "graphql"
        paths = {e["path"] for e in gql["endpoints"]}
        assert "query:me" in paths and "mutation:deleteUser" in paths
        user_field = next(e for e in gql["endpoints"] if e["path"] == "query:user")
        assert user_field["args"] == [{"name": "id", "type": "ID"}]

        unknown = asyncio.run(
            runner.execute("schema_parse", {"url": "https://api.example.com/nope"})
        )
        assert unknown["status"] == "success"
        assert unknown["schema_type"] == "unknown"
        assert unknown["endpoints_count"] == 0
    finally:
        runner.shutdown()
        db.close()


def test_auth_matrix_classification_and_secret_redaction(tmp_path, monkeypatch) -> None:
    httpx_mod = load_httpx()
    secret = "SECRET-TOKEN-abc123"

    def handler(request) -> object:
        auth = request.headers.get("authorization") or ""
        path = request.url.path
        if path == "/api/me":
            if not auth:
                return httpx_mod.Response(401, json={"error": "unauthorized"})
            return httpx_mod.Response(200, json={"user": "alice"})
        if path == "/api/public":
            return httpx_mod.Response(200, text="public page")
        if path == "/api/admin":
            if not auth:
                return httpx_mod.Response(200, json={"data": "all-tenants-admin"})
            return httpx_mod.Response(200, json={"data": "tenant-a-admin"})
        return httpx_mod.Response(404)

    transport = httpx_mod.MockTransport(handler)
    monkeypatch.setattr(
        am_mod.AuthMatrixTool,
        "_build_client",
        lambda self, *, timeout: httpx_mod.AsyncClient(transport=transport, follow_redirects=False),
    )

    db, runner = _runner(tmp_path)
    try:
        res = asyncio.run(
            runner.execute(
                "auth_matrix",
                {
                    "urls": [
                        "https://api.example.com/api/me",
                        "https://api.example.com/api/public",
                        "https://api.example.com/api/admin",
                    ],
                    "identities": [
                        {"label": "anonymous", "headers": {}},
                        {"label": "user-a", "headers": {"Authorization": f"Bearer {secret}"}},
                    ],
                    "rate_limit": 99.0,
                },
            )
        )
        assert res["status"] == "success"
        assert res["rate_limit_rps"] == 8.0
        assert res["identities"][0]["label"] == "anonymous"
        assert res["identities"][1]["header_names"] == ["authorization"]
        verdicts = {row["url"].rsplit("/", 1)[-1]: row["verdict"] for row in res["matrix"]}
        assert verdicts["me"] == "protected"
        assert verdicts["public"] == "anonymous_accessible"
        assert verdicts["admin"] == "identity_differential"
        assert res["sensitive_count"] == 1
        assert res["sensitive_rows"][0]["differing_identities"] == ["user-a"]
        text = json.dumps(res, ensure_ascii=False)
        assert secret not in text
        assert res["next_tool_hints"][0]["tool"] == "update_hypothesis"
    finally:
        runner.shutdown()
        db.close()
