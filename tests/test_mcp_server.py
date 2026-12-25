"""测试：LogSpecter 零依赖 stdio MCP Server。"""

from __future__ import annotations

import io
import json
from pathlib import Path

from logspecter.mcp_server import MCP_PROTOCOL_VERSION, MCPServer, serve_stdio


def test_mcp_initialize_list_and_scan_redact() -> None:
    srv = MCPServer()

    init_resp = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION

    assert srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    list_resp = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"scan_text", "redact_text", "scan_path", "query_specterql", "blast_radius"} <= names

    akid = "AKIA" + "Q9W4E7R2T8Y5U3P6"
    scan_resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "scan_text", "arguments": {"text": f"aws_key={akid}\n"}},
        }
    )
    assert scan_resp is not None
    assert scan_resp["result"]["isError"] is False
    body = json.loads(scan_resp["result"]["content"][0]["text"])
    assert body["findings_count"] >= 1
    assert akid not in scan_resp["result"]["content"][0]["text"]

    redact_resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "redact_text", "arguments": {"text": f"aws_key={akid}\n"}},
        }
    )
    assert redact_resp is not None
    rbody = json.loads(redact_resp["result"]["content"][0]["text"])
    assert rbody["redacted_count"] >= 1
    assert akid not in rbody["redacted_text"]


def test_mcp_stdio_loop_and_query_path(tmp_path: Path) -> None:
    akid = "AKIA" + "M7N4B2V8C5X3Z9K1"
    log_file = tmp_path / "app.log"
    log_file.write_text(f"deploy accessKeyId={akid}\n", encoding="utf-8")

    reqs = [
        {"jsonrpc": "2.0", "id": 10, "method": "ping"},
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "query_specterql",
                "arguments": {
                    "query": 'FIND findings WHERE severity >= "high" | LIMIT 5',
                    "path": str(log_file),
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "unknown_tool", "arguments": {}},
        },
    ]
    in_buf = io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\nnot-json\n")
    out_buf = io.StringIO()
    serve_stdio(stdin=in_buf, stdout=out_buf)

    responses = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert len(responses) == 4
    assert responses[0]["id"] == 10
    q_body = json.loads(responses[1]["result"]["content"][0]["text"])
    assert q_body["count"] >= 1
    assert responses[2]["error"]["code"] == -32601
    assert responses[3]["error"]["code"] == -32700


def test_mcp_optional_platform_tools_flag() -> None:
    import json

    from logspecter.mcp_server import MCPServer

    # 默认模式只暴露 5 个核心工具
    default_srv = MCPServer(enable_platform_tools=False)
    default_list = default_srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert default_list is not None
    default_names = {t["name"] for t in default_list["result"]["tools"]}
    assert default_names == {
        "scan_text",
        "redact_text",
        "scan_path",
        "query_specterql",
        "blast_radius",
    }

    # 开启 feature flag 后暴露 review_evidence 和 check_scope_policy
    plat_srv = MCPServer(enable_platform_tools=True)
    plat_list = plat_srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert plat_list is not None
    plat_names = {t["name"] for t in plat_list["result"]["tools"]}
    assert {"review_evidence", "check_scope_policy"} <= plat_names

    # 调用 review_evidence
    rev = plat_srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "review_evidence",
                "arguments": {
                    "hypothesis": {
                        "status": "verifying",
                        "hypothesis_type": "authz_boundary",
                        "confidence": 80,
                        "location": "https://api.example.com/admin",
                        "evidence_chain": [
                            {
                                "tool": "auth_matrix",
                                "data": {"verdict": "anonymous_accessible"},
                            }
                        ],
                    }
                },
            },
        }
    )
    assert rev is not None and rev["result"]["isError"] is False
    rev_payload = json.loads(rev["result"]["content"][0]["text"])
    assert rev_payload["verdict"] == "approved"
    assert rev_payload["normalized_evidence_chain"][0]["proof_type"] == "authz_differential"

    # 调用 check_scope_policy
    pol = plat_srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "check_scope_policy",
                "arguments": {
                    "url": "https://evil.other.example/api",
                    "target_paths": ["inscope.example"],
                },
            },
        }
    )
    assert pol is not None and pol["result"]["isError"] is False
    pol_payload = json.loads(pol["result"]["content"][0]["text"])
    assert pol_payload["allowed"] is False
    assert "out_of_scope_host" in pol_payload["block_reason"]
