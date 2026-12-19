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
