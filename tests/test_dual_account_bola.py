"""Comprehensive adversarial tests for DualAccountVault + DualAccountBolaTool."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx

from logspecter.platform.db import PlatformDB
from logspecter.platform.dual_account_vault import (
    DualAccountVault,
    normalize_route_template,
    semantic_response_diff,
)
from logspecter.platform.tools import ToolContext
from logspecter.platform.tools_ext.dual_account_bola import DualAccountBolaTool


def _make_fake_jwt(payload: dict[str, Any]) -> str:
    hdr = (
        base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        .decode()
        .rstrip("=")
    )
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{hdr}.{body}.fake_signature_do_not_leak"


def test_route_template_and_volatile_semantic_diff() -> None:
    tpl, ids = normalize_route_template(
        "https://api.example.com/v1/orders/9001/files/550e8400-e29b-41d4-a716-446655440000?account_id=42"
    )
    assert tpl == "/v1/orders/{num_id}/files/{uuid}"
    values = {item["value"] for item in ids}
    assert {"9001", "550e8400-e29b-41d4-a716-446655440000", "42"}.issubset(values)

    # Identical private data except volatile timestamp/request_id/csrf_token
    a_body = json.dumps(
        {
            "order_id": 9001,
            "owner_email": "alice@corp.test",
            "amount": 199,
            "timestamp": "2026-12-27T01:00:00Z",
            "request_id": "req-aaa",
            "csrf_token": "tok-111",
        }
    )
    b_body = json.dumps(
        {
            "order_id": 9001,
            "owner_email": "alice@corp.test",
            "amount": 199,
            "timestamp": "2026-12-27T02:00:00Z",
            "request_id": "req-bbb",
            "csrf_token": "tok-222",
        }
    )
    diff = semantic_response_diff(a_body, b_body, owner_only_canaries=["alice@corp.test", "9001"])
    assert diff["exact_data_match"] is True
    assert diff["value_similarity"] == 1.0
    assert set(diff["leaked_canaries"]) == {"alice@corp.test", "9001"}


def test_public_page_with_numeric_path_not_misclassified_as_bola() -> None:
    owner = "<html><body>Linear releases 2026: public changelog and product updates</body></html>"
    anon = "<html><body>Linear releases 2026: public changelog and product updates</body></html>"
    diff = semantic_response_diff(
        owner, anon, owner_only_canaries=["alice@example.com", "tenant-secret"]
    )
    verdict, reason = DualAccountBolaTool._classify_triplet(
        status_owner=200,
        status_peer=200,
        status_anon=200,
        diff_peer=diff,
        diff_anon=diff,
        has_object_ids=True,
    )
    assert verdict == "PUBLIC_OR_SHARED_RESOURCE"
    assert "Anonymous HTTP 200 reproduced" in reason


def test_new_capture_replaces_case_variant_cookie_and_stale_requests(tmp_path: Path) -> None:
    """B must not inherit A's cookie/requests just because HTTP header names differ in case."""
    vault = DualAccountVault(tmp_path, "cross-account")
    old_a = _make_fake_jwt({"email": "alice@example.com", "sub": "user-a"})
    new_b = _make_fake_jwt({"email": "bob@example.com", "sub": "user-b"})
    vault.upsert_role(
        "account_b",
        headers={"cookie": f"session:alice; token={old_a}"},
        requests=[
            {
                "method": "GET",
                "url": "https://api.example.com/a-private",
                "response_sample": "alice@example.com",
            }
        ],
        explicit_canaries=["alice-only"],
    )
    vault.upsert_role(
        "account_b",
        headers={"Cookie": f"session:bob; token={new_b}"},
        requests=[
            {
                "method": "GET",
                "url": "https://api.example.com/b-private",
                "response_sample": "bob@example.com",
            }
        ],
        replace_requests=True,
    )
    slot = vault.load()["account_b"]
    assert list(slot["headers"]) == ["Cookie"]
    assert "session:bob" in slot["headers"]["Cookie"]
    assert "alice" not in slot["headers"]["Cookie"]
    assert [r["url"] for r in slot["requests"]] == ["https://api.example.com/b-private"]
    assert "bob@example.com" in slot["canaries"]
    assert "user-b" in slot["canaries"]
    assert "alice@example.com" not in slot["canaries"]
    assert "alice-only" not in slot["canaries"]


def test_reset_session_clears_old_requests_and_explicit_canaries(tmp_path: Path) -> None:
    vault = DualAccountVault(tmp_path, "reset")
    vault.upsert_role(
        "account_a",
        headers={"Authorization": "Bearer old"},
        requests=[{"method": "GET", "url": "https://api.example.com/old"}],
        explicit_canaries=["old-marker"],
    )
    vault.upsert_role(
        "account_a",
        headers={"authorization": "Bearer new"},
        requests=[],
        replace_requests=True,
        explicit_canaries=["new-marker"],
    )
    slot = vault.load()["account_a"]
    assert list(slot["headers"]) == ["authorization"]
    assert slot["headers"]["authorization"] == "Bearer new"
    assert slot["requests"] == []
    assert "new-marker" in slot["canaries"]
    assert "old-marker" not in slot["canaries"]


def test_same_email_with_different_session_tokens_is_still_same_account() -> None:
    slot_a = {"headers": {"Cookie": "session:personal-token"}, "canaries": ["alice@example.com"]}
    slot_b = {"headers": {"Cookie": "session:fresh-token"}, "canaries": ["ALICE@example.com"]}
    assert DualAccountBolaTool._same_session(slot_a, slot_b) is True

    slot_b = {"headers": {"Cookie": "session:fresh-token"}, "canaries": ["bob@example.com"]}
    assert DualAccountBolaTool._same_session(slot_a, slot_b) is False


def test_burp_xml_and_har_import_plus_bidirectional_bola_audit(tmp_path: Path) -> None:
    jwt_a = _make_fake_jwt(
        {"sub": "usr_alice_01", "email": "alice@corp.test", "tenant_id": "t_alpha"}
    )
    jwt_b = _make_fake_jwt({"sub": "usr_bob_02", "email": "bob@corp.test", "tenant_id": "t_beta"})

    # 1. Build a native Burp Suite XML export for Account A (includes static .js to verify filtering)
    def _b64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    def _xml_item(method: str, path: str, resp_body: str) -> str:
        raw_req = f"{method} {path} HTTP/1.1\r\nHost: api.target.test\r\nAuthorization: Bearer {jwt_a}\r\n\r\n"
        raw_resp = f"HTTP/1.1 200 OK\r\n\r\n{resp_body}"
        return (
            f"  <item>\n"
            f"    <url>https://api.target.test{path}</url>\n"
            f"    <method>{method}</method>\n"
            f"    <status>200</status>\n"
            f'    <request base64="true">{_b64(raw_req)}</request>\n'
            f'    <response base64="true">{_b64(raw_resp)}</response>\n'
            f"  </item>"
        )

    items_xml = "\n".join(
        [
            _xml_item("GET", "/static/app.js", "console.log(1);"),
            _xml_item(
                "GET",
                "/api/v1/orders/9001",
                '{"order_id":9001,"email":"alice@corp.test","total":500}',
            ),
            _xml_item(
                "GET",
                "/api/v1/profile",
                '{"user":"alice","email":"alice@corp.test","role":"member"}',
            ),
            _xml_item(
                "GET",
                "/api/v1/invoices/550e8400-e29b-41d4-a716-446655440000",
                '{"invoice":"inv-a","email":"alice@corp.test"}',
            ),
            _xml_item(
                "GET", "/api/v1/exports/8821", '{"export_id":8821,"owner":"alice@corp.test"}'
            ),
            _xml_item("DELETE", "/api/v1/orders/9001", '{"deleted":true}'),
        ]
    )
    burp_xml = f'<?xml version="1.0"?>\n<items burpVersion="2025.1">\n{items_xml}\n</items>'
    burp_file = tmp_path / "account_a_burp.xml"
    burp_file.write_text(burp_xml, encoding="utf-8")

    # 2. Build a HAR 1.2 capture for Account B (contains Account B's order 7777 for reverse B->A BOLA)
    har_b = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.target.test/api/v1/orders/7777",
                        "headers": [{"name": "Authorization", "value": f"Bearer {jwt_b}"}],
                    },
                    "response": {
                        "status": 200,
                        "content": {"text": '{"order_id":7777,"email":"bob@corp.test","total":99}'},
                    },
                }
            ],
        }
    }
    har_file = tmp_path / "account_b.har"
    har_file.write_text(json.dumps(har_b), encoding="utf-8")

    # 3. Mock target server simulating real authorization bugs & safe endpoints
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization") or ""
        is_a = jwt_a in auth
        is_b = jwt_b in auth
        path = request.url.path

        if path == "/api/v1/orders/9001" and request.method == "GET":
            # Vulnerable BOLA: both A and B can read Alice's order 9001; Anon gets 401
            if is_a or is_b:
                return httpx.Response(
                    200,
                    json={
                        "order_id": 9001,
                        "email": "alice@corp.test",
                        "total": 500,
                        "request_id": "r1" if is_a else "r2",
                    },
                )
            return httpx.Response(401, json={"error": "unauthorized"})

        if path == "/api/v1/profile":
            # SAFE: returns each account's OWN profile data (same schema, distinct values)
            if is_a:
                return httpx.Response(
                    200, json={"user": "alice", "email": "alice@corp.test", "tier": "pro"}
                )
            if is_b:
                return httpx.Response(
                    200, json={"user": "bob", "email": "bob@corp.test", "tier": "free"}
                )
            return httpx.Response(401, json={"error": "unauthorized"})

        if path.startswith("/api/v1/invoices/"):
            # PROTECTED: only Account A allowed
            if is_a:
                return httpx.Response(200, json={"invoice": "inv-a", "email": "alice@corp.test"})
            return httpx.Response(403, json={"error": "forbidden"})

        if path == "/api/v1/exports/8821":
            # UNAUTH exposure: even Anonymous gets Alice's private export
            return httpx.Response(200, json={"export_id": 8821, "owner": "alice@corp.test"})

        if path == "/api/v1/orders/7777":
            # Reverse B->A BOLA: Account A can read Bob's order 7777
            if is_a or is_b:
                return httpx.Response(
                    200, json={"order_id": 7777, "email": "bob@corp.test", "total": 99}
                )
            return httpx.Response(401, json={"error": "unauthorized"})

        return httpx.Response(404)

    class _MockBolaTool(DualAccountBolaTool):
        def _build_client(self, *, timeout: float, proxy_url: str | None = None) -> Any:
            return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    db = PlatformDB(tmp_path / "bola.db")
    eng = db.create_engagement(
        name="BOLA Audit",
        objective="dual account test",
        target_paths=["api.target.test"],
        triage_engine="web_audit",
    )
    ctx = ToolContext(
        db=db, workspace_root=tmp_path, repos_dir=tmp_path / "repos", engagement_id=eng["id"]
    )
    tool = _MockBolaTool()

    res_a = tool.run(
        {"action": "import_burp", "role": "account_a", "file_path": str(burp_file)}, ctx
    )
    assert res_a["status"] == "ok"
    assert res_a["format"] == "burp_xml"
    assert res_a["imported_requests"] == 5  # static .js filtered out

    res_b = tool.run(
        {"action": "import_burp", "role": "account_b", "file_path": str(har_file)}, ctx
    )
    assert res_b["status"] == "ok"
    assert res_b["format"] == "har"

    audit = tool.run(
        {"action": "audit", "use_burp_proxy": False, "bidirectional": True, "allow_writes": False},
        ctx,
    )
    assert audit["status"] == "ok"

    by_key = {(r["direction"], r["method"], r["url"]): r for r in audit["results"]}
    assert (
        by_key[("A_to_B", "GET", "https://api.target.test/api/v1/orders/9001")]["verdict"]
        == "CONFIRMED_BOLA_CANARY_LEAK"
    )
    assert (
        by_key[("A_to_B", "GET", "https://api.target.test/api/v1/profile")]["verdict"]
        == "SAFE_OWN_DATA_ISOLATED"
    )
    assert (
        by_key[
            (
                "A_to_B",
                "GET",
                "https://api.target.test/api/v1/invoices/550e8400-e29b-41d4-a716-446655440000",
            )
        ]["verdict"]
        == "PROTECTED"
    )
    assert (
        by_key[("A_to_B", "GET", "https://api.target.test/api/v1/exports/8821")]["verdict"]
        == "UNAUTH_PRIVATE_EXPOSURE"
    )
    assert (
        by_key[("A_to_B", "DELETE", "https://api.target.test/api/v1/orders/9001")]["verdict"]
        == "WRITE_CANDIDATE_SKIPPED"
    )
    assert (
        by_key[("B_to_A", "GET", "https://api.target.test/api/v1/orders/7777")]["verdict"]
        == "CONFIRMED_BOLA_CANARY_LEAK"
    )

    # Zero raw JWTs leaked anywhere in returned output or redacted summary
    dumped = json.dumps(audit)
    assert jwt_a not in dumped
    assert jwt_b not in dumped
    assert "fake_signature_do_not_leak" not in dumped
    assert (
        DualAccountVault(tmp_path / ".dual_account_vault", eng["id"]).redacted_summary()[
            "account_a"
        ]["configured"]
        is True
    )
