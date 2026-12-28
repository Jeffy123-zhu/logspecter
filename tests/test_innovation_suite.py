"""Adversarial unit tests for the 4 hardened innovation modules:
1. playbook_memory: tech-stack auto-extraction in ChatAgent + general fallback.
2. greybox_route_anchor: Python AST cross-file include_router(prefix=..., dependencies=...),
   Express scoped middleware line-order (public route BEFORE router.use(auth)),
   and Spring permitAll() allowlist detection.
3. business_logic_graph: non-English / non-REST RPC paths (POST /api?cmd=102, /fichiers/9f8a)
   with deterministic protocol signals (multipart, Content-Disposition, Referer, cross-role 2xx).
4. Decision Copilot API (/api/hypotheses/{id}/decide) dismiss -> ruled_out + playbook distillation.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from starlette.testclient import TestClient

from logspecter.platform.chat_agent import ChatAgent
from logspecter.platform.db import PlatformDB
from logspecter.platform.playbook_memory import PlaybookMemoryStore, anonymize_lesson_text
from logspecter.platform.server import create_app
from logspecter.platform.tools import DEFAULT_REGISTRY, ToolRunner
from logspecter.platform.tools_ext.business_logic_graph import BusinessLogicGraphTool
from logspecter.platform.tools_ext.greybox_route_anchor import GreyboxRouteAnchorTool


def test_playbook_memory_stack_extraction_and_general_fallback(tmp_path: Path, monkeypatch) -> None:
    pb_path = tmp_path / "playbook.db"
    monkeypatch.setenv("LOGSPECTER_PLAYBOOK_DB", str(pb_path))

    scrubbed = anonymize_lesson_text(
        "Key sk-1234567890abcdef1234567890abcdef on https://secret.client.fr"
    )
    assert "secret.client.fr" not in scrubbed
    assert "<target-host>" in scrubbed

    store = PlaybookMemoryStore(pb_path)
    try:
        store.upsert_lesson(
            tech_stack="symfony",
            kind="check",
            title="Check Symfony firewall access_control order",
            guidance="Verify route prefix order in security.yaml",
        )
        store.upsert_lesson(
            tech_stack="general",
            kind="false_positive_skip",
            title="Ignore static CDN cache headers",
            guidance="Do not report public static asset cache headers",
        )
        # Unknown stack ('rust') must fall back to general lessons instead of returning empty
        fb = store.recall_with_fallback(["rust"], limit=4)
        assert len(fb) == 1
        assert fb[0]["tech_stack"] == "general"
    finally:
        store.close()

    # ChatAgent extracts 'symfony' from inventory/weak_signals and injects symfony + general fallback
    db = PlatformDB(tmp_path / "eng.db")
    try:
        eng = db.create_engagement(name="clientA", objective="audit", target_paths=[])
        db.upsert_weak_signal(
            engagement_id=eng["id"],
            root_domain="example.fr",
            signal_type="tech_fingerprint",
            summary="Detected Symfony 6.4 + Dropzone upload form",
            location="https://app.example.fr/fichiers",
        )
        agent = ChatAgent(db, ToolRunner(db, tmp_path / "ws", registry=DEFAULT_REGISTRY))
        tokens = agent._extract_task_tech_tokens(eng["id"], [])
        assert "symfony" in tokens
        assert "dropzone" in tokens

        summary = agent._task_state_summary(eng)
        assert "playbook_hints(" in summary
        assert "[symfony/check]" in summary
        assert "[general/false_positive_skip]" in summary
    finally:
        db.close()


def test_greybox_python_ast_cross_file_prefix_and_router_dependencies(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    repo = ws / "fastapi_app"
    (repo / "routers").mkdir(parents=True)
    (repo / "routers" / "__init__.py").write_text("", encoding="utf-8")

    # Router with router-level prefix and NO handler-level auth; auth is attached at mount time in main.py
    (repo / "routers" / "admin.py").write_text(
        """
from fastapi import APIRouter

admin_router = APIRouter(prefix="/admin")

@admin_router.get("/users/{user_id}")
async def get_user(user_id: str):
    return {"id": user_id}
""",
        encoding="utf-8",
    )

    # Separate public router mounted with NO dependencies
    (repo / "routers" / "pub.py").write_text(
        """
from fastapi import APIRouter

pub_router = APIRouter(prefix="/pub")

@pub_router.post("/export")
async def export_data():
    return {"ok": True}
""",
        encoding="utf-8",
    )

    (repo / "main.py").write_text(
        """
from fastapi import Depends, FastAPI
from routers.admin import admin_router
from routers.pub import pub_router

app = FastAPI()
app.include_router(admin_router, prefix="/api/v2", dependencies=[Depends(require_admin)])
app.include_router(pub_router, prefix="/api/v2")
""",
        encoding="utf-8",
    )

    tool = GreyboxRouteAnchorTool()
    ctx = SimpleNamespace(db=None, workspace_root=ws)
    res = tool.run(
        {
            "repo_path": "fastapi_app",
            "routes": [
                "https://app.example.com/api/v2/admin/users/42",
                "/api/v2/pub/export",
            ],
        },
        ctx,  # type: ignore[arg-type]
    )
    assert res["status"] == "success"
    assert res["counts"]["anchored_with_auth"] == 1
    assert res["counts"]["anchored_no_obvious_auth"] == 1

    authed = res["anchored_with_auth"][0]
    assert authed["parser"] == "python_ast"
    assert authed["auth_scope"] == "router_or_mount"
    assert authed["mount_evidence"].startswith("main.py:")
    assert any(
        ev["file"] == "main.py" and ev["symbol"] == "require_admin"
        for ev in authed["auth_evidence"]
    )

    unauthed = res["anchored_no_obvious_auth"][0]
    assert unauthed["raw_route"] == "/api/v2/pub/export"
    assert unauthed["auth_scope"] == "none"


def test_greybox_scoped_middleware_order_and_public_allowlist(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    repo = ws / "express_and_spring"
    repo.mkdir(parents=True)

    # Express: /health is registered BEFORE router.use(verifyJWT) -> MUST NOT be marked authed!
    (repo / "orders.js").write_text(
        """
const router = express.Router();
router.get('/health', (req, res) => res.send('ok'));
router.use(verifyJWT);
router.post('/orders', (req, res) => res.json({ created: true }));
""",
        encoding="utf-8",
    )

    # Spring: explicit permitAll() on /public/feed
    (repo / "FeedController.java").write_text(
        """
// security: .requestMatchers("/public/feed").permitAll()
@GetMapping("/public/feed")
public String feed() { return "ok"; }
""",
        encoding="utf-8",
    )

    tool = GreyboxRouteAnchorTool()
    ctx = SimpleNamespace(db=None, workspace_root=ws)
    res = tool.run(
        {
            "repo_path": "express_and_spring",
            "routes": ["/health", "/orders", "/public/feed"],
        },
        ctx,  # type: ignore[arg-type]
    )
    assert res["status"] == "success"
    assert res["counts"]["anchored_no_obvious_auth"] == 1
    assert res["anchored_no_obvious_auth"][0]["raw_route"] == "/health"

    assert res["counts"]["anchored_with_auth"] == 1
    orders_rec = res["anchored_with_auth"][0]
    assert orders_rec["raw_route"] == "/orders"
    assert orders_rec["auth_scope"] == "scoped_middleware"
    assert orders_rec["auth_evidence"][0]["file"] == "orders.js"
    assert orders_rec["auth_evidence"][0]["line"] == 4

    assert res["counts"]["anchored_public_allowlisted"] == 1
    pub_rec = res["anchored_public_allowlisted"][0]
    assert pub_rec["raw_route"] == "/public/feed"
    assert len(pub_rec["public_allowlist_hits"]) >= 1


def test_behavioral_flow_graph_non_english_and_non_rest_rpc(tmp_path: Path) -> None:
    db = PlatformDB(tmp_path / "biz.db")
    try:
        eng = db.create_engagement(name="rpc_fr", objective="protocol graph", target_paths=[])
        tool = BusinessLogicGraphTool()
        ctx = SimpleNamespace(db=db, workspace_root=tmp_path)
        res = tool.run(
            {
                "engagement_id": eng["id"],
                "events": [
                    {
                        "method": "POST",
                        "endpoint": "/api?cmd=102",
                        "role": "anon",
                        "status_code": 201,
                        "content_type": "multipart/form-data; boundary=---x",
                        "has_csrf": True,
                    },
                    {
                        "method": "GET",
                        "endpoint": "/fichiers/9f8a",
                        "role": "anon",
                        "status_code": 200,
                        "content_disposition": 'attachment; filename="doc.pdf"',
                        "referer": "https://app.example.fr/api?cmd=102",
                    },
                    {
                        "method": "POST",
                        "endpoint": "/api?cmd=205",
                        "role": "anon",
                        "status_code": 200,
                    },
                    {
                        "method": "POST",
                        "endpoint": "/api?cmd=205",
                        "role": "user",
                        "status_code": 200,
                    },
                ],
                "persist_to_graph": True,
            },
            ctx,  # type: ignore[arg-type]
        )
        assert res["status"] == "success"
        assert res["node_count"] == 4
        # Must preserve RPC action param ?cmd=102 and build real referer + sequence edges
        node_paths = {n["path"] for n in res["nodes"]}
        assert "/api?cmd=102" in node_paths
        assert "/fichiers/9f8a" in node_paths
        edge_kinds = {e["kind"] for e in res["edges"]}
        assert "referer" in edge_kinds
        assert "sequence" in edge_kinds

        anomaly_types = {a["type"] for a in res["anomalies"]}
        assert "unauthenticated_file_transfer" in anomaly_types
        assert "anon_write_or_state_mutation" in anomaly_types
        assert "cross_role_2xx_overlap" in anomaly_types
    finally:
        db.close()


def test_decision_copilot_api_dismiss_and_investigate(tmp_path: Path, monkeypatch) -> None:
    pb_path = tmp_path / "pb_decide.db"
    monkeypatch.setenv("LOGSPECTER_PLAYBOOK_DB", str(pb_path))

    app = create_app(db_path=tmp_path / "copilot.db")
    with TestClient(app) as client:
        db = app.state.db
        eng = db.create_engagement(name="demo", objective="test", target_paths=[])
        h1 = db.upsert_hypothesis(
            engagement_id=eng["id"],
            title="Public status endpoint",
            hypothesis_type="info",
            location="/api/status",
        )
        db.update_hypothesis(h1["id"], status="needs_human")
        h2 = db.upsert_hypothesis(
            engagement_id=eng["id"],
            title="Unauthenticated export endpoint",
            hypothesis_type="authz",
            location="/api/export",
        )
        db.update_hypothesis(h2["id"], status="needs_human")

        r1 = client.post(
            f"/api/hypotheses/{h1['id']}/decide",
            json={
                "decision": "dismiss",
                "note": "Expected public health info",
                "tech_stack": "fastapi",
            },
        )
        assert r1.status_code == 200
        assert r1.json()["hypothesis"]["status"] == "ruled_out"

        r2 = client.post(f"/api/hypotheses/{h2['id']}/decide", json={"decision": "investigate"})
        assert r2.status_code == 200
        assert r2.json()["hypothesis"]["status"] == "verifying"
        assert h2["id"] in r2.json()["suggested_prompt"]
