"""SQLite 持久化层：会话、消息、任务、告警、双图、工具执行、模型记录、抑制规则与配置。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from logspecter.redact import mask

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_MAX_AI_FINDINGS = 50
_MULTI_PART_TLDS = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.cn",
        "org.cn",
        "net.cn",
        "gov.cn",
        "edu.cn",
        "com.hk",
        "com.tw",
        "co.jp",
        "or.jp",
        "com.au",
        "com.sg",
        "com.br",
    }
)
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def normalize_root_domain(raw: str) -> str:
    """将 URL 或主机名规范化为根域名（支持常见多级公共后缀如 .co.uk / .com.cn）。"""
    val = (raw or "").strip()
    if not val:
        return ""
    if "://" in val:
        parsed = urlparse(val)
        host = (parsed.hostname or "").lower().strip(".")
    else:
        host = val.split("/")[0].split("?")[0].split(":")[0].lower().strip(".")
    if not host or host == "localhost" or _IP_RE.match(host):
        return host
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


#: Agent 自主度等级。``off`` 直接拒绝外部 agent 调用；``read_only`` 只放行侦察类工具；
#: ``full`` 放行全部在 scope 内的工具（含会改变目标状态的写请求）。
AUTONOMY_LEVELS = ("off", "read_only", "full")


def _normalize_autonomy(raw: object) -> str:
    text = str(raw or "").strip().lower()
    return text if text in AUTONOMY_LEVELS else "read_only"


def default_db_path() -> Path:
    """默认数据库路径（支持 ``LOGSPECTER_DB_PATH`` 覆盖）。"""
    override = os.environ.get("LOGSPECTER_DB_PATH")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".logspecter" / "platform.db"


class PlatformDB:
    """线程安全的 SQLite 存储封装。"""

    def __init__(self, db_path: str | os.PathLike[str] | None = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.execute("PRAGMA foreign_keys=ON")
            # 排序/分组/子查询需要临时 B-tree 时，SQLite 默认会把它们写成 %TEMP% 下的文件。
            # 临时目录只读或被限制时，这会报 "unable to open database file" —— 看起来像
            # 数据库坏了，实际是临时目录不可写。放内存里既避开这个坑，也更快。
            cur.execute("PRAGMA temp_store=MEMORY")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS engagements (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    target_paths TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'pending',
                    triage_engine TEXT NOT NULL DEFAULT 'heuristic',
                    summary TEXT NOT NULL DEFAULT '',
                    stats_json TEXT NOT NULL DEFAULT '{}',
                    policy_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    source TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    column_num INTEGER NOT NULL DEFAULT 0,
                    byte_offset INTEGER NOT NULL DEFAULT 0,
                    json_path TEXT NOT NULL DEFAULT '',
                    secret_masked TEXT NOT NULL,
                    secret_length INTEGER NOT NULL DEFAULT 0,
                    entropy REAL NOT NULL DEFAULT 0.0,
                    normalized_entropy REAL NOT NULL DEFAULT 0.0,
                    charset TEXT NOT NULL DEFAULT '',
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    evidence_json TEXT NOT NULL DEFAULT '[]',
                    cloud_context_json TEXT NOT NULL DEFAULT '{}',
                    context_summary TEXT NOT NULL DEFAULT '',
                    sanitized_context TEXT NOT NULL DEFAULT '',
                    env_hint TEXT NOT NULL DEFAULT 'unknown',
                    injection_detected INTEGER NOT NULL DEFAULT 0,
                    injection_indicators_json TEXT NOT NULL DEFAULT '[]',
                    verdict TEXT NOT NULL DEFAULT 'PENDING',
                    ai_confidence INTEGER NOT NULL DEFAULT 0,
                    ai_reasoning TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL DEFAULT '',
                    triage_engine TEXT NOT NULL DEFAULT 'pending',
                    finding_type TEXT NOT NULL DEFAULT '',
                    user_feedback TEXT NOT NULL DEFAULT '',
                    suppressed_by_rule_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_findings_eng
                    ON findings(engagement_id, verdict);

                CREATE TABLE IF NOT EXISTS graph_nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    graph_type TEXT NOT NULL,
                    node_key TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    UNIQUE(engagement_id, graph_type, node_key),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS graph_edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    graph_type TEXT NOT NULL,
                    source_key TEXT NOT NULL,
                    target_key TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    UNIQUE(engagement_id, graph_type, source_key, target_key, label),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    message TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_events_eng
                    ON events(engagement_id, id);

                CREATE TABLE IF NOT EXISTS suppressions (
                    id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL DEFAULT '',
                    rule_id TEXT NOT NULL DEFAULT '',
                    json_path_pattern TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    source_finding_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    agent_type TEXT NOT NULL DEFAULT 'auto',
                    model TEXT NOT NULL DEFAULT 'gpt-4o-mini',
                    turns INTEGER NOT NULL DEFAULT 0,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL DEFAULT '',
                    tool_calls_json TEXT NOT NULL DEFAULT '[]',
                    tool_name TEXT NOT NULL DEFAULT '',
                    tool_args_json TEXT NOT NULL DEFAULT '{}',
                    tool_result_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'done',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_messages_conv
                    ON messages(conversation_id, id);

                CREATE TABLE IF NOT EXISTS tool_executions (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL DEFAULT '',
                    engagement_id TEXT NOT NULL DEFAULT '',
                    tool_name TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'chat',
                    args_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'running',
                    exit_code INTEGER NOT NULL DEFAULT 0,
                    output_preview TEXT NOT NULL DEFAULT '',
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS llm_recordings (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL DEFAULT '',
                    engagement_id TEXT NOT NULL DEFAULT '',
                    purpose TEXT NOT NULL DEFAULT 'chat',
                    model TEXT NOT NULL DEFAULT '',
                    base_url TEXT NOT NULL DEFAULT '',
                    request_preview TEXT NOT NULL DEFAULT '',
                    response_preview TEXT NOT NULL DEFAULT '',
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'success',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS task_hints (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    text TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS llm_profiles (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    format TEXT NOT NULL DEFAULT 'openai',
                    model TEXT NOT NULL DEFAULT 'gpt-4o-mini',
                    base_url TEXT NOT NULL DEFAULT '',
                    api_key TEXT NOT NULL DEFAULT '',
                    proxy TEXT NOT NULL DEFAULT '',
                    custom_session_header TEXT NOT NULL DEFAULT '',
                    max_ai_findings INTEGER NOT NULL DEFAULT 50,
                    is_active INTEGER NOT NULL DEFAULT 0,
                    health_status TEXT NOT NULL DEFAULT 'unknown',
                    last_error TEXT NOT NULL DEFAULT '',
                    last_tested_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS weak_signals (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL DEFAULT '',
                    root_domain TEXT NOT NULL DEFAULT '',
                    auth_realm TEXT NOT NULL DEFAULT 'default',
                    signal_type TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'weak_signal',
                    source_tool TEXT NOT NULL DEFAULT '',
                    location TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    fingerprint TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(engagement_id, fingerprint)
                );

                CREATE INDEX IF NOT EXISTS idx_weak_signals_group
                    ON weak_signals(root_domain, auth_realm, signal_type);
                CREATE INDEX IF NOT EXISTS idx_weak_signals_eng
                    ON weak_signals(engagement_id, category, status);

                CREATE TABLE IF NOT EXISTS js_bundle_snapshots (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL DEFAULT '',
                    root_domain TEXT NOT NULL DEFAULT '',
                    bundle_url TEXT NOT NULL,
                    raw_url TEXT NOT NULL DEFAULT '',
                    content_sha256 TEXT NOT NULL,
                    beautified_path TEXT NOT NULL DEFAULT '',
                    routes_json TEXT NOT NULL DEFAULT '[]',
                    params_json TEXT NOT NULL DEFAULT '[]',
                    roles_json TEXT NOT NULL DEFAULT '[]',
                    diff_summary_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_js_snap_lookup
                    ON js_bundle_snapshots(root_domain, bundle_url, created_at DESC);

                CREATE TABLE IF NOT EXISTS patch_audit_records (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL DEFAULT '',
                    component_name TEXT NOT NULL,
                    repo_url TEXT NOT NULL DEFAULT '',
                    base_ref TEXT NOT NULL DEFAULT '',
                    head_ref TEXT NOT NULL DEFAULT '',
                    affected_version_hint TEXT NOT NULL DEFAULT '',
                    security_domains_json TEXT NOT NULL DEFAULT '[]',
                    is_security_fix TEXT NOT NULL DEFAULT 'unknown',
                    llm_summary TEXT NOT NULL DEFAULT '',
                    matched_assets_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_patch_audit_comp
                    ON patch_audit_records(component_name, created_at DESC);

                CREATE TABLE IF NOT EXISTS hypotheses (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL DEFAULT '',
                    root_domain TEXT NOT NULL DEFAULT '',
                    auth_realm TEXT NOT NULL DEFAULT 'default',
                    hypothesis_type TEXT NOT NULL DEFAULT 'other',
                    title TEXT NOT NULL DEFAULT '',
                    location TEXT NOT NULL DEFAULT '',
                    source_tool TEXT NOT NULL DEFAULT '',
                    linked_signal_ids_json TEXT NOT NULL DEFAULT '[]',
                    verification_plan_json TEXT NOT NULL DEFAULT '[]',
                    evidence_chain_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'open',
                    confidence INTEGER NOT NULL DEFAULT 0,
                    critic_verdict TEXT NOT NULL DEFAULT '',
                    critic_reason TEXT NOT NULL DEFAULT '',
                    owner_agent TEXT NOT NULL DEFAULT '',
                    fingerprint TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(engagement_id, fingerprint)
                );

                CREATE INDEX IF NOT EXISTS idx_hypotheses_eng
                    ON hypotheses(engagement_id, status, hypothesis_type);

                CREATE TABLE IF NOT EXISTS agent_runs (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL DEFAULT '',
                    agent_name TEXT NOT NULL DEFAULT '',
                    phase TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'running',
                    summary TEXT NOT NULL DEFAULT '',
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_agent_runs_eng
                    ON agent_runs(engagement_id, agent_name, started_at DESC);

                CREATE TABLE IF NOT EXISTS asset_inventory (
                    id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL DEFAULT '',
                    root_domain TEXT NOT NULL DEFAULT '',
                    asset_type TEXT NOT NULL DEFAULT 'host',
                    value TEXT NOT NULL,
                    status_code INTEGER NOT NULL DEFAULT 0,
                    title TEXT NOT NULL DEFAULT '',
                    tech_json TEXT NOT NULL DEFAULT '[]',
                    source_tool TEXT NOT NULL DEFAULT '',
                    score INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    resolved INTEGER NOT NULL DEFAULT 0,
                    probed_at TEXT NOT NULL DEFAULT '',
                    probe_status TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(engagement_id, asset_type, value)
                );

                CREATE INDEX IF NOT EXISTS idx_asset_inv_eng
                    ON asset_inventory(engagement_id, asset_type, score DESC);
                """
            )
            conv_cols = {
                r["name"] for r in cur.execute("PRAGMA table_info(conversations)").fetchall()
            }
            if "last_route" not in conv_cols:
                cur.execute(
                    "ALTER TABLE conversations ADD COLUMN last_route TEXT NOT NULL DEFAULT ''"
                )
            if "active_task_id" not in conv_cols:
                cur.execute(
                    "ALTER TABLE conversations ADD COLUMN active_task_id TEXT NOT NULL DEFAULT ''"
                )
            asset_cols = {
                r["name"] for r in cur.execute("PRAGMA table_info(asset_inventory)").fetchall()
            }
            for column, ddl in (
                ("resolved", "INTEGER NOT NULL DEFAULT 0"),
                ("probed_at", "TEXT NOT NULL DEFAULT ''"),
                ("probe_status", "TEXT NOT NULL DEFAULT ''"),
            ):
                if column not in asset_cols:
                    cur.execute(f"ALTER TABLE asset_inventory ADD COLUMN {column} {ddl}")
            eng_cols = {r["name"] for r in cur.execute("PRAGMA table_info(engagements)").fetchall()}
            if "policy_json" not in eng_cols:
                cur.execute(
                    "ALTER TABLE engagements ADD COLUMN policy_json TEXT NOT NULL DEFAULT '{}'"
                )
            msg_cols = {r["name"] for r in cur.execute("PRAGMA table_info(messages)").fetchall()}
            if "route" not in msg_cols:
                cur.execute("ALTER TABLE messages ADD COLUMN route TEXT NOT NULL DEFAULT ''")
            if "duration_ms" not in msg_cols:
                cur.execute(
                    "ALTER TABLE messages ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0"
                )
            fnd_cols = {r["name"] for r in cur.execute("PRAGMA table_info(findings)").fetchall()}
            if "finding_type" not in fnd_cols:
                cur.execute("ALTER TABLE findings ADD COLUMN finding_type TEXT NOT NULL DEFAULT ''")
            tex_cols = {
                r["name"] for r in cur.execute("PRAGMA table_info(tool_executions)").fetchall()
            }
            if "source" not in tex_cols:
                cur.execute(
                    "ALTER TABLE tool_executions ADD COLUMN source TEXT NOT NULL DEFAULT 'chat'"
                )
                cur.execute(
                    """
                    UPDATE tool_executions
                    SET source = CASE
                        WHEN conversation_id != '' THEN 'chat'
                        WHEN engagement_id != '' THEN 'task'
                        ELSE 'manual'
                    END
                    """
                )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_tool_exec_created "
                "ON tool_executions(created_at DESC, tool_name, status)"
            )

            # 幂等修复历史将 tool 来源发现全部硬编码为 CONFIRMED_SECRET 的记录
            cur.execute(
                """
                UPDATE findings
                SET verdict = 'RECON_NOTE',
                    finding_type = 'recon_note',
                    ai_confidence = CASE WHEN ai_confidence = 90 THEN 0 ELSE ai_confidence END,
                    confidence = 'info',
                    confidence_score = 0.0
                WHERE triage_engine = 'tool'
                  AND user_feedback = ''
                  AND finding_type = ''
                  AND (
                    lower(severity) = 'info'
                    OR lower(rule_id) IN ('outdated-js-lib-negative', 'intel-scope-mismatch')
                    OR lower(rule_id) LIKE '%-negative%'
                    OR lower(rule_id) LIKE '%scope-mismatch%'
                    OR lower(rule_id) LIKE '%recon%'
                    OR lower(rule_id) LIKE '%fingerprint%'
                    OR lower(rule_id) LIKE '%tech-stack%'
                  )
                """
            )
            cur.execute(
                """
                UPDATE findings
                SET finding_type = 'confirmed_secret'
                WHERE triage_engine = 'tool'
                  AND user_feedback = ''
                  AND finding_type = ''
                  AND verdict = 'CONFIRMED_SECRET'
                  AND (
                    lower(rule_id) LIKE '%secret%'
                    OR lower(rule_id) LIKE '%token%'
                    OR lower(rule_id) LIKE '%key%'
                    OR lower(rule_id) LIKE '%credential%'
                    OR lower(rule_id) LIKE '%password%'
                  )
                """
            )
            cur.execute(
                """
                UPDATE findings
                SET verdict = 'NEEDS_REVIEW',
                    finding_type = CASE
                        WHEN lower(severity) IN ('low', 'info') THEN 'config_issue'
                        ELSE 'suspected_vuln'
                    END,
                    ai_confidence = CASE WHEN ai_confidence = 90 THEN 60 ELSE ai_confidence END
                WHERE triage_engine = 'tool'
                  AND user_feedback = ''
                  AND finding_type = ''
                  AND verdict = 'CONFIRMED_SECRET'
                """
            )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    def get_raw_settings(self) -> dict[str, str]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
        stored = {row["key"]: row["value"] for row in rows}
        return {
            "openai_base_url": (
                stored.get("openai_base_url")
                or os.environ.get("OPENAI_BASE_URL")
                or DEFAULT_BASE_URL
            ),
            "openai_api_key": (
                stored.get("openai_api_key") or os.environ.get("OPENAI_API_KEY") or ""
            ),
            "openai_model": (
                stored.get("openai_model") or os.environ.get("OPENAI_MODEL") or DEFAULT_MODEL
            ),
            "max_ai_findings": stored.get("max_ai_findings") or str(DEFAULT_MAX_AI_FINDINGS),
            # 外部 LLM 默认关闭：这个平台扫描的是目标系统数据，默认不外发是合规底线。
            # 只有显式开启（LOGSPECTER_LLM_ENABLED，或在界面上激活 LLM profile）才真正启用。
            "llm_enabled": (
                stored.get("llm_enabled") or os.environ.get("LOGSPECTER_LLM_ENABLED") or "0"
            ),
            # Agent 自主度：off | read_only | full。默认 read_only —— 外部 agent 可以自由做
            # 侦察类动作，但改状态/发写请求需要显式升到 full。
            "agent_autonomy": (
                stored.get("agent_autonomy")
                or os.environ.get("LOGSPECTER_AGENT_AUTONOMY")
                or "read_only"
            ),
        }

    def get_public_settings(self) -> dict[str, Any]:
        raw = self.get_raw_settings()
        key = raw["openai_api_key"]
        return {
            "openai_base_url": raw["openai_base_url"],
            "openai_model": raw["openai_model"],
            "max_ai_findings": int(raw["max_ai_findings"]),
            "api_key_set": bool(key),
            "api_key_masked": mask(key) if key else "",
            "llm_enabled": str(raw["llm_enabled"]).strip().lower() in {"1", "true", "yes", "on"},
            "agent_autonomy": _normalize_autonomy(raw.get("agent_autonomy")),
        }

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        allowed = {
            "openai_base_url",
            "openai_api_key",
            "openai_model",
            "max_ai_findings",
            "llm_enabled",
            "agent_autonomy",
        }
        with self._lock:
            for key, val in updates.items():
                if key not in allowed or val is None:
                    continue
                if key == "openai_api_key" and val == "__KEEP__":
                    continue
                self._conn.execute(
                    """
                    INSERT INTO settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """,
                    (key, str(val).strip(), now),
                )
            self._conn.commit()
        return self.get_public_settings()

    # ------------------------------------------------------------------
    # Multi-Provider LLM Profiles
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_llm_format(fmt: str | None) -> str:
        val = str(fmt or "openai").strip().lower()
        if val in {"openai", "anthropic", "gemini", "ollama"}:
            return val
        return "openai"

    @staticmethod
    def _row_to_llm_profile(row: sqlite3.Row, *, include_secret: bool = False) -> dict[str, Any]:
        raw_key = str(row["api_key"] or "")
        if len(raw_key) >= 4:
            suffix = f"...{raw_key[-4:]}"
        elif raw_key:
            suffix = "***"
        else:
            suffix = ""
        item: dict[str, Any] = {
            "id": row["id"],
            "name": row["name"],
            "format": row["format"],
            "model": row["model"],
            "base_url": row["base_url"],
            "proxy": row["proxy"],
            "custom_session_header": row["custom_session_header"],
            "max_ai_findings": int(row["max_ai_findings"] or DEFAULT_MAX_AI_FINDINGS),
            "is_active": bool(row["is_active"]),
            "health_status": row["health_status"] or "unknown",
            "last_error": row["last_error"] or "",
            "last_tested_at": row["last_tested_at"] or "",
            "api_key_set": bool(raw_key),
            "api_key_masked": mask(raw_key) if raw_key else "",
            "api_key_suffix": suffix,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_secret:
            item["api_key"] = raw_key
        return item

    def list_llm_profiles(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM llm_profiles ORDER BY is_active DESC, created_at ASC, rowid ASC"
            ).fetchall()
        return [self._row_to_llm_profile(r) for r in rows]

    def get_llm_profile(
        self, profile_id: str, *, include_secret: bool = False
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM llm_profiles WHERE id = ?", (profile_id,)
            ).fetchone()
        return self._row_to_llm_profile(row, include_secret=include_secret) if row else None

    def get_active_llm_profile(self, *, include_secret: bool = False) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM llm_profiles WHERE is_active = 1 ORDER BY updated_at DESC LIMIT 1"
            ).fetchone()
        return self._row_to_llm_profile(row, include_secret=include_secret) if row else None

    def create_llm_profile(self, data: dict[str, Any]) -> dict[str, Any]:
        prof_id = f"llm-prof-{uuid.uuid4().hex[:8]}"
        now = _utc_now()
        fmt = self._normalize_llm_format(data.get("format"))
        name = str(data.get("name") or "New Model Profile").strip()
        model = str(data.get("model") or DEFAULT_MODEL).strip()
        base_url = str(data.get("base_url") or "").strip()
        api_key = str(data.get("api_key") or "").strip()
        if api_key == "__KEEP__":
            api_key = ""
        proxy = str(data.get("proxy") or "").strip()
        custom_session_header = str(data.get("custom_session_header") or "").strip()
        try:
            max_ai = max(1, min(500, int(data.get("max_ai_findings") or DEFAULT_MAX_AI_FINDINGS)))
        except (TypeError, ValueError):
            max_ai = DEFAULT_MAX_AI_FINDINGS
        is_active = 1 if data.get("is_active") else 0

        with self._lock:
            if is_active:
                self._conn.execute("UPDATE llm_profiles SET is_active = 0")
            self._conn.execute(
                """
                INSERT INTO llm_profiles (
                    id, name, format, model, base_url, api_key, proxy,
                    custom_session_header, max_ai_findings, is_active,
                    health_status, last_error, last_tested_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unknown', '', '', ?, ?)
                """,
                (
                    prof_id,
                    name,
                    fmt,
                    model,
                    base_url,
                    api_key,
                    proxy,
                    custom_session_header,
                    max_ai,
                    is_active,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        if is_active:
            self.activate_llm_profile(prof_id)
        return self.get_llm_profile(prof_id)  # type: ignore[return-value]

    def update_llm_profile(self, profile_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_llm_profile(profile_id, include_secret=True)
        if existing is None:
            return None

        fmt = (
            self._normalize_llm_format(data.get("format"))
            if "format" in data and data.get("format") is not None
            else existing["format"]
        )
        name = (
            str(data["name"]).strip()
            if "name" in data and data["name"] is not None
            else existing["name"]
        )
        model = (
            str(data["model"]).strip()
            if "model" in data and data["model"] is not None
            else existing["model"]
        )
        base_url = (
            str(data["base_url"]).strip()
            if "base_url" in data and data["base_url"] is not None
            else existing["base_url"]
        )
        raw_key = data.get("api_key")
        if raw_key is None or raw_key == "__KEEP__":
            api_key = existing["api_key"]
        else:
            api_key = str(raw_key).strip()
        proxy = (
            str(data["proxy"]).strip()
            if "proxy" in data and data["proxy"] is not None
            else existing["proxy"]
        )
        custom_header = (
            str(data["custom_session_header"]).strip()
            if "custom_session_header" in data and data["custom_session_header"] is not None
            else existing["custom_session_header"]
        )
        try:
            max_ai = max(
                1,
                min(500, int(data.get("max_ai_findings") or existing["max_ai_findings"])),
            )
        except (TypeError, ValueError):
            max_ai = existing["max_ai_findings"]

        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                UPDATE llm_profiles SET
                    name = ?, format = ?, model = ?, base_url = ?, api_key = ?,
                    proxy = ?, custom_session_header = ?, max_ai_findings = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    name,
                    fmt,
                    model,
                    base_url,
                    api_key,
                    proxy,
                    custom_header,
                    max_ai,
                    now,
                    profile_id,
                ),
            )
            self._conn.commit()
        if existing["is_active"]:
            self.activate_llm_profile(profile_id)
        return self.get_llm_profile(profile_id)

    def activate_llm_profile(self, profile_id: str) -> dict[str, Any] | None:
        prof = self.get_llm_profile(profile_id, include_secret=True)
        if prof is None:
            return None
        now = _utc_now()
        with self._lock:
            self._conn.execute("UPDATE llm_profiles SET is_active = 0")
            self._conn.execute(
                "UPDATE llm_profiles SET is_active = 1, updated_at = ? WHERE id = ?",
                (now, profile_id),
            )
            self._conn.commit()
        self.update_settings(
            {
                "openai_base_url": prof["base_url"] or DEFAULT_BASE_URL,
                "openai_api_key": prof["api_key"],
                "openai_model": prof["model"],
                "max_ai_findings": prof["max_ai_findings"],
                # 激活一个 profile 是显式动作，等同于同意把研判请求发到外部 LLM
                "llm_enabled": "1",
            }
        )
        return self.get_llm_profile(profile_id)

    def update_llm_profile_health(
        self, profile_id: str, *, health_status: str, last_error: str = ""
    ) -> dict[str, Any] | None:
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE llm_profiles SET
                    health_status = ?, last_error = ?, last_tested_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (health_status, last_error[:500], now, now, profile_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_llm_profile(profile_id)

    def delete_llm_profile(self, profile_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM llm_profiles WHERE id = ?", (profile_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def get_active_llm_config(self) -> dict[str, Any]:
        active = self.get_active_llm_profile(include_secret=True)
        if active is not None:
            return {
                "profile_id": active["id"],
                "name": active["name"],
                "format": active["format"],
                "model": active["model"],
                "base_url": active["base_url"],
                "api_key": active["api_key"],
                "proxy": active["proxy"],
                "custom_session_header": active["custom_session_header"],
                "max_ai_findings": active["max_ai_findings"],
                # 存在并处于激活状态的 profile 就是显式同意外发
                "llm_enabled": "1",
            }
        raw = self.get_raw_settings()
        return {
            "profile_id": "",
            "name": "Legacy Settings",
            "format": "openai",
            "model": raw["openai_model"],
            "base_url": raw["openai_base_url"],
            "api_key": raw["openai_api_key"],
            "proxy": "",
            "custom_session_header": "",
            "max_ai_findings": int(raw["max_ai_findings"]),
            # 直接写设置里的 key 不算同意外发，必须显式 llm_enabled
            "llm_enabled": raw["llm_enabled"],
        }

    # ------------------------------------------------------------------
    # Engagements (Tasks)
    # ------------------------------------------------------------------

    def create_engagement(
        self,
        *,
        name: str,
        objective: str,
        target_paths: list[str],
        triage_engine: str = "heuristic",
        status: str = "pending",
        policy: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        eng_id = f"eng-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO engagements (
                    id, name, objective, target_paths, status, triage_engine,
                    policy_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eng_id,
                    name,
                    objective,
                    json.dumps(target_paths, ensure_ascii=False),
                    status,
                    triage_engine,
                    json.dumps(policy or {}, ensure_ascii=False),
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_engagement(eng_id)  # type: ignore[return-value]

    def update_engagement(self, engagement_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = _utc_now()
        if "stats" in fields:
            fields["stats_json"] = json.dumps(fields.pop("stats"), ensure_ascii=False)
        if "policy" in fields:
            fields["policy_json"] = json.dumps(fields.pop("policy") or {}, ensure_ascii=False)
        if "target_paths" in fields and isinstance(fields["target_paths"], list):
            fields["target_paths"] = json.dumps(fields["target_paths"], ensure_ascii=False)
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = [*fields.values(), engagement_id]
        with self._lock:
            self._conn.execute(f"UPDATE engagements SET {cols} WHERE id = ?", vals)
            self._conn.commit()

    def get_engagement(self, engagement_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM engagements WHERE id = ?", (engagement_id,)
            ).fetchone()
        if row is None:
            return None
        return self._row_to_engagement(row)

    def list_engagements(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM engagements ORDER BY created_at DESC"
            ).fetchall()
        return [self._row_to_engagement(r) for r in rows]

    def delete_engagement(self, engagement_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM engagements WHERE id = ?", (engagement_id,))
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _row_to_engagement(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "objective": row["objective"],
            "target_paths": json.loads(row["target_paths"]),
            "status": row["status"],
            "triage_engine": row["triage_engine"],
            "summary": row["summary"],
            "stats": json.loads(row["stats_json"]) if row["stats_json"] else {},
            "policy": json.loads(row["policy_json"]) if row["policy_json"] else {},
            "error": row["error"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "completed_at": row["completed_at"],
        }

    # ------------------------------------------------------------------
    # Task Hints
    # ------------------------------------------------------------------

    def add_task_hint(self, engagement_id: str, text: str) -> dict[str, Any]:
        hint_id = f"hint-{uuid.uuid4().hex[:8]}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO task_hints (id, engagement_id, text, created_at) VALUES (?, ?, ?, ?)",
                (hint_id, engagement_id, text, now),
            )
            self._conn.commit()
        return {"id": hint_id, "engagement_id": engagement_id, "text": text, "created_at": now}

    def list_task_hints(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM task_hints WHERE engagement_id = ? ORDER BY created_at ASC",
                (engagement_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def insert_finding(self, data: dict[str, Any]) -> dict[str, Any]:
        finding_id = data.get("id") or f"fnd-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO findings (
                    id, engagement_id, fingerprint, rule_id, rule_name, severity,
                    confidence, confidence_score, source, line, column_num, byte_offset,
                    json_path, secret_masked, secret_length, entropy, normalized_entropy,
                    charset, occurrences, evidence_json, cloud_context_json, context_summary,
                    sanitized_context, env_hint, injection_detected, injection_indicators_json,
                    verdict, ai_confidence, ai_reasoning, remediation, triage_engine,
                    finding_type, user_feedback, suppressed_by_rule_id, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    finding_id,
                    data["engagement_id"],
                    data["fingerprint"],
                    data["rule_id"],
                    data["rule_name"],
                    data["severity"],
                    data["confidence"],
                    float(data["confidence_score"]),
                    data["source"],
                    int(data["line"]),
                    int(data.get("column_num", 0)),
                    int(data.get("byte_offset", 0)),
                    data.get("json_path", ""),
                    data["secret_masked"],
                    int(data.get("secret_length", 0)),
                    float(data.get("entropy", 0.0)),
                    float(data.get("normalized_entropy", 0.0)),
                    data.get("charset", ""),
                    int(data.get("occurrences", 1)),
                    json.dumps(data.get("evidence", []), ensure_ascii=False),
                    json.dumps(data.get("cloud_context", {}), ensure_ascii=False),
                    data.get("context_summary", ""),
                    data.get("sanitized_context", ""),
                    data.get("env_hint", "unknown"),
                    1 if data.get("injection_detected") else 0,
                    json.dumps(data.get("injection_indicators", []), ensure_ascii=False),
                    data.get("verdict", "PENDING"),
                    int(data.get("ai_confidence", 0)),
                    data.get("ai_reasoning", ""),
                    data.get("remediation", ""),
                    data.get("triage_engine", "pending"),
                    data.get("finding_type", ""),
                    data.get("user_feedback", ""),
                    data.get("suppressed_by_rule_id", ""),
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_finding(finding_id)  # type: ignore[return-value]

    def update_finding(self, finding_id: str, **fields: Any) -> dict[str, Any] | None:
        if not fields:
            return self.get_finding(finding_id)
        fields["updated_at"] = _utc_now()
        if "injection_indicators" in fields:
            fields["injection_indicators_json"] = json.dumps(
                fields.pop("injection_indicators"), ensure_ascii=False
            )
        if "injection_detected" in fields:
            fields["injection_detected"] = 1 if fields["injection_detected"] else 0
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = [*fields.values(), finding_id]
        with self._lock:
            self._conn.execute(f"UPDATE findings SET {cols} WHERE id = ?", vals)
            self._conn.commit()
        return self.get_finding(finding_id)

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
        return self._row_to_finding(row) if row else None

    def list_findings(
        self,
        engagement_id: str | None = None,
        *,
        verdict: str | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if verdict and verdict.upper() != "ALL":
            v_norm = verdict.upper()
            if v_norm == "CONFIRMED":
                clauses.append("verdict IN ('CONFIRMED_SECRET', 'CONFIRMED_VULN')")
            else:
                clauses.append("verdict = ?")
                params.append(v_norm)
        if severity and severity.lower() != "all":
            clauses.append("severity = ?")
            params.append(severity.lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT * FROM findings {where}
            ORDER BY
                CASE verdict
                    WHEN 'CONFIRMED_VULN' THEN 1
                    WHEN 'CONFIRMED_SECRET' THEN 1
                    WHEN 'NEEDS_REVIEW' THEN 2
                    WHEN 'RECON_NOTE' THEN 3
                    WHEN 'FALSE_POSITIVE' THEN 4
                    ELSE 5
                END ASC,
                CASE lower(severity)
                    WHEN 'critical' THEN 1
                    WHEN 'high' THEN 2
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 4
                    WHEN 'info' THEN 5
                    ELSE 6
                END ASC,
                rowid DESC
        """
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_finding(r) for r in rows]

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())
        return {
            "id": row["id"],
            "engagement_id": row["engagement_id"],
            "fingerprint": row["fingerprint"],
            "rule_id": row["rule_id"],
            "rule_name": row["rule_name"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "confidence_score": row["confidence_score"],
            "source": row["source"],
            "line": row["line"],
            "column": row["column_num"],
            "byte_offset": row["byte_offset"],
            "json_path": row["json_path"],
            "secret_masked": row["secret_masked"],
            "secret_length": row["secret_length"],
            "entropy": row["entropy"],
            "normalized_entropy": row["normalized_entropy"],
            "charset": row["charset"],
            "occurrences": row["occurrences"],
            "evidence": json.loads(row["evidence_json"]),
            "cloud_context": json.loads(row["cloud_context_json"]),
            "context_summary": row["context_summary"],
            "sanitized_context": row["sanitized_context"],
            "env_hint": row["env_hint"],
            "injection_detected": bool(row["injection_detected"]),
            "injection_indicators": json.loads(row["injection_indicators_json"]),
            "verdict": row["verdict"],
            "ai_confidence": row["ai_confidence"],
            "ai_reasoning": row["ai_reasoning"],
            "remediation": row["remediation"],
            "triage_engine": row["triage_engine"],
            "finding_type": row["finding_type"] if "finding_type" in keys else "",
            "user_feedback": row["user_feedback"],
            "suppressed_by_rule_id": row["suppressed_by_rule_id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # ------------------------------------------------------------------
    # Dual Graphs
    # ------------------------------------------------------------------

    def upsert_graph_node(
        self,
        engagement_id: str,
        graph_type: str,
        node_key: str,
        *,
        node_type: str,
        label: str,
        status: str = "active",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        meta_str = json.dumps(metadata or {}, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO graph_nodes (
                    engagement_id, graph_type, node_key, node_type, label,
                    status, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id, graph_type, node_key) DO UPDATE SET
                    node_type = excluded.node_type,
                    label = excluded.label,
                    status = excluded.status,
                    metadata_json = excluded.metadata_json
                """,
                (engagement_id, graph_type, node_key, node_type, label, status, meta_str, now),
            )
            self._conn.commit()
        return {
            "graph_type": graph_type,
            "node_key": node_key,
            "node_type": node_type,
            "label": label,
            "status": status,
            "metadata": metadata or {},
        }

    def add_graph_edge(
        self,
        engagement_id: str,
        graph_type: str,
        source_key: str,
        target_key: str,
        *,
        label: str = "",
    ) -> None:
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO graph_edges (
                    engagement_id, graph_type, source_key, target_key, label, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (engagement_id, graph_type, source_key, target_key, label, now),
            )
            self._conn.commit()

    def upsert_graph_assets_batch(
        self,
        engagement_id: str,
        root_key: str,
        assets: list[str],
        *,
        source_label: str = "agent",
        create_root_if_missing: bool = False,
    ) -> int:
        """单事务批量写入资产节点与边，避免逐条 commit 造成锁抖动。"""
        if not assets:
            return 0
        now = _utc_now()
        meta_str = json.dumps({"source": source_label}, ensure_ascii=False)
        items = assets[:80]
        with self._lock:
            if create_root_if_missing:
                self._conn.execute(
                    """
                    INSERT INTO graph_nodes (
                        engagement_id, graph_type, node_key, node_type, label,
                        status, metadata_json, created_at
                    ) VALUES (?, 'asset', ?, 'source', 'Assessment Scope', 'active', '{}', ?)
                    ON CONFLICT(engagement_id, graph_type, node_key) DO UPDATE SET
                        node_type = excluded.node_type,
                        label = excluded.label,
                        status = excluded.status
                    """,
                    (engagement_id, root_key, now),
                )
            for asset in items:
                node_key = f"asset:{asset}"
                self._conn.execute(
                    """
                    INSERT INTO graph_nodes (
                        engagement_id, graph_type, node_key, node_type, label,
                        status, metadata_json, created_at
                    ) VALUES (?, 'asset', ?, 'schema_path', ?, 'active', ?, ?)
                    ON CONFLICT(engagement_id, graph_type, node_key) DO UPDATE SET
                        node_type = excluded.node_type,
                        label = excluded.label,
                        status = excluded.status,
                        metadata_json = excluded.metadata_json
                    """,
                    (engagement_id, node_key, asset, meta_str, now),
                )
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO graph_edges (
                        engagement_id, graph_type, source_key, target_key, label, created_at
                    ) VALUES (?, 'asset', ?, ?, ?, ?)
                    """,
                    (engagement_id, root_key, node_key, source_label, now),
                )
            self._conn.commit()
        return len(items)

    def get_graphs(self, engagement_id: str) -> dict[str, dict[str, list[dict[str, Any]]]]:
        with self._lock:
            nodes = self._conn.execute(
                "SELECT * FROM graph_nodes WHERE engagement_id = ? ORDER BY id ASC",
                (engagement_id,),
            ).fetchall()
            edges = self._conn.execute(
                "SELECT * FROM graph_edges WHERE engagement_id = ? ORDER BY id ASC",
                (engagement_id,),
            ).fetchall()

        result: dict[str, dict[str, list[dict[str, Any]]]] = {
            "asset": {"nodes": [], "edges": []},
            "exploration": {"nodes": [], "edges": []},
        }
        for n in nodes:
            gt = n["graph_type"]
            if gt in result:
                result[gt]["nodes"].append(
                    {
                        "id": n["node_key"],
                        "type": n["node_type"],
                        "label": n["label"],
                        "status": n["status"],
                        "metadata": json.loads(n["metadata_json"]),
                    }
                )
        for e in edges:
            gt = e["graph_type"]
            if gt in result:
                result[gt]["edges"].append(
                    {
                        "source": e["source_key"],
                        "target": e["target_key"],
                        "label": e["label"],
                    }
                )
        return result

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def add_event(
        self,
        engagement_id: str,
        event_type: str,
        actor: str,
        message: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        payload_dict = payload or {}
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (
                    engagement_id, event_type, actor, message, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    engagement_id,
                    event_type,
                    actor,
                    message,
                    json.dumps(payload_dict, ensure_ascii=False),
                    now,
                ),
            )
            self._conn.commit()
            event_id = cur.lastrowid
        return {
            "id": event_id,
            "engagement_id": engagement_id,
            "event_type": event_type,
            "actor": actor,
            "message": message,
            "payload": payload_dict,
            "created_at": now,
        }

    def list_events(self, engagement_id: str, *, after_id: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE engagement_id = ? AND id > ? ORDER BY id ASC",
                (engagement_id, after_id),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "engagement_id": r["engagement_id"],
                "event_type": r["event_type"],
                "actor": r["actor"],
                "message": r["message"],
                "payload": json.loads(r["payload_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Suppressions
    # ------------------------------------------------------------------

    def add_suppression(
        self,
        *,
        fingerprint: str = "",
        rule_id: str = "",
        json_path_pattern: str = "",
        reason: str = "",
        source_finding_id: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            existing = None
            if fingerprint:
                existing = self._conn.execute(
                    "SELECT * FROM suppressions WHERE fingerprint = ?",
                    (fingerprint,),
                ).fetchone()
            if existing is not None:
                return self._row_to_suppression(existing)

            sup_id = f"sup-{uuid.uuid4().hex[:10]}"
            now = _utc_now()
            self._conn.execute(
                """
                INSERT INTO suppressions (
                    id, fingerprint, rule_id, json_path_pattern, reason,
                    source_finding_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sup_id, fingerprint, rule_id, json_path_pattern, reason, source_finding_id, now),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM suppressions WHERE id = ?", (sup_id,)
            ).fetchone()
        return self._row_to_suppression(row)  # type: ignore[arg-type]

    def list_suppressions(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM suppressions ORDER BY created_at DESC"
            ).fetchall()
        return [self._row_to_suppression(r) for r in rows]

    def delete_suppression(self, suppression_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM suppressions WHERE id = ?", (suppression_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def match_suppression(
        self, *, fingerprint: str, rule_id: str, json_path: str
    ) -> dict[str, Any] | None:
        for sup in self.list_suppressions():
            if sup["fingerprint"] and sup["fingerprint"] == fingerprint:
                return sup
            if (
                sup["rule_id"]
                and sup["rule_id"] == rule_id
                and sup["json_path_pattern"]
                and sup["json_path_pattern"] in json_path
            ):
                return sup
        return None

    @staticmethod
    def _row_to_suppression(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "fingerprint": row["fingerprint"],
            "rule_id": row["rule_id"],
            "json_path_pattern": row["json_path_pattern"],
            "reason": row["reason"],
            "source_finding_id": row["source_finding_id"],
            "created_at": row["created_at"],
        }

    # ------------------------------------------------------------------
    # Conversations & Messages (Chat UI)
    # ------------------------------------------------------------------

    def create_conversation(
        self,
        *,
        title: str = "New Audit Chat",
        agent_type: str = "auto",
        model: str = DEFAULT_MODEL,
    ) -> dict[str, Any]:
        conv_id = f"c-{uuid.uuid4().hex[:8]}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO conversations (
                    id, title, agent_type, model, turns, input_tokens, output_tokens,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, 0, 0, 0, ?, ?)
                """,
                (conv_id, title, agent_type, model, now, now),
            )
            self._conn.commit()
        return self.get_conversation(conv_id)  # type: ignore[return-value]

    def get_conversation(self, conversation_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM conversations WHERE id = ?", (conversation_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_conversations(self, agent_type: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if agent_type and agent_type != "all":
            clauses.append("agent_type = ?")
            params.append(agent_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM conversations {where} ORDER BY updated_at DESC",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def update_conversation(
        self,
        conversation_id: str,
        *,
        title: str | None = None,
        model: str | None = None,
        add_turns: int = 0,
        add_input_tokens: int = 0,
        add_output_tokens: int = 0,
        last_route: str | None = None,
        active_task_id: str | None = None,
    ) -> dict[str, Any] | None:
        conv = self.get_conversation(conversation_id)
        if conv is None:
            return None
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                UPDATE conversations SET
                    title = COALESCE(?, title),
                    model = COALESCE(?, model),
                    turns = turns + ?,
                    input_tokens = input_tokens + ?,
                    output_tokens = output_tokens + ?,
                    last_route = COALESCE(?, last_route),
                    active_task_id = COALESCE(?, active_task_id),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    title,
                    model,
                    add_turns,
                    add_input_tokens,
                    add_output_tokens,
                    last_route,
                    active_task_id,
                    now,
                    conversation_id,
                ),
            )
            self._conn.commit()
        return self.get_conversation(conversation_id)

    def delete_conversation(self, conversation_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM conversations WHERE id = ?", (conversation_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def add_message(
        self,
        conversation_id: str,
        *,
        role: str,
        content: str = "",
        tool_calls: list[dict[str, Any]] | None = None,
        tool_name: str = "",
        tool_args: dict[str, Any] | None = None,
        tool_result: Any = None,
        status: str = "done",
        route: str = "",
        duration_ms: int = 0,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO messages (
                    conversation_id, role, content, tool_calls_json,
                    tool_name, tool_args_json, tool_result_json, status,
                    route, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    conversation_id,
                    role,
                    content,
                    json.dumps(tool_calls or [], ensure_ascii=False),
                    tool_name,
                    json.dumps(tool_args or {}, ensure_ascii=False),
                    json.dumps(tool_result if tool_result is not None else {}, ensure_ascii=False),
                    status,
                    route,
                    int(duration_ms),
                    now,
                ),
            )
            self._conn.commit()
            msg_id = cur.lastrowid
            row = self._conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
        return self._row_to_message(row)  # type: ignore[arg-type]

    def list_messages(self, conversation_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM messages WHERE conversation_id = ? ORDER BY id ASC",
                (conversation_id,),
            ).fetchall()
        return [self._row_to_message(r) for r in rows]

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())
        return {
            "id": row["id"],
            "conversation_id": row["conversation_id"],
            "role": row["role"],
            "content": row["content"],
            "tool_calls": json.loads(row["tool_calls_json"]),
            "tool_name": row["tool_name"],
            "tool_args": json.loads(row["tool_args_json"]),
            "tool_result": json.loads(row["tool_result_json"]),
            "status": row["status"],
            "route": row["route"] if "route" in keys else "",
            "duration_ms": row["duration_ms"] if "duration_ms" in keys else 0,
            "created_at": row["created_at"],
        }

    # ------------------------------------------------------------------
    # Tool Executions
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_tool_execution(row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())
        raw_args = row["args_json"] or "{}"
        try:
            parsed_args = json.loads(raw_args)
        except json.JSONDecodeError:
            parsed_args = {}
        eng_id = row["engagement_id"]
        src = (
            row["source"]
            if "source" in keys and row["source"]
            else ("chat" if row["conversation_id"] else ("task" if eng_id else "manual"))
        )
        return {
            "id": row["id"],
            "conversation_id": row["conversation_id"],
            "engagement_id": eng_id,
            "task_id": eng_id,
            "tool_name": row["tool_name"],
            "source": src,
            "args": parsed_args,
            "args_json": raw_args,
            "status": row["status"],
            "exit_code": row["exit_code"],
            "output_preview": row["output_preview"],
            "findings_count": row["findings_count"],
            "duration_ms": row["duration_ms"],
            "created_at": row["created_at"],
        }

    def start_tool_execution(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        source: str = "chat",
        conversation_id: str = "",
        engagement_id: str = "",
    ) -> dict[str, Any]:
        exec_id = f"tex-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        args_json = json.dumps(args, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tool_executions (
                    id, conversation_id, engagement_id, tool_name, source, args_json,
                    status, exit_code, output_preview, findings_count, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'running', 0, '', 0, 0, ?)
                """,
                (exec_id, conversation_id, engagement_id, tool_name, source, args_json, now),
            )
            self._conn.commit()
        return {
            "id": exec_id,
            "conversation_id": conversation_id,
            "engagement_id": engagement_id,
            "task_id": engagement_id,
            "tool_name": tool_name,
            "source": source,
            "args": args,
            "args_json": args_json,
            "status": "running",
            "exit_code": 0,
            "output_preview": "",
            "findings_count": 0,
            "duration_ms": 0,
            "created_at": now,
        }

    def complete_tool_execution(
        self,
        exec_id: str,
        *,
        status: str,
        exit_code: int = 0,
        output_preview: str = "",
        findings_count: int = 0,
        duration_ms: int = 0,
        only_if_running: bool = False,
    ) -> bool:
        where_sql = (
            "WHERE id = ? AND lower(status) = 'running'" if only_if_running else "WHERE id = ?"
        )
        with self._lock:
            cur = self._conn.execute(
                f"""
                UPDATE tool_executions
                SET status = ?, exit_code = ?, output_preview = ?,
                    findings_count = ?, duration_ms = ?
                {where_sql}
                """,
                (status, exit_code, output_preview[:8000], findings_count, duration_ms, exec_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def recover_stale_tool_executions(
        self,
        *,
        max_age_seconds: int = 0,
        reason: str = "服务重启或异常中断，状态已自动修正为 interrupted",
    ) -> int:
        """将历史遗留或超时的 running 状态工具执行记录修正为 interrupted。"""
        fallback_preview = json.dumps(
            {"status": "interrupted", "error": reason}, ensure_ascii=False
        )
        params: list[Any] = [fallback_preview]
        where_sql = "WHERE lower(status) = 'running'"
        if max_age_seconds > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max_age_seconds)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            where_sql += " AND created_at <= ?"
            params.append(cutoff)
        with self._lock:
            cur = self._conn.execute(
                f"""
                UPDATE tool_executions
                SET status = 'interrupted',
                    exit_code = CASE WHEN exit_code = 0 THEN 130 ELSE exit_code END,
                    output_preview = CASE WHEN output_preview = '' THEN ? ELSE output_preview END
                {where_sql}
                """,
                params,
            )
            self._conn.commit()
            return int(cur.rowcount)

    def record_tool_execution(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        status: str,
        exit_code: int = 0,
        output_preview: str = "",
        findings_count: int = 0,
        duration_ms: int = 0,
        source: str = "chat",
        conversation_id: str = "",
        engagement_id: str = "",
    ) -> dict[str, Any]:
        exec_id = f"tex-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        args_json = json.dumps(args, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tool_executions (
                    id, conversation_id, engagement_id, tool_name, source, args_json,
                    status, exit_code, output_preview, findings_count, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exec_id,
                    conversation_id,
                    engagement_id,
                    tool_name,
                    source,
                    args_json,
                    status,
                    exit_code,
                    output_preview[:8000],
                    findings_count,
                    duration_ms,
                    now,
                ),
            )
            self._conn.commit()
        return {
            "id": exec_id,
            "conversation_id": conversation_id,
            "engagement_id": engagement_id,
            "task_id": engagement_id,
            "tool_name": tool_name,
            "source": source,
            "args": args,
            "args_json": args_json,
            "status": status,
            "exit_code": exit_code,
            "output_preview": output_preview[:8000],
            "findings_count": findings_count,
            "duration_ms": duration_ms,
            "created_at": now,
        }

    @staticmethod
    def _build_tool_exec_where(
        *,
        tool_name: str | None = None,
        status: str | None = None,
        source: str | None = None,
        task_id: str | None = None,
        conversation_id: str | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tool_name and tool_name.upper() != "ALL":
            clauses.append("tool_name = ?")
            params.append(tool_name.strip())
        if status and status.upper() != "ALL":
            st = status.strip().lower()
            if st == "error":
                clauses.append(
                    "lower(status) IN ('error', 'timeout', 'unavailable', 'cancelled', 'interrupted')"
                )
            else:
                clauses.append("lower(status) = ?")
                params.append(st)
        if source and source.upper() != "ALL":
            clauses.append("lower(source) = ?")
            params.append(source.strip().lower())
        if task_id:
            clauses.append("engagement_id = ?")
            params.append(task_id.strip())
        if conversation_id:
            clauses.append("conversation_id = ?")
            params.append(conversation_id.strip())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    def list_tool_executions(
        self,
        limit: int = 100,
        *,
        offset: int = 0,
        tool_name: str | None = None,
        status: str | None = None,
        source: str | None = None,
        task_id: str | None = None,
        conversation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        where, params = self._build_tool_exec_where(
            tool_name=tool_name,
            status=status,
            source=source,
            task_id=task_id,
            conversation_id=conversation_id,
        )
        sql = (
            f"SELECT * FROM tool_executions {where} "
            "ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?"
        )
        with self._lock:
            rows = self._conn.execute(sql, [*params, limit, max(0, offset)]).fetchall()
        return [self._row_to_tool_execution(r) for r in rows]

    def count_tool_executions(
        self,
        *,
        tool_name: str | None = None,
        status: str | None = None,
        source: str | None = None,
        task_id: str | None = None,
        conversation_id: str | None = None,
    ) -> int:
        where, params = self._build_tool_exec_where(
            tool_name=tool_name,
            status=status,
            source=source,
            task_id=task_id,
            conversation_id=conversation_id,
        )
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM tool_executions {where}", params
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def get_tool_usage_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tool_name, COUNT(*) AS cnt FROM tool_executions GROUP BY tool_name"
            ).fetchall()
        return {str(r["tool_name"]): int(r["cnt"]) for r in rows}

    # ------------------------------------------------------------------
    # LLM Recordings
    # ------------------------------------------------------------------

    def record_llm_call(
        self,
        *,
        purpose: str,
        model: str,
        base_url: str,
        request_preview: str,
        response_preview: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        latency_ms: int = 0,
        status: str = "success",
        error: str = "",
        conversation_id: str = "",
        engagement_id: str = "",
    ) -> dict[str, Any]:
        rec_id = f"llm-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO llm_recordings (
                    id, conversation_id, engagement_id, purpose, model, base_url,
                    request_preview, response_preview, input_tokens, output_tokens,
                    latency_ms, status, error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    conversation_id,
                    engagement_id,
                    purpose,
                    model,
                    base_url,
                    request_preview[:4000],
                    response_preview[:4000],
                    input_tokens,
                    output_tokens,
                    latency_ms,
                    status,
                    error[:1000],
                    now,
                ),
            )
            self._conn.commit()
        return {
            "id": rec_id,
            "conversation_id": conversation_id,
            "engagement_id": engagement_id,
            "purpose": purpose,
            "model": model,
            "base_url": base_url,
            "request_preview": request_preview[:4000],
            "response_preview": response_preview[:4000],
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "latency_ms": latency_ms,
            "status": status,
            "error": error[:1000],
            "created_at": now,
        }

    def list_llm_recordings(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM llm_recordings ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Weak Signals & Architecture Boundaries (P1.1 / P1.2)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_weak_signal(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "engagement_id": row["engagement_id"],
            "root_domain": row["root_domain"],
            "auth_realm": row["auth_realm"],
            "signal_type": row["signal_type"],
            "category": row["category"],
            "source_tool": row["source_tool"],
            "location": row["location"],
            "summary": row["summary"],
            "evidence": json.loads(row["evidence_json"]),
            "fingerprint": row["fingerprint"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_weak_signal(
        self,
        *,
        engagement_id: str = "",
        root_domain: str = "",
        auth_realm: str = "default",
        signal_type: str,
        category: str = "weak_signal",
        source_tool: str = "",
        location: str = "",
        summary: str = "",
        evidence: dict[str, Any] | None = None,
        status: str = "open",
    ) -> dict[str, Any]:
        clean_domain = (
            normalize_root_domain(root_domain) or normalize_root_domain(location) or "workspace"
        )
        clean_realm = (auth_realm or "default").strip().lower() or "default"
        clean_type = (signal_type or "unknown").strip().lower()
        clean_cat = category if category in {"weak_signal", "arch_boundary"} else "weak_signal"
        clean_loc = (location or "").strip()[:500]
        # 规范化去重位置：剥离易变查询参数值，避免同一接口（如 wp-json/oembed?url=...）刷出十几条重复弱信号
        dedup_loc = clean_loc.rstrip("/")
        if "?" in dedup_loc:
            base_u, _, q_part = dedup_loc.partition("?")
            q_keys = sorted(
                {seg.split("=", 1)[0].strip().lower() for seg in q_part.split("&") if seg.strip()}
            )
            dedup_loc = (
                f"{base_u.rstrip('/')}?keys={','.join(q_keys)}" if q_keys else base_u.rstrip("/")
            )

        # negative: 否定类已排除记录自动归档为 dismissed，不再污染 open 队列
        is_negative = clean_type.startswith("negative") or (
            summary or ""
        ).strip().lower().startswith("negative:")
        if is_negative and status == "open":
            clean_status = "dismissed"
        else:
            clean_status = status if status in {"open", "reviewed", "dismissed"} else "open"
        fp = hashlib.sha256(
            f"{clean_domain}:{clean_realm}:{clean_type}:{dedup_loc}".encode()
        ).hexdigest()[:20]
        ev_json = json.dumps(evidence or {}, ensure_ascii=False)
        now = _utc_now()

        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM weak_signals WHERE engagement_id = ? AND fingerprint = ?",
                (engagement_id, fp),
            ).fetchone()
            if existing is not None:
                self._conn.execute(
                    """
                    UPDATE weak_signals
                    SET category = ?, source_tool = ?, summary = ?, evidence_json = ?,
                        status = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        clean_cat,
                        source_tool or existing["source_tool"],
                        summary or existing["summary"],
                        ev_json,
                        clean_status,
                        now,
                        existing["id"],
                    ),
                )
                self._conn.commit()
                row = self._conn.execute(
                    "SELECT * FROM weak_signals WHERE id = ?", (existing["id"],)
                ).fetchone()
                return self._row_to_weak_signal(row)  # type: ignore[arg-type]

            sig_id = f"sig-{uuid.uuid4().hex[:10]}"
            self._conn.execute(
                """
                INSERT INTO weak_signals (
                    id, engagement_id, root_domain, auth_realm, signal_type, category,
                    source_tool, location, summary, evidence_json, fingerprint, status,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sig_id,
                    engagement_id,
                    clean_domain,
                    clean_realm,
                    clean_type,
                    clean_cat,
                    source_tool,
                    clean_loc,
                    summary[:1000],
                    ev_json,
                    fp,
                    clean_status,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM weak_signals WHERE id = ?", (sig_id,)
            ).fetchone()
        return self._row_to_weak_signal(row)  # type: ignore[arg-type]

    def list_weak_signals(
        self,
        *,
        engagement_id: str | None = None,
        root_domain: str | None = None,
        auth_realm: str | None = None,
        signal_type: str | None = None,
        category: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id.strip())
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(normalize_root_domain(root_domain))
        if auth_realm:
            clauses.append("auth_realm = ?")
            params.append(auth_realm.strip().lower())
        if signal_type:
            clauses.append("signal_type = ?")
            params.append(signal_type.strip().lower())
        if category and category.upper() != "ALL":
            clauses.append("category = ?")
            params.append(category.strip().lower())
        if status and status.upper() != "ALL":
            clauses.append("status = ?")
            params.append(status.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM weak_signals {where} ORDER BY updated_at DESC, rowid DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(sql, [*params, max(1, min(1000, int(limit)))]).fetchall()
        return [self._row_to_weak_signal(r) for r in rows]

    def aggregate_weak_signals_by_domain(
        self,
        *,
        engagement_id: str | None = None,
        root_domain: str | None = None,
        category: str | None = None,
        status: str | None = "open",
    ) -> list[dict[str, Any]]:
        rows = self.list_weak_signals(
            engagement_id=engagement_id,
            root_domain=root_domain,
            category=category,
            status=status,
            limit=500,
        )
        groups: dict[tuple[str, str], dict[str, Any]] = {}
        for item in rows:
            key = (item["root_domain"] or "workspace", item["auth_realm"] or "default")
            grp = groups.get(key)
            if grp is None:
                grp = {
                    "root_domain": key[0],
                    "auth_realm": key[1],
                    "total_signals": 0,
                    "signal_type_counts": {},
                    "arch_boundaries": [],
                    "weak_signals": [],
                    "items": [],
                }
                groups[key] = grp
            grp["total_signals"] += 1
            st = item["signal_type"]
            grp["signal_type_counts"][st] = grp["signal_type_counts"].get(st, 0) + 1
            if item["category"] == "arch_boundary":
                grp["arch_boundaries"].append(item)
            else:
                grp["weak_signals"].append(item)
            grp["items"].append(item)
        ordered = list(groups.values())
        ordered.sort(key=lambda g: g["total_signals"], reverse=True)
        return ordered

    # ------------------------------------------------------------------
    # Hypothesis board (evidence-chain ledger)
    # ------------------------------------------------------------------

    HYPOTHESIS_STATUSES: frozenset[str] = frozenset(
        {"open", "verifying", "confirmed", "needs_human", "ruled_out"}
    )
    HYPOTHESIS_TYPES: frozenset[str] = frozenset(
        {
            "authz_boundary",
            "parser_boundary",
            "config_exposure",
            "patch_regression",
            "oast_callback",
            "schema_contract",
            "business_logic",
            "other",
        }
    )

    @staticmethod
    def _row_to_hypothesis(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "engagement_id": row["engagement_id"],
            "root_domain": row["root_domain"],
            "auth_realm": row["auth_realm"],
            "hypothesis_type": row["hypothesis_type"],
            "title": row["title"],
            "location": row["location"],
            "source_tool": row["source_tool"],
            "linked_signal_ids": json.loads(row["linked_signal_ids_json"]),
            "verification_plan": json.loads(row["verification_plan_json"]),
            "evidence_chain": json.loads(row["evidence_chain_json"]),
            "status": row["status"],
            "confidence": row["confidence"],
            "critic_verdict": row["critic_verdict"],
            "critic_reason": row["critic_reason"],
            "owner_agent": row["owner_agent"],
            "fingerprint": row["fingerprint"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_hypothesis(
        self,
        *,
        engagement_id: str = "",
        root_domain: str = "",
        auth_realm: str = "default",
        hypothesis_type: str = "other",
        title: str = "",
        location: str = "",
        source_tool: str = "",
        linked_signal_ids: Iterable[str] = (),
        verification_plan: Iterable[str] = (),
        owner_agent: str = "",
        status: str = "open",
        confidence: int = 0,
    ) -> dict[str, Any]:
        """创建或更新（按 engagement + 根域 + 类型 + location 去重）一条待验证假设。"""
        clean_domain = (
            normalize_root_domain(root_domain) or normalize_root_domain(location) or "workspace"
        )
        clean_realm = (auth_realm or "default").strip().lower() or "default"
        clean_type = (
            (hypothesis_type if hypothesis_type in self.HYPOTHESIS_TYPES else "other")
            .strip()
            .lower()
        )
        clean_loc = (location or "").strip()[:500]
        clean_status = status if status in self.HYPOTHESIS_STATUSES else "open"
        clean_conf = max(0, min(100, int(confidence or 0)))
        fp = hashlib.sha256(
            f"{clean_domain}:{clean_realm}:{clean_type}:{clean_loc}".encode()
        ).hexdigest()[:20]
        signals = [str(s) for s in linked_signal_ids if str(s).strip()][:50]
        plan = [str(p) for p in verification_plan if str(p).strip()][:20]
        now = _utc_now()

        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM hypotheses WHERE engagement_id = ? AND fingerprint = ?",
                (engagement_id, fp),
            ).fetchone()
            if existing is not None:
                merged_signals = list(
                    dict.fromkeys([*json.loads(existing["linked_signal_ids_json"]), *signals])
                )[:50]
                merged_plan = list(
                    dict.fromkeys([*json.loads(existing["verification_plan_json"]), *plan])
                )[:20]
                self._conn.execute(
                    """
                    UPDATE hypotheses
                    SET title = ?, source_tool = ?, linked_signal_ids_json = ?,
                        verification_plan_json = ?, status = ?,
                        confidence = MAX(confidence, ?), owner_agent = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        (title or existing["title"])[:300],
                        source_tool or existing["source_tool"],
                        json.dumps(merged_signals, ensure_ascii=False),
                        json.dumps(merged_plan, ensure_ascii=False),
                        clean_status,
                        clean_conf,
                        owner_agent or existing["owner_agent"],
                        now,
                        existing["id"],
                    ),
                )
                self._conn.commit()
                row = self._conn.execute(
                    "SELECT * FROM hypotheses WHERE id = ?", (existing["id"],)
                ).fetchone()
                return self._row_to_hypothesis(row)  # type: ignore[arg-type]

            hyp_id = f"hyp-{uuid.uuid4().hex[:10]}"
            self._conn.execute(
                """
                INSERT INTO hypotheses (
                    id, engagement_id, root_domain, auth_realm, hypothesis_type, title,
                    location, source_tool, linked_signal_ids_json, verification_plan_json,
                    evidence_chain_json, status, confidence, critic_verdict, critic_reason,
                    owner_agent, fingerprint, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, '', '', ?, ?, ?, ?)
                """,
                (
                    hyp_id,
                    engagement_id,
                    clean_domain,
                    clean_realm,
                    clean_type,
                    title[:300],
                    clean_loc,
                    source_tool,
                    json.dumps(signals, ensure_ascii=False),
                    json.dumps(plan, ensure_ascii=False),
                    clean_status,
                    clean_conf,
                    owner_agent,
                    fp,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM hypotheses WHERE id = ?", (hyp_id,)).fetchone()
        return self._row_to_hypothesis(row)  # type: ignore[arg-type]

    def get_hypothesis(self, hypothesis_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hypotheses WHERE id = ?", (hypothesis_id,)
            ).fetchone()
        return self._row_to_hypothesis(row) if row is not None else None

    def list_hypotheses(
        self,
        *,
        engagement_id: str | None = None,
        status: str | None = None,
        hypothesis_type: str | None = None,
        root_domain: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id.strip())
        if status and status.upper() != "ALL":
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if hypothesis_type and hypothesis_type.upper() != "ALL":
            clauses.append("hypothesis_type = ?")
            params.append(hypothesis_type.strip().lower())
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(normalize_root_domain(root_domain))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM hypotheses {where} ORDER BY updated_at DESC, rowid DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(sql, [*params, max(1, min(1000, int(limit)))]).fetchall()
        return [self._row_to_hypothesis(r) for r in rows]

    def update_hypothesis(
        self,
        hypothesis_id: str,
        *,
        status: str | None = None,
        confidence: int | None = None,
        critic_verdict: str | None = None,
        critic_reason: str | None = None,
        evidence: dict[str, Any] | None = None,
        verification_plan: Iterable[str] | None = None,
        linked_signal_ids: Iterable[str] | None = None,
        owner_agent: str | None = None,
        title: str | None = None,
    ) -> dict[str, Any] | None:
        """更新假设状态/证据链。

        ``status="confirmed"`` 必须已有 ``critic_verdict="approved"``，否则抛
        ``ValueError``——从代码层阻断“自己给自己发确认证书”（无 force 后门）。
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM hypotheses WHERE id = ?", (hypothesis_id,)
            ).fetchone()
            if row is None:
                return None
            current = self._row_to_hypothesis(row)
            new_status = current["status"]
            if status is not None:
                candidate = str(status).strip().lower()
                if candidate not in self.HYPOTHESIS_STATUSES:
                    raise ValueError(f"非法 hypothesis status: {status}")
                new_status = candidate
            new_critic = current["critic_verdict"]
            if critic_verdict is not None:
                candidate_critic = str(critic_verdict).strip().lower()
                if candidate_critic not in {"", "approved", "rejected", "needs_human"}:
                    raise ValueError(f"非法 critic_verdict: {critic_verdict}")
                new_critic = candidate_critic
            if new_status == "confirmed" and new_critic != "approved":
                raise ValueError(
                    "hypothesis 置为 confirmed 必须先通过独立 Critic 复核（critic_verdict=approved）"
                )

            chain = list(current["evidence_chain"])
            if isinstance(evidence, dict) and evidence:
                from logspecter.platform.evidence_schema import normalize_evidence_step

                canonical = normalize_evidence_step(evidence).to_dict()
                step = {**evidence, **canonical}
                step["seq"] = len(chain) + 1
                step.setdefault("at", _utc_now())
                chain.append(step)
                chain = chain[-50:]
            plan = (
                list(
                    dict.fromkeys(
                        [*current["verification_plan"], *[str(p) for p in verification_plan]]
                    )
                )[:20]
                if verification_plan is not None
                else current["verification_plan"]
            )
            signals = (
                list(
                    dict.fromkeys(
                        [*current["linked_signal_ids"], *[str(s) for s in linked_signal_ids]]
                    )
                )[:50]
                if linked_signal_ids is not None
                else current["linked_signal_ids"]
            )
            new_conf = (
                current["confidence"] if confidence is None else max(0, min(100, int(confidence)))
            )
            now = _utc_now()
            self._conn.execute(
                """
                UPDATE hypotheses
                SET status = ?, confidence = ?, critic_verdict = ?, critic_reason = ?,
                    evidence_chain_json = ?, verification_plan_json = ?,
                    linked_signal_ids_json = ?, owner_agent = ?, title = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    new_conf,
                    new_critic,
                    current["critic_reason"]
                    if critic_reason is None
                    else str(critic_reason)[:2000],
                    json.dumps(chain, ensure_ascii=False),
                    json.dumps(plan, ensure_ascii=False),
                    json.dumps(signals, ensure_ascii=False),
                    current["owner_agent"] if owner_agent is None else str(owner_agent)[:64],
                    (current["title"] if title is None else str(title)[:300]),
                    now,
                    hypothesis_id,
                ),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM hypotheses WHERE id = ?", (hypothesis_id,)
            ).fetchone()
        return self._row_to_hypothesis(updated)  # type: ignore[arg-type]

    def hypothesis_stats(self, engagement_id: str | None = None) -> dict[str, Any]:
        rows = self.list_hypotheses(engagement_id=engagement_id, limit=1000)
        by_status: dict[str, int] = {}
        by_type: dict[str, int] = {}
        for item in rows:
            by_status[item["status"]] = by_status.get(item["status"], 0) + 1
            by_type[item["hypothesis_type"]] = by_type.get(item["hypothesis_type"], 0) + 1
        return {"total": len(rows), "by_status": by_status, "by_type": by_type}

    # ------------------------------------------------------------------
    # Agent runs (shared blackboard observability)
    # ------------------------------------------------------------------

    def start_agent_run(
        self,
        *,
        engagement_id: str = "",
        agent_name: str,
        phase: str = "",
    ) -> dict[str, Any]:
        run_id = f"run-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agent_runs (
                    id, engagement_id, agent_name, phase, status, summary,
                    input_tokens, output_tokens, started_at, finished_at
                ) VALUES (?, ?, ?, ?, 'running', '', 0, 0, ?, '')
                """,
                (run_id, engagement_id, agent_name[:64], phase[:64], now),
            )
            self._conn.commit()
        return {
            "id": run_id,
            "engagement_id": engagement_id,
            "agent_name": agent_name,
            "phase": phase,
            "status": "running",
            "started_at": now,
        }

    def finish_agent_run(
        self,
        run_id: str,
        *,
        status: str = "completed",
        summary: str = "",
        input_tokens: int = 0,
        output_tokens: int = 0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE agent_runs
                SET status = ?, summary = ?, input_tokens = ?, output_tokens = ?, finished_at = ?
                WHERE id = ?
                """,
                (
                    status if status in {"completed", "failed", "timeout"} else "completed",
                    summary[:4000],
                    max(0, int(input_tokens)),
                    max(0, int(output_tokens)),
                    _utc_now(),
                    run_id,
                ),
            )
            self._conn.commit()

    def list_agent_runs(
        self, *, engagement_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id.strip())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM agent_runs {where} ORDER BY started_at DESC, rowid DESC LIMIT ?",
                [*params, max(1, min(500, int(limit)))],
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Asset inventory (full enumeration results, paginated for the model)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_asset(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "engagement_id": row["engagement_id"],
            "root_domain": row["root_domain"],
            "asset_type": row["asset_type"],
            "value": row["value"],
            "status_code": row["status_code"],
            "title": row["title"],
            "tech": json.loads(row["tech_json"] or "[]"),
            "source_tool": row["source_tool"],
            "score": row["score"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "resolved": bool(row["resolved"]),
            "probed_at": row["probed_at"],
            "probe_status": row["probe_status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_inventory_assets(
        self,
        *,
        engagement_id: str,
        root_domain: str = "",
        assets: Iterable[dict[str, Any]] = (),
        source_tool: str = "",
    ) -> int:
        """Persist full enumeration results (dedup by engagement + type + value)."""
        if not engagement_id:
            return 0
        clean_domain = normalize_root_domain(root_domain) or "workspace"
        deduped: dict[tuple[str, str], dict[str, Any]] = {}
        for item in assets:
            if not isinstance(item, dict):
                continue
            value = str(item.get("value") or "").strip()
            if not value:
                continue
            asset_type = str(item.get("asset_type") or "host").strip().lower()[:20] or "host"
            key = (asset_type, value)
            previous = deduped.get(key)
            if previous is None:
                deduped[key] = {**item, "value": value, "asset_type": asset_type}
                continue
            merged = {**previous, **item}
            merged["score"] = max(int(previous.get("score") or 0), int(item.get("score") or 0))
            merged["tech"] = item.get("tech") or previous.get("tech") or []
            merged["metadata"] = {
                **(previous.get("metadata") if isinstance(previous.get("metadata"), dict) else {}),
                **(item.get("metadata") if isinstance(item.get("metadata"), dict) else {}),
            }
            deduped[key] = merged

        rows: list[tuple[Any, ...]] = []
        now = _utc_now()
        for item in deduped.values():
            value = item["value"]
            asset_type = item["asset_type"]
            digest = hashlib.sha256(f"{engagement_id}:{asset_type}:{value}".encode()).hexdigest()[
                :14
            ]
            tech = [str(t)[:80] for t in (item.get("tech") or [])][:20]
            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            rows.append(
                (
                    f"ast-{digest}",
                    engagement_id,
                    clean_domain,
                    asset_type,
                    value[:1000],
                    max(0, int(item.get("status_code") or 0)),
                    str(item.get("title") or "")[:300],
                    json.dumps(tech, ensure_ascii=False),
                    str(source_tool or item.get("source_tool") or "")[:60],
                    max(-100, min(1000, int(item.get("score") or 0))),
                    json.dumps(metadata, ensure_ascii=False)[:6000],
                    1 if item.get("resolved") else 0,
                    str(item.get("probed_at") or ""),
                    str(item.get("probe_status") or ""),
                    now,
                    now,
                )
            )
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO asset_inventory (
                    id, engagement_id, root_domain, asset_type, value, status_code,
                    title, tech_json, source_tool, score, metadata_json,
                    resolved, probed_at, probe_status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id, asset_type, value) DO UPDATE SET
                    status_code = CASE WHEN excluded.status_code > 0
                                       THEN excluded.status_code ELSE asset_inventory.status_code END,
                    title = CASE WHEN excluded.title != '' THEN excluded.title
                                 ELSE asset_inventory.title END,
                    tech_json = CASE WHEN excluded.tech_json != '[]' THEN excluded.tech_json
                                     ELSE asset_inventory.tech_json END,
                    source_tool = excluded.source_tool,
                    score = MAX(asset_inventory.score, excluded.score),
                    metadata_json = excluded.metadata_json,
                    resolved = MAX(asset_inventory.resolved, excluded.resolved),
                    probed_at = CASE WHEN excluded.probed_at != '' THEN excluded.probed_at
                                     ELSE asset_inventory.probed_at END,
                    probe_status = CASE WHEN excluded.probe_status != '' THEN excluded.probe_status
                                        ELSE asset_inventory.probe_status END,
                    updated_at = excluded.updated_at
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def _asset_filters(
        self,
        *,
        engagement_id: str,
        asset_type: str | None = None,
        query: str | None = None,
        min_score: int | None = None,
        status_code: int | None = None,
    ) -> tuple[list[str], list[Any]]:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [engagement_id]
        if asset_type and asset_type.upper() != "ALL":
            clauses.append("asset_type = ?")
            params.append(asset_type.strip().lower())
        if query:
            like = f"%{query.strip()}%"
            clauses.append("(value LIKE ? OR title LIKE ? OR tech_json LIKE ?)")
            params.extend([like, like, like])
        if min_score is not None:
            clauses.append("score >= ?")
            params.append(int(min_score))
        if status_code is not None:
            clauses.append("status_code = ?")
            params.append(int(status_code))
        return clauses, params

    def list_inventory_assets(
        self,
        *,
        engagement_id: str,
        asset_type: str | None = None,
        query: str | None = None,
        min_score: int | None = None,
        status_code: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if not engagement_id:
            return []
        clauses, params = self._asset_filters(
            engagement_id=engagement_id,
            asset_type=asset_type,
            query=query,
            min_score=min_score,
            status_code=status_code,
        )
        sql = (
            f"SELECT * FROM asset_inventory WHERE {' AND '.join(clauses)} "
            "ORDER BY score DESC, value ASC LIMIT ? OFFSET ?"
        )
        with self._lock:
            rows = self._conn.execute(
                sql,
                [*params, max(1, min(500, int(limit))), max(0, int(offset))],
            ).fetchall()
        return [self._row_to_asset(row) for row in rows]

    def count_inventory_assets(
        self,
        *,
        engagement_id: str,
        asset_type: str | None = None,
        query: str | None = None,
        min_score: int | None = None,
        status_code: int | None = None,
    ) -> int:
        if not engagement_id:
            return 0
        clauses, params = self._asset_filters(
            engagement_id=engagement_id,
            asset_type=asset_type,
            query=query,
            min_score=min_score,
            status_code=status_code,
        )
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM asset_inventory WHERE {' AND '.join(clauses)}",
                params,
            ).fetchone()
        return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # 跨任务全局资产视图
    #
    # asset_inventory 是按 engagement 分库的：扫完一个目标，下次换任务就看不到上次
    # 的结果。下面这组方法在同一张表上做跨任务聚合，让「这个根域我总共见过什么」
    # 变成可查询的，而不是散在各任务里。
    # ------------------------------------------------------------------
    def asset_overview_by_domain(
        self,
        *,
        limit: int = 200,
        min_engagements: int = 1,
    ) -> list[dict[str, Any]]:
        """按根域聚合：资产总数、涉及多少个任务、最后一次见到的时间。"""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT root_domain,
                       COUNT(*)                        AS assets,
                       COUNT(DISTINCT engagement_id)   AS engagements,
                       COUNT(DISTINCT asset_type)      AS asset_types,
                       MAX(updated_at)                 AS last_seen,
                       MAX(score)                      AS max_score,
                       SUM(CASE WHEN resolved = 1 THEN 1 ELSE 0 END) AS resolved
                FROM asset_inventory
                WHERE root_domain <> ''
                GROUP BY root_domain
                HAVING COUNT(DISTINCT engagement_id) >= ?
                ORDER BY assets DESC
                LIMIT ?
                """,
                (max(1, int(min_engagements)), max(1, min(1000, int(limit)))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            engs = self._conn.execute(
                "SELECT DISTINCT engagement_id FROM asset_inventory WHERE root_domain = ?",
                (item["root_domain"],),
            ).fetchall()
            item["engagement_ids"] = [r["engagement_id"] for r in engs]
            out.append(item)
        return out

    def list_global_assets(
        self,
        *,
        root_domain: str | None = None,
        asset_type: str | None = None,
        query: str | None = None,
        engagement_id: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """跨任务列出资产（不按 engagement 过滤），用于全局检索。"""
        clauses: list[str] = ["1 = 1"]
        params: list[Any] = []
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(str(root_domain).strip().lower())
        if asset_type:
            clauses.append("asset_type = ?")
            params.append(str(asset_type))
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(str(engagement_id))
        if query:
            like = f"%{str(query).strip()}%"
            clauses.append("(value LIKE ? OR title LIKE ?)")
            params.extend([like, like])
        sql = (
            f"SELECT * FROM asset_inventory WHERE {' AND '.join(clauses)} "
            "ORDER BY score DESC, value ASC LIMIT ? OFFSET ?"
        )
        with self._lock:
            rows = self._conn.execute(
                sql, [*params, max(1, min(1000, int(limit))), max(0, int(offset))]
            ).fetchall()
        return [self._row_to_asset(row) for row in rows]

    def global_asset_stats(self) -> dict[str, Any]:
        """全局资产总览：总量、根域数、跨任务根域数、时间跨度。"""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*)                      AS assets,
                       COUNT(DISTINCT root_domain)   AS domains,
                       COUNT(DISTINCT engagement_id) AS engagements
                FROM asset_inventory
                """
            ).fetchone()
            shared = self._conn.execute(
                """
                SELECT COUNT(*) FROM (
                    SELECT root_domain FROM asset_inventory
                    WHERE root_domain <> ''
                    GROUP BY root_domain HAVING COUNT(DISTINCT engagement_id) > 1
                )
                """
            ).fetchone()
        return {
            "assets": int(row["assets"]) if row else 0,
            "domains": int(row["domains"]) if row else 0,
            "engagements": int(row["engagements"]) if row else 0,
            "domains_spanning_multiple_engagements": int(shared[0]) if shared else 0,
        }

    def inventory_stats(self, engagement_id: str) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT asset_type, COUNT(*) AS cnt, MAX(score) AS max_score "
                "FROM asset_inventory WHERE engagement_id = ? GROUP BY asset_type",
                (engagement_id,),
            ).fetchall()
        return {
            "by_type": {row["asset_type"]: row["cnt"] for row in rows},
            "max_score": max((row["max_score"] or 0) for row in rows) if rows else 0,
        }

    def list_probe_hosts(
        self,
        *,
        engagement_id: str,
        root_domain: str = "",
        offset: int = 0,
        limit: int = 1000,
        unprobed_only: bool = True,
        min_score: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Resolved hosts eligible for HTTP probing, ordered by priority."""
        if not engagement_id:
            return [], 0
        clauses = ["engagement_id = ?", "asset_type = 'host'", "resolved = 1"]
        params: list[Any] = [engagement_id]
        if min_score:
            clauses.append("score >= ?")
            params.append(int(min_score))
        if root_domain:
            root = normalize_root_domain(root_domain) or root_domain.strip().lower()
            if root:
                clauses.append("(value = ? OR value LIKE ?)")
                params.extend([root, f"%.{root}"])
        if unprobed_only:
            clauses.append("probed_at = ''")
        where = " AND ".join(clauses)
        with self._lock:
            total_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM asset_inventory WHERE {where}", params
            ).fetchone()
            rows = self._conn.execute(
                f"SELECT * FROM asset_inventory WHERE {where} "
                "ORDER BY score DESC, value ASC LIMIT ? OFFSET ?",
                [*params, max(1, min(5000, int(limit))), max(0, int(offset))],
            ).fetchall()
        return [self._row_to_asset(row) for row in rows], int(total_row["cnt"] if total_row else 0)

    def mark_hosts_probed(
        self,
        *,
        engagement_id: str,
        hosts: Iterable[str],
        probe_status: str = "probed",
    ) -> int:
        if not engagement_id:
            return 0
        now = _utc_now()
        rows = [
            (now, probe_status[:40], now, engagement_id, str(host))
            for host in hosts
            if str(host).strip()
        ]
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(
                "UPDATE asset_inventory SET probed_at = ?, probe_status = ?, updated_at = ? "
                "WHERE engagement_id = ? AND asset_type = 'host' AND value = ?",
                rows,
            )
            self._conn.commit()
        return len(rows)

    # ------------------------------------------------------------------
    # JS Bundle Snapshots (P0.2)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_js_snapshot(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "engagement_id": row["engagement_id"],
            "root_domain": row["root_domain"],
            "bundle_url": row["bundle_url"],
            "raw_url": row["raw_url"],
            "content_sha256": row["content_sha256"],
            "beautified_path": row["beautified_path"],
            "routes": json.loads(row["routes_json"]),
            "params": json.loads(row["params_json"]),
            "roles": json.loads(row["roles_json"]),
            "diff_summary": json.loads(row["diff_summary_json"]),
            "created_at": row["created_at"],
        }

    def save_js_bundle_snapshot(
        self,
        *,
        engagement_id: str = "",
        root_domain: str = "",
        bundle_url: str,
        raw_url: str = "",
        content_sha256: str,
        beautified_path: str = "",
        routes: Iterable[str] = (),
        params: Iterable[str] = (),
        roles: Iterable[str] = (),
        diff_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        snap_id = f"jssnap-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        clean_domain = normalize_root_domain(root_domain) or normalize_root_domain(
            raw_url or bundle_url
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO js_bundle_snapshots (
                    id, engagement_id, root_domain, bundle_url, raw_url, content_sha256,
                    beautified_path, routes_json, params_json, roles_json,
                    diff_summary_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snap_id,
                    engagement_id,
                    clean_domain,
                    bundle_url,
                    raw_url or bundle_url,
                    content_sha256,
                    beautified_path,
                    json.dumps(list(routes), ensure_ascii=False),
                    json.dumps(list(params), ensure_ascii=False),
                    json.dumps(list(roles), ensure_ascii=False),
                    json.dumps(diff_summary or {}, ensure_ascii=False),
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM js_bundle_snapshots WHERE id = ?", (snap_id,)
            ).fetchone()
        return self._row_to_js_snapshot(row)  # type: ignore[arg-type]

    def get_latest_js_bundle_snapshot(
        self, bundle_url: str, *, root_domain: str = ""
    ) -> dict[str, Any] | None:
        clauses = ["bundle_url = ?"]
        params: list[Any] = [bundle_url]
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(normalize_root_domain(root_domain))
        where = " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(
                f"SELECT * FROM js_bundle_snapshots WHERE {where} ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params,
            ).fetchone()
        return self._row_to_js_snapshot(row) if row else None

    def list_js_bundle_snapshots(
        self,
        *,
        engagement_id: str | None = None,
        root_domain: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id.strip())
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(normalize_root_domain(root_domain))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM js_bundle_snapshots {where} ORDER BY created_at DESC, rowid DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(sql, [*params, max(1, min(500, int(limit)))]).fetchall()
        return [self._row_to_js_snapshot(r) for r in rows]

    # ------------------------------------------------------------------
    # Patch Audits & Internal Asset Correlation (P0.1)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_patch_audit(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "engagement_id": row["engagement_id"],
            "component_name": row["component_name"],
            "repo_url": row["repo_url"],
            "base_ref": row["base_ref"],
            "head_ref": row["head_ref"],
            "affected_version_hint": row["affected_version_hint"],
            "security_domains": json.loads(row["security_domains_json"]),
            "is_security_fix": row["is_security_fix"],
            "llm_summary": row["llm_summary"],
            "matched_assets": json.loads(row["matched_assets_json"]),
            "created_at": row["created_at"],
        }

    def record_patch_audit(
        self,
        *,
        engagement_id: str = "",
        component_name: str,
        repo_url: str = "",
        base_ref: str = "",
        head_ref: str = "",
        affected_version_hint: str = "",
        security_domains: Iterable[str] = (),
        is_security_fix: str = "unknown",
        llm_summary: str = "",
        matched_assets: Iterable[dict[str, Any]] = (),
    ) -> dict[str, Any]:
        audit_id = f"pa-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO patch_audit_records (
                    id, engagement_id, component_name, repo_url, base_ref, head_ref,
                    affected_version_hint, security_domains_json, is_security_fix,
                    llm_summary, matched_assets_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    engagement_id,
                    component_name[:120],
                    repo_url[:500],
                    base_ref[:120],
                    head_ref[:120],
                    affected_version_hint[:120],
                    json.dumps(list(security_domains), ensure_ascii=False),
                    is_security_fix[:40],
                    llm_summary[:2000],
                    json.dumps(list(matched_assets), ensure_ascii=False),
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM patch_audit_records WHERE id = ?", (audit_id,)
            ).fetchone()
        return self._row_to_patch_audit(row)  # type: ignore[arg-type]

    def list_patch_audits(
        self,
        *,
        engagement_id: str | None = None,
        component_name: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id.strip())
        if component_name:
            clauses.append("lower(component_name) LIKE ?")
            params.append(f"%{component_name.strip().lower()}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM patch_audit_records {where} ORDER BY created_at DESC, rowid DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(sql, [*params, max(1, min(500, int(limit)))]).fetchall()
        return [self._row_to_patch_audit(r) for r in rows]

    def search_internal_assets(
        self, keywords: Iterable[str], *, limit: int = 50
    ) -> list[dict[str, Any]]:
        """按组件名/技术栈关键词跨资产图、任务目标与工具输出检索匹配的内部资产。"""
        terms = [t.strip().lower() for t in keywords if t and len(t.strip()) >= 2]
        terms = list(dict.fromkeys(terms))[:12]
        if not terms:
            return []

        matches: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        with self._lock:
            node_rows = self._conn.execute(
                "SELECT engagement_id, label, metadata_json FROM graph_nodes WHERE graph_type = 'asset' ORDER BY id DESC LIMIT 600"
            ).fetchall()
            eng_rows = self._conn.execute(
                "SELECT id, name, target_paths FROM engagements ORDER BY created_at DESC LIMIT 200"
            ).fetchall()
            tex_rows = self._conn.execute(
                "SELECT engagement_id, tool_name, output_preview FROM tool_executions ORDER BY created_at DESC LIMIT 200"
            ).fetchall()

        def _add(eng_id: str, src: str, kw: str, asset_val: str) -> None:
            key = (eng_id, asset_val[:180])
            if key in seen or len(matches) >= limit:
                return
            seen.add(key)
            matches.append(
                {
                    "engagement_id": eng_id,
                    "source": src,
                    "matched_keyword": kw,
                    "asset": asset_val[:240],
                }
            )

        for r in node_rows:
            hay = f"{r['label']} {r['metadata_json']}".lower()
            for kw in terms:
                if kw in hay:
                    _add(str(r["engagement_id"]), "asset_graph", kw, str(r["label"]))
                    break

        for r in eng_rows:
            hay = f"{r['name']} {r['target_paths']}".lower()
            for kw in terms:
                if kw in hay:
                    _add(str(r["id"]), "engagement", kw, str(r["name"]))
                    break

        for r in tex_rows:
            hay = str(r["output_preview"] or "").lower()
            for kw in terms:
                if kw in hay:
                    _add(
                        str(r["engagement_id"] or ""),
                        f"tool:{r['tool_name']}",
                        kw,
                        f"{r['tool_name']} hit ({kw})",
                    )
                    break

        return matches[:limit]
