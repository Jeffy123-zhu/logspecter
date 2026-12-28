"""跨项目脱敏经验蒸馏与记忆库（~/.logspecter/playbook_memory.db）。

按技术栈（如 symfony / dropzone / nextjs / spring / graphql）存储经过审核沉淀的
脱敏经验卡片（有效检查方向 + 常见误报排除规则），实现跨公司复利与省 Token。
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from logspecter.platform.sanitizer import redact_secrets_in_text

_DOMAIN_SCRUB_RE = re.compile(
    r"\b(?:https?://)?(?:[a-z0-9-]+\.)+(?:com|net|org|io|fr|de|cn|pro|app|dev|co|gov|edu)\b",
    re.IGNORECASE,
)


def default_playbook_db_path() -> Path:
    override = os.environ.get("LOGSPECTER_PLAYBOOK_DB", "").strip()
    if override:
        return Path(override).expanduser()
    # 优先放在仓库本地可写的 .logspecter-programs 目录，避免 Windows 宿主 ~/.logspecter 权限/WAL 锁冲突
    repo_prog = Path(__file__).resolve().parents[3] / ".logspecter-programs"
    if repo_prog.is_dir():
        return repo_prog / "_playbook_memory.db"
    return Path.home() / ".logspecter" / "playbook_memory.db"


def anonymize_lesson_text(text: str, *, max_len: int = 320) -> str:
    """脱敏密钥并抹去具体客户域名，确保跨项目经验不泄露客户隐私。"""
    cleaned = redact_secrets_in_text(str(text or "").strip())
    cleaned = _DOMAIN_SCRUB_RE.sub("<target-host>", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()[:max_len]


class PlaybookMemoryStore:
    """线程安全的全局技术栈经验库。"""

    def __init__(self, db_path: str | os.PathLike[str] | None = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else default_playbook_db_path()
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
            cur.execute("PRAGMA temp_store=MEMORY")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS playbook_lessons (
                    id TEXT PRIMARY KEY,
                    tech_stack TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    guidance TEXT NOT NULL,
                    hits INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_playbook_tech ON playbook_lessons(tech_stack, kind)"
            )
            self._conn.commit()

    def upsert_lesson(
        self,
        *,
        tech_stack: str,
        kind: str,
        title: str,
        guidance: str,
    ) -> dict[str, Any]:
        stack = str(tech_stack or "general").strip().lower()[:60] or "general"
        k = str(kind or "check").strip().lower()
        if k not in {"check", "false_positive_skip", "architecture_note"}:
            k = "check"
        safe_title = anonymize_lesson_text(title, max_len=120)
        safe_guidance = anonymize_lesson_text(guidance, max_len=320)
        if not safe_title or not safe_guidance:
            raise ValueError("title 与 guidance 不能为空。")

        lid = "pb-" + hashlib.sha256(f"{stack}:{k}:{safe_title.lower()}".encode()).hexdigest()[:14]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            existing = self._conn.execute(
                "SELECT hits FROM playbook_lessons WHERE id = ?", (lid,)
            ).fetchone()
            if existing is not None:
                self._conn.execute(
                    """
                    UPDATE playbook_lessons
                    SET guidance = ?, hits = hits + 1, updated_at = ?
                    WHERE id = ?
                    """,
                    (safe_guidance, now, lid),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO playbook_lessons (
                        id, tech_stack, kind, title, guidance, hits, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (lid, stack, k, safe_title, safe_guidance, now, now),
                )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM playbook_lessons WHERE id = ?", (lid,)
            ).fetchone()
        return dict(row) if row else {}

    def recall(self, tech_tokens: list[str], *, limit: int = 8) -> list[dict[str, Any]]:
        cleaned = [str(t).strip().lower() for t in tech_tokens if str(t).strip()]
        lim = max(1, min(30, int(limit or 8)))
        with self._lock:
            if not cleaned:
                rows = self._conn.execute(
                    "SELECT * FROM playbook_lessons ORDER BY hits DESC, updated_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
                return [dict(r) for r in rows]

            clauses = " OR ".join("tech_stack LIKE ?" for _ in cleaned)
            params: list[Any] = [f"%{t}%" for t in cleaned]
            rows = self._conn.execute(
                f"SELECT * FROM playbook_lessons WHERE {clauses} ORDER BY hits DESC, updated_at DESC LIMIT ?",
                [*params, lim],
            ).fetchall()
        return [dict(r) for r in rows]

    def recall_with_fallback(
        self, tech_tokens: list[str], *, limit: int = 4
    ) -> list[dict[str, Any]]:
        """优先按技术栈精准召回；数量不足或未命中时降级补齐 general 高频经验。"""
        lim = max(1, min(30, int(limit or 4)))
        matched = self.recall(tech_tokens, limit=lim) if tech_tokens else []
        if len(matched) >= lim:
            return matched[:lim]
        seen_ids = {it["id"] for it in matched}
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM playbook_lessons WHERE tech_stack = 'general' "
                "ORDER BY hits DESC, updated_at DESC LIMIT ?",
                (lim,),
            ).fetchall()
        for r in rows:
            item = dict(r)
            if item["id"] not in seen_ids:
                matched.append(item)
                seen_ids.add(item["id"])
                if len(matched) >= lim:
                    break
        return matched

    def recall_compact_summary(self, tech_tokens: list[str], *, max_chars: int = 240) -> str:
        items = self.recall_with_fallback(tech_tokens, limit=4)
        if not items:
            return ""
        segs = [f"[{it['tech_stack']}/{it['kind']}] {it['title']}" for it in items]
        return ("playbook_hints(" + "; ".join(segs) + ")")[:max_chars]

    def list_all(self, *, limit: int = 50) -> list[dict[str, Any]]:
        return self.recall([], limit=limit)
