"""Per-program (per company) database isolation.

One bug-bounty programme or client gets its own SQLite file under
``~/.logspecter/programs/<slug>.db``. Findings, assets and graph nodes for two different
companies therefore never share a table — a global asset query cannot leak programme A's
data into programme B's view.

Design notes
------------
* The registry index is a small JSON file (``programs.json``); the databases themselves are
  ordinary :class:`PlatformDB` files, so each one stays openable on its own.
* :class:`SwitchablePlatformDB` is a thin proxy over the *currently selected* programme. It
  forwards every attribute to the underlying ``PlatformDB``, which means the 40+ existing
  handlers that call ``db.some_method(...)`` keep working untouched.
* Selection is a :class:`contextvars.ContextVar`, not a plain attribute: uvicorn runs
  handlers concurrently, and a global mutable "current programme" would race.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import threading
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from logspecter.platform.db import PlatformDB

#: 请求级别的当前 programme。用 ContextVar 而不是普通属性 —— uvicorn 的 handler 是并发的，
#: 共享一个可变的"当前库"会互相串。
_current_program: ContextVar[str] = ContextVar("logspecter_program", default="")

_SLUG_RE = re.compile(r"[^a-z0-9]+")

DEFAULT_PROGRAM = "default"

#: LLM provider profiles are operator-global (one Gemini/DeepSeek/Ollama setup
#: should serve every company). They live in this sidecar file inside the
#: programmes root; per-company databases keep findings, assets and chat logs.
SHARED_LLM_DB_NAME = "_shared-llm.db"

#: SwitchablePlatformDB delegates these methods to the shared LLM store.
_SHARED_LLM_METHODS = frozenset(
    {
        "list_llm_profiles",
        "get_llm_profile",
        "get_active_llm_profile",
        "get_active_llm_config",
        "create_llm_profile",
        "update_llm_profile",
        "activate_llm_profile",
        "update_llm_profile_health",
        "delete_llm_profile",
    }
)


def slugify(name: str) -> str:
    """把公司/项目名压成安全稳定的文件名：``NASA VDP`` -> ``nasa-vdp``。"""
    slug = _SLUG_RE.sub("-", str(name or "").strip().lower()).strip("-")
    return (slug or DEFAULT_PROGRAM)[:48]


def program_from_target(targets: list[str]) -> str:
    """从目标列表推断所属公司（用于新目标自动建库）。

    取第一个像主机的目标，剥掉 scheme / 路径 / 通配前缀，再用注册表里已知的后缀做匹配。
    推断不出来时返回空串，调用方保留当前 programme。
    """
    for raw in targets or []:
        text = str(raw or "").strip()
        if not text or text.startswith(("/", ".", "\\")):
            continue
        if "://" in text:
            text = text.split("://", 1)[1]
        text = text.split("/")[0].split("?")[0].split("@")[-1].split(":")[0]
        text = text.strip().lstrip("*.").lower()
        if not text or "." not in text:
            continue
        parts = [p for p in text.split(".") if p]
        if len(parts) >= 2:
            return slugify(parts[-2])
    return ""


_PLATFORM_SKIP_HOSTS = frozenset(
    {
        "yeswehack.com",
        "hackerone.com",
        "bugcrowd.com",
        "intigriti.com",
        "synack.com",
        "immunefi.com",
        "github.com",
        "gitlab.com",
        "google.com",
        "docs.google.com",
        "notion.so",
        "localhost",
        "127.0.0.1",
    }
)
_VDP_HOST_RE = re.compile(
    r"\b(?:https?://)?(?:\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)\b",
    re.IGNORECASE,
)
_VDP_TITLE_PATTERNS = (
    re.compile(
        r"(?:^|\n)\s*(?:#{1,3}\s*)?([A-Za-z0-9][A-Za-z0-9 &._-]{1,36}?)\s+(?:VDP|Bug\s*Bounty|Vulnerability\s+Disclosure|公开漏洞赏金计划|漏洞赏金计划|安全应急响应中心|SRC)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|\n)\s*(?:Program|Programme|Company|Target|项目名称|公司名称|目标公司)\s*[:：]\s*([^\n|]{2,40})",
        re.IGNORECASE,
    ),
)


def infer_program_display_name(text: str) -> str:
    """从粘贴的 VDP / Bug Bounty 规则文本中自动提取可读公司/项目名，用于左上角自动命名。"""
    raw = str(text or "").strip()
    if len(raw) < 4:
        return ""
    has_vdp_cue = bool(
        re.search(r"\b(vdp|bounty|scope|disclosure|赏金|漏洞|范围)\b", raw, re.IGNORECASE)
    )

    for pat in _VDP_TITLE_PATTERNS:
        m = pat.search(raw[:1600])
        if m:
            candidate = re.sub(r"\s+", " ", m.group(1)).strip(" -–—:：#*[]()【】")
            if 2 <= len(candidate) <= 36 and not candidate.lower().startswith(("http", "www")):
                if has_vdp_cue and not re.search(r"(vdp|bounty|src)$", candidate, re.IGNORECASE):
                    return f"{candidate} VDP"
                return candidate

    # 回退：从正文中提取第一个非平台根域名
    for m in _VDP_HOST_RE.finditer(raw[:3000]):
        host = m.group(1).lower().strip(".")
        if any(host == skip or host.endswith("." + skip) for skip in _PLATFORM_SKIP_HOSTS):
            continue
        parts = [p for p in host.split(".") if p]
        if len(parts) < 2:
            continue
        tld = parts[-1]
        if tld in {
            "js",
            "css",
            "png",
            "jpg",
            "svg",
            "json",
            "xml",
            "har",
            "txt",
            "md",
            "py",
            "exe",
            "zip",
        }:
            continue
        brand = parts[-2]
        if len(brand) < 2:
            continue
        pretty = brand.upper() if len(brand) <= 4 else brand.capitalize()
        return f"{pretty} VDP" if has_vdp_cue else pretty
    return ""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ProgramRegistry:
    """管理 ``programs.json`` 索引和每个公司各自的数据库文件。"""

    def __init__(self, root: Path | None = None) -> None:
        # LOGSPECTER_PROGRAMS_DIR 用于把公司库放到别处（受限环境里 ~/.logspecter
        # 可能不可写，此时会抛 PermissionError 导致服务起不来）。
        base = root or os.environ.get("LOGSPECTER_PROGRAMS_DIR") or None
        preferred = Path(base) if base else (Path.home() / ".logspecter" / "programs")
        try:
            preferred.mkdir(parents=True, exist_ok=True)
            self.root = preferred
        except OSError:
            # 退到工作目录：宁可库放别处，也不要让整个服务因为目录不可写而起不来
            fallback = Path.cwd() / ".logspecter-programs"
            fallback.mkdir(parents=True, exist_ok=True)
            self.root = fallback
        self.index_path = self.root / "programs.json"
        # RLock：db_for() 会在持锁状态下调用 ensure()，而 ensure() 也需要这把锁。
        # 用普通 Lock 会自死锁（服务启动即挂住，连 .db 文件都不会被创建）。
        self._lock = threading.RLock()
        self._dbs: dict[str, PlatformDB] = {}
        self._llm_db: PlatformDB | None = None
        self._llm_bootstrapped = False

    # ----------------------------------------------------------------- index
    def _read_index(self) -> dict[str, Any]:
        if not self.index_path.exists():
            return {"programs": {}}
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"programs": {}}
        if not isinstance(data, dict) or not isinstance(data.get("programs"), dict):
            return {"programs": {}}
        if not isinstance(data.get("aliases"), dict):
            data["aliases"] = {}
        return data

    def resolve_alias(self, program_id: str) -> str:
        """把自动推导出来的名字映射到已经存在的正式公司。

        `acme-corp.com` 推导出 `acme-corp`，而人工建的是 `acme-vdp` —— 没有这层
        映射就会给同一个客户开两个库，任务建进空壳里，然后校验器拿一个别库里的
        engagement_id 去比白名单，表现为「in-scope 目标全被判越界」。
        """
        pid = slugify(program_id)
        data = self._read_index()
        aliases = data.get("aliases") or {}
        seen: set[str] = set()
        cur = pid
        while cur and cur not in seen:
            seen.add(cur)
            target = aliases.get(cur)
            if not target:
                return cur
            cur = slugify(target)
        return pid

    def set_alias(self, alias: str, canonical: str) -> dict[str, str]:
        """登记 别名 -> 正式公司。反过来的映射会被拒绝，避免形成环。"""
        a = slugify(alias)
        c = slugify(canonical)
        if not a or not c or a == c:
            raise ValueError("alias and canonical must be different non-empty slugs")
        with self._lock:
            data = self._read_index()
            aliases = data["aliases"]
            if aliases.get(c) == a:
                raise ValueError(f"{c} already aliases {a}; refusing a cycle")
            aliases[a] = c
            data["aliases"] = aliases
            self._write_index(data)
        return {"alias": a, "canonical": c}

    def _write_index(self, data: dict[str, Any]) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.index_path)

    def list_programs(self) -> list[dict[str, Any]]:
        data = self._read_index()
        aliases = data.get("aliases") or {}
        out: list[dict[str, Any]] = []
        for pid, meta in sorted(data["programs"].items()):
            db_path = Path(meta.get("db_path") or (self.root / f"{pid}.db"))
            out.append(
                {
                    "id": pid,
                    "name": meta.get("name") or pid,
                    "db_path": str(db_path),
                    "created_at": meta.get("created_at") or "",
                    "exists": db_path.exists(),
                    "size_bytes": db_path.stat().st_size if db_path.exists() else 0,
                    "aliases": sorted(a for a, c in aliases.items() if c == pid),
                }
            )
        return out

    def ensure(self, program_id: str, name: str = "") -> dict[str, Any]:
        """确保某个 programme 存在（数据库文件 + 索引条目），返回它的元数据。"""
        pid = self.resolve_alias(program_id)
        with self._lock:
            data = self._read_index()
            entry = data["programs"].get(pid)
            if entry is None:
                db_path = self.root / f"{pid}.db"
                entry = {
                    "name": name or pid,
                    "db_path": str(db_path),
                    "created_at": _utc_now(),
                }
                data["programs"][pid] = entry
                self._write_index(data)
            elif name and entry.get("name") != name:
                entry["name"] = name
                self._write_index(data)
        return {"id": pid, **entry}

    # ----------------------------------------------------------------- dbs
    def db_for(self, program_id: str) -> PlatformDB:
        """懒加载并缓存某个 programme 的 PlatformDB 实例。"""
        pid = self.resolve_alias(program_id)
        with self._lock:
            cached = self._dbs.get(pid)
            if cached is not None:
                return cached
            meta = self.ensure(pid)
            inst = PlatformDB(Path(meta["db_path"]))
            if pid != DEFAULT_PROGRAM:
                self._seed_from_default(Path(meta["db_path"]))
            self._dbs[pid] = inst
            return inst

    def _seed_from_default(self, target: Path) -> None:
        """新公司库继承 default 库的 LLM 配置。

        否则每建一家新公司 agent 都会没有模型、只会回"请先接入大模型" —— 这正是
        把老库归档后踩到的坑。
        """
        template = self.root / f"{DEFAULT_PROGRAM}.db"
        if not template.exists() or template.resolve() == target.resolve():
            return
        try:
            with sqlite3.connect(f"file:{template}?mode=ro", uri=True) as src:
                src.row_factory = sqlite3.Row
                src.execute("PRAGMA temp_store=MEMORY")
                profiles = [dict(r) for r in src.execute("SELECT * FROM llm_profiles")]
                settings = {
                    r["key"]: r["value"] for r in src.execute("SELECT key, value FROM settings")
                }
        except sqlite3.Error:
            return
        if not profiles and not settings:
            return
        try:
            with sqlite3.connect(target) as dst:
                dst.execute("PRAGMA temp_store=MEMORY")
                have = {r[0] for r in dst.execute("SELECT id FROM llm_profiles")}
                for p in profiles:
                    if p.get("id") in have:
                        continue
                    cols = [k for k in p if k != "id"]
                    dst.execute(
                        f"INSERT INTO llm_profiles (id, {', '.join(cols)}) "
                        f"VALUES (?, {', '.join('?' * len(cols))})",
                        [p["id"], *[p[c] for c in cols]],
                    )
                for key in ("openai_base_url", "openai_api_key", "openai_model", "max_ai_findings"):
                    if key in settings:
                        dst.execute(
                            "INSERT INTO settings (key, value, updated_at) "
                            "VALUES (?, ?, datetime('now')) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                            (key, settings[key]),
                        )
                if "llm_enabled" in settings:
                    dst.execute(
                        "INSERT INTO settings (key, value, updated_at) "
                        "VALUES ('llm_enabled', ?, datetime('now')) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (settings["llm_enabled"],),
                    )
                dst.commit()
        except sqlite3.Error:
            return

    def current_id(self) -> str:
        """当前 programme。

        优先级：请求级 ContextVar > 索引里持久化的选择 > 索引第一项。
        持久化这层是必须的：agent 的工具跑在后台 asyncio 任务里，没有 HTTP 请求上下文，
        ContextVar 是空的。只靠 ContextVar 会导致工具永远落到"第一个库"，表现为
        「切了公司但数据没变」以及「校验器拿一个别库里的 engagement_id 去比白名单」。
        """
        pid = _current_program.get()
        if pid:
            return slugify(pid)
        data = self._read_index()
        stored = str(data.get("current") or "").strip()
        if stored and stored in data["programs"]:
            return slugify(stored)
        known = self.list_programs()
        return known[0]["id"] if known else DEFAULT_PROGRAM

    def set_current(self, program_id: str) -> str:
        pid = self.ensure(program_id)["id"]
        _current_program.set(pid)
        # 同时持久化，让后台任务（没有请求上下文）也能看到同一个选择
        with self._lock:
            data = self._read_index()
            if data.get("current") != pid:
                data["current"] = pid
                self._write_index(data)
        return pid

    def close_all(self) -> None:
        with self._lock:
            for inst in self._dbs.values():
                with contextlib.suppress(Exception):
                    inst.close()
            self._dbs.clear()
            if self._llm_db is not None:
                with contextlib.suppress(Exception):
                    self._llm_db.close()
                self._llm_db = None
                self._llm_bootstrapped = False

    # ------------------------------------------------------ shared LLM store
    def shared_llm_db(self) -> PlatformDB:
        """Return the operator-global LLM profile store (all programmes share it)."""
        with self._lock:
            if self._llm_db is None:
                self._llm_db = PlatformDB(self.root / SHARED_LLM_DB_NAME)
            if not self._llm_bootstrapped:
                self._llm_bootstrapped = True
                self._bootstrap_shared_llm(self._llm_db)
            return self._llm_db

    def _llm_source_candidate(
        self, exclude: Path
    ) -> tuple[list[dict[str, Any]], dict[str, str]] | None:
        """Pick a legacy per-company DB that already carries LLM profiles."""
        best: tuple[str, list[dict[str, Any]], dict[str, str]] | None = None
        data = self._read_index()
        paths: list[tuple[str, Path]] = []
        for pid, meta in (data.get("programs") or {}).items():
            raw = meta.get("db_path") if isinstance(meta, dict) else None
            path = Path(raw) if raw else self.root / f"{pid}.db"
            paths.append((str(pid), path))
        default_path = self.root / f"{DEFAULT_PROGRAM}.db"
        if default_path.exists():
            paths.append((DEFAULT_PROGRAM, default_path))
        for _pid, path in paths:
            try:
                if path.resolve() == exclude.resolve() or not path.exists():
                    continue
            except OSError:
                continue
            try:
                with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as src:
                    src.row_factory = sqlite3.Row
                    rows = [dict(r) for r in src.execute("SELECT * FROM llm_profiles")]
                    if not rows:
                        continue
                    settings = {
                        str(r["key"]): str(r["value"])
                        for r in src.execute("SELECT key, value FROM settings")
                    }
            except sqlite3.Error:
                continue
            # Prefer a source that has an active profile; break ties by newest updated_at.
            active_stamps = [
                str(r.get("updated_at") or "") for r in rows if int(r.get("is_active") or 0) == 1
            ]
            score = max(active_stamps) if active_stamps else ""
            if best is None or score > best[0]:
                best = (score, rows, settings)
        return (best[1], best[2]) if best is not None else None

    def _bootstrap_shared_llm(self, shared: PlatformDB) -> None:
        """One-time migration: seed the shared store from the first configured company."""
        try:
            if shared.list_llm_profiles():
                return
        except Exception:
            return
        found = self._llm_source_candidate(Path(shared.db_path))
        if found is None:
            return
        profiles, settings = found
        try:
            with sqlite3.connect(str(shared.db_path)) as dst:
                dst.execute("PRAGMA temp_store=MEMORY")
                have = {r[0] for r in dst.execute("SELECT id FROM llm_profiles")}
                for p in profiles:
                    if p.get("id") in have:
                        continue
                    cols = [k for k in p if k != "id"]
                    dst.execute(
                        f"INSERT INTO llm_profiles (id, {', '.join(cols)}) "
                        f"VALUES (?, {', '.join('?' * len(cols))})",
                        [p["id"], *[p[c] for c in cols]],
                    )
                for key in (
                    "openai_base_url",
                    "openai_api_key",
                    "openai_model",
                    "max_ai_findings",
                    "llm_enabled",
                ):
                    if key in settings:
                        dst.execute(
                            "INSERT INTO settings (key, value, updated_at) "
                            "VALUES (?, ?, datetime('now')) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                            (key, settings[key]),
                        )
                dst.commit()
        except sqlite3.Error:
            return


class SwitchablePlatformDB:
    """对"当前 programme 对应的 PlatformDB"的透明代理。

    现有 handler 全部写的是 ``db.method(...)``，代理把属性访问转发到当前库，所以切换
    公司不需要改任何业务代码。
    """

    def __init__(self, registry: ProgramRegistry) -> None:
        object.__setattr__(self, "_registry", registry)
        # 未设置任何 programme 时回落到索引里的第一个，避免启动即 500
        registry.set_current(registry.current_id())

    def __getattr__(self, name: str) -> Any:
        registry: ProgramRegistry = object.__getattribute__(self, "_registry")
        if name in _SHARED_LLM_METHODS:
            return getattr(registry.shared_llm_db(), name)
        return getattr(registry.db_for(registry.current_id()), name)

    def create_engagement(self, **kwargs: Any) -> dict[str, Any]:
        """建任务时归到"当前公司"。

        默认 **不再按目标域名自动开新公司**。理由（实测踩到的坑）：一个客户往往有
        几十上百个根域（大型客户可能有 180 个），按域名推导会给每个根域开一个新库，
        结果任务进空壳、资产写进另一个库，`list_tasks` 和 `list_assets` 读到两套数据，
        表现为"读取路径坏了、total 恒为 0"。

        需要自动开公司时显式设 ``LOGSPECTER_AUTO_PROGRAM=1``（或先调 program_manage
        create/select 指定），不再隐式按域名推导。
        """
        registry: ProgramRegistry = object.__getattribute__(self, "_registry")
        if os.environ.get("LOGSPECTER_AUTO_PROGRAM", "").strip().lower() in {"1", "true", "on"}:
            derived = program_from_target(list(kwargs.get("target_paths") or []))
            if derived:
                registry.set_current(registry.ensure(derived, name=derived)["id"])
        return registry.db_for(registry.current_id()).create_engagement(**kwargs)

    def __setattr__(self, name: str, value: Any) -> None:
        registry: ProgramRegistry = object.__getattribute__(self, "_registry")
        setattr(registry.db_for(registry.current_id()), name, value)

    # 明确暴露注册表，方便 handler 做 programme 级别的操作
    @property
    def registry(self) -> ProgramRegistry:
        return object.__getattribute__(self, "_registry")

    def close(self) -> None:
        self.registry.close_all()
