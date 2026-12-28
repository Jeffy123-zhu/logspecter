"""灰盒前后端联合锚定插件（Python AST 跨文件前缀解析 + 作用域限定中间件证据）。

核心能力：
1. Python 文件严格使用标准库 ``ast`` 解析，支持：
   - ``APIRouter(prefix=..., dependencies=[...])`` 与 ``Blueprint(..., url_prefix=...)``；
   - 跨文件 ``include_router(router, prefix=..., dependencies=[...])`` / ``register_blueprint`` 前缀拼接与挂载级鉴权继承；
   - 处理器函数装饰器、参数 ``Depends(...)`` 与函数体内鉴权调用，逐项附带 ``file:line`` 证据。
2. 非 Python 框架（Express/Nest/Gin/Spring/Symfony）严格按**同文件 + 行序 + 同路由变量作用域**追踪中间件
   （注册在 ``router.use(auth)`` 之前的公开路由不会被误判为受保护），并检出 ``permitAll`` / ``@Public`` 等公开白名单证据。
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from logspecter.platform.tools import BaseTool, ToolContext

_AUTH_IDENT_RE = re.compile(
    r"(?:login_required|require_auth|auth_required|IsGranted|PreAuthorize|Secured|RolesAllowed|"
    r"authMiddleware|verifyToken|verifyJWT|requireRole|checkPermission|current_user|get_current_user|"
    r"require_admin|require_user|Authorize|authenticate|jwt|auth_guard|csrf_protect)",
    re.IGNORECASE,
)

_PUBLIC_ALLOWLIST_RE = re.compile(
    r"(?:permitAll\s*\(|@Public\s*\(|IS_AUTHENTICATED_ANONYMOUSLY|PUBLIC_ACCESS|AllowAnonymous|skipAuth)",
    re.IGNORECASE,
)

_NON_PY_ROUTE_PATS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "js_router",
        re.compile(
            r"""(?P<var>\b[A-Za-z_]\w*)\.(?:get|post|put|patch|delete|all)\s*\(\s*['"](?P<path>/[^'"]+)['"]""",
            re.IGNORECASE,
        ),
    ),
    (
        "go_router",
        re.compile(
            r"""(?P<var>\b[A-Za-z_]\w*)\.(?:GET|POST|PUT|PATCH|DELETE|HandleFunc)\s*\(\s*"(?P<path>/[^"]+)" """.strip()
        ),
    ),
    (
        "spring_or_symfony",
        re.compile(
            r"""(?:@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\([^)]*['"](?P<path>/[^'"]+)['"]|#\[Route\(\s*['"](?P<path2>/[^'"]+)['"])"""
        ),
    ),
)

_NON_PY_USE_RE = re.compile(r"""(?P<var>\b[A-Za-z_]\w*)\.(?:use|Use)\s*\((?P<args>[^)]+)\)""")

_NON_PY_SUFFIXES = frozenset({".js", ".ts", ".tsx", ".go", ".java", ".php"})
_SKIP_DIRS = frozenset({"node_modules", ".git", ".venv", "__pycache__", "dist", "build", "vendor"})


def _normalize_route(raw: str) -> str:
    text = str(raw or "").strip()
    if "://" in text:
        text = urlparse(text).path or "/"
    text = text.split("?", 1)[0].strip()
    if not text.startswith("/"):
        text = "/" + text
    parts = []
    for seg in text.strip("/").split("/"):
        if not seg:
            continue
        if (
            (seg.startswith("{") and seg.endswith("}"))
            or seg.startswith(":")
            or (seg.startswith("<") and seg.endswith(">"))
            or seg.isdigit()
        ):
            parts.append("{:p}")
        else:
            parts.append(seg.lower())
    return "/" + "/".join(parts)


def _join_prefixes(*pieces: str) -> str:
    segs: list[str] = []
    for p in pieces:
        cleaned = str(p or "").strip().strip("/")
        if cleaned:
            segs.append(cleaned)
    return "/" + "/".join(segs)


def _const_str(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _extract_auth_from_ast(node: ast.AST, rel: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for sub in ast.walk(node):
        name = ""
        if isinstance(sub, ast.Name):
            name = sub.id
        elif isinstance(sub, ast.Attribute):
            name = sub.attr
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str) and len(sub.value) <= 64:
            name = sub.value
        if name and _AUTH_IDENT_RE.search(name):
            ln = int(getattr(sub, "lineno", 0) or 0)
            key = (ln, name)
            if key not in seen:
                seen.add(key)
                hits.append({"file": rel, "line": ln, "symbol": name})
    return hits


def _module_name_for_py(repo_dir: Path, py_path: Path) -> str:
    rel_no_ext = py_path.relative_to(repo_dir).with_suffix("")
    parts = list(rel_no_ext.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _scan_python_ast_routes(repo_dir: Path, py_files: list[Path]) -> list[dict[str, Any]]:
    """两遍 AST 解析：第一遍收集 Router 定义与跨文件 include_router 挂载，第二遍解析完整路由与分层鉴权证据。"""
    parsed_trees: list[tuple[Path, str, str, ast.Module]] = []
    # (module, var_name) -> {prefix, auth_evidence, file, line}
    routers: dict[tuple[str, str], dict[str, Any]] = {}
    # module -> {local_alias: (target_module, target_symbol)}
    imports_map: dict[str, dict[str, tuple[str, str]]] = {}
    # (target_module, target_var) -> list[{prefix, auth_evidence, file, line}]
    mounts: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for py_path in py_files:
        rel = str(py_path.relative_to(repo_dir)).replace("\\", "/")
        mod_name = _module_name_for_py(repo_dir, py_path)
        try:
            src = py_path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=rel)
        except (OSError, SyntaxError):
            continue
        parsed_trees.append((py_path, rel, mod_name, tree))

        mod_imports: dict[str, tuple[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local = alias.asname or alias.name
                    mod_imports[local] = (node.module, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    mod_imports[local] = (alias.name, "")
        imports_map[mod_name] = mod_imports

        # 识别 APIRouter(...) / Blueprint(...)
        for node in tree.body:
            if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
                continue
            call = node.value
            callee = (
                call.func.id
                if isinstance(call.func, ast.Name)
                else call.func.attr
                if isinstance(call.func, ast.Attribute)
                else ""
            )
            if callee not in {"APIRouter", "Blueprint"}:
                continue
            prefix = ""
            router_auth: list[dict[str, Any]] = []
            for kw in call.keywords:
                if kw.arg in {"prefix", "url_prefix"}:
                    prefix = _const_str(kw.value)
                elif kw.arg == "dependencies":
                    router_auth.extend(_extract_auth_from_ast(kw.value, rel))
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    routers[(mod_name, tgt.id)] = {
                        "prefix": prefix,
                        "auth_evidence": router_auth,
                        "file": rel,
                        "line": node.lineno,
                    }

    # 解析跨文件 include_router / register_blueprint 挂载
    for _py_path, rel, mod_name, tree in parsed_trees:
        mod_imports = imports_map.get(mod_name, {})
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in {"include_router", "register_blueprint"}:
                continue
            if not node.args:
                continue
            arg0 = node.args[0]
            target_key: tuple[str, str] | None = None
            if isinstance(arg0, ast.Name):
                if arg0.id in mod_imports:
                    imp_mod, imp_sym = mod_imports[arg0.id]
                    target_key = (imp_mod, imp_sym or arg0.id)
                elif (mod_name, arg0.id) in routers:
                    target_key = (mod_name, arg0.id)
            elif isinstance(arg0, ast.Attribute) and isinstance(arg0.value, ast.Name):
                base_alias = arg0.value.id
                if base_alias in mod_imports:
                    imp_mod, _ = mod_imports[base_alias]
                    target_key = (imp_mod, arg0.attr)

            if target_key is None:
                continue

            # 支持后缀匹配模块名（例如 src.routers.admin vs routers.admin）
            resolved_key = target_key
            if resolved_key not in routers:
                for rk in routers:
                    if rk[1] == target_key[1] and (
                        rk[0] == target_key[0] or rk[0].endswith("." + target_key[0])
                    ):
                        resolved_key = rk
                        break

            mount_prefix = ""
            mount_auth: list[dict[str, Any]] = []
            for kw in node.keywords:
                if kw.arg in {"prefix", "url_prefix"}:
                    mount_prefix = _const_str(kw.value)
                elif kw.arg == "dependencies":
                    mount_auth.extend(_extract_auth_from_ast(kw.value, rel))
            mounts.setdefault(resolved_key, []).append(
                {
                    "prefix": mount_prefix,
                    "auth_evidence": mount_auth,
                    "file": rel,
                    "line": node.lineno,
                }
            )

    # Pass 2: 提取函数路由装饰器并合并挂载前缀 + 鉴权证据
    entries: list[dict[str, Any]] = []
    http_methods = {"get", "post", "put", "patch", "delete", "route", "api_route"}
    for _py_path, rel, mod_name, tree in parsed_trees:
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                    continue
                if dec.func.attr.lower() not in http_methods:
                    continue
                if not dec.args:
                    continue
                dec_path = _const_str(dec.args[0])
                if not dec_path:
                    continue
                owner_var = dec.func.value.id if isinstance(dec.func.value, ast.Name) else ""
                r_key = (mod_name, owner_var)
                r_info = routers.get(r_key)
                r_prefix = r_info["prefix"] if r_info else ""
                r_auth = list(r_info["auth_evidence"]) if r_info else []

                # 处理器自身鉴权（参数 Depends / 装饰器 / 函数体）
                handler_auth = _extract_auth_from_ast(node, rel)
                for other_dec in node.decorator_list:
                    if other_dec is not dec:
                        handler_auth.extend(_extract_auth_from_ast(other_dec, rel))
                # 去重
                seen_ha: set[tuple[str, int, str]] = set()
                dedup_ha: list[dict[str, Any]] = []
                for h in handler_auth:
                    k = (h["file"], h["line"], h["symbol"])
                    if k not in seen_ha:
                        seen_ha.add(k)
                        dedup_ha.append(h)

                mount_list = mounts.get(r_key) or [
                    {"prefix": "", "auth_evidence": [], "file": "", "line": 0}
                ]
                for m_info in mount_list:
                    full_route = _join_prefixes(m_info["prefix"], r_prefix, dec_path)
                    scoped_auth = [*r_auth, *m_info["auth_evidence"]]
                    auth_scope = (
                        "handler" if dedup_ha else "router_or_mount" if scoped_auth else "none"
                    )
                    entries.append(
                        {
                            "raw_route": full_route,
                            "norm_route": _normalize_route(full_route),
                            "file": rel,
                            "line": node.lineno,
                            "handler": node.name,
                            "parser": "python_ast",
                            "auth_scope": auth_scope,
                            "auth_evidence": (dedup_ha + scoped_auth)[:8],
                            "mount_evidence": (
                                f"{m_info['file']}:{m_info['line']}" if m_info["file"] else ""
                            ),
                            "public_allowlist_hits": [],
                        }
                    )
    return entries


def _scan_non_python_scoped_routes(repo_dir: Path, files: list[Path]) -> list[dict[str, Any]]:
    """非 Python 路由解析：严格限定同文件 + 行序 + 同路由变量作用域，并检出公开白名单。"""
    entries: list[dict[str, Any]] = []
    for path in files:
        rel = str(path.relative_to(repo_dir)).replace("\\", "/")
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        # 收集同文件内按行序出现的 var.use(auth) 中间件（仅对之后同变量路由生效）
        scoped_mw: dict[str, list[dict[str, Any]]] = {}
        public_hits: list[dict[str, Any]] = []
        for idx, line in enumerate(lines, 1):
            if _PUBLIC_ALLOWLIST_RE.search(line):
                public_hits.append({"file": rel, "line": idx, "snippet": line.strip()[:120]})

            um = _NON_PY_USE_RE.search(line)
            if um:
                var = um.group("var")
                args_txt = um.group("args")
                m_auth = _AUTH_IDENT_RE.search(args_txt)
                if m_auth:
                    scoped_mw.setdefault(var, []).append(
                        {"file": rel, "line": idx, "symbol": m_auth.group(0)}
                    )

            for _kind, pat in _NON_PY_ROUTE_PATS:
                rm = pat.search(line)
                if not rm:
                    continue
                raw_route = rm.groupdict().get("path") or rm.groupdict().get("path2") or ""
                if not raw_route:
                    continue
                var = rm.groupdict().get("var") or ""

                # 局部处理器鉴权：向上只看紧邻注解行，向下遇到下一个路由或 .use() 语句即止
                win_start = idx
                while win_start > 1 and lines[win_start - 2].strip().startswith(("@", "#[")):
                    win_start -= 1
                win_end = min(len(lines), idx + 12)
                for j in range(idx + 1, win_end + 1):
                    cand_line = lines[j - 1]
                    if _NON_PY_USE_RE.search(cand_line) or any(
                        p.search(cand_line) for _, p in _NON_PY_ROUTE_PATS
                    ):
                        win_end = j - 1
                        break
                local_auth: list[dict[str, Any]] = []
                for j in range(win_start, win_end + 1):
                    for g in _AUTH_IDENT_RE.finditer(lines[j - 1]):
                        local_auth.append({"file": rel, "line": j, "symbol": g.group(0)})

                # 仅合并“同文件 + 同路由变量 + 注册在本行之前”的中间件
                prior_mw = [m for m in scoped_mw.get(var, []) if m["line"] < idx]

                # 检查是否命中同行/紧邻行的公开白名单
                route_public = [
                    p for p in public_hits if abs(p["line"] - idx) <= 2 or raw_route in p["snippet"]
                ]
                if route_public:
                    auth_scope = "public_allowlisted"
                elif local_auth:
                    auth_scope = "handler"
                elif prior_mw:
                    auth_scope = "scoped_middleware"
                else:
                    auth_scope = "none"

                entries.append(
                    {
                        "raw_route": raw_route,
                        "norm_route": _normalize_route(raw_route),
                        "file": rel,
                        "line": idx,
                        "handler": "",
                        "parser": "scoped_regex",
                        "auth_scope": auth_scope,
                        "auth_evidence": (local_auth + prior_mw)[:8],
                        "mount_evidence": "",
                        "public_allowlist_hits": route_public[:4],
                    }
                )
                break
    return entries


def scan_repo_routes(repo_dir: Path, *, max_files: int = 400) -> list[dict[str, Any]]:
    py_files: list[Path] = []
    other_files: list[Path] = []
    total = 0
    for path in sorted(repo_dir.rglob("*")):
        if total >= max_files:
            break
        if not path.is_file() or any(part in _SKIP_DIRS for part in path.parts):
            continue
        suf = path.suffix.lower()
        if suf == ".py":
            py_files.append(path)
            total += 1
        elif suf in _NON_PY_SUFFIXES:
            other_files.append(path)
            total += 1
    return _scan_python_ast_routes(repo_dir, py_files) + _scan_non_python_scoped_routes(
        repo_dir, other_files
    )


class GreyboxRouteAnchorTool(BaseTool):
    name: ClassVar[str] = "greybox_route_anchor"
    category: ClassVar[str] = "code_audit"
    description: ClassVar[str] = (
        "灰盒前后端联合锚定工具：对 Python 仓库使用标准库 AST 解析跨文件路由前缀（include_router/Blueprint）"
        "与三层鉴权依赖（handler/router/mount），对 JS/Go/Java/PHP 按同文件行序作用域识别中间件与公开白名单（permitAll/@Public），"
        "全部结果附带精确 file:line 证据。"
    )
    description_zh: ClassVar[str] = (
        "基于 Python AST（支持跨文件前缀挂载）与作用域中间件证据的灰盒路由鉴权锚定工具。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "repo_path": {
                "type": "string",
                "description": "工作区内的本地代码仓库目录路径",
            },
            "routes": {
                "type": "array",
                "items": {"type": "string"},
                "default": [],
                "description": "外部观测到的路由或 URL 列表",
            },
            "engagement_id": {
                "type": "string",
                "default": "",
                "description": "可选：自动从该任务弱信号补齐外部路由",
            },
        },
        "required": ["repo_path"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raw_repo = str(args.get("repo_path") or "").strip()
        if not raw_repo:
            return {"status": "error", "tool": self.name, "error": "repo_path 不能为空。"}

        candidate = Path(raw_repo).expanduser()
        candidate = (
            (ctx.workspace_root / candidate).resolve()
            if not candidate.is_absolute()
            else candidate.resolve()
        )
        ws = ctx.workspace_root.resolve()
        try:
            candidate.relative_to(ws)
        except ValueError:
            return {
                "status": "error",
                "tool": self.name,
                "error": f"仅允许扫描工作区 ({ws}) 内的代码目录。",
            }
        if not candidate.is_dir():
            return {"status": "error", "tool": self.name, "error": f"目录不存在: {candidate}"}

        ext_routes: list[str] = [
            str(r).strip() for r in (args.get("routes") or []) if str(r).strip()
        ]
        eng_id = str(args.get("engagement_id") or "").strip()
        if eng_id and ctx.db is not None:
            try:
                for sig in ctx.db.list_weak_signals(engagement_id=eng_id, limit=150):
                    loc = str(sig.get("location") or "").strip()
                    if loc:
                        parts = loc.split(" ", 1)
                        ext_routes.append(
                            parts[1] if len(parts) == 2 and parts[0].isalpha() else loc
                        )
            except Exception:
                pass

        code_routes = scan_repo_routes(candidate)
        by_norm: dict[str, list[dict[str, Any]]] = {}
        for cr in code_routes:
            by_norm.setdefault(cr["norm_route"], []).append(cr)

        anchored_no_auth: list[dict[str, Any]] = []
        anchored_with_auth: list[dict[str, Any]] = []
        anchored_public: list[dict[str, Any]] = []
        unmatched: list[str] = []

        def _classify(rec: dict[str, Any]) -> None:
            scope = rec["auth_scope"]
            if scope == "public_allowlisted":
                anchored_public.append(rec)
            elif scope in {"handler", "router_or_mount", "scoped_middleware"}:
                anchored_with_auth.append(rec)
            else:
                anchored_no_auth.append(rec)

        if not ext_routes:
            for cr in code_routes:
                _classify(cr)
        else:
            seen_ext: set[str] = set()
            for r in ext_routes:
                norm = _normalize_route(r)
                if norm in seen_ext:
                    continue
                seen_ext.add(norm)
                matches = by_norm.get(norm)
                if not matches:
                    unmatched.append(r)
                    continue
                for m in matches:
                    _classify({"external_route": r, **m})

        return {
            "status": "success",
            "tool": self.name,
            "repo": candidate.name,
            "code_routes_scanned": len(code_routes),
            "counts": {
                "anchored_no_obvious_auth": len(anchored_no_auth),
                "anchored_with_auth": len(anchored_with_auth),
                "anchored_public_allowlisted": len(anchored_public),
                "unmatched": len(unmatched),
            },
            "anchored_no_obvious_auth": anchored_no_auth[:30],
            "anchored_with_auth": anchored_with_auth[:30],
            "anchored_public_allowlisted": anchored_public[:30],
            "unmatched": unmatched[:30],
        }

    def is_installed(self) -> bool:
        return True
