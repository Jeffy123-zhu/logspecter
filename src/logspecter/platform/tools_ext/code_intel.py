"""Lightweight read-only code intelligence tools.

These are intentionally regex/ripgrep based, not a full tree-sitter engine.
They give the agent a deterministic map of anonymous HTTP routes and symbol
references so it does not have to guess from Semgrep output.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, ClassVar

from logspecter.platform.tools import BaseTool, ToolContext

_CODE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    "coverage",
}
_AUTH_HINTS = (
    "login_required",
    "permission_required",
    "jwt_required",
    "auth_required",
    "requires_auth",
    "requireauth",
    "isauthenticated",
    "get_current_user",
    "depends(",
    "authenticate",
    "authorize",
    "middleware",
    "session",
)


def _iter_files(root: Path, suffixes: set[str], max_files: int = 3000) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if len(files) >= max_files:
            break
        if not path.is_file() or path.suffix.lower() not in suffixes:
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        try:
            if path.stat().st_size > 1_500_000:
                continue
        except OSError:
            continue
        files.append(path)
    return files


def _auth_context(lines: list[str], idx: int) -> str:
    """Decorators above + current line + function signature below, stopping at next route."""
    parts = lines[max(0, idx - 6) : idx + 1]
    for nxt in range(idx + 1, min(len(lines), idx + 4)):
        line = lines[nxt]
        if line.lstrip().startswith("@") or re.search(
            r"\b(?:app|router|bp|blueprint)\.(?:get|post|put|patch|delete|route)\(",
            line,
        ):
            break
        parts.append(line)
    return "\n".join(parts)


class CodeRouteMapTool(BaseTool):
    name = "code_route_map"
    category = "whitebox"
    description = (
        "Map HTTP routes in a cloned repository (Django/Flask/FastAPI/Express/Next/Remix), "
        "including methods, file:line and nearby auth decorators/middleware. Highlights "
        "anonymous_candidate routes with no visible auth guard. Read-only and deterministic."
    )
    description_zh = (
        "对已克隆仓库做 Web 入口测绘（Django/Flask/FastAPI/Express/Next/Remix），提取路由、方法、"
        "文件行号与邻近鉴权装饰器/中间件，并标出未发现鉴权保护的 anonymous_candidate 路由。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "repo_path": {"type": "string", "description": "Cloned repository path"},
            "framework": {
                "type": "string",
                "enum": ["auto", "django", "flask", "fastapi", "express", "next", "remix"],
                "default": "auto",
            },
            "max_routes": {"type": "integer", "default": 200},
        },
        "required": ["repo_path"],
    }

    @staticmethod
    def _route_from_file(rel: str, framework: str) -> tuple[str, str] | None:
        parts = rel.replace("\\", "/").split("/")
        if framework in {"next", "auto"} and "pages" in parts and "api" in parts:
            idx = parts.index("api")
            route = "/" + "/".join(parts[idx:]).removesuffix(".ts").removesuffix(".js")
            route = route.replace("/index", "")
            return route or "/", "next"
        if framework in {"next", "auto"} and "app" in parts and parts[-1].startswith("route."):
            idx = parts.index("app")
            route = "/" + "/".join(parts[idx + 1 : -1])
            return route.replace("/route", "") or "/", "next"
        if (
            framework in {"remix", "auto"}
            and (rel.endswith(".tsx") or rel.endswith(".jsx"))
            and "routes" in parts
        ):
            name = Path(rel).stem
            return "/" + name.replace("$", ":").replace(".", "/"), "remix"
        return None

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        repo = ctx.resolve_target(str(args.get("repo_path") or ""))
        if not repo.is_dir():
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "repo_path 不存在",
            }
        framework = str(args.get("framework") or "auto").lower()
        try:
            max_routes = max(1, min(500, int(args.get("max_routes", 200))))
        except (TypeError, ValueError):
            max_routes = 200
        files = _iter_files(repo, _CODE_SUFFIXES)
        routes: list[dict[str, Any]] = []
        global_middleware: list[str] = []
        for path in files:
            if path.name in {"settings.py", "settings/__init__.py"}:
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                m = re.search(r"MIDDLEWARE\s*=\s*\[(.*?)\]", text, re.DOTALL)
                if m:
                    global_middleware.extend(re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)))
            elif path.suffix.lower() in {".js", ".ts"}:
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for m in re.finditer(r"\b(?:app|router)\.use\(\s*([^)]{0,200})\)", text):
                    global_middleware.append(m.group(1).strip()[:200])
                for m in re.finditer(
                    r"APIRouter\([^)]{0,2000}dependencies\s*=\s*\[([^\]]{1,500})\]", text
                ):
                    global_middleware.append(m.group(1).strip()[:200])
        patterns: list[tuple[str, re.Pattern[str], str]] = [
            ("django", re.compile(r"""\b(?:path|re_path)\(\s*['"]([^'"]+)['"]"""), "ANY"),
            ("flask", re.compile(r"""@\w+\.route\(\s*['"]([^'"]+)['"](.*?)\)"""), "GET"),
            (
                "fastapi",
                re.compile(r"""@\w+\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]"""),
                "GET",
            ),
            (
                "express",
                re.compile(r"""\b\w+\.(get|post|put|patch|delete|use)\(\s*['"]([^'"]+)['"]"""),
                "GET",
            ),
        ]
        for path in files:
            rel = str(path.relative_to(repo))
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = text.splitlines()
            file_route = self._route_from_file(rel, framework)
            for idx, line in enumerate(lines):
                if file_route and (
                    ("export async function GET" in line)
                    or ("export async function POST" in line)
                    or ("export default function handler" in line)
                    or ("export async function loader" in line)
                    or ("export async function action" in line)
                ):
                    method = "GET"
                    for verb in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                        if f"function {verb}" in line:
                            method = verb
                    routes.append(
                        {
                            "framework": file_route[1],
                            "method": method,
                            "path": file_route[0],
                            "file": rel,
                            "line": idx + 1,
                            "auth_hint": "",
                            "anonymous_candidate": True,
                        }
                    )
                for fw, pattern, fallback_method in patterns:
                    if framework not in {"auto", fw}:
                        continue
                    m = pattern.search(line)
                    if not m:
                        continue
                    if fw == "fastapi":
                        method = m.group(1).upper()
                        route_path = m.group(2)
                    elif fw == "express":
                        method = m.group(1).upper()
                        route_path = m.group(2)
                        if method == "USE":
                            continue
                    else:
                        method = fallback_method
                        route_path = m.group(1)
                    context = _auth_context(lines, idx)
                    auth = next(
                        (hint for hint in _AUTH_HINTS if hint in context.lower()),
                        "",
                    )
                    routes.append(
                        {
                            "framework": fw,
                            "method": method,
                            "path": route_path,
                            "file": rel,
                            "line": idx + 1,
                            "auth_hint": auth,
                            "anonymous_candidate": not bool(auth),
                        }
                    )
                    break
        dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
        for route in routes:
            dedup.setdefault((route["file"], route["method"], route["path"]), route)
        ordered = sorted(
            dedup.values(),
            key=lambda r: (not r["anonymous_candidate"], r["file"], r["line"]),
        )
        anonymous = [r for r in ordered if r["anonymous_candidate"]]
        return {
            "status": "success",
            "tool": self.name,
            "repo_path": str(repo),
            "framework": framework,
            "files_scanned": len(files),
            "routes_count": len(ordered),
            "anonymous_candidate_count": len(anonymous),
            "anonymous_candidates": anonymous[:max_routes],
            "global_middleware": sorted(set(global_middleware))[:50],
            "routes": ordered[:max_routes],
            "truncated": len(ordered) > max_routes,
        }


class CodeSymbolTraceTool(BaseTool):
    name = "code_symbol_trace"
    category = "whitebox"
    description = (
        "Trace a variable/function symbol across a repository: definitions, assignments, "
        "call sites and nearby argument context. Uses ripgrep when available, pure Python "
        "fallback otherwise. Prevents agents from only checking the first parameter."
    )
    description_zh = (
        "追踪仓库内变量/函数符号：定义、赋值、调用点与邻近参数上下文；优先 ripgrep，"
        "无则纯 Python 回退，避免只盯第一个参数或靠猜。"
    )
    parameters: ClassVar[dict[str, Any]] = {
        "type": "object",
        "properties": {
            "repo_path": {"type": "string"},
            "symbol": {"type": "string"},
            "include_globs": {"type": "string", "default": ""},
            "max_results": {"type": "integer", "default": 100},
        },
        "required": ["repo_path", "symbol"],
    }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        repo = ctx.resolve_target(str(args.get("repo_path") or ""))
        symbol = str(args.get("symbol") or "").strip()
        if not repo.is_dir():
            return {
                "status": "error",
                "tool": self.name,
                "exit_code": 2,
                "error": "repo_path 不存在",
            }
        if not symbol or not re.match(r"^[A-Za-z_$][\w$.:-]{0,120}$", symbol):
            return {"status": "error", "tool": self.name, "exit_code": 2, "error": "非法 symbol"}
        try:
            max_results = max(1, min(300, int(args.get("max_results", 100))))
        except (TypeError, ValueError):
            max_results = 100
        globs = str(args.get("include_globs") or "").strip()
        def_pattern = re.compile(
            rf"(?:def|class|function|const|let|var)\s+{re.escape(symbol)}\b|"
            rf"^\s*{re.escape(symbol)}\s*="
        )
        rg = shutil.which("rg")
        occurrences: list[dict[str, Any]] = []
        if rg:
            cmd = [rg, "-n", "--no-heading", "--color", "never", "-F", symbol, str(repo)]
            if globs:
                cmd[1:1] = ["-g", globs]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    shell=False,
                )
                for line in proc.stdout.splitlines():
                    parts = line.split(":", 2)
                    if len(parts) != 3:
                        continue
                    file, lineno, text = parts
                    occurrences.append(
                        {
                            "file": str(Path(file).relative_to(repo))
                            if Path(file).is_relative_to(repo)
                            else file,
                            "line": int(lineno) if lineno.isdigit() else 0,
                            "text": self.redact_text(text.strip())[:500],
                        }
                    )
                    if len(occurrences) >= max_results * 3:
                        break
            except (OSError, subprocess.SubprocessError):
                occurrences = []
        if not occurrences:
            for path in _iter_files(repo, _CODE_SUFFIXES):
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for idx, line in enumerate(lines):
                    if symbol not in line:
                        continue
                    occurrences.append(
                        {
                            "file": str(path.relative_to(repo)),
                            "line": idx + 1,
                            "text": self.redact_text(line.strip())[:500],
                        }
                    )
                    if len(occurrences) >= max_results * 3:
                        break
                if len(occurrences) >= max_results * 3:
                    break
        definitions: list[dict[str, Any]] = []
        references: list[dict[str, Any]] = []
        for occ in occurrences:
            if def_pattern.search(occ["text"]):
                definitions.append(occ)
            else:
                references.append(occ)
        return {
            "status": "success",
            "tool": self.name,
            "repo_path": str(repo),
            "symbol": symbol,
            "definitions": definitions[:max_results],
            "references": references[:max_results],
            "definitions_count": len(definitions),
            "references_count": len(references),
            "truncated": len(definitions) + len(references) > max_results * 2,
        }
