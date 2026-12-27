"""``tools_ext`` å·¥å…·é“¾ç»Ÿä¸€é…ç½®åŠ è½½ä¸Žå®¿ä¸»æœºäºŒè¿›åˆ¶è§£æžã€‚

é…ç½®æ–‡ä»¶ï¼ˆJSONï¼‰æŒ‰ä»¥ä¸‹é¡ºåºé€å±‚æ·±åº¦åˆå¹¶ï¼ŒåŽè€…è¦†ç›–å‰è€…ï¼š

1. å†…ç½®é»˜è®¤å€¼ï¼ˆæœ¬æ¨¡å— ``DEFAULT_CONFIG``ï¼‰ï¼›
2. åŒ…å†…é»˜è®¤ ``tools_ext/toolchain.config.json``ï¼›
3. å·¥ä½œåŒºè¦†ç›– ``<workspace_root>/toolchain.config.json``ï¼ˆå¯é€‰ï¼‰ï¼›
4. ``LOGSPECTER_TOOLCHAIN_CONFIG`` çŽ¯å¢ƒå˜é‡æŒ‡å‘çš„ JSON æ–‡ä»¶ï¼ˆå¯é€‰ï¼‰ã€‚

å•å­—æ®µè¿˜æ”¯æŒ ``LOGSPECTER_*`` çŽ¯å¢ƒå˜é‡è¦†ç›–ï¼Œä¾¿äºŽ CI / å®¹å™¨åœ¨ä¸æ”¹æ–‡ä»¶çš„å‰æä¸‹æ³¨å…¥
å¤–éƒ¨å­—å…¸ã€resolversã€Interactsh æœåŠ¡ç«¯ç­‰è·¯å¾„ã€‚

æœ¬æ¨¡å—åªè¯»å–æœ¬åœ° JSON ä¸Žæ–‡ä»¶ç³»ç»Ÿå…ƒæ•°æ®ï¼Œä¸å‘èµ·ä»»ä½•ç½‘ç»œè¯·æ±‚ï¼Œä¹Ÿä¸æ‰§è¡Œä»»ä½•å­è¿›ç¨‹ï¼Œ
å› æ­¤å¯ä»¥è¢«æ‰€æœ‰ ``tools_ext`` æ’ä»¶å®‰å…¨å¤ç”¨ã€‚
"""

from __future__ import annotations

import contextlib
import copy
import itertools
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

_TOOLS_EXT_DIR = Path(__file__).resolve().parent
# tools_ext -> platform -> logspecter -> src -> <project root>
_PROJECT_ROOT = _TOOLS_EXT_DIR.parents[3]

CONFIG_ENV_VAR = "LOGSPECTER_TOOLCHAIN_CONFIG"

DEFAULT_CONFIG: dict[str, Any] = {
    # ç»Ÿä¸€å¯æ‰§è¡Œæ–‡ä»¶ç›®å½•ï¼šç›¸å¯¹è·¯å¾„æŒ‰é¡¹ç›®æ ¹ç›®å½•è§£æžï¼Œä¹Ÿå¯å†™ç»å¯¹è·¯å¾„ã€‚
    "bin_dir": "tools/bin",
    "extra_bin_dirs": [],
    "subfinder": {
        "provider_config": "",
        "all_sources": False,
        "rate_limit": 20,
        "timeout": 90,
    },
    "alterx": {
        "patterns": "",
        "limit": 5000,
        "timeout": 45,
    },
    "dnsx": {
        "resolvers": "",
        "rate_limit": 250,
        "wildcard_filter": True,
        "threads": 50,
        "timeout": 90,
    },
    "puredns": {
        "massdns_path": "",
        "resolvers": "",
        "rate_limit": 150,
        "timeout": 120,
    },
    "httpx": {
        "rate_limit": 150,
        "threads": 30,
        "timeout": 120,
    },
    "interactsh": {
        "server": "",
        "token": "",
        "session_ttl": 900,
        "poll_wait": 5.0,
        "max_sessions": 4,
        "client_timeout": 20,
    },
    "ffuf": {
        "wordlist": "",
        "rate": 50,
        "threads": 10,
        "request_timeout": 8,
        "timeout": 45,
    },
    "arjun": {
        "wordlist": "",
        "threads": 8,
        "request_timeout": 10,
        "rate_limit": 10,
        "timeout": 30,
    },
    "param_probe": {
        "wordlist": "",
        "deep_scan_default": False,
        "max_external_paths": 2000,
        "max_arjun_endpoints": 5,
        "max_rps": 15.0,
        "max_concurrency": 6,
        "wall_timeout": 45.0,
        "adaptive_throttle": True,
    },
    "auth_matrix": {
        "max_rps": 8.0,
        "max_concurrency": 3,
    },
    "nuclei": {
        "custom_templates_dir": "",
    },
    "asset_discover": {
        "deep_mode_default": False,
        "resolver_tool": "auto",
        "max_permutations": 2000,
    },
    "prescreen": {
        "enabled": True,
        "max_cloud_roots": 2,
        "cloud_max_candidates": 24,
        "max_hosts": 30,
        "nuclei_tags": "exposures,misconfig",
        "max_nuclei_targets": 3,
        "retest_max_findings": 10,
        "top_n": 8,
    },
}

# çŽ¯å¢ƒå˜é‡ -> (section, key, cast)
_ENV_OVERRIDES: tuple[tuple[str, str, str, type], ...] = (
    ("LOGSPECTER_BIN_DIR", "", "bin_dir", str),
    ("LOGSPECTER_SUBFINDER_PROVIDER_CONFIG", "subfinder", "provider_config", str),
    ("LOGSPECTER_DNSX_RESOLVERS", "dnsx", "resolvers", str),
    ("LOGSPECTER_PUREDNS_RESOLVERS", "puredns", "resolvers", str),
    ("LOGSPECTER_MASSDNS_PATH", "puredns", "massdns_path", str),
    ("LOGSPECTER_INTERACTSH_SERVER", "interactsh", "server", str),
    ("LOGSPECTER_INTERACTSH_TOKEN", "interactsh", "token", str),
    ("LOGSPECTER_FFUF_WORDLIST", "ffuf", "wordlist", str),
    ("LOGSPECTER_ARJUN_WORDLIST", "arjun", "wordlist", str),
    ("LOGSPECTER_PARAM_WORDLIST", "param_probe", "wordlist", str),
    ("LOGSPECTER_NUCLEI_CUSTOM_TEMPLATES", "nuclei", "custom_templates_dir", str),
)


def project_root() -> Path:
    """è¿”å›ž LogSpecter é¡¹ç›®æ ¹ç›®å½•ï¼ˆ``src/logspecter/platform/tools_ext`` å‘ä¸Š 4 å±‚ï¼‰ã€‚"""
    return _PROJECT_ROOT


def toolchain_config_path() -> Path:
    """åŒ…å†…é»˜è®¤é…ç½®æ–‡ä»¶è·¯å¾„ã€‚"""
    return _TOOLS_EXT_DIR / "toolchain.config.json"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key] = _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def _read_json(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _workspace_config_path(ctx: Any) -> Path | None:
    root = getattr(ctx, "workspace_root", None) if ctx is not None else None
    if root is None:
        return None
    try:
        return Path(root) / "toolchain.config.json"
    except (TypeError, ValueError):
        return None


def config_source_paths(ctx: Any = None) -> list[Path]:
    """è¿”å›žå®žé™…å‚ä¸Žåˆå¹¶çš„é…ç½®æ–‡ä»¶ï¼ˆæŒ‰ä¼˜å…ˆçº§ä»Žä½Žåˆ°é«˜ï¼Œä»…åŒ…å«å­˜åœ¨é¡¹ï¼‰ã€‚"""
    candidates: list[Path | None] = [toolchain_config_path(), _workspace_config_path(ctx)]
    env_path = os.environ.get(CONFIG_ENV_VAR, "").strip()
    if env_path:
        candidates.append(Path(os.path.expandvars(env_path)).expanduser())
    return [p for p in candidates if p is not None and p.is_file()]


def load_toolchain_config(ctx: Any = None) -> dict[str, Any]:
    """åŠ è½½å¹¶åˆå¹¶å·¥å…·é“¾é…ç½®ï¼ˆå«çŽ¯å¢ƒå˜é‡å•å­—æ®µè¦†ç›–ï¼‰ï¼Œè¿”å›žå¯å®‰å…¨ä¿®æ”¹çš„æ·±æ‹·è´ã€‚"""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    for path in config_source_paths(ctx):
        _deep_merge(cfg, _read_json(path))
    for env_name, section, key, cast in _ENV_OVERRIDES:
        raw = os.environ.get(env_name, "").strip()
        if not raw:
            continue
        if section:
            target = cfg.setdefault(section, {})
            if isinstance(target, dict):
                target[key] = cast(raw)
        else:
            cfg[key] = cast(raw)
    return cfg


def get_section(config: dict[str, Any] | None, name: str) -> dict[str, Any]:
    """å®‰å…¨è¯»å–é…ç½®å­èŠ‚ã€‚"""
    if not isinstance(config, dict):
        return {}
    value = config.get(name)
    return value if isinstance(value, dict) else {}


def _resolve_dir(raw: str, base: Path | None = None) -> Path | None:
    text = str(raw or "").strip()
    if not text:
        return None
    path = Path(os.path.expandvars(text)).expanduser()
    if not path.is_absolute():
        path = ((base or _PROJECT_ROOT) / path).resolve()
    return path


def bin_dirs(config: dict[str, Any] | None = None, ctx: Any = None) -> list[Path]:
    """è¿”å›žå€™é€‰å¯æ‰§è¡Œæ–‡ä»¶ç›®å½•ï¼ˆå·²åŽ»é‡ã€æŒ‰ä¼˜å…ˆçº§æŽ’åºï¼‰ã€‚

    é¡ºåºï¼šé…ç½® ``bin_dir`` â†’ ``extra_bin_dirs`` â†’ å·¥ä½œåŒº ``tools/bin`` â†’
    é¡¹ç›® ``tools/bin`` â†’ ``GOPATH/bin`` â†’ ``~/go/bin`` â†’ ``~/.logspecter/bin``ã€‚
    """
    cfg = config if isinstance(config, dict) else load_toolchain_config(ctx)
    candidates: list[Path | None] = [
        _resolve_dir(str(cfg.get("bin_dir") or "")),
    ]
    for raw in cfg.get("extra_bin_dirs") or []:
        candidates.append(_resolve_dir(str(raw or "")))
    root = getattr(ctx, "workspace_root", None) if ctx is not None else None
    if root is not None:
        candidates.append(Path(root) / "tools" / "bin")
    candidates.append(_PROJECT_ROOT / "tools" / "bin")
    go_path = os.environ.get("GOPATH", "").strip()
    if go_path:
        candidates.append(Path(go_path) / "bin")
    candidates.append(Path.home() / "go" / "bin")
    candidates.append(Path.home() / ".logspecter" / "bin")

    result: list[Path] = []
    seen: set[str] = set()
    for item in candidates:
        if item is None:
            continue
        key = str(item).lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def resolve_binary(
    name: str,
    *,
    config: dict[str, Any] | None = None,
    ctx: Any = None,
) -> str | None:
    """è§£æžå¯æ‰§è¡Œæ–‡ä»¶ç»å¯¹è·¯å¾„ï¼šä¼˜å…ˆ ``PATH``ï¼Œå…¶æ¬¡é…ç½®çš„ ``bin_dir`` å€™é€‰ç›®å½•ã€‚"""
    if not name:
        return None
    found = shutil.which(name)
    if found:
        return found
    for directory in bin_dirs(config, ctx):
        try:
            if not directory.is_dir():
                continue
        except OSError:
            continue
        for suffix in (".exe", ".cmd", ".bat", ""):
            candidate = directory / f"{name}{suffix}"
            try:
                if candidate.is_file():
                    return str(candidate)
            except OSError:
                continue
    return None


def resolve_config_path(
    raw: str,
    *,
    ctx: Any = None,
    want_dir: bool = False,
) -> Path | None:
    """è§£æžé…ç½®ä¸­çš„å­—å…¸/æ¨¡æ¿/è§£æžå™¨è·¯å¾„ï¼›ä¸å­˜åœ¨æ—¶è¿”å›ž ``None``ã€‚

    ç›¸å¯¹è·¯å¾„ä¾æ¬¡å°è¯•ï¼šå½“å‰å·¥ä½œç›®å½•ã€é¡¹ç›®æ ¹ç›®å½•ã€å·¥ä½œåŒºæ ¹ç›®å½•ã€‚
    """
    text = str(raw or "").strip()
    if not text:
        return None
    path = Path(os.path.expandvars(text)).expanduser()
    bases: list[Path] = []
    if not path.is_absolute():
        bases.append(Path.cwd())
        bases.append(_PROJECT_ROOT)
        root = getattr(ctx, "workspace_root", None) if ctx is not None else None
        if root is not None:
            with contextlib.suppress(TypeError, ValueError):
                bases.append(Path(root))
    else:
        bases.append(path.parent)
    for base in bases:
        candidate = path if path.is_absolute() and base == path.parent else (base / path)
        try:
            if want_dir and candidate.is_dir():
                return candidate.resolve()
            if not want_dir and candidate.is_file():
                return candidate.resolve()
        except OSError:
            continue
    return None


def missing_optional_binaries(
    names: tuple[str, ...], *, config: dict[str, Any] | None = None, ctx: Any = None
) -> list[str]:
    """è¿”å›žæœªè§£æžåˆ°çš„å¯é€‰å·¥å…·åï¼ˆç”¨äºŽç»“æžœä¸­çš„ warningsï¼Œä¸å½±å“ä¸»æµç¨‹å¯ç”¨æ€§ï¼‰ã€‚"""
    return [n for n in names if resolve_binary(n, config=config, ctx=ctx) is None]


# ---------------------------------------------------------------------------
# Temporary workspace for host tools
# ---------------------------------------------------------------------------
# ``tempfile.mkdtemp`` creates its directory with mode 0o700.  Under a restricted
# Windows token (sandboxed CI runner, service account, AV shim) that denies the
# token access to the directory it just created, and every ProjectDiscovery binary
# then dies with ``FTL] Could not create runner: mkdir ... Access is denied``.
# Toolchain scratch dirs are therefore created with an explicit ``mkdir`` (inherited
# ACLs) inside a workspace-owned root, and child processes receive a TMPDIR/TMP/TEMP
# that points at the same writable location.

_TEMP_COUNTER = itertools.count()
_TEMP_ROOT_NAME = ".tooltmp"


def temp_root(ctx: Any = None, *, cwd: Path | None = None) -> Path:
    """Writable temp root for toolchain scratch files (never the OS temp by default)."""
    raw = os.environ.get("LOGSPECTER_TMPDIR", "").strip()
    if raw:
        candidate = Path(os.path.expandvars(raw)).expanduser()
    else:
        root = getattr(ctx, "workspace_root", None) if ctx is not None else None
        if root is not None:
            candidate = Path(root) / _TEMP_ROOT_NAME
        elif cwd is not None:
            candidate = Path(cwd) / _TEMP_ROOT_NAME
        else:
            candidate = _PROJECT_ROOT / _TEMP_ROOT_NAME
    try:
        candidate.mkdir(parents=True, exist_ok=True)
    except OSError:
        with contextlib.suppress(OSError):
            return Path(tempfile.gettempdir())
    return candidate


@contextlib.contextmanager
def tool_tempdir(ctx: Any = None, prefix: str = "ls-"):
    """``TemporaryDirectory`` replacement that survives restricted tokens.

    Falls back to stdlib behaviour only if the explicit mkdir is refused.
    """
    base = temp_root(ctx)
    path = base / f"{prefix}{os.getpid()}-{next(_TEMP_COUNTER)}"
    try:
        path.mkdir(mode=0o777, parents=True, exist_ok=False)
    except OSError:
        path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def tool_env(ctx: Any = None, *, cwd: Path | None = None) -> dict[str, str]:
    """Environment for host-tool subprocesses, with TMP/TEMP/TMPDIR redirected."""
    env = dict(os.environ)
    tmp = str(temp_root(ctx, cwd=cwd))
    env["TMPDIR"] = tmp
    env["TMP"] = tmp
    env["TEMP"] = tmp
    return env
