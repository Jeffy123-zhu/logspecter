"""Resolve and launch BurpSuite's embedded Chromium profile.

LogSpecter's browser tools fall back to this backend when they cannot attach
to an existing CDP endpoint.  Using Burp's bundled Chromium together with its
``pre-wired-browser`` user-data-dir preserves the operator's existing logins
and routes traffic through the Burp proxy without a separate browser profile.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any


def _burp_install_roots() -> list[Path]:
    roots: list[Path] = []
    for env_name in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
        value = os.environ.get(env_name, "").strip()
        if value:
            base = Path(value)
            roots.extend((base / "Programs" / "BurpSuite", base / "BurpSuite"))
    home = Path.home()
    roots.extend(
        (
            home / "AppData" / "Local" / "Programs" / "BurpSuite",
            home / "BurpSuite",
        )
    )
    unique: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        key = str(root).lower()
        if key not in seen:
            seen.add(key)
            unique.append(root)
    return unique


def find_burp_browser_executable() -> str | None:
    """Return the newest BurpSuite ``burpbrowser/<version>/chrome.exe``."""
    for env_name in ("LOGSPECTER_BURP_BROWSER_EXE", "BURP_BROWSER_EXE"):
        override = os.environ.get(env_name, "").strip()
        if override:
            candidate = Path(override).expanduser()
            if candidate.is_file():
                return str(candidate)

    candidates: list[tuple[tuple[int, ...], Path]] = []
    for root in _burp_install_roots():
        browser_root = root / "burpbrowser"
        if not browser_root.is_dir():
            continue
        for candidate in browser_root.glob("*/chrome.exe"):
            version = tuple(int(part) for part in re.findall(r"\d+", candidate.parent.name))
            candidates.append((version, candidate))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return str(candidates[0][1])


def burp_browser_profile_dir() -> str:
    """Return BurpSuite's embedded-browser profile directory, if present."""
    override = os.environ.get("LOGSPECTER_BURP_BROWSER_PROFILE", "").strip()
    if override:
        candidate = Path(override).expanduser()
        return str(candidate) if candidate.is_dir() else ""
    appdata = os.environ.get("APPDATA", "").strip()
    base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    candidate = base / "BurpSuite" / "pre-wired-browser"
    return str(candidate) if candidate.is_dir() else ""


def burp_browser_available() -> bool:
    return bool(find_burp_browser_executable() and burp_browser_profile_dir())


def burp_persistent_context_kwargs(
    *,
    headless: bool,
    proxy_url: str = "",
    viewport: dict[str, int] | None = None,
) -> dict[str, Any] | None:
    """Build args for ``chromium.launch_persistent_context``.

    Returns ``None`` when BurpSuite's embedded browser or profile is not
    installed.  No profile is created or modified here.
    """
    executable = find_burp_browser_executable()
    profile_dir = burp_browser_profile_dir()
    if not executable or not profile_dir:
        return None
    kwargs: dict[str, Any] = {
        "user_data_dir": profile_dir,
        "executable_path": executable,
        "headless": headless,
        "ignore_https_errors": True,
    }
    if proxy_url:
        kwargs["proxy"] = {"server": proxy_url}
    if viewport:
        kwargs["viewport"] = viewport
    return kwargs
