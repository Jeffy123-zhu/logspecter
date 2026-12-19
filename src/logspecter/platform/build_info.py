"""Lightweight build signature used by the desktop launcher to detect stale code.

The signature is derived from the package's ``*.py`` file sizes and mtimes, so any
code edit (even when the registered tool count does not change) produces a new
value. The HTTP ``/api/health`` response exposes it and launchers compare it with
a freshly computed value before deciding to reuse a running server.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def build_signature() -> str:
    """Return a stable short signature for the current ``logspecter`` package."""
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    try:
        files = sorted(root.rglob("*.py"))
    except OSError:
        return "unknown"
    for path in files:
        if "__pycache__" in path.parts:
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        digest.update(f"{rel}:{stat.st_size}:{stat.st_mtime_ns}\n".encode())
    return digest.hexdigest()[:16]
