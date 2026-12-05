"""Minimal GitHub REST client that keeps tokens out of CLI args/logs."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any


class GitHubClient:
    def __init__(self, token: str | None = None, *, timeout: float = 15.0) -> None:
        self.token = (token if token is not None else os.environ.get("GITHUB_TOKEN", "")).strip()
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "LogSpecter-GitHub-Client/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _get(self, path: str) -> Any:
        req = urllib.request.Request(
            f"https://api.github.com{path}", headers=self._headers(), method="GET"
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    def repo_meta(self, repo: str) -> dict[str, Any]:
        owner_repo = repo.strip().removeprefix("https://github.com/").strip("/")
        try:
            data = self._get(f"/repos/{owner_repo}")
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            return {"ok": False, "repo": owner_repo, "error": f"{type(exc).__name__}: {exc}"}
        return {
            "ok": True,
            "repo": owner_repo,
            "archived": bool(data.get("archived")),
            "disabled": bool(data.get("disabled")),
            "stars": int(data.get("stargazers_count") or 0),
            "pushed_at": str(data.get("pushed_at") or ""),
            "default_branch": str(data.get("default_branch") or ""),
            "language": str(data.get("language") or ""),
            "rate_limited": False,
        }

    def recent_commits(self, repo: str, *, limit: int = 10) -> dict[str, Any]:
        owner_repo = repo.strip().removeprefix("https://github.com/").strip("/")
        try:
            data = self._get(f"/repos/{owner_repo}/commits?per_page={max(1, min(50, limit))}")
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            return {"ok": False, "repo": owner_repo, "error": f"{type(exc).__name__}: {exc}"}
        commits = []
        if isinstance(data, list):
            for item in data:
                commit = item.get("commit") if isinstance(item, dict) else None
                if isinstance(commit, dict):
                    commits.append(
                        {
                            "sha": str(item.get("sha") or "")[:12],
                            "date": str((commit.get("author") or {}).get("date") or ""),
                            "message": str(commit.get("message") or "").splitlines()[0][:200],
                        }
                    )
        return {"ok": True, "repo": owner_repo, "commits": commits}
