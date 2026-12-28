"""Declarative progress-plan state for the LogSpecter chat agent.

The model reports progress through a single internal tool. Every call carries a
fresh, complete snapshot of all steps (never an incremental patch), so applying
it is idempotent and a dropped/duplicated update cannot corrupt the displayed
plan. The tool schema and this validator both enforce a strict status enum.
"""

from __future__ import annotations

import time
from typing import Any

PLAN_TOOL_NAME = "update_plan"
PLAN_STATUSES: tuple[str, ...] = ("pending", "in_progress", "done", "skipped", "failed")
_PLAN_STATUS_SET = frozenset(PLAN_STATUSES)
PLAN_MAX_STEPS = 8
PLAN_MAX_TITLE_CHARS = 120


def validate_plan_snapshot(args: Any) -> tuple[dict[str, Any] | None, list[str]]:
    """Validate and normalize one full progress-plan snapshot.

    Returning a cleaned snapshot instead of raising lets the chat loop feed a
    concise validation error back to the model, which can then correct its own
    tool call on the next step.
    """
    errors: list[str] = []
    if not isinstance(args, dict):
        return None, ["arguments must be a JSON object"]
    extra_keys = sorted(set(args) - {"steps"})
    if extra_keys:
        errors.append(f"unexpected argument(s): {', '.join(extra_keys)}")
    raw_steps = args.get("steps")
    if not isinstance(raw_steps, list):
        errors.append("`steps` must be an array")
        return None, errors
    if not raw_steps:
        errors.append("`steps` must contain at least one step")
    if len(raw_steps) > PLAN_MAX_STEPS:
        errors.append(f"`steps` may contain at most {PLAN_MAX_STEPS} steps")

    clean_steps: list[dict[str, str]] = []
    for index, item in enumerate(raw_steps):
        prefix = f"steps[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        item_extra = sorted(set(item) - {"title", "status"})
        if item_extra:
            errors.append(f"{prefix} has unexpected field(s): {', '.join(item_extra)}")
        raw_title = item.get("title")
        title = " ".join(raw_title.split()) if isinstance(raw_title, str) else ""
        if not title:
            errors.append(f"{prefix}.title must be a non-empty string")
        elif len(title) > PLAN_MAX_TITLE_CHARS:
            errors.append(f"{prefix}.title exceeds {PLAN_MAX_TITLE_CHARS} characters")
        status = item.get("status")
        if not isinstance(status, str) or status not in _PLAN_STATUS_SET:
            errors.append(f"{prefix}.status must be one of: {', '.join(PLAN_STATUSES)}")
        if title and isinstance(status, str) and status in _PLAN_STATUS_SET:
            clean_steps.append({"title": title, "status": status})

    if errors:
        return None, errors
    return {"steps": clean_steps}, []


def plan_counts(steps: list[dict[str, Any]]) -> dict[str, int]:
    """Return flat counters used by API consumers and the progress header."""
    counts = {status: 0 for status in PLAN_STATUSES}
    for step in steps:
        status = str(step.get("status") or "")
        if status in counts:
            counts[status] += 1
    counts["total"] = len(steps)
    counts["completed"] = counts["done"] + counts["skipped"]
    counts["remaining"] = counts["pending"] + counts["in_progress"]
    return counts


class PlanProgressTracker:
    """Derive per-step timing from successive full snapshots.

    The model only supplies ``title`` and ``status``. The backend records when
    a step first enters ``in_progress`` and when it reaches ``done``, so elapsed
    time is measured by the process instead of being guessed by an LLM.
    """

    def __init__(self) -> None:
        self._records: dict[str, dict[str, float | None]] = {}

    @staticmethod
    def _keyed_steps(steps: list[Any]) -> list[tuple[str, dict[str, Any]]]:
        seen: dict[str, int] = {}
        keyed: list[tuple[str, dict[str, Any]]] = []
        for step in steps:
            if not isinstance(step, dict):
                continue
            title = str(step.get("title") or "")
            occurrence = seen.get(title, 0)
            seen[title] = occurrence + 1
            keyed.append((f"{occurrence}\x1f{title}", step))
        return keyed

    @staticmethod
    def _timestamp(value: Any) -> float | None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        return float(value)

    def restore(self, steps: list[Any], timings: Any) -> None:
        """Restore prior timing records from a persisted plan snapshot."""
        self._records = {}
        if not isinstance(timings, list):
            return
        for (key, _step), timing in zip(self._keyed_steps(steps), timings):
            if not isinstance(timing, dict):
                continue
            started = self._timestamp(timing.get("started_at"))
            completed = self._timestamp(timing.get("completed_at"))
            if started is not None or completed is not None:
                self._records[key] = {"started_at": started, "completed_at": completed}

    def observe(
        self, steps: list[Any], *, now: float | None = None
    ) -> list[dict[str, float | int | None]]:
        """Apply a fresh full snapshot and return timing metadata aligned to it."""
        current = float(time.time() if now is None else now)
        records: dict[str, dict[str, float | None]] = {}
        timings: list[dict[str, float | int | None]] = []

        for key, step in self._keyed_steps(steps):
            status = str(step.get("status") or "")
            previous = self._records.get(key)
            record = dict(previous) if previous else {"started_at": None, "completed_at": None}

            if status == "in_progress":
                if record.get("started_at") is None:
                    record["started_at"] = current
                record["completed_at"] = None
            elif status == "done" and record.get("completed_at") is None:
                record["completed_at"] = current

            started = record.get("started_at")
            completed = record.get("completed_at")
            duration_ms: int | None = None
            elapsed_ms: int | None = None
            if started is not None and completed is not None:
                duration_ms = max(0, int(round((completed - started) * 1000)))
            elif started is not None and status == "in_progress":
                elapsed_ms = max(0, int(round((current - started) * 1000)))

            records[key] = record
            timings.append(
                {
                    "started_at": round(started, 3) if started is not None else None,
                    "completed_at": round(completed, 3) if completed is not None else None,
                    "duration_ms": duration_ms,
                    "elapsed_ms": elapsed_ms,
                }
            )

        self._records = records
        return timings
