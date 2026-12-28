"""Declarative progress-plan state for the LogSpecter chat agent.

The model reports progress through a single internal tool. Every call carries a
fresh, complete snapshot of all steps (never an incremental patch), so applying
it is idempotent and a dropped/duplicated update cannot corrupt the displayed
plan. The tool schema and this validator both enforce a strict status enum.
"""

from __future__ import annotations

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
