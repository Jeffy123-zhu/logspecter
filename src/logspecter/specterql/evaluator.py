"""SpecterQL 流式求值引擎。

支持直接对 :class:`~logspecter.findings.Finding`、:class:`~logspecter.findings.FindingGroup`
以及普通 ``dict`` 记录执行零物化过滤、投影、有界分组聚合、排序与限量截取。
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any

from logspecter.findings import Finding, FindingGroup, Severity
from logspecter.specterql.ast_nodes import (
    BinaryExpr,
    BlastRadiusStage,
    CallExpr,
    Expr,
    FieldRef,
    GroupByStage,
    LimitStage,
    ListExpr,
    LiteralExpr,
    Query,
    RegexExpr,
    SelectStage,
    SortStage,
    UnaryExpr,
    WhereStage,
)
from logspecter.specterql.errors import SpecterQLEvalError
from logspecter.specterql.parser import parse

__all__ = ["DEFAULT_MAX_GROUPS", "DEFAULT_MAX_SORT_ROWS", "evaluate", "iter_evaluate"]

DEFAULT_MAX_GROUPS = 50_000
DEFAULT_MAX_SORT_ROWS = 100_000

# 严重等级数值化（越大越严重），确保 ``severity >= "high"`` 符合安全语义。
_SEVERITY_WEIGHT: dict[str, int] = {
    "info": 10,
    "low": 20,
    "medium": 30,
    "high": 40,
    "critical": 50,
}

BlastRadiusHook = Callable[[list[dict[str, Any]], int], list[dict[str, Any]]]


def _normalize_record(item: Any) -> dict[str, Any]:
    """将 Finding / FindingGroup / Mapping 统一为可查询字典视图。"""
    if isinstance(item, FindingGroup):
        data = item.to_dict(include_secret=False)
        data.setdefault("cloud", data.get("cloud_context", {}))
        return data
    if isinstance(item, Finding):
        data = item.to_dict(include_secret=False)
        data.setdefault("cloud", data.get("cloud_context", {}))
        return data
    if isinstance(item, Mapping):
        data = dict(item)
        if "cloud" not in data and isinstance(data.get("cloud_context"), Mapping):
            data["cloud"] = dict(data["cloud_context"])
        return data
    raise SpecterQLEvalError(f"不支持的记录类型: {type(item).__name__}")


def _resolve_field(record: Mapping[str, Any], parts: tuple[str, ...]) -> Any:
    """按点分路径取值（兼容 ``cloud.actor`` 映射到 ``cloud_context.actor``）。"""
    # 先尝试把完整点分名作为扁平键（如 GROUP BY 输出的 "cloud.actor"）
    dotted = ".".join(parts)
    if dotted in record:
        return record[dotted]

    node: Any = record
    for idx, part in enumerate(parts):
        if isinstance(node, Mapping):
            if part in node:
                node = node[part]
                continue
            if idx == 0 and part == "cloud" and "cloud_context" in node:
                node = node["cloud_context"]
                continue
            return None
        return None
    return node


def _maybe_severity_weight(val: Any) -> int | None:
    if isinstance(val, Severity):
        return _SEVERITY_WEIGHT[val.value]
    if isinstance(val, str):
        return _SEVERITY_WEIGHT.get(val.strip().lower())
    return None


def _compare_values(op: str, left: Any, right: Any, *, is_severity: bool = False) -> bool:
    if op == "==":
        if is_severity:
            lw, rw = _maybe_severity_weight(left), _maybe_severity_weight(right)
            if lw is not None and rw is not None:
                return lw == rw
        return bool(left == right)
    if op == "!=":
        return not _compare_values("==", left, right, is_severity=is_severity)

    if left is None or right is None:
        return False

    if is_severity:
        lw, rw = _maybe_severity_weight(left), _maybe_severity_weight(right)
        if lw is not None and rw is not None:
            left, right = lw, rw

    try:
        if op == "<":
            return bool(left < right)
        if op == "<=":
            return bool(left <= right)
        if op == ">":
            return bool(left > right)
        if op == ">=":
            return bool(left >= right)
    except TypeError:
        return False
    return False


def _is_severity_field(expr: Expr) -> bool:
    return isinstance(expr, FieldRef) and expr.parts[-1] in ("severity", "max_severity")


class _ExprEvaluator:
    __slots__ = ("_regex_cache",)

    def __init__(self) -> None:
        self._regex_cache: dict[tuple[str, bool], re.Pattern[str]] = {}

    def _compile(self, expr: RegexExpr) -> re.Pattern[str]:
        key = (expr.pattern, expr.ignore_case)
        compiled = self._regex_cache.get(key)
        if compiled is None:
            flags = re.IGNORECASE if expr.ignore_case else 0
            compiled = re.compile(expr.pattern, flags)
            self._regex_cache[key] = compiled
        return compiled

    def eval(self, expr: Expr, record: Mapping[str, Any]) -> Any:
        if isinstance(expr, LiteralExpr):
            return expr.value
        if isinstance(expr, FieldRef):
            return _resolve_field(record, expr.parts)
        if isinstance(expr, ListExpr):
            return [self.eval(item, record) for item in expr.items]
        if isinstance(expr, UnaryExpr):
            if expr.op == "NOT":
                return not bool(self.eval(expr.operand, record))
            raise SpecterQLEvalError(f"不支持的一元运算符: {expr.op}")
        if isinstance(expr, BinaryExpr):
            if expr.op == "AND":
                return bool(self.eval(expr.left, record)) and bool(self.eval(expr.right, record))
            if expr.op == "OR":
                return bool(self.eval(expr.left, record)) or bool(self.eval(expr.right, record))

            left_val = self.eval(expr.left, record)
            if expr.op in ("=~", "!~"):
                assert isinstance(expr.right, RegexExpr)
                if left_val is None:
                    matched = False
                else:
                    matched = self._compile(expr.right).search(str(left_val)) is not None
                return matched if expr.op == "=~" else not matched

            right_val = self.eval(expr.right, record)
            if expr.op == "IN":
                if not isinstance(right_val, (list, tuple, set)):
                    return False
                if _is_severity_field(expr.left):
                    lw = _maybe_severity_weight(left_val)
                    return any(
                        (_maybe_severity_weight(item) == lw and lw is not None) or left_val == item
                        for item in right_val
                    )
                return left_val in right_val

            if expr.op == "CONTAINS":
                if left_val is None or right_val is None:
                    return False
                if isinstance(left_val, (list, tuple, set)):
                    return right_val in left_val
                return str(right_val) in str(left_val)

            return _compare_values(
                expr.op,
                left_val,
                right_val,
                is_severity=_is_severity_field(expr.left) or _is_severity_field(expr.right),
            )

        if isinstance(expr, CallExpr):
            return self._eval_call(expr, record)

        raise SpecterQLEvalError(f"无法求值的表达式节点: {type(expr).__name__}")

    def _eval_call(self, call: CallExpr, record: Mapping[str, Any]) -> Any:
        args = [self.eval(a, record) for a in call.args]
        name = call.name
        if name == "exists":
            if len(args) != 1:
                raise SpecterQLEvalError("exists() 需要 1 个参数")
            return args[0] is not None and args[0] != ""
        if name == "lower":
            if len(args) != 1:
                raise SpecterQLEvalError("lower() 需要 1 个参数")
            return "" if args[0] is None else str(args[0]).lower()
        if name == "upper":
            if len(args) != 1:
                raise SpecterQLEvalError("upper() 需要 1 个参数")
            return "" if args[0] is None else str(args[0]).upper()
        if name == "len":
            if len(args) != 1:
                raise SpecterQLEvalError("len() 需要 1 个参数")
            return 0 if args[0] is None else len(args[0])
        if name == "startswith":
            if len(args) != 2:
                raise SpecterQLEvalError("startswith() 需要 2 个参数")
            return args[0] is not None and str(args[0]).startswith(str(args[1]))
        if name == "endswith":
            if len(args) != 2:
                raise SpecterQLEvalError("endswith() 需要 2 个参数")
            return args[0] is not None and str(args[0]).endswith(str(args[1]))
        raise SpecterQLEvalError(f"未知内建函数: {name!r}")


def _sort_key_value(val: Any, *, is_severity: bool) -> tuple[int, Any]:
    if val is None:
        return (1, "")
    if is_severity:
        w = _maybe_severity_weight(val)
        if w is not None:
            return (0, w)
    if isinstance(val, (int, float)):
        return (0, float(val))
    return (0, str(val))


def _apply_group_by(
    stream: Iterator[dict[str, Any]],
    stage: GroupByStage,
    *,
    max_groups: int,
) -> Iterator[dict[str, Any]]:
    buckets: dict[tuple[Any, ...], dict[str, Any]] = {}
    count_field = stage.alias or "count"

    for rec in stream:
        key_vals = tuple(_resolve_field(rec, f.parts) for f in stage.fields)
        bucket = buckets.get(key_vals)
        if bucket is None:
            if max_groups > 0 and len(buckets) >= max_groups:
                continue
            row: dict[str, Any] = {f.dotted: val for f, val in zip(stage.fields, key_vals)}
            row[count_field] = 0
            row["_max_sev_w"] = -1
            row["max_severity"] = None
            row["_entropy_sum"] = 0.0
            row["_entropy_n"] = 0
            buckets[key_vals] = row
            bucket = row

        inc = rec.get("occurrences", 1)
        bucket[count_field] += inc if isinstance(inc, int) and inc > 0 else 1

        sev = rec.get("severity")
        sev_w = _maybe_severity_weight(sev)
        if sev_w is not None and sev_w > bucket["_max_sev_w"]:
            bucket["_max_sev_w"] = sev_w
            bucket["max_severity"] = str(sev)

        ent = rec.get("entropy")
        if isinstance(ent, (int, float)):
            bucket["_entropy_sum"] += float(ent)
            bucket["_entropy_n"] += 1

    for bucket in buckets.values():
        n = bucket.pop("_entropy_n")
        total_e = bucket.pop("_entropy_sum")
        bucket.pop("_max_sev_w")
        bucket["avg_entropy"] = round(total_e / n, 4) if n else 0.0
        yield bucket


def _filter_stream(
    stream: Iterator[dict[str, Any]],
    ev: _ExprEvaluator,
    predicate: Expr,
) -> Iterator[dict[str, Any]]:
    for record in stream:
        if bool(ev.eval(predicate, record)):
            yield record


def _project_stream(
    stream: Iterator[dict[str, Any]],
    fields: tuple[FieldRef, ...],
) -> Iterator[dict[str, Any]]:
    for record in stream:
        yield {f.dotted: _resolve_field(record, f.parts) for f in fields}


def _limit_stream(
    stream: Iterator[dict[str, Any]],
    cap: int,
) -> Iterator[dict[str, Any]]:
    for idx, item in enumerate(stream):
        if idx >= cap:
            break
        yield item


def iter_evaluate(
    query: Query | str,
    records: Iterable[Any],
    *,
    max_groups: int = DEFAULT_MAX_GROUPS,
    max_sort_rows: int = DEFAULT_MAX_SORT_ROWS,
    blast_radius_hook: BlastRadiusHook | None = None,
) -> Iterator[dict[str, Any]]:
    """流式执行 SpecterQL 查询并逐条产出结果字典。"""
    ast = parse(query) if isinstance(query, str) else query
    ev = _ExprEvaluator()

    stream: Iterator[dict[str, Any]] = (_normalize_record(r) for r in records)

    if ast.where is not None:
        stream = _filter_stream(stream, ev, ast.where)

    for stage in ast.stages:
        if isinstance(stage, WhereStage):
            stream = _filter_stream(stream, ev, stage.predicate)
        elif isinstance(stage, SelectStage):
            stream = _project_stream(stream, stage.fields)
        elif isinstance(stage, GroupByStage):
            stream = _apply_group_by(stream, stage, max_groups=max_groups)
        elif isinstance(stage, SortStage):
            rows: list[dict[str, Any]] = []
            for r in stream:
                rows.append(r)
                if max_sort_rows > 0 and len(rows) >= max_sort_rows:
                    break
            # 多键稳定排序：从最次要键逆序排到主排序键
            for sk in reversed(stage.keys):
                is_sev = _is_severity_field(sk.field)
                rows.sort(
                    key=lambda row, f=sk.field, s=is_sev: _sort_key_value(
                        _resolve_field(row, f.parts), is_severity=s
                    ),
                    reverse=sk.descending,
                )
            stream = iter(rows)
        elif isinstance(stage, LimitStage):
            stream = _limit_stream(stream, stage.count)
        elif isinstance(stage, BlastRadiusStage):
            materialized = list(stream)
            if blast_radius_hook is not None:
                stream = iter(blast_radius_hook(materialized, stage.window_seconds))
            else:
                for row in materialized:
                    row["blast_radius_window_seconds"] = stage.window_seconds
                stream = iter(materialized)

    yield from stream


def evaluate(
    query: Query | str,
    records: Iterable[Any],
    *,
    max_groups: int = DEFAULT_MAX_GROUPS,
    max_sort_rows: int = DEFAULT_MAX_SORT_ROWS,
    blast_radius_hook: BlastRadiusHook | None = None,
) -> list[dict[str, Any]]:
    """执行 SpecterQL 查询并返回结果列表。"""
    return list(
        iter_evaluate(
            query,
            records,
            max_groups=max_groups,
            max_sort_rows=max_sort_rows,
            blast_radius_hook=blast_radius_hook,
        )
    )
