"""SpecterQL 不可变抽象语法树（AST）与规范化 Pretty-Printer。"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

__all__ = [
    "BinaryExpr",
    "BlastRadiusStage",
    "CallExpr",
    "Expr",
    "FieldRef",
    "GroupByStage",
    "LimitStage",
    "ListExpr",
    "LiteralExpr",
    "Query",
    "RegexExpr",
    "SelectStage",
    "SortKey",
    "SortStage",
    "Stage",
    "UnaryExpr",
    "WhereStage",
    "format_expr",
    "format_query",
]


@dataclass(slots=True, frozen=True)
class LiteralExpr:
    value: Any  # str | int | float | bool | None


@dataclass(slots=True, frozen=True)
class RegexExpr:
    pattern: str
    ignore_case: bool = False


@dataclass(slots=True, frozen=True)
class FieldRef:
    parts: tuple[str, ...]

    @property
    def dotted(self) -> str:
        return ".".join(self.parts)


@dataclass(slots=True, frozen=True)
class ListExpr:
    items: tuple[Expr, ...]


@dataclass(slots=True, frozen=True)
class UnaryExpr:
    op: str  # "NOT"
    operand: Expr


@dataclass(slots=True, frozen=True)
class BinaryExpr:
    op: str  # "AND" | "OR" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "=~" | "!~" | "IN" | "CONTAINS"
    left: Expr
    right: Expr


@dataclass(slots=True, frozen=True)
class CallExpr:
    name: str
    args: tuple[Expr, ...]


Expr = LiteralExpr | RegexExpr | FieldRef | ListExpr | UnaryExpr | BinaryExpr | CallExpr


@dataclass(slots=True, frozen=True)
class WhereStage:
    predicate: Expr


@dataclass(slots=True, frozen=True)
class SelectStage:
    fields: tuple[FieldRef, ...]


@dataclass(slots=True, frozen=True)
class GroupByStage:
    fields: tuple[FieldRef, ...]
    alias: str | None = None


@dataclass(slots=True, frozen=True)
class SortKey:
    field: FieldRef
    descending: bool = False


@dataclass(slots=True, frozen=True)
class SortStage:
    keys: tuple[SortKey, ...]


@dataclass(slots=True, frozen=True)
class LimitStage:
    count: int


@dataclass(slots=True, frozen=True)
class BlastRadiusStage:
    window_seconds: int = 24 * 3600


Stage = WhereStage | SelectStage | GroupByStage | SortStage | LimitStage | BlastRadiusStage


@dataclass(slots=True, frozen=True)
class Query:
    """完整的 SpecterQL 查询 AST。"""

    source: str
    where: Expr | None = None
    stages: tuple[Stage, ...] = ()


def _format_duration(seconds: int) -> str:
    if seconds % 86400 == 0 and seconds > 0:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0 and seconds > 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0 and seconds > 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def format_expr(expr: Expr) -> str:
    """将表达式 AST 格式化为规范 SpecterQL 源码（保证可往返解析）。"""
    if isinstance(expr, LiteralExpr):
        if expr.value is None:
            return "null"
        if isinstance(expr.value, bool):
            return "true" if expr.value else "false"
        if isinstance(expr.value, str):
            return json.dumps(expr.value, ensure_ascii=False)
        return str(expr.value)
    if isinstance(expr, RegexExpr):
        escaped = expr.pattern.replace("/", r"\/")
        suffix = "i" if expr.ignore_case else ""
        return f"/{escaped}/{suffix}"
    if isinstance(expr, FieldRef):
        return expr.dotted
    if isinstance(expr, ListExpr):
        return "(" + ", ".join(format_expr(item) for item in expr.items) + ")"
    if isinstance(expr, UnaryExpr):
        return f"(NOT {format_expr(expr.operand)})"
    if isinstance(expr, BinaryExpr):
        return f"({format_expr(expr.left)} {expr.op} {format_expr(expr.right)})"
    if isinstance(expr, CallExpr):
        return f"{expr.name}(" + ", ".join(format_expr(a) for a in expr.args) + ")"
    raise TypeError(f"未知表达式节点: {type(expr).__name__}")


def format_query(query: Query) -> str:
    """将完整 Query AST 格式化为规范 SpecterQL 字符串。"""
    parts = [f"FIND {query.source}"]
    if query.where is not None:
        parts.append(f"WHERE {format_expr(query.where)}")
    for stage in query.stages:
        if isinstance(stage, WhereStage):
            parts.append(f"| WHERE {format_expr(stage.predicate)}")
        elif isinstance(stage, SelectStage):
            cols = ", ".join(f.dotted for f in stage.fields)
            parts.append(f"| SELECT {cols}")
        elif isinstance(stage, GroupByStage):
            cols = ", ".join(f.dotted for f in stage.fields)
            alias = f" AS {stage.alias}" if stage.alias else ""
            parts.append(f"| GROUP BY {cols}{alias}")
        elif isinstance(stage, SortStage):
            keys = ", ".join(
                f"{k.field.dotted} {'DESC' if k.descending else 'ASC'}" for k in stage.keys
            )
            parts.append(f"| SORT BY {keys}")
        elif isinstance(stage, LimitStage):
            parts.append(f"| LIMIT {stage.count}")
        elif isinstance(stage, BlastRadiusStage):
            parts.append(f"| BLAST_RADIUS WINDOW {_format_duration(stage.window_seconds)}")
    return " ".join(parts)
