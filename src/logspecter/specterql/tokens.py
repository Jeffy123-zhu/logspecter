"""SpecterQL 词法单元（Token）与源码位置（Span）定义。"""

from __future__ import annotations

import enum
from dataclasses import dataclass

__all__ = ["KEYWORDS", "Span", "Token", "TokenKind"]


class TokenKind(str, enum.Enum):
    # 关键字
    FIND = "FIND"
    WHERE = "WHERE"
    AND = "AND"
    OR = "OR"
    NOT = "NOT"
    IN = "IN"
    CONTAINS = "CONTAINS"
    SELECT = "SELECT"
    GROUP = "GROUP"
    BY = "BY"
    AS = "AS"
    SORT = "SORT"
    ASC = "ASC"
    DESC = "DESC"
    LIMIT = "LIMIT"
    BLAST_RADIUS = "BLAST_RADIUS"
    WINDOW = "WINDOW"
    TRUE = "TRUE"
    FALSE = "FALSE"
    NULL = "NULL"

    # 字面量与标识符
    IDENT = "IDENT"
    INT = "INT"
    FLOAT = "FLOAT"
    STRING = "STRING"
    REGEX = "REGEX"
    DURATION = "DURATION"

    # 运算符与标点
    EQ = "=="
    NE = "!="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="
    REGEX_EQ = "=~"
    REGEX_NE = "!~"
    PIPE = "|"
    DOT = "."
    COMMA = ","
    LPAREN = "("
    RPAREN = ")"
    EOF = "EOF"


KEYWORDS: dict[str, TokenKind] = {
    "find": TokenKind.FIND,
    "where": TokenKind.WHERE,
    "and": TokenKind.AND,
    "or": TokenKind.OR,
    "not": TokenKind.NOT,
    "in": TokenKind.IN,
    "contains": TokenKind.CONTAINS,
    "select": TokenKind.SELECT,
    "group": TokenKind.GROUP,
    "by": TokenKind.BY,
    "as": TokenKind.AS,
    "sort": TokenKind.SORT,
    "asc": TokenKind.ASC,
    "desc": TokenKind.DESC,
    "limit": TokenKind.LIMIT,
    "blast_radius": TokenKind.BLAST_RADIUS,
    "window": TokenKind.WINDOW,
    "true": TokenKind.TRUE,
    "false": TokenKind.FALSE,
    "null": TokenKind.NULL,
}


@dataclass(slots=True, frozen=True)
class Span:
    """Token 在原始查询文本中的精确区间。"""

    start: int
    end: int
    line: int
    column: int


@dataclass(slots=True, frozen=True)
class Token:
    """单个词法单元。"""

    kind: TokenKind
    value: str
    span: Span
