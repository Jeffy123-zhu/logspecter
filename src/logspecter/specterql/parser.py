"""SpecterQL 递归下降语法分析器（含嵌套深度上限与 ReDoS 静态审查）。"""

from __future__ import annotations

import re

from logspecter import redos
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
    SortKey,
    SortStage,
    Stage,
    UnaryExpr,
    WhereStage,
)
from logspecter.specterql.errors import SpecterQLSyntaxError
from logspecter.specterql.lexer import MAX_REGEX_LEN, MAX_TOKENS, tokenize
from logspecter.specterql.tokens import Token, TokenKind

__all__ = ["MAX_AST_DEPTH", "VALID_SOURCES", "parse"]

MAX_AST_DEPTH = 64
VALID_SOURCES = frozenset({"findings", "groups", "events"})

_COMPARISON_OPS = {
    TokenKind.EQ,
    TokenKind.NE,
    TokenKind.LT,
    TokenKind.LE,
    TokenKind.GT,
    TokenKind.GE,
    TokenKind.REGEX_EQ,
    TokenKind.REGEX_NE,
}

_DURATION_MULTIPLIER = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _parse_duration_seconds(raw: str, tok: Token, source: str) -> int:
    unit = raw[-1].lower()
    num = int(raw[:-1])
    if num <= 0:
        raise SpecterQLSyntaxError(
            f"时长必须为正整数: {raw!r}",
            line=tok.span.line,
            column=tok.span.column,
            source=source,
        )
    return num * _DURATION_MULTIPLIER[unit]


class _Parser:
    __slots__ = ("_depth", "_max_depth", "_pos", "_source", "_tokens")

    def __init__(self, tokens: list[Token], source: str, *, max_depth: int = MAX_AST_DEPTH) -> None:
        self._tokens = tokens
        self._source = source
        self._pos = 0
        self._depth = 0
        self._max_depth = max_depth

    def _peek(self, offset: int = 0) -> Token:
        idx = self._pos + offset
        if idx >= len(self._tokens):
            return self._tokens[-1]
        return self._tokens[idx]

    def _advance(self) -> Token:
        tok = self._peek()
        if self._pos < len(self._tokens) - 1:
            self._pos += 1
        return tok

    def _error(self, message: str, tok: Token | None = None) -> SpecterQLSyntaxError:
        t = tok or self._peek()
        return SpecterQLSyntaxError(
            message,
            line=t.span.line,
            column=t.span.column,
            source=self._source,
        )

    def _expect(self, kind: TokenKind, message: str | None = None) -> Token:
        tok = self._peek()
        if tok.kind is not kind:
            raise self._error(message or f"期望 {kind.value}，实际得到 {tok.kind.value}", tok)
        return self._advance()

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > self._max_depth:
            raise self._error(f"表达式嵌套深度超过上限 ({self._max_depth})")

    def _leave(self) -> None:
        self._depth -= 1

    # ------------------------------------------------------------------ 顶层规则

    def parse_query(self) -> Query:
        self._expect(TokenKind.FIND, "查询必须以 FIND 开头")
        src_tok = self._expect(TokenKind.IDENT, "FIND 后必须指定数据源（findings/groups/events）")
        src_name = src_tok.value.lower()
        if src_name not in VALID_SOURCES:
            valid = ", ".join(sorted(VALID_SOURCES))
            raise self._error(f"未知数据源 {src_tok.value!r}，可选: {valid}", src_tok)

        where_expr: Expr | None = None
        if self._peek().kind is TokenKind.WHERE:
            self._advance()
            where_expr = self._parse_expr()

        stages: list[Stage] = []
        while self._peek().kind is TokenKind.PIPE:
            self._advance()
            stages.append(self._parse_stage())

        if self._peek().kind is not TokenKind.EOF:
            raise self._error(f"未预期的多余标记 {self._peek().value!r}")

        return Query(source=src_name, where=where_expr, stages=tuple(stages))

    def _parse_stage(self) -> Stage:
        tok = self._peek()
        if tok.kind is TokenKind.WHERE:
            self._advance()
            return WhereStage(predicate=self._parse_expr())

        if tok.kind is TokenKind.SELECT:
            self._advance()
            return SelectStage(fields=self._parse_field_list())

        if tok.kind is TokenKind.GROUP:
            self._advance()
            self._expect(TokenKind.BY, "GROUP 后必须紧跟 BY")
            fields = self._parse_field_list()
            alias: str | None = None
            if self._peek().kind is TokenKind.AS:
                self._advance()
                alias = self._expect(TokenKind.IDENT, "AS 后必须指定聚合别名").value
            return GroupByStage(fields=fields, alias=alias)

        if tok.kind is TokenKind.SORT:
            self._advance()
            if self._peek().kind is TokenKind.BY:
                self._advance()
            keys: list[SortKey] = []
            while True:
                field = self._parse_field_ref()
                desc = False
                if self._peek().kind is TokenKind.DESC:
                    self._advance()
                    desc = True
                elif self._peek().kind is TokenKind.ASC:
                    self._advance()
                keys.append(SortKey(field=field, descending=desc))
                if self._peek().kind is TokenKind.COMMA:
                    self._advance()
                    continue
                break
            return SortStage(keys=tuple(keys))

        if tok.kind is TokenKind.LIMIT:
            self._advance()
            num_tok = self._expect(TokenKind.INT, "LIMIT 后必须是非负整数")
            count = int(num_tok.value)
            if count < 0:
                raise self._error("LIMIT 数量不能为负数", num_tok)
            return LimitStage(count=count)

        if tok.kind is TokenKind.BLAST_RADIUS:
            self._advance()
            window_seconds = 24 * 3600
            if self._peek().kind is TokenKind.WINDOW:
                self._advance()
                dur_tok = self._expect(
                    TokenKind.DURATION, "WINDOW 后必须是时长字面量（如 24h / 30m）"
                )
                window_seconds = _parse_duration_seconds(dur_tok.value, dur_tok, self._source)
            return BlastRadiusStage(window_seconds=window_seconds)

        raise self._error(f"未知管道阶段 {tok.value!r}", tok)

    def _parse_field_list(self) -> tuple[FieldRef, ...]:
        fields = [self._parse_field_ref()]
        while self._peek().kind is TokenKind.COMMA:
            self._advance()
            fields.append(self._parse_field_ref())
        return tuple(fields)

    def _parse_field_ref(self) -> FieldRef:
        first = self._expect(TokenKind.IDENT, "期望字段名")
        parts = [first.value]
        while self._peek().kind is TokenKind.DOT:
            self._advance()
            nxt = self._expect(TokenKind.IDENT, "'.' 后必须紧跟字段名")
            parts.append(nxt.value)
        return FieldRef(parts=tuple(parts))

    # ------------------------------------------------------------------ 表达式（优先级由低到高）

    def _parse_expr(self) -> Expr:
        return self._parse_or()

    def _parse_or(self) -> Expr:
        self._enter()
        try:
            left = self._parse_and()
            while self._peek().kind is TokenKind.OR:
                self._advance()
                right = self._parse_and()
                left = BinaryExpr(op="OR", left=left, right=right)
            return left
        finally:
            self._leave()

    def _parse_and(self) -> Expr:
        self._enter()
        try:
            left = self._parse_not()
            while self._peek().kind is TokenKind.AND:
                self._advance()
                right = self._parse_not()
                left = BinaryExpr(op="AND", left=left, right=right)
            return left
        finally:
            self._leave()

    def _parse_not(self) -> Expr:
        self._enter()
        try:
            if self._peek().kind is TokenKind.NOT:
                self._advance()
                return UnaryExpr(op="NOT", operand=self._parse_not())
            return self._parse_comparison()
        finally:
            self._leave()

    def _parse_comparison(self) -> Expr:
        self._enter()
        try:
            left = self._parse_primary()
            tok = self._peek()

            if tok.kind in _COMPARISON_OPS:
                self._advance()
                right = self._parse_primary()
                if tok.kind in (TokenKind.REGEX_EQ, TokenKind.REGEX_NE):
                    if not isinstance(right, (RegexExpr, LiteralExpr)) or (
                        isinstance(right, LiteralExpr) and not isinstance(right.value, str)
                    ):
                        raise self._error("=~ / !~ 右侧必须是正则字面量或字符串", tok)
                    if isinstance(right, LiteralExpr):
                        right = self._validate_regex(right.value, False, tok)
                return BinaryExpr(op=tok.kind.value, left=left, right=right)

            if tok.kind is TokenKind.IN:
                self._advance()
                self._expect(TokenKind.LPAREN, "IN 后必须紧跟 '('")
                items: list[Expr] = []
                if self._peek().kind is not TokenKind.RPAREN:
                    items.append(self._parse_primary())
                    while self._peek().kind is TokenKind.COMMA:
                        self._advance()
                        items.append(self._parse_primary())
                self._expect(TokenKind.RPAREN, "IN 列表缺少右括号 ')'")
                return BinaryExpr(op="IN", left=left, right=ListExpr(items=tuple(items)))

            if tok.kind is TokenKind.CONTAINS:
                self._advance()
                right = self._parse_primary()
                return BinaryExpr(op="CONTAINS", left=left, right=right)

            return left
        finally:
            self._leave()

    def _validate_regex(self, pattern: str, ignore_case: bool, tok: Token) -> RegexExpr:
        flags = re.IGNORECASE if ignore_case else 0
        report = redos.audit_regex(pattern, flags=flags)
        if not report.safe:
            raise self._error(
                f"查询中的正则未通过 ReDoS/语法安全检查: {'; '.join(report.issues)}",
                tok,
            )
        return RegexExpr(pattern=pattern, ignore_case=ignore_case)

    def _parse_primary(self) -> Expr:
        self._enter()
        try:
            tok = self._peek()
            if tok.kind is TokenKind.LPAREN:
                self._advance()
                expr = self._parse_expr()
                self._expect(TokenKind.RPAREN, "缺少右括号 ')'")
                return expr

            if tok.kind is TokenKind.STRING:
                self._advance()
                return LiteralExpr(value=tok.value)
            if tok.kind is TokenKind.INT:
                self._advance()
                return LiteralExpr(value=int(tok.value))
            if tok.kind is TokenKind.FLOAT:
                self._advance()
                return LiteralExpr(value=float(tok.value))
            if tok.kind is TokenKind.TRUE:
                self._advance()
                return LiteralExpr(value=True)
            if tok.kind is TokenKind.FALSE:
                self._advance()
                return LiteralExpr(value=False)
            if tok.kind is TokenKind.NULL:
                self._advance()
                return LiteralExpr(value=None)
            if tok.kind is TokenKind.REGEX:
                self._advance()
                if "\x00" in tok.value:
                    pattern, flags = tok.value.split("\x00", 1)
                else:
                    pattern, flags = tok.value, ""
                return self._validate_regex(pattern, "i" in flags, tok)

            if tok.kind is TokenKind.IDENT:
                # 区分函数调用 ident(...) 与字段引用 a.b.c
                if self._peek(1).kind is TokenKind.LPAREN:
                    func_name = self._advance().value.lower()
                    self._advance()  # '('
                    args: list[Expr] = []
                    if self._peek().kind is not TokenKind.RPAREN:
                        args.append(self._parse_expr())
                        while self._peek().kind is TokenKind.COMMA:
                            self._advance()
                            args.append(self._parse_expr())
                    self._expect(TokenKind.RPAREN, f"函数 {func_name} 调用缺少 ')'")
                    return CallExpr(name=func_name, args=tuple(args))
                return self._parse_field_ref()

            raise self._error(f"表达式中出现意外标记 {tok.kind.value} ({tok.value!r})", tok)
        finally:
            self._leave()


def parse(
    source: str,
    *,
    max_tokens: int = MAX_TOKENS,
    max_depth: int = MAX_AST_DEPTH,
    max_regex_len: int = MAX_REGEX_LEN,
) -> Query:
    """将 SpecterQL 文本解析为不可变 :class:`Query` AST。"""
    if not isinstance(source, str) or not source.strip():
        raise SpecterQLSyntaxError("查询语句不能为空", line=1, column=1, source=str(source or ""))
    tokens = tokenize(source, max_tokens=max_tokens, max_regex_len=max_regex_len)
    parser = _Parser(tokens, source, max_depth=max_depth)
    return parser.parse_query()
