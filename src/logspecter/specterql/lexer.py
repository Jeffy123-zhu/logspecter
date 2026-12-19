"""SpecterQL 手写单遍词法分析器（O(n)，无正则回溯风险）。"""

from __future__ import annotations

from logspecter.specterql.errors import SpecterQLSyntaxError
from logspecter.specterql.tokens import KEYWORDS, Span, Token, TokenKind

__all__ = ["MAX_REGEX_LEN", "MAX_TOKENS", "tokenize"]

MAX_TOKENS = 4096
MAX_REGEX_LEN = 256

_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "\\": "\\",
    '"': '"',
    "'": "'",
}
_DURATION_UNITS = {"s", "m", "h", "d"}


def tokenize(
    source: str,
    *,
    max_tokens: int = MAX_TOKENS,
    max_regex_len: int = MAX_REGEX_LEN,
) -> list[Token]:
    """把 SpecterQL 源码切分为 Token 列表（末尾始终包含 ``EOF``）。"""
    tokens: list[Token] = []
    n = len(source)
    pos = 0
    line = 1
    col = 1

    def emit(kind: TokenKind, value: str, start: int, end: int, s_line: int, s_col: int) -> None:
        if len(tokens) >= max_tokens:
            raise SpecterQLSyntaxError(
                f"token 数量超过上限 ({max_tokens})",
                line=s_line,
                column=s_col,
                source=source,
            )
        tokens.append(Token(kind=kind, value=value, span=Span(start, end, s_line, s_col)))

    while pos < n:
        ch = source[pos]

        # 空白字符
        if ch in " \t\r\n":
            if ch == "\n":
                line += 1
                col = 1
            else:
                col += 1
            pos += 1
            continue

        # 单行注释：# ... 或 -- ...
        if ch == "#" or (ch == "-" and pos + 1 < n and source[pos + 1] == "-"):
            while pos < n and source[pos] != "\n":
                pos += 1
                col += 1
            continue

        start = pos
        s_line, s_col = line, col

        # 双字符运算符
        if pos + 1 < n:
            two = source[pos : pos + 2]
            if two == "==":
                pos += 2
                col += 2
                emit(TokenKind.EQ, two, start, pos, s_line, s_col)
                continue
            if two == "!=":
                pos += 2
                col += 2
                emit(TokenKind.NE, two, start, pos, s_line, s_col)
                continue
            if two == "<=":
                pos += 2
                col += 2
                emit(TokenKind.LE, two, start, pos, s_line, s_col)
                continue
            if two == ">=":
                pos += 2
                col += 2
                emit(TokenKind.GE, two, start, pos, s_line, s_col)
                continue
            if two == "=~":
                pos += 2
                col += 2
                emit(TokenKind.REGEX_EQ, two, start, pos, s_line, s_col)
                continue
            if two == "!~":
                pos += 2
                col += 2
                emit(TokenKind.REGEX_NE, two, start, pos, s_line, s_col)
                continue

        # 单字符运算符与标点
        single_map = {
            "<": TokenKind.LT,
            ">": TokenKind.GT,
            "|": TokenKind.PIPE,
            ".": TokenKind.DOT,
            ",": TokenKind.COMMA,
            "(": TokenKind.LPAREN,
            ")": TokenKind.RPAREN,
        }
        if ch in single_map:
            pos += 1
            col += 1
            emit(single_map[ch], ch, start, pos, s_line, s_col)
            continue

        # 字符串字面量（'...' 或 "..."）
        if ch in ('"', "'"):
            quote = ch
            pos += 1
            col += 1
            buf: list[str] = []
            closed = False
            while pos < n:
                c = source[pos]
                if c == "\\":
                    if pos + 1 >= n:
                        raise SpecterQLSyntaxError(
                            "字符串尾部转义不完整",
                            line=line,
                            column=col,
                            source=source,
                        )
                    nxt = source[pos + 1]
                    buf.append(_ESCAPES.get(nxt, nxt))
                    pos += 2
                    col += 2
                    continue
                if c == quote:
                    pos += 1
                    col += 1
                    closed = True
                    break
                if c == "\n":
                    raise SpecterQLSyntaxError(
                        "字符串字面量未闭合（不允许裸换行）",
                        line=s_line,
                        column=s_col,
                        source=source,
                    )
                buf.append(c)
                pos += 1
                col += 1
            if not closed:
                raise SpecterQLSyntaxError(
                    "字符串字面量未闭合",
                    line=s_line,
                    column=s_col,
                    source=source,
                )
            emit(TokenKind.STRING, "".join(buf), start, pos, s_line, s_col)
            continue

        # 正则字面量（/pattern/ 或 /pattern/i）
        if ch == "/":
            pos += 1
            col += 1
            rbuf: list[str] = []
            closed = False
            while pos < n:
                c = source[pos]
                if c == "\\":
                    if pos + 1 >= n:
                        raise SpecterQLSyntaxError(
                            "正则字面量尾部转义不完整",
                            line=line,
                            column=col,
                            source=source,
                        )
                    nxt = source[pos + 1]
                    if nxt == "/":
                        rbuf.append("/")
                    else:
                        rbuf.append("\\")
                        rbuf.append(nxt)
                    pos += 2
                    col += 2
                    continue
                if c == "/":
                    pos += 1
                    col += 1
                    closed = True
                    break
                if c == "\n":
                    raise SpecterQLSyntaxError(
                        "正则字面量未闭合",
                        line=s_line,
                        column=s_col,
                        source=source,
                    )
                rbuf.append(c)
                if len(rbuf) > max_regex_len:
                    raise SpecterQLSyntaxError(
                        f"正则字面量长度超过上限 ({max_regex_len})",
                        line=s_line,
                        column=s_col,
                        source=source,
                    )
                pos += 1
                col += 1
            if not closed:
                raise SpecterQLSyntaxError(
                    "正则字面量未闭合",
                    line=s_line,
                    column=s_col,
                    source=source,
                )
            # 可选修饰符（目前支持 i）
            flags = ""
            while pos < n and source[pos].isalpha():
                flags += source[pos]
                pos += 1
                col += 1
            if flags and any(f not in ("i",) for f in flags):
                raise SpecterQLSyntaxError(
                    f"不支持的正则标志 {flags!r}（仅支持 'i'）",
                    line=s_line,
                    column=s_col,
                    source=source,
                )
            pattern_text = "".join(rbuf)
            raw_val = f"{pattern_text}\x00{flags}" if flags else pattern_text
            emit(TokenKind.REGEX, raw_val, start, pos, s_line, s_col)
            continue

        # 数字 / 浮点 / 时长（如 24h、30m）
        if ch.isdigit() or (ch == "-" and pos + 1 < n and source[pos + 1].isdigit()):
            if ch == "-":
                pos += 1
                col += 1
            has_dot = False
            while pos < n and source[pos].isdigit():
                pos += 1
                col += 1
            if pos < n and source[pos] == "." and pos + 1 < n and source[pos + 1].isdigit():
                has_dot = True
                pos += 1
                col += 1
                while pos < n and source[pos].isdigit():
                    pos += 1
                    col += 1
            if not has_dot and pos < n and source[pos].lower() in _DURATION_UNITS:
                unit = source[pos].lower()
                if source[start] == "-":
                    raise SpecterQLSyntaxError(
                        "时长字面量不能为负数",
                        line=s_line,
                        column=s_col,
                        source=source,
                    )
                pos += 1
                col += 1
                # 确保时长后缀不紧跟其他标识符字符
                if pos < n and (source[pos].isalnum() or source[pos] == "_"):
                    raise SpecterQLSyntaxError(
                        f"非法的时长字面量: {source[start : pos + 1]!r}",
                        line=s_line,
                        column=s_col,
                        source=source,
                    )
                emit(TokenKind.DURATION, source[start : pos - 1] + unit, start, pos, s_line, s_col)
                continue
            kind = TokenKind.FLOAT if has_dot else TokenKind.INT
            emit(kind, source[start:pos], start, pos, s_line, s_col)
            continue

        # 标识符或关键字
        if ch.isalpha() or ch == "_":
            while pos < n and (source[pos].isalnum() or source[pos] in "_-"):
                # 注意：减号仅在标识符中间合法（如 rule-id 不太常见，字段名主要用 _；
                # 为避免与注释 -- 冲突，遇到 -- 立即停止）
                if source[pos] == "-" and pos + 1 < n and source[pos + 1] == "-":
                    break
                pos += 1
                col += 1
            ident = source[start:pos]
            kw = KEYWORDS.get(ident.lower())
            emit(kw if kw is not None else TokenKind.IDENT, ident, start, pos, s_line, s_col)
            continue

        raise SpecterQLSyntaxError(
            f"无法识别的字符 {ch!r}",
            line=s_line,
            column=s_col,
            source=source,
        )

    tokens.append(Token(kind=TokenKind.EOF, value="", span=Span(pos, pos, line, col)))
    return tokens
