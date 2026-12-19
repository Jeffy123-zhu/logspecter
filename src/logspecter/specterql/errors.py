"""SpecterQL 异常体系：带行列定位与源码指针提示。"""

from __future__ import annotations

__all__ = [
    "SpecterQLError",
    "SpecterQLEvalError",
    "SpecterQLSyntaxError",
]


class SpecterQLError(Exception):
    """SpecterQL 基础异常。"""


class SpecterQLSyntaxError(SpecterQLError):
    """词法或语法错误，始终附带行列号与源码指示符。"""

    def __init__(
        self,
        message: str,
        *,
        line: int = 1,
        column: int = 1,
        source: str = "",
    ) -> None:
        self.message = message
        self.line = line
        self.column = column
        self.source = source
        super().__init__(self.format_caret())

    def format_caret(self) -> str:
        header = f"SpecterQL syntax error at line {self.line}, column {self.column}: {self.message}"
        if not self.source:
            return header
        lines = self.source.splitlines()
        if 1 <= self.line <= len(lines):
            src_line = lines[self.line - 1]
            pointer = " " * max(0, self.column - 1) + "^"
            return f"{header}\n  {src_line}\n  {pointer}"
        return header


class SpecterQLEvalError(SpecterQLError):
    """查询求值阶段错误。"""
