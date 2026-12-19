"""SpecterQL：面向云端日志取证与凭据扫描结果的精简领域查询语言。"""

from logspecter.specterql.ast_nodes import Query, format_expr, format_query
from logspecter.specterql.errors import SpecterQLError, SpecterQLEvalError, SpecterQLSyntaxError
from logspecter.specterql.evaluator import evaluate, iter_evaluate
from logspecter.specterql.lexer import MAX_REGEX_LEN, MAX_TOKENS, tokenize
from logspecter.specterql.parser import MAX_AST_DEPTH, VALID_SOURCES, parse
from logspecter.specterql.tokens import Span, Token, TokenKind

__all__ = [
    "MAX_AST_DEPTH",
    "MAX_REGEX_LEN",
    "MAX_TOKENS",
    "VALID_SOURCES",
    "Query",
    "Span",
    "SpecterQLError",
    "SpecterQLEvalError",
    "SpecterQLSyntaxError",
    "Token",
    "TokenKind",
    "evaluate",
    "format_expr",
    "format_query",
    "iter_evaluate",
    "parse",
    "tokenize",
]
