"""静态 ReDoS（正则表达式拒绝服务）AST 审计器。

基于标准库正则解析器（Python 3.11+ ``re._parser`` / 3.10 ``sre_parse``）
在**不执行正则**的前提下静态检测高回溯风险模式：

1. **嵌套量词（Star Height >= 2）**：如 ``(a+)+``、``(\\w+\\s*)*``。
2. **循环内重叠分支**：如 ``(a|aa)+``、``(\\w|\\d)+``。
3. **相邻重叠无界量词**：如 ``.*.*``、``\\w+\\w+``、``[a-z]+[a-z]+``。
4. **循环内反向引用**：如 ``(\\w+)\\1+``（存在指数级回溯风险）。

同时在 :mod:`logspecter.rules` 加载期与 ``logspecter rules validate --strict-redos``
中提供统一审计接口。
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

try:
    import re._parser as _re_parser  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python 3.10 fallback
    import sre_parse as _re_parser  # type: ignore[no-redef]

__all__ = [
    "ReDoSReport",
    "audit_regex",
    "audit_rules",
    "is_regex_safe",
]

_MAXREPEAT = _re_parser.MAXREPEAT
_REPEAT_OPS = (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT)

# 预计算 ASCII 字符集（0..127）用于快速判断两个正则原语的首字符集是否相交。
_ALL_ASCII = frozenset(range(128))
_DIGITS = frozenset(range(ord("0"), ord("9") + 1))
_WORDS = (
    _DIGITS
    | frozenset(range(ord("A"), ord("Z") + 1))
    | frozenset(range(ord("a"), ord("z") + 1))
    | frozenset({ord("_")})
)
_SPACES = frozenset(ord(c) for c in " \t\n\r\f\v")

_CATEGORY_SETS: dict[Any, frozenset[int]] = {
    _re_parser.CATEGORY_DIGIT: _DIGITS,
    _re_parser.CATEGORY_NOT_DIGIT: _ALL_ASCII - _DIGITS,
    _re_parser.CATEGORY_WORD: _WORDS,
    _re_parser.CATEGORY_NOT_WORD: _ALL_ASCII - _WORDS,
    _re_parser.CATEGORY_SPACE: _SPACES,
    _re_parser.CATEGORY_NOT_SPACE: _ALL_ASCII - _SPACES,
}


@dataclass(slots=True, frozen=True)
class ReDoSReport:
    """单条正则表达式的 ReDoS 静态审计结果。"""

    safe: bool
    risk_score: int
    issues: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "safe": self.safe,
            "risk_score": self.risk_score,
            "issues": list(self.issues),
        }


def _is_unbounded_repeat(min_count: int, max_count: int) -> bool:
    """判断量词是否具有显著回溯弹性（无界或跨度 >= 50）。"""
    if max_count == _MAXREPEAT:
        return True
    return (max_count - min_count) >= 50


def _is_variable_repeat(min_count: int, max_count: int) -> bool:
    """判断量词是否为可变长度重复（上界 > 下界且上界 >= 2）。"""
    if max_count == _MAXREPEAT:
        return True
    return max_count >= 2 and max_count > min_count


def _charset_of_in(items: list[tuple[Any, Any]]) -> frozenset[int]:
    """估算 ``[...]`` 字符类在 ASCII 范围内的匹配集合。"""
    negated = False
    chars: set[int] = set()
    for op, av in items:
        if op == _re_parser.NEGATE:
            negated = True
        elif op == _re_parser.LITERAL:
            if 0 <= av < 128:
                chars.add(av)
        elif op == _re_parser.RANGE:
            lo, hi = av
            chars.update(range(max(0, lo), min(127, hi) + 1))
        elif op == _re_parser.CATEGORY:
            chars.update(_CATEGORY_SETS.get(av, _ALL_ASCII))
    result = frozenset(chars)
    return (_ALL_ASCII - result) if negated else result


def _first_charset(parsed: Iterable[tuple[Any, Any]]) -> frozenset[int]:
    """保守估算子表达式可匹配的首字符集（ASCII 近似）。"""
    collected: set[int] = set()
    for op, av in parsed:
        if op == _re_parser.LITERAL:
            if 0 <= av < 128:
                collected.add(av)
            return frozenset(collected)
        if op == _re_parser.NOT_LITERAL:
            return _ALL_ASCII - ({av} if 0 <= av < 128 else set())
        if op == _re_parser.ANY:
            return _ALL_ASCII
        if op == _re_parser.IN:
            return _charset_of_in(av)
        if op == _re_parser.SUBPATTERN:
            sub_set = _first_charset(av[3])
            if sub_set:
                return sub_set
            continue
        if op == _re_parser.BRANCH:
            branch_chars: set[int] = set()
            for branch in av[1]:
                branch_chars.update(_first_charset(branch))
            return frozenset(branch_chars)
        if op in _REPEAT_OPS:
            min_c, _max_c, sub = av
            collected.update(_first_charset(sub))
            if min_c > 0:
                return frozenset(collected)
            continue
        if op in (_re_parser.AT, _re_parser.ASSERT, _re_parser.ASSERT_NOT):
            continue
        # 未知或反向引用：保守视为全集
        return _ALL_ASCII
    return frozenset(collected)


def _repeat_charset(sub: Any) -> frozenset[int]:
    """提取被重复子表达式的字符覆盖集。"""
    return _first_charset(sub)


def _walk_ast(
    parsed: Any,
    *,
    in_unbounded_loop: bool,
    loop_first_chars: frozenset[int],
    issues: list[str],
    risk: list[int],
) -> None:
    nodes = list(parsed)
    for idx, (op, av) in enumerate(nodes):
        if op in _REPEAT_OPS:
            min_c, max_c, sub = av
            unbounded = _is_unbounded_repeat(min_c, max_c)
            variable = _is_variable_repeat(min_c, max_c)

            if in_unbounded_loop and variable:
                issues.append(
                    f"nested-quantifier: 可变/无界量词 {{{min_c},{max_c if max_c != _MAXREPEAT else '∞'}}} 嵌套在外部循环内"
                )
                risk[0] = max(risk[0], 90)

            # 检查相邻的两个无界量词是否存在字符集重叠（如 .*.* / \w+\w+）
            if unbounded and idx + 1 < len(nodes):
                next_op, next_av = nodes[idx + 1]
                if next_op in _REPEAT_OPS:
                    n_min, n_max, n_sub = next_av
                    if _is_unbounded_repeat(n_min, n_max):
                        left_cs = _repeat_charset(sub)
                        right_cs = _repeat_charset(n_sub)
                        if left_cs & right_cs:
                            issues.append(
                                "adjacent-overlapping-quantifiers: 相邻无界量词字符集重叠"
                            )
                            risk[0] = max(risk[0], 65)

            sub_first = _repeat_charset(sub) if unbounded else loop_first_chars
            _walk_ast(
                sub,
                in_unbounded_loop=in_unbounded_loop or unbounded,
                loop_first_chars=loop_first_chars | sub_first if in_unbounded_loop else sub_first,
                issues=issues,
                risk=risk,
            )
        elif op == _re_parser.SUBPATTERN:
            _walk_ast(
                av[3],
                in_unbounded_loop=in_unbounded_loop,
                loop_first_chars=loop_first_chars,
                issues=issues,
                risk=risk,
            )
        elif op == _re_parser.BRANCH:
            branches = av[1]
            if in_unbounded_loop and len(branches) >= 2:
                branch_sets = [_first_charset(b) for b in branches]
                has_empty = any(len(list(b)) == 0 for b in branches)
                overlap_found = False
                for i in range(len(branch_sets)):
                    for j in range(i + 1, len(branch_sets)):
                        if branch_sets[i] & branch_sets[j]:
                            overlap_found = True
                            break
                    if overlap_found:
                        break
                if overlap_found:
                    issues.append("overlapping-alternation-in-loop: 循环内分支首字符集重叠")
                    risk[0] = max(risk[0], 80)
                elif (
                    has_empty
                    and loop_first_chars
                    and any(bs & loop_first_chars for bs in branch_sets if bs)
                ):
                    # 处理 Python 正则解析器提取公因子后的 (a|aa)+ -> a(?:|a)+ 形态
                    issues.append(
                        "overlapping-optional-branch-in-loop: 循环内空分支与循环首字符集重叠"
                    )
                    risk[0] = max(risk[0], 80)
            for branch in branches:
                _walk_ast(
                    branch,
                    in_unbounded_loop=in_unbounded_loop,
                    loop_first_chars=loop_first_chars,
                    issues=issues,
                    risk=risk,
                )
        elif op == _re_parser.GROUPREF:
            if in_unbounded_loop:
                issues.append("backref-in-loop: 循环内包含反向引用")
                risk[0] = max(risk[0], 85)
        elif op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
            _walk_ast(
                av[1],
                in_unbounded_loop=in_unbounded_loop,
                loop_first_chars=loop_first_chars,
                issues=issues,
                risk=risk,
            )


def audit_regex(pattern: str, *, flags: int = 0) -> ReDoSReport:
    """对单条正则表达式执行静态 ReDoS 审计。

    非法正则不抛异常，而是返回 ``safe=False`` 并记录语法错误原因。
    """
    if not pattern:
        return ReDoSReport(safe=True, risk_score=0)
    try:
        parsed = _re_parser.parse(pattern, flags)
    except re.error as exc:
        return ReDoSReport(
            safe=False,
            risk_score=100,
            issues=(f"invalid-regex: {exc}",),
        )

    issues: list[str] = []
    risk = [0]
    _walk_ast(
        parsed,
        in_unbounded_loop=False,
        loop_first_chars=frozenset(),
        issues=issues,
        risk=risk,
    )
    # 去重保持顺序
    unique_issues = tuple(dict.fromkeys(issues))
    return ReDoSReport(
        safe=len(unique_issues) == 0,
        risk_score=risk[0],
        issues=unique_issues,
    )


def is_regex_safe(pattern: str, *, flags: int = 0) -> bool:
    """便捷布尔判定：正则是否通过静态 ReDoS 审计。"""
    return audit_regex(pattern, flags=flags).safe


def audit_rules(rules: Iterable[Any]) -> dict[str, ReDoSReport]:
    """批量审计规则集，返回 ``rule_id -> ReDoSReport``（仅包含存在风险的规则）。"""
    flagged: dict[str, ReDoSReport] = {}
    for rule in rules:
        flags = (re.IGNORECASE if getattr(rule, "ignore_case", False) else 0) | (
            re.MULTILINE if getattr(rule, "multiline", False) else 0
        )
        report = audit_regex(rule.pattern, flags=flags)
        if not report.safe:
            flagged[rule.id] = report
    return flagged
