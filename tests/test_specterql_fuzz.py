"""Phase 2 Parser Fuzzing 测试套件。

确定性种子变异 Fuzzer + 基于语法的随机 AST 生成器：
1. 任意随机/畸形/对抗性输入只能返回合法 Query 或抛出 SpecterQLSyntaxError，
   严禁出现 RecursionError / IndexError / ValueError / KeyError 等未捕获异常。
2. 所有合法生成的 AST 经 ``format_query`` 打印后重新 ``parse`` 必须满足完全往返一致性。
3. 单次解析耗时严格受控，防止解析器级 DoS。
"""

from __future__ import annotations

import random
import string
import time

import pytest

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAS_HYPOTHESIS = True
except ImportError:  # pragma: no cover - fallback-json-backend runs without dev extras
    _HAS_HYPOTHESIS = False

from logspecter.specterql import (
    Query,
    SpecterQLSyntaxError,
    format_query,
    parse,
)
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
    RegexExpr,
    SelectStage,
    SortKey,
    SortStage,
    Stage,
    UnaryExpr,
    WhereStage,
)

_SEED_CORPUS = [
    "FIND findings",
    'FIND findings WHERE severity >= "high"',
    "FIND groups WHERE rule_id =~ /^aws-/i AND entropy > 4.5 | LIMIT 10",
    'FIND events WHERE NOT (cloud.region == "us-east-1" OR cloud.action IN ("GetObject", "PutObject"))',
    'FIND findings WHERE exists(cloud.actor) AND startswith(lower(rule_id), "aws") | GROUP BY cloud.actor AS hits | SORT BY hits DESC | LIMIT 5',
    'FIND findings WHERE tags CONTAINS "prod" | SELECT rule_id, severity | BLAST_RADIUS WINDOW 24h',
]

_TOKEN_POOL = [
    "FIND",
    "findings",
    "groups",
    "events",
    "WHERE",
    "AND",
    "OR",
    "NOT",
    "IN",
    "CONTAINS",
    "SELECT",
    "GROUP",
    "BY",
    "AS",
    "SORT",
    "ASC",
    "DESC",
    "LIMIT",
    "BLAST_RADIUS",
    "WINDOW",
    "true",
    "false",
    "null",
    "==",
    "!=",
    "<",
    "<=",
    ">",
    ">=",
    "=~",
    "!~",
    "|",
    ".",
    ",",
    "(",
    ")",
    '"abc"',
    "'xyz'",
    "/^aws-[0-9]+$/i",
    "/(a+)+$/",
    "24h",
    "30m",
    "42",
    "3.14",
    "-5",
    "cloud.actor",
    "severity",
    "# comment\n",
    "-- comment\n",
    "\x00",
    "\\",
    '"unterminated',
    "/unterminated",
]


def _mutate_string(rng: random.Random, s: str) -> str:
    if not s:
        return rng.choice(_TOKEN_POOL)
    op = rng.randint(0, 5)
    idx = rng.randint(0, len(s) - 1)
    if op == 0:
        # 截断
        return s[:idx]
    if op == 1:
        # 随机插入特殊字符
        ch = rng.choice(string.printable + "\x00\x01\x7f\u202e中文")
        return s[:idx] + ch + s[idx:]
    if op == 2:
        # 删除片段
        end = min(len(s), idx + rng.randint(1, 8))
        return s[:idx] + s[end:]
    if op == 3:
        # 替换片段为随机 token
        end = min(len(s), idx + rng.randint(1, 6))
        return s[:idx] + " " + rng.choice(_TOKEN_POOL) + " " + s[end:]
    if op == 4:
        # 重复片段
        return s[:idx] + s[idx : idx + 4] * rng.randint(2, 6) + s[idx:]
    # 反转局部
    return s[:idx] + s[idx:][::-1]


def test_fuzz_parser_never_crashes_on_adversarial_inputs() -> None:
    rng = random.Random(20261218)
    inputs: list[str] = [
        "",
        "   \n\t  ",
        "FIND",
        "(" * 500 + "a" + ")" * 500,
        "FIND findings WHERE " + "NOT " * 200 + "true",
        "FIND findings WHERE " + " OR ".join("a == 1" for _ in range(300)),
        "FIND findings " + "| LIMIT 1 " * 200,
        'FIND findings WHERE rule_id == "' + "x" * 2000 + '"',
        "FIND findings WHERE rule_id =~ /" + "a" * 500 + "/",
        "FIND findings WHERE a IN (" + ", ".join(str(i) for i in range(100)) + ")",
    ]

    # 300 条基于语料变异
    for _ in range(300):
        base = rng.choice(_SEED_CORPUS)
        mutated = base
        for _ in range(rng.randint(1, 4)):
            mutated = _mutate_string(rng, mutated)
        inputs.append(mutated)

    # 250 条随机 token 拼装
    for _ in range(250):
        length = rng.randint(1, 25)
        inputs.append(" ".join(rng.choices(_TOKEN_POOL, k=length)))

    # 100 条纯随机字符
    alphabet = string.ascii_letters + string.digits + " \t\n|.,()\"'/=!<>#-_"
    for _ in range(100):
        inputs.append("".join(rng.choices(alphabet, k=rng.randint(1, 120))))

    for sample in inputs:
        t0 = time.perf_counter()
        try:
            ast = parse(sample)
            assert isinstance(ast, Query)
        except SpecterQLSyntaxError:
            pass
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.25, f"解析耗时过长 ({elapsed:.3f}s): {sample[:80]!r}"


def _gen_field(rng: random.Random) -> FieldRef:
    choices = [
        ("rule_id",),
        ("severity",),
        ("entropy",),
        ("occurrences",),
        ("cloud", "actor"),
        ("cloud", "schema"),
        ("cloud", "region"),
    ]
    return FieldRef(parts=rng.choice(choices))


def _gen_expr(rng: random.Random, depth: int = 0) -> Expr:
    if depth >= 3:
        kind = rng.randint(0, 4)
        if kind == 0:
            return BinaryExpr(
                "==", _gen_field(rng), LiteralExpr(rng.choice(["high", "aws", 42, True, None]))
            )
        if kind == 1:
            return BinaryExpr(
                ">=", FieldRef(("entropy",)), LiteralExpr(round(rng.uniform(1.0, 6.0), 2))
            )
        if kind == 2:
            return BinaryExpr(
                rng.choice(["=~", "!~"]),
                FieldRef(("rule_id",)),
                RegexExpr(
                    rng.choice(["^aws-", "stripe_[0-9]+", "token"]),
                    ignore_case=rng.choice([True, False]),
                ),
            )
        if kind == 3:
            return BinaryExpr(
                "IN",
                FieldRef(("severity",)),
                ListExpr((LiteralExpr("critical"), LiteralExpr("high"))),
            )
        return CallExpr("exists", (_gen_field(rng),))

    choice = rng.randint(0, 3)
    if choice == 0:
        return BinaryExpr(
            rng.choice(["AND", "OR"]), _gen_expr(rng, depth + 1), _gen_expr(rng, depth + 1)
        )
    if choice == 1:
        return UnaryExpr("NOT", _gen_expr(rng, depth + 1))
    return _gen_expr(rng, 3)


def _gen_query(rng: random.Random) -> Query:
    source = rng.choice(["findings", "groups", "events"])
    where = _gen_expr(rng, 0) if rng.random() < 0.8 else None
    stages: list[Stage] = []
    for _ in range(rng.randint(0, 4)):
        kind = rng.randint(0, 5)
        if kind == 0:
            stages.append(WhereStage(_gen_expr(rng, 2)))
        elif kind == 1:
            stages.append(
                SelectStage(fields=tuple(_gen_field(rng) for _ in range(rng.randint(1, 3))))
            )
        elif kind == 2:
            alias = rng.choice([None, "cnt", "hits"])
            stages.append(GroupByStage(fields=(_gen_field(rng),), alias=alias))
        elif kind == 3:
            stages.append(
                SortStage(keys=(SortKey(_gen_field(rng), descending=rng.choice([True, False])),))
            )
        elif kind == 4:
            stages.append(LimitStage(count=rng.randint(0, 100)))
        else:
            stages.append(BlastRadiusStage(window_seconds=rng.choice([60, 1800, 3600, 86400])))
    return Query(source=source, where=where, stages=tuple(stages))


def test_fuzz_ast_roundtrip_idempotency() -> None:
    rng = random.Random(424242)
    for _ in range(150):
        original = _gen_query(rng)
        rendered = format_query(original)
        reparsed = parse(rendered)
        assert reparsed == original, (
            f"往返不一致:\nrendered={rendered}\norig={original}\nreparsed={reparsed}"
        )


if _HAS_HYPOTHESIS:

    @settings(max_examples=120, deadline=500)
    @given(st.text(max_size=240))
    def test_hypothesis_fuzz_specterql_parser_never_crashes(raw: str) -> None:
        """Property-based fuzzing via Hypothesis: arbitrary Unicode never crashes the parser."""
        try:
            ast = parse(raw)
            assert isinstance(ast, Query)
        except SpecterQLSyntaxError:
            pass
else:

    @pytest.mark.skip(reason="hypothesis not installed in minimal fallback environment")
    def test_hypothesis_fuzz_specterql_parser_never_crashes() -> None:  # pragma: no cover
        pass
