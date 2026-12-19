"""Phase 2 测试：SpecterQL 词法/语法/求值引擎与 CLI 集成。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from logspecter.cli import app
from logspecter.findings import Confidence, Finding, FindingGroup, Severity
from logspecter.specterql import (
    SpecterQLEvalError,
    SpecterQLSyntaxError,
    evaluate,
    format_query,
    parse,
    tokenize,
)

runner = CliRunner()


def _sample_groups() -> list[FindingGroup]:
    f1 = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Access Key ID",
        severity=Severity.CRITICAL,
        secret="AKIA" + "Q9W4E7R2T8Y5U3P6",
        source="cloudtrail.jsonl",
        line=10,
        byte_offset=100,
        cloud_context={
            "schema": "aws-cloudtrail",
            "actor": "AWS IAM User (alice)",
            "action": "AssumeRole",
            "region": "us-east-1",
        },
        entropy=4.95,
        confidence=Confidence.HIGH,
        confidence_score=0.95,
        tags=("aws", "iam"),
    )
    f2 = Finding(
        rule_id="stripe-live-secret-key",
        rule_name="Stripe Live Key",
        severity=Severity.HIGH,
        secret="sk_" + "live_" + "Q9W4E7R2T8Y5U3P6K2M8N4B6",
        source="app.log",
        line=25,
        byte_offset=500,
        cloud_context={"schema": "generic-json", "actor": "User (bob)"},
        entropy=5.12,
        confidence=Confidence.HIGH,
        confidence_score=0.90,
        tags=("payments",),
    )
    f3 = Finding(
        rule_id="generic-password",
        rule_name="Generic Password",
        severity=Severity.LOW,
        secret="P@ssW0rd_9x2kLm!",
        source="app.log",
        line=40,
        byte_offset=900,
        cloud_context={"schema": "generic-json", "actor": "User (bob)"},
        entropy=3.80,
        confidence=Confidence.MEDIUM,
        confidence_score=0.60,
        tags=("generic",),
    )
    return [
        FindingGroup(representative=f1, occurrences=5),
        FindingGroup(representative=f2, occurrences=2),
        FindingGroup(representative=f3, occurrences=1),
    ]


def test_lexer_tokens_comments_and_errors() -> None:
    toks = tokenize(
        'FIND findings -- comment\nWHERE severity >= "high" # hash comment\n| BLAST_RADIUS WINDOW 12h'
    )
    assert any(t.value == "12h" for t in toks)

    with pytest.raises(SpecterQLSyntaxError, match="未闭合"):
        tokenize('FIND findings WHERE rule_id == "abc')

    with pytest.raises(SpecterQLSyntaxError, match="正则字面量未闭合"):
        tokenize("FIND findings WHERE rule_id =~ /abc")

    with pytest.raises(SpecterQLSyntaxError, match="token 数量超过上限"):
        tokenize("FIND findings " + "AND a == 1 " * 100, max_tokens=20)

    with pytest.raises(SpecterQLSyntaxError, match="正则字面量长度超过上限"):
        tokenize("FIND findings WHERE rule_id =~ /" + "a" * 300 + "/", max_regex_len=64)


def test_parser_precedence_roundtrip_and_redos_rejection() -> None:
    q = (
        'FIND findings WHERE severity >= "high" AND (cloud.schema == "aws-cloudtrail" '
        "OR rule_id =~ /^stripe-/i) | GROUP BY cloud.actor, rule_id AS hits "
        "| SORT BY hits DESC, rule_id ASC | LIMIT 10"
    )
    ast = parse(q)
    pretty = format_query(ast)
    assert parse(pretty) == ast

    # ReDoS 正则在解析期即被静态拦截
    with pytest.raises(SpecterQLSyntaxError, match="ReDoS"):
        parse("FIND findings WHERE rule_id =~ /(a+)+$/")

    # 嵌套深度超限保护
    with pytest.raises(SpecterQLSyntaxError, match="嵌套深度超过上限"):
        parse("FIND findings WHERE " + "(" * 80 + "true" + ")" * 80, max_depth=32)

    # 未知数据源报错带行列指示
    with pytest.raises(SpecterQLSyntaxError, match="未知数据源") as exc_info:
        parse("FIND unknown_src")
    assert "^" in exc_info.value.format_caret()


def test_evaluator_filtering_severity_functions_and_grouping() -> None:
    groups = _sample_groups()

    # severity 语义排序（critical > high > low，而不是字典序）
    high_plus = evaluate('FIND groups WHERE severity >= "high"', groups)
    assert [r["rule_id"] for r in high_plus] == ["aws-access-key-id", "stripe-live-secret-key"]

    # 组合表达式 + 函数 + 正则 + CONTAINS + IN
    res = evaluate(
        'FIND groups WHERE cloud.schema == "aws-cloudtrail" '
        'AND startswith(lower(cloud.actor), "aws iam") '
        'AND tags CONTAINS "iam" '
        "AND rule_id =~ /^aws-/ "
        'AND severity IN ("critical", "high") '
        "| SELECT rule_id, cloud.actor, occurrences",
        groups,
    )
    assert res == [
        {
            "rule_id": "aws-access-key-id",
            "cloud.actor": "AWS IAM User (alice)",
            "occurrences": 5,
        }
    ]

    # GROUP BY + SORT BY + LIMIT
    grouped = evaluate(
        "FIND groups | GROUP BY cloud.actor | SORT BY count DESC | LIMIT 2",
        groups,
    )
    assert len(grouped) == 2
    assert grouped[0]["cloud.actor"] == "AWS IAM User (alice)"
    assert grouped[0]["count"] == 5
    assert grouped[0]["max_severity"] == "critical"
    assert grouped[1]["cloud.actor"] == "User (bob)"
    assert grouped[1]["count"] == 3


def test_evaluator_blast_radius_hook_and_eval_errors() -> None:
    groups = _sample_groups()

    def _hook(rows, window_s):
        return [{**r, "window_seen": window_s} for r in rows]

    out = evaluate(
        "FIND groups | LIMIT 1 | BLAST_RADIUS WINDOW 6h", groups, blast_radius_hook=_hook
    )
    assert len(out) == 1
    assert out[0]["window_seen"] == 6 * 3600

    with pytest.raises(SpecterQLEvalError, match="未知内建函数"):
        evaluate("FIND groups WHERE nope(rule_id)", groups)


def test_evaluator_operators_functions_nulls_and_bounds() -> None:
    groups = _sample_groups()
    findings = [g.representative for g in groups]

    # 直接对 Finding 实例求值 + NOT / != / < / <= / > / !~ / upper / len / endswith / WhereStage
    out = evaluate(
        'FIND findings WHERE NOT (severity == "low") '
        "AND entropy > 4.0 AND entropy <= 5.2 AND entropy < 6.0 "
        'AND rule_id != "generic-password" AND rule_id !~ /^generic-/ '
        'AND endswith(upper(rule_id), "KEY") AND len(rule_id) > 5 '
        "| WHERE exists(cloud.actor) | BLAST_RADIUS WINDOW 30m",
        findings,
    )
    assert len(out) == 1
    assert out[0]["rule_id"] == "stripe-live-secret-key"
    assert out[0]["blast_radius_window_seconds"] == 1800

    # null 值比较与 max_groups 上界
    rows = [
        {"rule_id": "a", "severity": "high", "entropy": None, "tag": "x"},
        {"rule_id": "b", "severity": "low", "entropy": 4.2, "tag": "y"},
        {"rule_id": "c", "severity": "critical", "entropy": 5.5, "tag": "z"},
    ]
    assert evaluate("FIND findings WHERE entropy < 5.0", rows) == [rows[1]]
    assert len(evaluate("FIND findings | GROUP BY rule_id", rows, max_groups=2)) == 2
    assert len(evaluate("FIND findings | SORT BY severity DESC", rows, max_sort_rows=2)) == 2

    with pytest.raises(SpecterQLEvalError, match="不支持的记录类型"):
        evaluate("FIND findings", [12345])


def test_cli_query_offline_and_live(tmp_path: Path) -> None:
    report_file = tmp_path / "findings.json"
    report_file.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "rule_id": "aws-access-key-id",
                        "severity": "critical",
                        "entropy": 5.0,
                        "occurrences": 4,
                        "cloud_context": {"schema": "aws-cloudtrail", "actor": "IAM (alice)"},
                    },
                    {
                        "rule_id": "generic-token",
                        "severity": "low",
                        "entropy": 3.5,
                        "occurrences": 1,
                        "cloud_context": {"schema": "generic-json", "actor": "User (bob)"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    res_json = runner.invoke(
        app,
        [
            "query",
            'FIND findings WHERE severity >= "high" | SELECT rule_id, cloud.actor',
            "--input",
            str(report_file),
        ],
    )
    assert res_json.exit_code == 0
    payload = json.loads(res_json.output)
    assert payload["count"] == 1
    assert payload["results"][0]["rule_id"] == "aws-access-key-id"

    res_table = runner.invoke(
        app,
        [
            "query",
            "FIND findings | GROUP BY severity | SORT BY count DESC",
            "--input",
            str(report_file),
            "-f",
            "table",
        ],
    )
    assert res_table.exit_code == 0
    assert "critical" in res_table.output

    # 实时扫描 events 查询
    events_log = tmp_path / "cloudtrail.jsonl"
    events_log.write_text(
        json.dumps(
            {
                "eventVersion": "1.08",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "userIdentity": {"type": "IAMUser", "userName": "alice"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    res_events = runner.invoke(
        app,
        [
            "query",
            'FIND events WHERE cloud.schema == "aws-cloudtrail" AND cloud.action == "AssumeRole"',
            str(events_log),
        ],
    )
    assert res_events.exit_code == 0
    ev_payload = json.loads(res_events.output)
    assert ev_payload["count"] == 1

    # 语法错误返回退出码 2
    res_bad = runner.invoke(app, ["query", "BAD QUERY", "--input", str(report_file)])
    assert res_bad.exit_code == 2
