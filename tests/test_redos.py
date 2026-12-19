"""Phase 1 测试：静态 ReDoS 审计器与运行时护栏。"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from logspecter.cli import app
from logspecter.entropy import EntropyGate
from logspecter.redos import ReDoSReport, audit_regex, audit_rules, is_regex_safe
from logspecter.rules import Rule, RuleSet
from logspecter.scanner import Scanner, ScanOptions

runner = CliRunner()


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a+)+$",
        r"(\w+\s*)+",
        r"(a{1,100})+",
        r"(a|aa)+",
        r"(a|a.)+",
        r"([a-z]+|[a-z0-9]+)+",
        r"(?=(a+)+)a",
        r"(?:[^a]|[^b])+",
        r".*.*secret",
        r"\w+\w+",
        r"[a-z]+[a-z]+",
        r"(\w+)\1+",
    ],
)
def test_audit_regex_detects_redos_patterns(pattern: str) -> None:
    report = audit_regex(pattern)
    assert isinstance(report, ReDoSReport)
    assert not report.safe
    assert report.risk_score >= 65
    assert report.issues
    assert not is_regex_safe(pattern)
    assert report.to_dict()["safe"] is False


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bghp_[A-Za-z0-9]{36}\b",
        r"\bsk_live_[A-Za-z0-9]{24,}\b",
        r"(?:foo|bar)[0-9]{8,16}",
        r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
    ],
)
def test_audit_regex_accepts_safe_patterns(pattern: str) -> None:
    report = audit_regex(pattern)
    assert report.safe
    assert report.risk_score == 0
    assert report.issues == ()
    assert is_regex_safe(pattern)


def test_audit_regex_handles_invalid_syntax() -> None:
    report = audit_regex(r"[unclosed")
    assert not report.safe
    assert report.risk_score == 100
    assert any("invalid-regex" in issue for issue in report.issues)


def test_audit_rules_and_scanner_reject_unsafe_regex() -> None:
    bad_rule = Rule(
        id="evil-redos",
        name="Evil ReDoS",
        pattern=r"(a+)+$",
        entropy=EntropyGate(enabled=False),
    )
    good_rule = Rule(
        id="good-key",
        name="Good Key",
        pattern=r"TOK_[A-Z0-9]{16}",
        entropy=EntropyGate(enabled=False),
    )
    rs = RuleSet(rules=(bad_rule, good_rule))
    flagged = audit_rules(rs)
    assert list(flagged) == ["evil-redos"]

    # 默认兼容模式允许编译
    Scanner(rs, ScanOptions(reject_unsafe_regex=False))

    # 严格模式直接拒绝
    with pytest.raises(ValueError, match="ReDoS"):
        Scanner(rs, ScanOptions(reject_unsafe_regex=True))


def test_scanner_max_candidate_bytes_guardrail() -> None:
    rule = Rule(
        id="long-token",
        name="Long Token",
        pattern=r"TOK_[A-Za-z0-9]+",
        entropy=EntropyGate(enabled=False),
    )
    scanner = Scanner(RuleSet(rules=(rule,)), ScanOptions(max_candidate_bytes=32))
    short_line = b"token=TOK_AbCdEfGh12345678\n"
    long_line = b"token=TOK_" + b"A" * 200 + b"\n"

    hits_short = scanner.scan_line(short_line, source="<mem>", local_line=1, byte_offset=0)
    assert len(hits_short) == 1

    hits_long = scanner.scan_line(long_line, source="<mem>", local_line=2, byte_offset=0)
    assert hits_long == []
    assert scanner.counters.suppressed_reasons["candidate-too-long"] == 1


def test_cli_rules_validate_strict_redos(tmp_path: Path) -> None:
    unsafe_yaml = tmp_path / "unsafe.yaml"
    unsafe_yaml.write_text(
        """
version: 1
rules:
  - id: bad-nested
    name: Bad Nested
    severity: high
    pattern: '(a+)+$'
    entropy:
      enabled: false
""",
        encoding="utf-8",
    )
    res_warn = runner.invoke(app, ["rules", "validate", str(unsafe_yaml)])
    assert res_warn.exit_code == 0
    assert "ReDoS" in res_warn.output

    res_strict = runner.invoke(app, ["rules", "validate", str(unsafe_yaml), "--strict-redos"])
    assert res_strict.exit_code == 1
    assert "ReDoS" in res_strict.output

    safe_yaml = tmp_path / "safe.yaml"
    safe_yaml.write_text(
        """
version: 1
rules:
  - id: safe-tok
    name: Safe Tok
    severity: high
    pattern: 'MYTOK_[A-Z0-9]{16}'
    entropy:
      enabled: false
""",
        encoding="utf-8",
    )
    res_ok = runner.invoke(app, ["rules", "validate", str(safe_yaml), "--strict-redos"])
    assert res_ok.exit_code == 0
