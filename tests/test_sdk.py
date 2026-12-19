"""Phase 1 测试：Plugin SDK 协议、注册表、隔离执行与 CLI 集成。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from logspecter import cloud, engine, report
from logspecter.cli import app
from logspecter.entropy import EntropyGate
from logspecter.findings import Finding, Severity
from logspecter.rules import Rule, RuleSet
from logspecter.sdk import (
    SDK_API_VERSION,
    PluginLoadError,
    PluginMeta,
    PluginRegistry,
    ValidationVerdict,
)

runner = CliRunner()


@pytest.fixture(autouse=True)
def _cleanup_custom_schemas():
    cloud.clear_custom_schema_extractors()
    yield
    cloud.clear_custom_schema_extractors()


class _DemoRulePlugin:
    meta = PluginMeta(name="demo-rules", version="1.0.0", description="custom rule")

    def load_rules(self) -> list[Rule]:
        return [
            Rule(
                id="demo-acme-key",
                name="Demo Acme Key",
                pattern=r"ACME_[A-Z0-9]{16}",
                severity=Severity.CRITICAL,
                entropy=EntropyGate(enabled=False),
            )
        ]


class _DemoSchemaPlugin:
    meta = PluginMeta(name="demo-schema", version="1.0.0")
    schema_name = "acme-audit"

    def matches(self, record: dict[str, Any]) -> bool:
        return record.get("vendor") == "acme"

    def extract(self, record: dict[str, Any]) -> dict[str, str]:
        return {
            "schema": self.schema_name,
            "actor": f"AcmeUser ({record.get('who', 'unknown')})",
            "action": str(record.get("op", "")),
        }


class _DemoValidatorPlugin:
    meta = PluginMeta(name="demo-validator", version="1.0.0")

    def validate(self, finding: Finding) -> ValidationVerdict:
        if "IGNORE" in finding.secret:
            return ValidationVerdict(keep=False)
        return ValidationVerdict(
            keep=True,
            confidence_delta=0.1,
            evidence=("acme-checksum-ok",),
        )


class _DemoExporterPlugin:
    meta = PluginMeta(name="demo-exporter", version="1.0.0")
    format_name = "acme-txt"

    def render(self, result: Any, *, include_secret: bool = False) -> str:
        return f"ACME_COUNT={len(result.groups)}"


def test_registry_validation_errors() -> None:
    reg = PluginRegistry()

    with pytest.raises(PluginLoadError, match="PluginMeta"):
        reg.register(object())

    class _BadVer:
        meta = PluginMeta(name="bad-ver", api_version=SDK_API_VERSION + 99)

        def load_rules(self) -> list[Rule]:
            return []

    with pytest.raises(PluginLoadError, match="API 版本不兼容"):
        reg.register(_BadVer())

    class _NoProto:
        meta = PluginMeta(name="no-proto")

    with pytest.raises(PluginLoadError, match="未实现任何已知协议"):
        reg.register(_NoProto())

    reg.register(_DemoRulePlugin())
    with pytest.raises(PluginLoadError, match="重复"):
        reg.register(_DemoRulePlugin())


def test_registry_full_pipeline_integration(tmp_path: Path) -> None:
    reg = PluginRegistry()
    reg.register(_DemoRulePlugin())
    reg.register(_DemoSchemaPlugin())
    reg.register(_DemoValidatorPlugin())
    reg.register(_DemoExporterPlugin())

    log_file = tmp_path / "acme.jsonl"
    records = [
        {"vendor": "acme", "who": "bob", "op": "CreateToken", "tok": "ACME_1234567890ABCDEF"},
        {"vendor": "acme", "who": "bob", "op": "IgnoreMe", "tok": "ACME_IGNORE0000000000"},
    ]
    log_file.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    ruleset = RuleSet(rules=tuple(reg.collect_rules()))
    cfg = engine.ScanConfig(ruleset=ruleset)
    result = engine.scan([str(log_file)], cfg, workers=1, registry=reg)

    assert len(result.groups) == 1
    finding = result.groups[0].representative
    assert finding.rule_id == "demo-acme-key"
    assert finding.cloud_context["schema"] == "acme-audit"
    assert finding.cloud_context["actor"] == "AcmeUser (bob)"
    assert "acme-checksum-ok" in finding.evidence

    rendered = report.export(result, "acme-txt", registry=reg)
    assert rendered == "ACME_COUNT=1"
    assert len(reg.describe()) == 4


def test_validator_fault_isolation() -> None:
    class _CrashValidator:
        meta = PluginMeta(name="crash-validator")

        def validate(self, finding: Finding) -> ValidationVerdict:
            raise RuntimeError("boom")

    finding = Finding(
        rule_id="r1",
        rule_name="R1",
        severity=Severity.HIGH,
        secret="SECRET_VAL_123456",
        source="a.log",
        line=1,
        byte_offset=0,
    )

    reg_lenient = PluginRegistry(strict=False)
    reg_lenient.register(_CrashValidator())
    kept, errs = reg_lenient.apply_validators([finding])
    assert len(kept) == 1
    assert any("boom" in e for e in errs)

    reg_strict = PluginRegistry(strict=True)
    reg_strict.register(_CrashValidator())
    with pytest.raises(PluginLoadError, match="boom"):
        reg_strict.apply_validators([finding])


def test_load_file_and_cli_plugins_commands(tmp_path: Path) -> None:
    plugin_file = tmp_path / "my_plugin.py"
    plugin_file.write_text(
        """
from logspecter.entropy import EntropyGate
from logspecter.findings import Severity
from logspecter.rules import Rule
from logspecter.sdk import PluginMeta

class MyPlugin:
    meta = PluginMeta(name="file-plugin", version="0.2.0", description="from file")
    format_name = "short-summary"

    def load_rules(self):
        return [
            Rule(
                id="file-custom-tok",
                name="File Custom Tok",
                pattern=r"FTOK_[A-Z0-9]{16}",
                severity=Severity.HIGH,
                entropy=EntropyGate(enabled=False),
            )
        ]

    def render(self, result, *, include_secret=False):
        return f"FOUND={len(result.groups)}"

PLUGIN = MyPlugin()
""",
        encoding="utf-8",
    )

    log_file = tmp_path / "sample.log"
    log_file.write_text("auth=FTOK_Q9W4E7R2T8Y5U3P6\n", encoding="utf-8")

    res_list = runner.invoke(app, ["plugins", "list", "--plugin", str(plugin_file)])
    assert res_list.exit_code == 0
    assert "file-plugin" in res_list.output

    res_check = runner.invoke(app, ["plugins", "check", "--plugin", str(plugin_file)])
    assert res_check.exit_code == 0
    assert "插件契约通过" in res_check.output

    res_scan = runner.invoke(
        app,
        [
            "scan",
            str(log_file),
            "--no-builtin-rules",
            "--plugin",
            str(plugin_file),
            "-f",
            "short-summary",
            "-j",
            "1",
            "--quiet",
        ],
    )
    assert res_scan.exit_code == 1
    assert "FOUND=1" in res_scan.output


def test_load_file_variants_and_errors(tmp_path: Path) -> None:
    reg = PluginRegistry(strict=False)

    with pytest.raises(PluginLoadError, match="不存在"):
        reg.load_file(tmp_path / "missing.py")

    empty_mod = tmp_path / "empty.py"
    empty_mod.write_text("X = 1\n", encoding="utf-8")
    with pytest.raises(PluginLoadError, match="未定义"):
        reg.load_file(empty_mod)

    hook_mod = tmp_path / "hook_plugin.py"
    hook_mod.write_text(
        """
from logspecter.sdk import PluginMeta

class P:
    meta = PluginMeta(name="hook-exporter")
    format_name = "hookfmt"
    def render(self, result, *, include_secret=False):
        return "HOOK_OK"

def register(registry):
    registry.register(P())
""",
        encoding="utf-8",
    )
    loaded = reg.load_file(hook_mod)
    assert len(loaded) == 1
    assert reg.get_exporter("hookfmt") is not None

    list_mod = tmp_path / "list_plugin.py"
    list_mod.write_text(
        """
from logspecter.sdk import PluginMeta

class BadRuleProvider:
    meta = PluginMeta(name="bad-provider")
    def load_rules(self):
        raise ValueError("rule boom")

PLUGINS = [BadRuleProvider()]
""",
        encoding="utf-8",
    )
    reg.load_file(list_mod)
    assert reg.collect_rules() == []
    assert any("rule boom" in e for e in reg.errors)

