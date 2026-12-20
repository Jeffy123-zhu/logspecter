"""规则库加载、校验与筛选测试。"""

from __future__ import annotations

import re

import pytest

from logspecter.findings import Confidence, Severity
from logspecter.rules import CompiledRule, Rule, RuleSet, RuleSyntaxError, load_ruleset

#: 由 scripts/import_gitleaks.py 机器导入的规则包名（上游不提供逐条样例）。
IMPORTED_PACK = "gitleaks"


class TestBuiltinRuleset:
    def test_loads_and_has_multiple_packs(self, ruleset: RuleSet) -> None:
        assert len(ruleset) >= 50
        assert {"aws", "gcp", "azure", "vendors", "generic", "database"} <= set(ruleset.packs)

    def test_all_patterns_compile_as_bytes(self, ruleset: RuleSet) -> None:
        for rule in ruleset:
            compiled = CompiledRule.build(rule)
            assert isinstance(compiled.regex.pattern, bytes)

    def test_rule_ids_are_unique_and_kebab_case(self, ruleset: RuleSet) -> None:
        ids = [rule.id for rule in ruleset]
        assert len(ids) == len(set(ids))
        for rule_id in ids:
            assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", rule_id), rule_id

    def test_capture_group_exists(self, ruleset: RuleSet) -> None:
        for rule in ruleset:
            if isinstance(rule.capture, int) and rule.capture == 0:
                continue
            compiled = CompiledRule.build(rule)
            if isinstance(rule.capture, int):
                assert compiled.regex.groups >= rule.capture, rule.id
            else:
                assert rule.capture in compiled.regex.groupindex, rule.id

    def test_every_rule_has_description_or_name(self, ruleset: RuleSet) -> None:
        for rule in ruleset:
            assert rule.name.strip(), rule.id

    def test_every_rule_has_a_positive_sample(self, ruleset: RuleSet) -> None:
        """手写规则必须同时补一条正样本，否则自检与回归测试覆盖不到它。

        ``gitleaks`` 包由 scripts/import_gitleaks.py 从上游机器导入，上游不提供逐条
        样例，因此不适用本门禁；它的结构不变量由
        :meth:`test_imported_pack_is_structurally_sound` 单独覆盖。
        """
        from logspecter.samples import POSITIVE_SAMPLES

        covered = {rule_id for rule_id, _payload in POSITIVE_SAMPLES}
        missing = sorted(
            rule.id for rule in ruleset if rule.id not in covered and rule.pack != IMPORTED_PACK
        )
        assert not missing, f"以下规则缺少正样本（见 src/logspecter/samples.py）: {missing}"

    def test_imported_pack_is_structurally_sound(self, ruleset: RuleSet) -> None:
        """机器导入的规则：每条都要有溯源链接，带关键词的必须打开强制门控。

        缺少 ``require_keyword`` 会放开上游正则里的通用分支（例如 sourcegraph 那条的
        ``|[a-fA-F0-9]{40}``），在日志里制造大量误报。
        """
        imported = [r for r in ruleset if r.pack == IMPORTED_PACK]
        assert imported, "gitleaks 包未加载"

        no_ref = sorted(r.id for r in imported if not r.references)
        assert not no_ref, f"导入规则缺少溯源链接: {no_ref[:10]}"

        ungated = sorted(r.id for r in imported if r.keywords and not r.require_keyword)
        assert not ungated, f"带关键词的导入规则未启用强制门控: {ungated[:10]}"

    def test_samples_reference_existing_rules(self, ruleset: RuleSet) -> None:
        from logspecter.samples import POSITIVE_SAMPLES

        known = {rule.id for rule in ruleset}
        unknown = sorted({rule_id for rule_id, _ in POSITIVE_SAMPLES} - known)
        assert not unknown, f"正样本引用了不存在的规则: {unknown}"

    def test_sorted_by_severity(self, ruleset: RuleSet) -> None:
        ranks = [rule.severity.rank for rule in ruleset]
        assert ranks == sorted(ranks)


class TestRuleFromDict:
    def test_minimal_rule(self) -> None:
        rule = Rule.from_dict({"id": "my-rule", "name": "My Rule", "pattern": "abc"})
        assert rule.severity is Severity.HIGH
        assert rule.confidence is Confidence.MEDIUM
        assert rule.enabled is True
        assert rule.examples_match == ()
        assert rule.examples_no_match == ()

    def test_rule_with_examples_loads_and_round_trips(self, tmp_path) -> None:
        yaml_file = tmp_path / "postman.yaml"
        yaml_file.write_text(
            "version: 1\n"
            "pack: custom\n"
            "rules:\n"
            "  - id: postman-api-key\n"
            "    name: Postman API Key\n"
            "    pattern: '\\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\\b'\n"
            "    capture: 1\n"
            "    examples:\n"
            "      match: ['POSTMAN_API_KEY=PMAK-{hex:24}-{hex:34}']\n"
            "      no_match: ['PMAK-short']\n",
            encoding="utf-8",
        )
        loaded = load_ruleset([yaml_file], include_builtin=False)
        rule = next(iter(loaded))
        assert rule.examples_match == ("POSTMAN_API_KEY=PMAK-{hex:24}-{hex:34}",)
        assert rule.examples_no_match == ("PMAK-short",)

        restored = Rule.from_dict(rule.to_dict())
        assert restored == rule
        assert restored.examples_match == rule.examples_match
        assert restored.examples_no_match == rule.examples_no_match

    @pytest.mark.parametrize(
        ("examples_payload", "expected_msg"),
        [
            ("not-a-dict", "examples 必须是映射"),
            ({"match": "POSTMAN_API_KEY=PMAK-123"}, "examples.match 必须是字符串列表"),
            ({"no_match": "PMAK-short"}, "examples.no_match 必须是字符串列表"),
            ({"bogus": ["abc"]}, "未知字段"),
            ({"match": [""]}, "非空字符串"),
            ({"no_match": ["   "]}, "非空字符串"),
            ({"match": [123]}, "非空字符串"),
            ({"match": ["key={unknown_kind:16}"]}, "占位符无效"),
            ({"match": ["key={hex:0}"]}, "占位符无效"),
        ],
    )
    def test_invalid_examples_rejected_with_rule_id_and_origin(
        self, examples_payload: object, expected_msg: str
    ) -> None:
        payload = {
            "id": "bad-example-rule",
            "name": "Bad Example Rule",
            "pattern": "abc",
            "examples": examples_payload,
        }
        with pytest.raises(RuleSyntaxError) as exc_info:
            Rule.from_dict(payload, origin="custom_rules.yaml")
        msg = str(exc_info.value)
        assert "bad-example-rule" in msg
        assert "custom_rules.yaml" in msg
        assert expected_msg in msg

    @pytest.mark.parametrize(
        ("payload", "message"),
        [
            ({"id": "x", "name": "n"}, "缺少必填字段"),
            ({"id": "Bad_ID", "name": "n", "pattern": "a"}, "不合法"),
            ({"id": "x", "name": "n", "pattern": "([a-"}, "无法编译"),
            ({"id": "x", "name": "n", "pattern": "a", "bogus": 1}, "未知字段"),
            ({"id": "x", "name": "n", "pattern": "a", "capture": 1.5}, "capture"),
            (
                {"id": "x", "name": "n", "pattern": "a", "entropy": {"wat": 1}},
                "entropy 配置错误",
            ),
        ],
    )
    def test_invalid_payloads(self, payload: dict, message: str) -> None:
        with pytest.raises(RuleSyntaxError, match=message):
            Rule.from_dict(payload)

    def test_round_trip_through_dict(self, ruleset: RuleSet) -> None:
        for rule in ruleset:
            restored = Rule.from_dict(rule.to_dict())
            assert restored == rule


class TestExpandPlaceholders:
    @pytest.mark.parametrize(
        ("placeholder", "length", "allowed_chars"),
        [
            ("{hex:24}", 24, set("0123456789abcdef")),
            (
                "{alnum:32}",
                32,
                set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
            ),
            ("{upper_num:16}", 16, set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
            (
                "{b64:40}",
                40,
                set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"),
            ),
            (
                "{b64url:35}",
                35,
                set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"),
            ),
        ],
    )
    def test_length_and_alphabet_per_placeholder(
        self, placeholder: str, length: int, allowed_chars: set[str]
    ) -> None:
        import random

        from logspecter.samples import expand_placeholders

        expanded = expand_placeholders(f"prefix-{placeholder}-suffix", random.Random(42))
        assert expanded.startswith("prefix-")
        assert expanded.endswith("-suffix")
        token = expanded[len("prefix-") : -len("-suffix")]
        assert len(token) == length
        assert set(token) <= allowed_chars

    def test_same_seed_produces_same_output(self) -> None:
        import random

        from logspecter.samples import expand_placeholders

        template = "POSTMAN_API_KEY=PMAK-{hex:24}-{hex:34} extra={b64url:28}"
        first = expand_placeholders(template, random.Random(20260901))
        second = expand_placeholders(template, random.Random(20260901))
        different = expand_placeholders(template, random.Random(20260902))
        assert first == second
        assert first != different

    def test_text_without_placeholders_unchanged(self) -> None:
        import random

        from logspecter.samples import expand_placeholders

        rng = random.Random(7)
        state_before = rng.getstate()
        raw = '{"msg": "PMAK-short", "env": "${AWS_SECRET_ACCESS_KEY}"}'
        assert expand_placeholders(raw, rng) == raw
        assert rng.getstate() == state_before

    @pytest.mark.parametrize(
        "bad_template",
        [
            "token={unknown:16}",
            "token={upper-num:16}",
            "token={hex:0}",
            "token={hex:-5}",
            "token={hex:abc}",
            "token={hex:}",
        ],
    )
    def test_invalid_placeholder_raises_value_error(self, bad_template: str) -> None:
        import random

        from logspecter.samples import expand_placeholders

        with pytest.raises(ValueError):
            expand_placeholders(bad_template, random.Random(1))


class TestRuleSetSelection:
    def test_filter_by_pack(self, ruleset: RuleSet) -> None:
        selected = ruleset.select(packs=["aws"])
        assert selected.rules
        assert {r.pack for r in selected} == {"aws"}

    def test_filter_by_tag(self, ruleset: RuleSet) -> None:
        selected = ruleset.select(tags=["github"])
        assert selected.rules
        assert all("github" in r.tags for r in selected)

    def test_min_severity(self, ruleset: RuleSet) -> None:
        selected = ruleset.select(min_severity=Severity.HIGH)
        assert all(r.severity.rank <= Severity.HIGH.rank for r in selected)

    def test_exclude_rule(self, ruleset: RuleSet) -> None:
        selected = ruleset.select(exclude=["aws-access-key-id"])
        assert all(r.id != "aws-access-key-id" for r in selected)

    def test_wildcard_selector(self, ruleset: RuleSet) -> None:
        selected = ruleset.select(include=["aws-*"])
        assert selected.rules
        assert all(r.id.startswith("aws-") for r in selected)

    def test_include_enables_default_off_rule(self, ruleset: RuleSet) -> None:
        selected = ruleset.select(include=["generic-high-entropy-token"])
        assert [r.id for r in selected.enabled_rules()] == ["generic-high-entropy-token"]

    def test_enable_all(self, ruleset: RuleSet) -> None:
        assert len(ruleset.select(enable_all=True).enabled_rules()) == len(ruleset)

    def test_pack_selector_prefix(self, ruleset: RuleSet) -> None:
        selected = ruleset.select(include=["pack:vendors"])
        assert selected.rules
        assert {r.pack for r in selected.enabled_rules()} == {"vendors"}


class TestCustomRuleFiles:
    def test_user_rule_overrides_builtin(self, tmp_path) -> None:
        override = tmp_path / "override.yaml"
        override.write_text(
            "version: 1\npack: custom\nrules:\n"
            "  - id: aws-access-key-id\n"
            "    name: Overridden\n"
            "    pattern: 'ZZZZ'\n"
            "    severity: low\n",
            encoding="utf-8",
        )
        merged = load_ruleset([override])
        rule = next(r for r in merged if r.id == "aws-access-key-id")
        assert rule.name == "Overridden"
        assert rule.severity is Severity.LOW

    def test_defaults_section_is_applied(self, tmp_path) -> None:
        path = tmp_path / "pack.yaml"
        path.write_text(
            "version: 1\npack: t\ndefaults:\n  severity: low\n  entropy:\n    min_entropy: 2.0\n"
            "rules:\n"
            "  - id: r-one\n    name: One\n    pattern: 'aaa'\n"
            "  - id: r-two\n    name: Two\n    pattern: 'bbb'\n    entropy:\n      min_length: 4\n",
            encoding="utf-8",
        )
        rules = {r.id: r for r in load_ruleset([path], include_builtin=False)}
        assert rules["r-one"].severity is Severity.LOW
        assert rules["r-one"].entropy.min_entropy == 2.0
        # 条目级 entropy 应与 defaults 合并而不是整体覆盖
        assert rules["r-two"].entropy.min_entropy == 2.0
        assert rules["r-two"].entropy.min_length == 4

    def test_missing_path_raises(self, tmp_path) -> None:
        with pytest.raises(RuleSyntaxError, match="规则路径不存在"):
            load_ruleset([tmp_path / "nope.yaml"])

    def test_bad_yaml_raises(self, tmp_path) -> None:
        path = tmp_path / "bad.yaml"
        path.write_text("version: 1\nrules: not-a-list\n", encoding="utf-8")
        with pytest.raises(RuleSyntaxError, match="缺少 rules 列表"):
            load_ruleset([path], include_builtin=False)

    def test_unsupported_version_raises(self, tmp_path) -> None:
        path = tmp_path / "v9.yaml"
        path.write_text("version: 9\nrules: []\n", encoding="utf-8")
        with pytest.raises(RuleSyntaxError, match="不支持的 version"):
            load_ruleset([path], include_builtin=False)

    def test_directory_is_walked(self, tmp_path) -> None:
        (tmp_path / "a.yaml").write_text(
            "version: 1\nrules:\n  - id: a-one\n    name: A\n    pattern: 'aaa'\n",
            encoding="utf-8",
        )
        (tmp_path / "b.yml").write_text(
            "version: 1\nrules:\n  - id: b-one\n    name: B\n    pattern: 'bbb'\n",
            encoding="utf-8",
        )
        ids = {r.id for r in load_ruleset([tmp_path], include_builtin=False)}
        assert ids == {"a-one", "b-one"}


class TestRuleSetSerialization:
    def test_ruleset_round_trip(self, ruleset: RuleSet) -> None:
        restored = RuleSet.from_dict(ruleset.to_dict())
        assert [r.id for r in restored] == [r.id for r in ruleset]

    def test_ruleset_is_picklable(self, ruleset: RuleSet) -> None:
        import pickle

        restored = pickle.loads(pickle.dumps(ruleset))
        assert len(restored) == len(ruleset)


class TestPrefilterRegression:
    def test_same_line_prefix_literal_does_not_skip_real_redis_uri(self, ruleset: RuleSet) -> None:
        from logspecter.scanner import Scanner

        secret = "K9xM4pQ7" + "vR2wZ8nL5tY3bF6h"
        line = (
            f"2026-12-19 INFO bindu: x402 nonce store: Redis backend "
            f"(redis://default:{secret}@127.0.0.1:6379/0)\n"
        ).encode()
        chunk = Scanner(ruleset).scan_chunk(line, source="bindu.log")
        hits = [f for f in chunk.findings if f.rule_id == "db-connection-uri-password"]
        assert len(hits) == 1

    def test_empty_username_redis_uri_is_detected_once(self, ruleset: RuleSet) -> None:
        from logspecter.scanner import Scanner

        secret = "K9xM4pQ7" + "vR2wZ8nL5tY3bF6h"
        line = f"INFO connected to redis://:{secret}@127.0.0.1:6379/0\n".encode()
        chunk = Scanner(ruleset).scan_chunk(line, source="bindu.log")
        hits = [f for f in chunk.findings if f.rule_id == "db-connection-uri-password"]
        assert len(hits) == 1
