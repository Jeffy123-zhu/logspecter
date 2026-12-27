#!/usr/bin/env python3
"""Convert the gitleaks rule set into a LogSpecter YAML pack.

gitleaks (github.com/gitleaks/gitleaks) is MIT licensed; the converted pack keeps the upstream
rule ids and a pointer back to the source so attribution is preserved.

Conversion decisions:
  * RE2-only constructs that Python ``re`` lacks are rewritten (``\\z`` -> ``\\Z``).
  * gitleaks has no severity/confidence model: rules whose id/description mention a provider
    secret get ``high``, generic/entropy-only detectors get ``medium`` and ``enabled: false``
    so they never fire by default (they are high-noise without a vendor context).
  * Rules whose id already exists in the built-in packs are skipped to avoid override surprises.
"""
from __future__ import annotations

import json
import re
import sys
import tomllib
import urllib.request
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent.parent / "src" / "logspecter" / "rules"
UPSTREAM = "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml"
OUT = RULES_DIR / "gitleaks.yaml"

# ids that LogSpecter already ships — skip anything that would shadow them
NOISE_HINTS = ("generic", "entropy", "high-entropy", "secret-keyword")


def load_upstream() -> dict:
    req = urllib.request.Request(UPSTREAM, headers={"User-Agent": "logspecter-rule-import"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return tomllib.loads(resp.read().decode("utf-8"))


def existing_ids() -> set[str]:
    ids: set[str] = set()
    for f in RULES_DIR.glob("*.yaml"):
        if f.name == OUT.name:
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*-\s+id:\s*(\S+)", line)
            if m:
                ids.add(m.group(1).strip("'\""))
    return ids


_INLINE_FLAGS = re.compile(r"\(\?([aiLmsux]+)\)")

#: RE2 支持 POSIX 字符类（``[[:alnum:]]``），Python ``re`` 不支持，会把内层 ``[``
#: 当成嵌套集合（FutureWarning）并得到错误语义。逐个映射成等价的显式集合。
_POSIX_CLASSES = {
    "[[:alnum:]]": "[a-zA-Z0-9]",
    "[[:alpha:]]": "[a-zA-Z]",
    "[[:digit:]]": "[0-9]",
    "[[:xdigit:]]": "[0-9a-fA-F]",
    "[[:lower:]]": "[a-z]",
    "[[:upper:]]": "[A-Z]",
    "[[:space:]]": r"\s",
    "[[:blank:]]": r"[ \t]",
    "[[:word:]]": r"\w",
    "[[:punct:]]": r"[^\w\s]",
    "[[:cntrl:]]": r"[\x00-\x1f\x7f]",
    "[[:print:]]": r"[\x20-\x7e]",
    "[[:graph:]]": r"[\x21-\x7e]",
}


def to_python_regex(pattern: str) -> str:
    """RE2 -> Python re 的改写。

    三处差异需要处理：
      1. RE2 允许内联标志组 (``(?i)``) 出现在任意位置，Python 只接受出现在最前面。
         这里把所有内联标志抽出来合并成一个前缀组；对凭据检测来说「整条模式忽略大小写」
         与「局部忽略大小写」的差异可以接受，而且这些规则都有关键词闸门兜底。
      2. POSIX 字符类 (``[[:alnum:]]``) Python 不支持，映射成显式字符集。
      3. RE2 的 ``\\z``（文本结尾）在 Python 里是 ``\\Z``。
    """
    pattern = pattern.replace(r"\z", r"\Z")
    for posix, python in _POSIX_CLASSES.items():
        pattern = pattern.replace(posix, python)
    flags: set[str] = set()
    for group in _INLINE_FLAGS.findall(pattern):
        flags.update(group)
    if flags:
        pattern = _INLINE_FLAGS.sub("", pattern)
        prefix = "(?" + "".join(sorted(flags)) + ")"
        if not pattern.startswith(prefix):
            pattern = prefix + pattern
    return pattern


def yaml_quote(value: str) -> str:
    """安全的单行 YAML 标量：统一用单引号并把内部单引号翻倍。"""
    return "'" + value.replace("'", "''") + "'"


def classify(rule: dict) -> tuple[str, str, bool]:
    rid = (rule.get("id") or "").lower()
    desc = (rule.get("description") or "").lower()
    blob = rid + " " + desc
    if any(h in rid for h in NOISE_HINTS):
        return "medium", "low", False
    if "private-key" in blob or "private key" in blob:
        return "critical", "high", True
    if any(k in blob for k in ("password", "credential", "token", "secret", "api key", "apikey")):
        return "high", "medium", True
    return "medium", "medium", True


def main() -> int:
    print(f"fetching {UPSTREAM}")
    doc = load_upstream()
    upstream_rules = doc.get("rules") or []
    print(f"upstream rules: {len(upstream_rules)}")

    have = existing_ids()
    print(f"built-in ids already present: {len(have)}")

    lines: list[str] = [
        "# Generated from gitleaks (github.com/gitleaks/gitleaks, MIT License).",
        "# Upstream rule ids are preserved; regenerate with scripts/import_gitleaks.py.",
        "version: 1",
        "pack: gitleaks",
        "",
        "rules:",
    ]
    skipped_dup = 0
    skipped_bad = 0
    written = 0

    for rule in upstream_rules:
        rid = (rule.get("id") or "").strip()
        raw = rule.get("regex")
        if not rid or not raw:
            skipped_bad += 1
            continue
        if rid in have:
            skipped_dup += 1
            continue
        pattern = to_python_regex(raw)
        try:
            import warnings

            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                re.compile(pattern)
        except re.error as exc:
            print(f"  skip {rid}: python re rejects pattern ({exc})")
            skipped_bad += 1
            continue

        severity, confidence, enabled = classify(rule)
        description = (rule.get("description") or rid).strip().replace("\n", " ")
        keywords = rule.get("keywords") or []
        entropy = rule.get("entropy")
        tags = ["gitleaks"] + [t for t in (rid.split("-")[0],) if t]

        lines.append(f"  - id: {yaml_quote(rid)}")
        lines.append(f"    name: {yaml_quote(description[:120])}")
        lines.append(f"    description: {yaml_quote(description[:400])}")
        lines.append(f"    severity: {severity}")
        lines.append(f"    confidence: {confidence}")
        if not enabled:
            lines.append("    enabled: false")
        lines.append(f"    pattern: {yaml_quote(pattern)}")
        lines.append("    capture: 0")
        if entropy is not None:
            lines.append("    entropy:")
            lines.append("      enabled: true")
            # gitleaks 的熵阈值作用在捕获值上；这里同时放开长度下限，
            # 避免正则已经限定的长度被二次过滤（正则才是权威约束）
            lines.append(f"      min_entropy: {float(entropy)}")
            lines.append("      min_length: 0")
        else:
            lines.append("    entropy:")
            lines.append("      enabled: false")
        if keywords:
            kw = ", ".join(yaml_quote(str(k).lower()[:40]) for k in keywords[:8])
            lines.append(f"    keywords: [{kw}]")
            # gitleaks 把 keywords 当作硬性前置条件：没有关键词就不算命中。
            # 缺失这个开关会放开正则里「通用分支」（例如 sourcegraph 那条的
            # `|[a-fA-F0-9]{40}`），在日志里制造大量误报。
            lines.append("    require_keyword: true")
        lines.append(f"    tags: [{', '.join(tags)}]")
        lines.append("    references:")
        lines.append("      - https://github.com/gitleaks/gitleaks")
        lines.append("")
        written += 1

    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nwrote {OUT}")
    print(f"  converted : {written}")
    print(f"  skipped (duplicate of built-in): {skipped_dup}")
    print(f"  skipped (malformed): {skipped_bad}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
