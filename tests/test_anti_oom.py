"""Phase 1 测试：流式防 OOM（无换行巨行、压缩炸弹、分组上界）。"""

from __future__ import annotations

import gzip
import io
from pathlib import Path

import pytest

from logspecter import engine, ingest
from logspecter.entropy import EntropyGate
from logspecter.findings import Finding, Severity
from logspecter.ingest import CompressionBombError
from logspecter.rules import Rule, RuleSet


def test_plan_ranges_caps_newline_less_pathological_file(tmp_path: Path) -> None:
    blob = tmp_path / "no_newlines.log"
    blob.write_bytes(b"X" * 5000)

    ranges = ingest.plan_ranges(blob, chunk_size=1000, max_line_scan=500)
    # 每块最多 chunk_size + max_line_scan = 1500 字节，绝不会把整个文件合成 1 块
    assert len(ranges) >= 4
    assert all(r.size <= 1500 for r in ranges)
    assert ranges[0].start == 0
    assert ranges[-1].end == 5000


def test_iter_stream_blocks_enforces_max_decompressed_bytes() -> None:
    stream = io.BytesIO(b"line\n" * 500)
    with pytest.raises(CompressionBombError, match="解压体积超过上限"):
        list(
            ingest.iter_stream_blocks(
                stream,
                block_size=256,
                max_decompressed_bytes=1024,
            )
        )


def test_iter_stream_blocks_enforces_compression_ratio() -> None:
    # 模拟 2 MiB 全零解压流但压缩文件仅 2 KiB（膨胀比 > 1000x）
    stream = io.BytesIO(b"0" * (2 * 1024 * 1024))
    with pytest.raises(CompressionBombError, match="压缩膨胀比异常"):
        list(
            ingest.iter_stream_blocks(
                stream,
                block_size=256 * 1024,
                max_compression_ratio=100.0,
                compressed_size=2048,
            )
        )


def test_engine_scan_handles_gzip_bomb_gracefully(tmp_path: Path) -> None:
    bomb = tmp_path / "bomb.log.gz"
    with gzip.open(bomb, "wb") as gz:
        gz.write(b"0" * (2 * 1024 * 1024))

    rule = Rule(
        id="tok",
        name="Tok",
        pattern=r"TOK_[A-Z0-9]{16}",
        entropy=EntropyGate(enabled=False),
    )
    cfg = engine.ScanConfig(
        ruleset=RuleSet(rules=(rule,)),
        chunk_size=256 * 1024,
        max_compression_ratio=50.0,
    )
    result = engine.scan([str(bomb)], cfg, workers=1)
    assert any("CompressionBombError" in err for err in result.errors)


def test_group_findings_enforces_max_groups() -> None:
    findings = [
        Finding(
            rule_id="r1",
            rule_name="R1",
            severity=Severity.HIGH,
            secret=f"SECRET_{i:04d}_XYZ",
            source="a.log",
            line=i + 1,
            byte_offset=i * 20,
        )
        for i in range(20)
    ]
    # 再追加一条已存在密钥的重复命中，确认仍会累加 occurrences
    findings.append(
        Finding(
            rule_id="r1",
            rule_name="R1",
            severity=Severity.HIGH,
            secret="SECRET_0000_XYZ",
            source="a.log",
            line=99,
            byte_offset=2000,
        )
    )
    groups = engine.group_findings(findings, max_groups=5)
    assert len(groups) == 5
    first_secret_group = next(g for g in groups if g.representative.secret == "SECRET_0000_XYZ")
    assert first_secret_group.occurrences == 2


def test_engine_scan_marks_truncated_when_max_groups_hit(tmp_path: Path) -> None:
    log_file = tmp_path / "many.log"
    lines = [f"key=TOK_{i:02d}A9X7B3C5D8E2F4\n" for i in range(12)]
    log_file.write_text("".join(lines), encoding="utf-8")

    rule = Rule(
        id="tok-num",
        name="Tok Num",
        pattern=r"TOK_[A-Z0-9]{16}",
        entropy=EntropyGate(enabled=False),
    )
    cfg = engine.ScanConfig(ruleset=RuleSet(rules=(rule,)), max_groups=4)
    result = engine.scan([str(log_file)], cfg, workers=1)
    assert len(result.groups) == 4
    assert result.stats.truncated is True
