"""可复现的扫描器对比压测套件：LogSpecter vs Gitleaks vs TruffleHog。

复用 :mod:`bench.generate_corpus` 的确定性种子语料与 ``.truth.jsonl`` 真值清单，
在同一语料目录上对比：
- 吞吐量（MiB/s）与耗时
- 峰值常驻内存（Peak RSS MiB）
- 召回率 / 精确率 / F1（按 ``(file, line)`` 与 ``secret_sha256`` 匹配真值）
- ReDoS 诱饵长行抗回溯耗时

本机未安装 ``gitleaks`` 或 ``trufflehog`` 时自动标注 ``skipped``，绝不阻塞压测执行。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# 允许直接 `python bench/compare_scanners.py` 运行
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "src"))

from bench.generate_corpus import CORPUS_FILES, generate_corpus  # noqa: E402

from logspecter import engine, sysinfo  # noqa: E402
from logspecter.rules import load_ruleset  # noqa: E402
from logspecter.scanner import ScanOptions  # noqa: E402

__all__ = [
    "ScannerScore",
    "compute_metrics",
    "parse_detect_secrets_json",
    "parse_gitleaks_json",
    "parse_trufflehog_jsonl",
    "render_markdown",
    "run_comparison",
]


@dataclass(slots=True)
class ScannerScore:
    """单个扫描器的压测与准确率成绩单。"""

    tool: str
    version: str
    status: str  # "ok" | "skipped" | "error"
    elapsed_seconds: float = 0.0
    throughput_mib_s: float = 0.0
    peak_rss_mib: float | None = None
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    redos_trap_ms: float | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "status": self.status,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "throughput_mib_s": round(self.throughput_mib_s, 2),
            "peak_rss_mib": round(self.peak_rss_mib, 2) if self.peak_rss_mib is not None else None,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "redos_trap_ms": round(self.redos_trap_ms, 2)
            if self.redos_trap_ms is not None
            else None,
            "note": self.note,
        }


def compute_metrics(
    truth_locations: set[tuple[str, int]],
    detected_locations: set[tuple[str, int]],
) -> tuple[int, int, int, float, float, float]:
    """按 ``(filename, line)`` 计算 TP / FP / FN / Precision / Recall / F1。"""
    tp = len(truth_locations & detected_locations)
    fp = len(detected_locations - truth_locations)
    fn = len(truth_locations - detected_locations)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return tp, fp, fn, precision, recall, f1


def load_truth(corpus_dir: Path) -> tuple[set[tuple[str, int]], set[str]]:
    """读取语料目录下的所有 ``.truth.jsonl`` 真值定位与哈希集合。"""
    locations: set[tuple[str, int]] = set()
    hashes: set[str] = set()
    for name in CORPUS_FILES:
        truth_file = corpus_dir / f"{name}.truth.jsonl"
        if not truth_file.is_file():
            continue
        for line in truth_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            locations.add((name, int(row["line"])))
            hashes.add(str(row["secret_sha256"]))
    return locations, hashes


def parse_gitleaks_json(raw: str) -> set[tuple[str, int]]:
    """解析 Gitleaks JSON 报告为 ``(basename, line)`` 集合。"""
    if not raw.strip():
        return set()
    data = json.loads(raw)
    if not isinstance(data, list):
        return set()
    out: set[tuple[str, int]] = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        file_name = Path(str(item.get("File", ""))).name
        line = int(item.get("StartLine", 0) or 0)
        if file_name and line > 0 and not file_name.endswith(".truth.jsonl"):
            out.add((file_name, line))
    return out


def parse_trufflehog_jsonl(raw: str) -> set[tuple[str, int]]:
    """解析 TruffleHog ``--json``（NDJSON）输出为 ``(basename, line)`` 集合。"""
    out: set[tuple[str, int]] = set()
    for line in raw.splitlines():
        text = line.strip()
        if not text or not text.startswith("{"):
            continue
        try:
            row = json.loads(text)
        except json.JSONDecodeError:
            continue
        fs_meta = (
            row.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
            if isinstance(row.get("SourceMetadata"), dict)
            else {}
        )
        file_name = Path(str(fs_meta.get("file", ""))).name
        line_no = int(fs_meta.get("line", 0) or 0)
        if file_name and line_no > 0 and not file_name.endswith(".truth.jsonl"):
            out.add((file_name, line_no))
    return out


def parse_detect_secrets_json(raw: str) -> set[tuple[str, int]]:
    """解析 Yelp ``detect-secrets scan`` JSON 输出为 ``(basename, line)`` 集合。"""
    if not raw.strip():
        return set()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return set()
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, dict):
        return set()
    out: set[tuple[str, int]] = set()
    for rel_path, items in results.items():
        file_name = Path(str(rel_path)).name
        if not file_name or file_name.endswith(".truth.jsonl") or not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            line_no = int(item.get("line_number", 0) or 0)
            if line_no > 0:
                out.add((file_name, line_no))
    return out


def _detect_binary_version(binary: str, version_args: Sequence[str]) -> str | None:
    if shutil.which(binary) is None:
        return None
    try:
        proc = subprocess.run(
            [binary, *version_args],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:80] if out else "installed"
    except Exception:
        return "installed"


def _run_logspecter(
    corpus_dir: Path,
    truth_locations: set[tuple[str, int]],
    total_bytes: int,
    *,
    workers: int,
    redos_trap_file: Path | None,
) -> ScannerScore:
    from logspecter import __version__

    targets = [str(corpus_dir / name) for name in CORPUS_FILES if (corpus_dir / name).is_file()]
    ruleset = load_ruleset()
    cfg = engine.ScanConfig(ruleset=ruleset, options=ScanOptions())

    t0 = time.perf_counter()
    res = engine.scan(targets, cfg, workers=workers)
    elapsed = time.perf_counter() - t0

    detected: set[tuple[str, int]] = set()
    for grp in res.groups:
        rep = grp.representative
        detected.add((Path(rep.source).name, rep.line))
        for loc in grp.extra_locations:
            # loc 形如 path:line 或 path:line:col 或 path:line → json_path
            head = loc.split(" → ", 1)[0]
            parts = head.rsplit(":", 2)
            if len(parts) >= 2 and parts[-1].isdigit():
                detected.add((Path(parts[0]).name, int(parts[-1])))

    tp, fp, fn, prec, rec, f1 = compute_metrics(truth_locations, detected)
    peak_rss = res.stats.peak_rss_max_process or sysinfo.peak_rss()
    rss_mib = peak_rss / (1024 * 1024) if peak_rss else None

    redos_ms: float | None = None
    if redos_trap_file is not None and redos_trap_file.is_file():
        rt0 = time.perf_counter()
        engine.scan([str(redos_trap_file)], cfg, workers=1)
        redos_ms = (time.perf_counter() - rt0) * 1000.0

    throughput = (total_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
    return ScannerScore(
        tool="logspecter",
        version=__version__,
        status="ok",
        elapsed_seconds=elapsed,
        throughput_mib_s=throughput,
        peak_rss_mib=rss_mib,
        tp=tp,
        fp=fp,
        fn=fn,
        precision=prec,
        recall=rec,
        f1=f1,
        redos_trap_ms=redos_ms,
    )


def _run_gitleaks(
    corpus_dir: Path,
    truth_locations: set[tuple[str, int]],
    total_bytes: int,
) -> ScannerScore:
    ver = _detect_binary_version("gitleaks", ["version"])
    if ver is None:
        return ScannerScore(
            tool="gitleaks",
            version="n/a",
            status="skipped",
            note="gitleaks binary not found in PATH",
        )
    with tempfile.TemporaryDirectory(prefix="ls-bench-gl-") as tmp:
        report_path = Path(tmp) / "gitleaks.json"
        # 只复制日志文件（排除 .truth.jsonl）
        scan_dir = Path(tmp) / "logs"
        scan_dir.mkdir()
        for name in CORPUS_FILES:
            src = corpus_dir / name
            if src.is_file():
                shutil.copy2(src, scan_dir / name)

        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                "gitleaks",
                "detect",
                "--no-git",
                "--source",
                str(scan_dir),
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        elapsed = time.perf_counter() - t0
        if proc.returncode not in (0, 1):
            return ScannerScore(
                tool="gitleaks",
                version=ver,
                status="error",
                elapsed_seconds=elapsed,
                note=(proc.stderr or proc.stdout or f"exit {proc.returncode}")[:200],
            )
        raw = report_path.read_text(encoding="utf-8") if report_path.is_file() else "[]"
        detected = parse_gitleaks_json(raw)
        tp, fp, fn, prec, rec, f1 = compute_metrics(truth_locations, detected)
        throughput = (total_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
        return ScannerScore(
            tool="gitleaks",
            version=ver,
            status="ok",
            elapsed_seconds=elapsed,
            throughput_mib_s=throughput,
            tp=tp,
            fp=fp,
            fn=fn,
            precision=prec,
            recall=rec,
            f1=f1,
        )


def _run_trufflehog(
    corpus_dir: Path,
    truth_locations: set[tuple[str, int]],
    total_bytes: int,
) -> ScannerScore:
    ver = _detect_binary_version("trufflehog", ["--version"])
    if ver is None:
        return ScannerScore(
            tool="trufflehog",
            version="n/a",
            status="skipped",
            note="trufflehog binary not found in PATH",
        )
    with tempfile.TemporaryDirectory(prefix="ls-bench-th-") as tmp:
        scan_dir = Path(tmp) / "logs"
        scan_dir.mkdir()
        for name in CORPUS_FILES:
            src = corpus_dir / name
            if src.is_file():
                shutil.copy2(src, scan_dir / name)

        t0 = time.perf_counter()
        proc = subprocess.run(
            ["trufflehog", "filesystem", str(scan_dir), "--json", "--no-update"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        elapsed = time.perf_counter() - t0
        if proc.returncode not in (0, 183):
            return ScannerScore(
                tool="trufflehog",
                version=ver,
                status="error",
                elapsed_seconds=elapsed,
                note=(proc.stderr or proc.stdout or f"exit {proc.returncode}")[:200],
            )
        detected = parse_trufflehog_jsonl(proc.stdout or "")
        tp, fp, fn, prec, rec, f1 = compute_metrics(truth_locations, detected)
        throughput = (total_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
        return ScannerScore(
            tool="trufflehog",
            version=ver,
            status="ok",
            elapsed_seconds=elapsed,
            throughput_mib_s=throughput,
            tp=tp,
            fp=fp,
            fn=fn,
            precision=prec,
            recall=rec,
            f1=f1,
        )


def _run_detect_secrets(
    corpus_dir: Path,
    truth_locations: set[tuple[str, int]],
    total_bytes: int,
) -> ScannerScore:
    ver = _detect_binary_version("detect-secrets", ["--version"])
    if ver is None:
        return ScannerScore(
            tool="detect-secrets",
            version="n/a",
            status="skipped",
            note="detect-secrets binary not found in PATH",
        )
    with tempfile.TemporaryDirectory(prefix="ls-bench-ds-") as tmp:
        scan_dir = Path(tmp) / "logs"
        scan_dir.mkdir()
        targets: list[str] = []
        for name in CORPUS_FILES:
            src = corpus_dir / name
            if src.is_file():
                dst = scan_dir / name
                shutil.copy2(src, dst)
                targets.append(str(dst))

        t0 = time.perf_counter()
        proc = subprocess.run(
            ["detect-secrets", "scan", "--all-files", *targets],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        elapsed = time.perf_counter() - t0
        if proc.returncode != 0:
            return ScannerScore(
                tool="detect-secrets",
                version=ver,
                status="error",
                elapsed_seconds=elapsed,
                note=(proc.stderr or proc.stdout or f"exit {proc.returncode}")[:200],
            )
        detected = parse_detect_secrets_json(proc.stdout or "")
        tp, fp, fn, prec, rec, f1 = compute_metrics(truth_locations, detected)
        throughput = (total_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
        return ScannerScore(
            tool="detect-secrets",
            version=ver,
            status="ok",
            elapsed_seconds=elapsed,
            throughput_mib_s=throughput,
            tp=tp,
            fp=fp,
            fn=fn,
            precision=prec,
            recall=rec,
            f1=f1,
        )


def run_comparison(
    *,
    seed: int = 2026,
    corpus_dir: Path | None = None,
    workers: int = 1,
) -> dict[str, Any]:
    """生成确定性语料并执行多扫描器对比，返回完整结构化成绩单。"""
    cleanup_dir: tempfile.TemporaryDirectory[str] | None = None
    if corpus_dir is None:
        cleanup_dir = tempfile.TemporaryDirectory(prefix="ls-compare-")
        target_dir = Path(cleanup_dir.name)
    else:
        target_dir = corpus_dir
        target_dir.mkdir(parents=True, exist_ok=True)

    try:
        manifest = generate_corpus(seed=seed, out_dir=target_dir)
        truth_locations, _hashes = load_truth(target_dir)
        total_bytes = sum(
            (target_dir / name).stat().st_size
            for name in CORPUS_FILES
            if (target_dir / name).is_file()
        )
        # 构造 ReDoS 诱饵长行，检验扫描器抗病态回溯能力
        redos_trap = target_dir / "redos_trap.log"
        redos_trap.write_text(
            "password=" + "a" * 8000 + "!\n" + "token=" + "ab" * 4000 + "!\n",
            encoding="utf-8",
        )

        scores = [
            _run_logspecter(
                target_dir,
                truth_locations,
                total_bytes,
                workers=workers,
                redos_trap_file=redos_trap,
            ),
            _run_gitleaks(target_dir, truth_locations, total_bytes),
            _run_trufflehog(target_dir, truth_locations, total_bytes),
            _run_detect_secrets(target_dir, truth_locations, total_bytes),
        ]

        corpus_digest = hashlib.sha256(
            b"".join((target_dir / name).read_bytes() for name in CORPUS_FILES)
        ).hexdigest()[:16]

        return {
            "seed": seed,
            "corpus_sha256_prefix": corpus_digest,
            "corpus_bytes": total_bytes,
            "planted_secrets": len(manifest.planted),
            "hard_negatives": len(manifest.negatives),
            "scores": [s.to_dict() for s in scores],
        }
    finally:
        if cleanup_dir is not None:
            cleanup_dir.cleanup()


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# LogSpecter Scanner Comparison Benchmark",
        "",
        f"- Seed: `{report['seed']}` (corpus sha256 `{report['corpus_sha256_prefix']}`)",
        f"- Corpus size: `{report['corpus_bytes']}` bytes "
        f"({report['planted_secrets']} planted secrets, {report['hard_negatives']} hard negatives)",
        "",
        "| Tool | Version | Status | Time (s) | Throughput (MiB/s) | Peak RSS (MiB) | TP/FP/FN | Precision | Recall | F1 | ReDoS Trap (ms) |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |",
    ]
    for s in report["scores"]:
        rss = f"{s['peak_rss_mib']:.1f}" if s["peak_rss_mib"] is not None else "-"
        redos_s = f"{s['redos_trap_ms']:.1f}" if s["redos_trap_ms"] is not None else "-"
        if s["status"] != "ok":
            lines.append(
                f"| `{s['tool']}` | {s['version']} | {s['status']} | - | - | - | - | - | - | - | - |"
            )
            continue
        lines.append(
            f"| `{s['tool']}` | {s['version']} | {s['status']} | {s['elapsed_seconds']:.3f} | "
            f"{s['throughput_mib_s']:.2f} | {rss} | {s['tp']}/{s['fp']}/{s['fn']} | "
            f"{s['precision']:.3f} | {s['recall']:.3f} | {s['f1']:.3f} | {redos_s} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare LogSpecter against Gitleaks and TruffleHog on seeded corpus."
    )
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--workers", "-j", type=int, default=1)
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--out", help="Write report to file instead of stdout")
    args = parser.parse_args(argv)

    rep = run_comparison(seed=args.seed, workers=args.workers)
    text = render_markdown(rep) if args.format == "md" else json.dumps(rep, indent=2)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
