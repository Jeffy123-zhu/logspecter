"""Phase 3 测试：对标 Gitleaks / TruffleHog 的可复现 Benchmark 压测套件。"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

_COMPARE_SCRIPT = Path(__file__).resolve().parents[1] / "bench" / "compare_scanners.py"


def _load_compare_module():
    spec = importlib.util.spec_from_file_location("compare_scanners", _COMPARE_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["compare_scanners"] = module
    spec.loader.exec_module(module)
    return module


_cmp = _load_compare_module()
compute_metrics = _cmp.compute_metrics
parse_gitleaks_json = _cmp.parse_gitleaks_json
parse_trufflehog_jsonl = _cmp.parse_trufflehog_jsonl
render_markdown = _cmp.render_markdown
run_comparison = _cmp.run_comparison


def test_compute_metrics_and_external_parsers() -> None:
    truth = {("app.log", 10), ("app.log", 20), ("cloudtrail.jsonl", 5)}
    detected = {("app.log", 10), ("app.log", 20), ("app.log", 99)}
    tp, fp, fn, prec, rec, f1 = compute_metrics(truth, detected)
    assert (tp, fp, fn) == (2, 1, 1)
    assert round(prec, 4) == round(2 / 3, 4)
    assert round(rec, 4) == round(2 / 3, 4)
    assert round(f1, 4) == round(2 / 3, 4)

    gl_raw = json.dumps(
        [
            {"File": "/tmp/logs/app.log", "StartLine": 10},
            {"File": "/tmp/logs/app.log.truth.jsonl", "StartLine": 1},
        ]
    )
    assert parse_gitleaks_json(gl_raw) == {("app.log", 10)}

    th_raw = "\n".join(
        [
            json.dumps(
                {
                    "SourceMetadata": {
                        "Data": {"Filesystem": {"file": "/tmp/logs/cloudtrail.jsonl", "line": 5}}
                    }
                }
            ),
            "not-json-banner-line",
        ]
    )
    assert parse_trufflehog_jsonl(th_raw) == {("cloudtrail.jsonl", 5)}


def test_run_comparison_end_to_end_and_markdown_render(tmp_path: Path) -> None:
    rep = run_comparison(seed=2026, corpus_dir=tmp_path, workers=1)
    assert rep["planted_secrets"] == 48
    assert rep["hard_negatives"] == 40
    ls_score = next(s for s in rep["scores"] if s["tool"] == "logspecter")
    assert ls_score["status"] == "ok"
    assert ls_score["recall"] >= 0.90
    assert ls_score["precision"] >= 0.90
    assert ls_score["redos_trap_ms"] is not None
    assert ls_score["redos_trap_ms"] < 2000.0

    md = render_markdown(rep)
    assert "# LogSpecter Scanner Comparison Benchmark" in md
    assert "`logspecter`" in md


def test_parse_detect_secrets_json() -> None:
    from bench.compare_scanners import parse_detect_secrets_json

    raw = (
        '{"results": {"logs/cloudtrail.jsonl": [{"line_number": 4}, {"line_number": 12}], '
        '"logs/cloudtrail.jsonl.truth.jsonl": [{"line_number": 1}]}}'
    )
    assert parse_detect_secrets_json(raw) == {("cloudtrail.jsonl", 4), ("cloudtrail.jsonl", 12)}
