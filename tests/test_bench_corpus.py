"""bench/generate_corpus.py: the seeded corpus is reproducible and its truth files are correct."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

_GENERATOR = Path(__file__).resolve().parents[1] / "bench" / "generate_corpus.py"


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_corpus", _GENERATOR)
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_corpus"] = module
    spec.loader.exec_module(module)
    return module


gen = _load_generator()


def _read_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    assert text.endswith("\n")
    return text.split("\n")[:-1]


def _truth(path: Path) -> list[dict]:
    return [json.loads(line) for line in _read_lines(path)]


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    out = tmp_path_factory.mktemp("corpus")
    return out, gen.generate_corpus(seed=7, out_dir=out)


def test_same_seed_gives_byte_identical_corpus(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    gen.generate_corpus(seed=11, out_dir=first)
    gen.generate_corpus(seed=11, out_dir=second)
    names = sorted(p.name for p in first.iterdir())
    assert names == sorted(p.name for p in second.iterdir())
    assert names
    for name in names:
        assert (first / name).read_bytes() == (second / name).read_bytes()


def test_different_seed_gives_different_secrets(tmp_path):
    one = gen.generate_corpus(seed=1, out_dir=tmp_path / "one")
    two = gen.generate_corpus(seed=2, out_dir=tmp_path / "two")
    assert {p.secret for p in one.planted}.isdisjoint({p.secret for p in two.planted})


def test_corpus_has_four_formats_with_enough_lines(corpus):
    out, _ = corpus
    names = {p.name for p in out.iterdir() if not p.name.endswith(".truth.jsonl")}
    assert names == set(gen.CORPUS_FILES)
    assert len(names) >= 4
    for name in names:
        assert 200 <= len(_read_lines(out / name)) <= 500


def test_every_truth_record_points_at_its_secret(corpus):
    out, manifest = corpus
    by_hash = {hashlib.sha256(p.secret.encode("utf-8")).hexdigest(): p for p in manifest.planted}
    total = 0
    for name in gen.CORPUS_FILES:
        lines = _read_lines(out / name)
        records = _truth(out / f"{name}.truth.jsonl")
        assert records
        total += len(records)
        for record in records:
            assert set(record) == {"line", "rule", "secret_sha256"}
            digest = record["secret_sha256"]
            assert len(digest) == 64
            assert digest == digest.lower()
            planted = by_hash[digest]
            assert (planted.file, planted.line, planted.rule) == (
                name,
                record["line"],
                record["rule"],
            )
            assert 1 <= record["line"] <= len(lines)
            assert planted.secret in lines[record["line"] - 1]
    assert total == len(manifest.planted)


def test_jsonl_files_parse_line_by_line(corpus):
    out, _ = corpus
    paths = [p for p in out.iterdir() if p.suffix == ".jsonl"]
    assert len(paths) >= 6
    for path in paths:
        for line in _read_lines(path):
            json.loads(line)


def test_enough_unique_secrets_across_enough_rules(corpus):
    out, manifest = corpus
    records = [r for name in gen.CORPUS_FILES for r in _truth(out / f"{name}.truth.jsonl")]
    assert len(records) >= 40
    assert len({r["rule"] for r in records}) >= 10
    assert len({r["secret_sha256"] for r in records}) == len(records)
    assert len({p.secret for p in manifest.planted}) == len(manifest.planted)


def test_hard_negatives_exist_and_are_not_in_the_truth(corpus):
    out, manifest = corpus
    assert len(manifest.negatives) >= 30
    truth_lines = {(p.file, p.line) for p in manifest.planted}
    assert truth_lines.isdisjoint(manifest.negatives)
    for name, line in manifest.negatives:
        assert 1 <= line <= len(_read_lines(out / name))


def test_command_line_writes_the_corpus(tmp_path):
    assert gen.main(["--seed", "5", "--out", str(tmp_path / "c")]) == 0
    assert (tmp_path / "c" / "app.log").is_file()
