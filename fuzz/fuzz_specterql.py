"""Atheris coverage-guided fuzz target for SpecterQL parser and ReDoS AST auditor.

Run locally on Linux/macOS with Google's Atheris fuzzer:
    pip install atheris
    python fuzz/fuzz_specterql.py -max_total_time=60
"""

from __future__ import annotations

import contextlib
import sys

import atheris

with atheris.instrument_imports():
    from logspecter.redos import audit_regex
    from logspecter.specterql import SpecterQLSyntaxError, parse


def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    raw = fdp.ConsumeUnicodeNoSurrogates(256)

    with contextlib.suppress(SpecterQLSyntaxError):
        parse(raw)

    audit_regex(raw)


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
