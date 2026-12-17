"""Seeded corpus generator for the logspecter benchmark.

Writes four log files plus a ``<file>.truth.jsonl`` next to each one.
The same seed always gives byte-identical output. Every secret is random
and made by ``logspecter.samples.make_secret``; there are no real credentials.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import string
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from logspecter.samples import make_secret

CORPUS_FILES = ("app.log", "cloudtrail.jsonl", "gcp_logging.jsonl", "nginx_access.log")

_B64URL = string.ascii_letters + string.digits + "-_"
_ALNUM = string.ascii_letters + string.digits
_UPPER_NUM = string.ascii_uppercase + string.digits
_HEX = "0123456789abcdef"

_SECRETS_PER_FILE = 12
_NEGATIVES_PER_FILE = 10
_JWT_HEADER = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"


def _g(alphabet: str, length: int, rng: random.Random) -> str:
    return make_secret(alphabet, length, rng)


# (rule id, secret builder, line template with {s} for the secret)
_SPECS: tuple[tuple[str, Callable[[random.Random], str], str], ...] = (
    ("aws-access-key-id", lambda r: "AKIA" + _g(_UPPER_NUM, 16, r), "deploy accessKeyId={s}"),
    (
        "github-personal-access-token",
        lambda r: "ghp_" + _g(_ALNUM, 36, r),
        "git remote add origin https://{s}@github.com/o/r",
    ),
    (
        "github-fine-grained-pat",
        lambda r: "github_pat_" + _g(_ALNUM + "_", 82, r),
        "GH_TOKEN={s}",
    ),
    (
        "gitlab-personal-access-token",
        lambda r: "glpat-" + _g(_B64URL, 20, r),
        "PRIVATE-TOKEN: {s}",
    ),
    (
        "stripe-live-secret-key",
        lambda r: "sk_live_" + _g(_ALNUM, 24, r),
        "STRIPE_SECRET={s}",
    ),
    (
        "sendgrid-api-key",
        lambda r: "SG." + _g(_B64URL, 22, r) + "." + _g(_B64URL, 43, r),
        "SENDGRID_API_KEY={s}",
    ),
    (
        "npm-access-token",
        lambda r: "npm_" + _g(_ALNUM, 36, r),
        "//registry.npmjs.org/:_authToken={s}",
    ),
    ("huggingface-access-token", lambda r: "hf_" + _g(_ALNUM, 34, r), "HF_TOKEN={s}"),
    (
        "anthropic-api-key",
        lambda r: "sk-ant-api03-" + _g(_B64URL, 95, r),
        "ANTHROPIC_API_KEY={s}",
    ),
    (
        "dockerhub-personal-access-token",
        lambda r: "dckr_pat_" + _g(_B64URL, 27, r),
        "docker login -u ci -p {s}",
    ),
    (
        "shopify-access-token",
        lambda r: "shpat_" + _g(_HEX, 32, r),
        "X-Shopify-Access-Token: {s}",
    ),
    ("gcp-api-key", lambda r: "AIza" + _g(_B64URL, 35, r), "maps_key={s}"),
    (
        "grafana-service-account-token",
        lambda r: "glsa_" + _g(_ALNUM, 32, r) + "_" + _g(_HEX, 8, r),
        "grafana_token={s}",
    ),
    (
        "slack-token",
        lambda r: "xoxb-" + _g(string.digits, 12, r) + "-" + _g(_ALNUM, 24, r),
        "bot_token={s}",
    ),
    (
        "jwt-compact-token",
        lambda r: _JWT_HEADER + ".eyJ" + _g(_B64URL, 60, r) + "." + _g(_B64URL, 43, r),
        "Cookie: session={s}",
    ),
    (
        "openai-api-key",
        lambda r: "sk-proj-" + _g(_B64URL, 56, r),
        "OPENAI_API_KEY={s}",
    ),
)

_NOISE = (
    "handled request in {ms}ms status=200 path=/api/v1/orders/{oid}",
    "cache miss key=orders:{oid} region={region}",
    "publishing event orderCreated id={oid} attempts=1",
    "db query took {ms}ms rows=42 statement=SELECT_ORDERS_BY_TENANT",
    "retry scheduled attempt=2 backoff={ms}ms reason=upstream_timeout",
    "health check ok latency={ms}ms",
)


def _noise_text(rng: random.Random) -> str:
    return rng.choice(_NOISE).format(
        ms=rng.randrange(1, 900),
        oid=f"{rng.randrange(16**12):012x}",
        region=rng.choice(("us-east-1", "eu-central-1")),
    )


def _uuid(rng: random.Random) -> str:
    h = f"{rng.randrange(16**32):032x}"
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _negative_text(kind: int, rng: random.Random) -> str:
    kind %= 9
    if kind == 0:
        return f"request X-Request-Id: {_uuid(rng)} status=200"
    if kind == 1:
        return f"build commit={rng.randrange(16**40):040x} branch=main"
    if kind == 2:
        return f"artifact sha256={rng.randrange(16**64):064x}"
    if kind == 3:
        payload = json.dumps({"user": f"u-{rng.randrange(99999)}", "page": rng.randrange(50)})
        import base64

        return "cursor_token=" + base64.b64encode(payload.encode()).decode()
    if kind == 4:
        return "config aws_access_key_id=AKIAIOSFODNN7EXAMPLE"
    if kind == 5:
        return "using default credentials password=changeme"
    if kind == 6:
        return "env AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}"
    if kind == 7:
        return "token=REDACTED_BY_LOG_SCRUBBER"
    return f"jwt header example {_JWT_HEADER}"


def _ts(rng: random.Random) -> str:
    return (
        f"2026-08-30T11:{rng.randrange(60):02d}:{rng.randrange(60):02d}.{rng.randrange(1000):03d}Z"
    )


def _wrap_app(text: str, rng: random.Random) -> str:
    level = rng.choice(("INFO ", "DEBUG", "WARN ", "ERROR"))
    return (
        f"{_ts(rng)} {level} c.e.orders.OrderService "
        f"[http-nio-8080-exec-{rng.randrange(32)}] {text}"
    )


def _wrap_cloudtrail(text: str, rng: random.Random) -> str:
    return json.dumps(
        {
            "eventVersion": "1.08",
            "userIdentity": {"type": "IAMUser", "userName": f"svc-{rng.randrange(1000)}"},
            "eventTime": _ts(rng),
            "eventSource": "ssm.amazonaws.com",
            "eventName": rng.choice(("PutParameter", "GetParameter", "DescribeInstances")),
            "awsRegion": rng.choice(("us-east-1", "eu-central-1", "ap-southeast-2")),
            "sourceIPAddress": f"203.0.113.{rng.randrange(256)}",
            "requestID": f"{rng.randrange(16**16):016x}",
            "requestParameters": {"name": f"/prod/svc{rng.randrange(100)}", "note": text},
        },
        separators=(",", ":"),
    )


def _wrap_gcp(text: str, rng: random.Random) -> str:
    return json.dumps(
        {
            "insertId": f"{rng.randrange(16**12):012x}",
            "severity": rng.choice(("INFO", "WARNING", "ERROR")),
            "timestamp": _ts(rng),
            "resource": {
                "type": "k8s_container",
                "labels": {"project_id": "prod-analytics", "location": "europe-west1"},
            },
            "textPayload": text,
        },
        separators=(",", ":"),
    )


def _wrap_nginx(text: str, rng: random.Random) -> str:
    return (
        f"203.0.113.{rng.randrange(256)} - - "
        f"[30/Aug/2026:11:{rng.randrange(60):02d}:{rng.randrange(60):02d} +0000] "
        f'"GET /api/v1/items/{rng.randrange(10000)} HTTP/1.1" 200 {rng.randrange(100000)} '
        f'"-" "{text}"'
    )


_WRAPPERS: dict[str, Callable[[str, random.Random], str]] = {
    "app.log": _wrap_app,
    "cloudtrail.jsonl": _wrap_cloudtrail,
    "gcp_logging.jsonl": _wrap_gcp,
    "nginx_access.log": _wrap_nginx,
}


@dataclass(frozen=True)
class Planted:
    file: str
    line: int
    rule: str
    secret: str


@dataclass
class Manifest:
    planted: list[Planted] = field(default_factory=list)
    negatives: list[tuple[str, int]] = field(default_factory=list)


def generate_corpus(seed: int, out_dir: str | Path) -> Manifest:
    """Write the corpus and truth files into ``out_dir`` and return what was planted."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    manifest = Manifest()
    seen: set[str] = set()
    counter = 0
    for name in CORPUS_FILES:
        wrap = _WRAPPERS[name]
        count = rng.randrange(220, 421)
        slots = rng.sample(range(count), _SECRETS_PER_FILE + _NEGATIVES_PER_FILE)
        texts = [_noise_text(rng) for _ in range(count)]
        truth: list[Planted] = []
        for k, slot in enumerate(slots):
            if k < _SECRETS_PER_FILE:
                rule, build, template = _SPECS[counter % len(_SPECS)]
                counter += 1
                secret = build(rng)
                while secret in seen:
                    secret = build(rng)
                seen.add(secret)
                texts[slot] = template.format(s=secret)
                truth.append(Planted(name, slot + 1, rule, secret))
            else:
                texts[slot] = _negative_text(k, rng)
                manifest.negatives.append((name, slot + 1))
        lines = [wrap(text, rng) for text in texts]
        (out / name).write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        truth.sort(key=lambda p: p.line)
        records = [
            json.dumps(
                {
                    "line": p.line,
                    "rule": p.rule,
                    "secret_sha256": hashlib.sha256(p.secret.encode("utf-8")).hexdigest(),
                },
                separators=(",", ":"),
            )
            for p in truth
        ]
        (out / f"{name}.truth.jsonl").write_bytes(("\n".join(records) + "\n").encode("utf-8"))
        manifest.planted.extend(truth)
    return manifest


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the seeded logspecter bench corpus.")
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--out", required=True, help="output directory")
    args = parser.parse_args(argv)
    manifest = generate_corpus(args.seed, args.out)
    print(f"wrote {len(manifest.planted)} secrets and {len(manifest.negatives)} negatives")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
