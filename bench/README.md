# bench

`generate_corpus.py` writes a small log corpus with planted secrets, so a scanner can be scored against known answers. Everything is random and made from a seed. There are no real credentials.

## Regenerate

    python bench/generate_corpus.py --seed 1 --out /tmp/corpus

The same seed always gives byte-identical files. A different seed gives different secrets. The generated files are not committed, so make them when you need them.

## What it writes

Four log files, 200 to 500 lines each:

| File | Format |
| --- | --- |
| `app.log` | plain application log |
| `cloudtrail.jsonl` | AWS CloudTrail style JSON lines |
| `gcp_logging.jsonl` | GCP Cloud Logging style JSON lines |
| `nginx_access.log` | nginx access log |

Each file holds 12 planted secrets and 10 hard negatives. Across the four files that is 48 secrets from 16 rule ids, and 40 hard negatives. The hard negatives look like secrets but are not: UUIDs, SHA-1 and SHA-256 hashes, base64 text, the AWS documentation EXAMPLE key, changeme, ${VAR} placeholders, REDACTED markers and a JWT header on its own.

## Truth files

Next to each log file is `<file>.truth.jsonl`, one JSON object per planted secret:

    {"line": 17, "rule": "stripe-live-secret-key", "secret_sha256": "<64 lowercase hex characters>"}

- `line` is 1-based and matches `Finding.line`.
- `rule` is the rule id that should report the secret.
- `secret_sha256` is the SHA-256 of the exact value `Finding.secret` holds, as UTF-8. It has no quotes and no key name around it.

Hard negatives are not listed. A scanner should report nothing on them.

## Limits

The planted secrets only use rules that match on the shape of the token itself. Rules that need a keyword or a JSON key around the value are not planted yet.
