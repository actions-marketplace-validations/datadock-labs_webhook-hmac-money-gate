# Webhook HMAC, Replay-Guard & Financial Money-Math Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that blocks forged webhooks, timing side-channel signature checks, replay attacks, duplicate payment charges, and IEEE-754 floating-point money corruption across **Stripe, GitHub, Shopify, Twilio, Slack, Paddle, Polar, and PayPal** in **JavaScript/TypeScript, Python, Go, Java, C#/.NET, SQL, and Prisma**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`PAY-001`..`PAY-014`)** covering webhook cryptography, replay defense, idempotency, and financial precision
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: Webhook & Money-Math Security Gate

on:
  pull_request:

jobs:
  pay-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/webhook-hmac-money-gate@v1
        with:
          path: .
          fail-on: error
          sarif-file: webhook-money.sarif
          csv-file: webhook-money.csv
          json-file: webhook-money.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: webhook-money.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or file to scan relative to workspace root (or absolute path). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `max-timestamp-skew` | `300` | Maximum allowed replay-attack timestamp tolerance window in seconds. |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `PAY-010,PAY-011`). |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `webhook-risks` | Count of webhook security findings (`PAY-001`..`PAY-007`, `PAY-013`). |
| `money-risks` | Count of financial money-math findings (`PAY-008`..`PAY-012`, `PAY-014`). |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `sarif-file` | Written SARIF report path, if requested. |

## Standalone CLI Usage

```bash
# Scan repository
node bin/cli.mjs scan .

# Emit SARIF, CSV, and JSON reports
node bin/cli.mjs scan ./src --sarif pay.sarif --csv pay.csv --json-file pay.json

# Strict mode (fail on warnings) with rule exclusions
node bin/cli.mjs scan . --strict --disable-rules PAY-010

# Machine-readable JSON output to stdout
node bin/cli.mjs scan . --json

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/runtime error.

## Rules (`PAY-001`..`PAY-014`)

| Rule ID | Family | Severity | Description |
| --- | --- | --- | --- |
| `PAY-001` | `webhook-auth` | `error` | Webhook route/handler parses payload without HMAC signature verification. |
| `PAY-002` | `webhook-auth` | `error` | Timing-unsafe signature comparison (`===`/`==`/`.equals()`) instead of constant-time comparison. |
| `PAY-003` | `webhook-auth` | `error` | Parsed `req.body` or `JSON.stringify(req.body)` passed to HMAC verifier instead of raw request bytes. |
| `PAY-004` | `webhook-replay` | `error` | Missing replay-attack timestamp tolerance check or tolerance window exceeding 300s (5 minutes). |
| `PAY-005` | `webhook-idempotency` | `error` | Payment charge, refund, transfer, or webhook mutation missing idempotency key or event-ID deduplication. |
| `PAY-006` | `webhook-crypto` | `error` | Weak hash algorithm (`md5`/`sha1`) used for webhook HMAC verification instead of SHA-256+. |
| `PAY-007` | `webhook-secrets` | `error` | Hardcoded webhook signing secret or live payment API key in source code. |
| `PAY-008` | `money-math` | `error` | IEEE-754 floating-point arithmetic (`parseFloat`/`Number`/`float`/`double`) on monetary values. |
| `PAY-009` | `money-schema` | `error` | Floating-point SQL/Prisma/ORM column (`FLOAT`/`DOUBLE`/`REAL`) used for monetary amounts. |
| `PAY-010` | `money-currency` | `warning` | Payment/money payload or schema missing explicit ISO 4217 3-letter currency code. |
| `PAY-011` | `money-rounding` | `warning` | Unsafe `Math.round`/`Math.floor`/`.toFixed(2)` or unrounded division on financial splits/tax. |
| `PAY-012` | `money-validation` | `error` | Missing positive-amount validation (`> 0`) on payment, charge, transfer, or refund endpoint. |
| `PAY-013` | `webhook-reliability` | `warning` | Webhook endpoint returns HTTP 200 on signature failure or silently swallows processing errors. |
| `PAY-014` | `money-serialization` | `warning` | Precision-losing narrowing cast (`Number(bigInt)`, `parseFloat(toFixed)`, `float(Decimal)`, `.doubleValue()`) on money. |

## Configuration (`.datadock-policy.json`)

```json
{
  "failOn": "error",
  "strict": false,
  "maxTimestampSkewSeconds": 300,
  "disableRules": [],
  "ruleSeverities": {
    "PAY-010": "error"
  },
  "ignorePaths": ["examples/demo"]
}
```

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, and zero telemetry. Read the full privacy policy at [https://datadock-labs.github.io/privacy/github-webhook-hmac-money-gate.html](https://datadock-labs.github.io/privacy/github-webhook-hmac-money-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
