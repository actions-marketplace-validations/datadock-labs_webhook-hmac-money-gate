# Changelog

All notable changes to `@datadock-labs/webhook-hmac-money-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS static analyzer implementing 14 deterministic webhook & financial money-math rules (`PAY-001`..`PAY-014`) for Stripe, GitHub, Shopify, Twilio, Slack, Paddle, Polar, and PayPal handlers across JS/TS, Python, Go, Java, C#/.NET, SQL, and Prisma.
- Webhook security checks: missing HMAC verification, timing-unsafe equality comparisons, parsed `req.body` verification instead of raw body buffer, missing replay timestamp tolerance (`>300s`), missing idempotency key/dedup, weak `md5`/`sha1` HMAC, hardcoded signing secrets, and unsafe HTTP 200 error swallowing.
- Financial money-math checks: IEEE-754 float arithmetic (`parseFloat`/`Number`/`float`/`double`), `FLOAT`/`DOUBLE`/`REAL` SQL/Prisma money columns, missing/invalid ISO 4217 currency code, unsafe `Math.round`/unrounded splits, missing positive-amount validation, and precision-losing BigInt/Decimal narrowing casts.
- Deterministic reporters: SARIF 2.1.0, RFC 4180 CRLF CSV (with CWE-1236 formula neutralization), SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown table with SHA-256 digest.
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) and standalone CLI (`bin/cli.mjs`).
