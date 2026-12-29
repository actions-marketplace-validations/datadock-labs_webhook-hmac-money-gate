export const RULES = Object.freeze([
  {
    id: 'PAY-001',
    family: 'webhook-auth',
    title: 'Webhook handler parses payload without HMAC signature verification',
    defaultSeverity: 'error',
    description:
      'Webhook route or handler (/webhook, /stripe, /hooks, /shopify, /slack, /paddle, /polar, /paypal) parses the request payload without verifying its cryptographic HMAC signature.',
    recommendation:
      'Verify the provider signature header using the official SDK verifier (e.g. stripe.webhooks.constructEvent) or constant-time HMAC-SHA256 before parsing or processing events.',
  },
  {
    id: 'PAY-002',
    family: 'webhook-auth',
    title: 'Timing-unsafe webhook signature comparison',
    defaultSeverity: 'error',
    description:
      'Webhook signature or HMAC digest is compared using standard equality (===, ==, !=, .equals()), exposing a byte-by-byte timing side-channel attack.',
    recommendation:
      'Use constant-time comparison: crypto.timingSafeEqual (Node), hmac.compare_digest (Python), hmac.Equal (Go), MessageDigest.isEqual (Java), or CryptographicOperations.FixedTimeEquals (.NET).',
  },
  {
    id: 'PAY-003',
    family: 'webhook-auth',
    title: 'Parsed JSON body used for webhook HMAC verification instead of raw bytes',
    defaultSeverity: 'error',
    description:
      'HMAC verification operates on parsed req.body / JSON.stringify(req.body) / request.get_json() instead of the raw unparsed request byte buffer, breaking verification or enabling canonicalization bypass.',
    recommendation:
      'Pass the raw request buffer (express.raw(), req.rawBody, await req.text(), request.get_data(), io.ReadAll(r.Body)) directly into HMAC calculation.',
  },
  {
    id: 'PAY-004',
    family: 'webhook-replay',
    title: 'Missing replay-attack timestamp tolerance check or excessive skew window',
    defaultSeverity: 'error',
    description:
      'Webhook signature verifier omits timestamp freshness validation (t=, X-Slack-Request-Timestamp, svix-timestamp, Paddle-Signature) or configures a tolerance exceeding 300 seconds (5 minutes).',
    recommendation:
      'Parse the signed timestamp header and reject requests older than 300 seconds (5 minutes) from current UTC time.',
  },
  {
    id: 'PAY-005',
    family: 'webhook-idempotency',
    title: 'Payment mutation or webhook processor missing idempotency key / event deduplication',
    defaultSeverity: 'error',
    description:
      'Payment charge, refund, transfer, or webhook event processor executes without an idempotencyKey / Idempotency-Key or persistent event-ID deduplication, risking double-billing on retries.',
    recommendation:
      'Supply a deterministic idempotencyKey on every payment write call and record processed webhook event.id values in a unique-constrained store.',
  },
  {
    id: 'PAY-006',
    family: 'webhook-crypto',
    title: 'Weak hash algorithm (MD5/SHA-1) used for webhook HMAC',
    defaultSeverity: 'error',
    description:
      'Webhook HMAC signing or verification uses deprecated MD5 or SHA-1 instead of SHA-256 or stronger.',
    recommendation:
      'Upgrade webhook HMAC computation to SHA-256 (e.g. createHmac("sha256", secret), hashlib.sha256, sha256.New, HmacSHA256).',
  },
  {
    id: 'PAY-007',
    family: 'webhook-secrets',
    title: 'Hardcoded webhook signing secret or payment API key',
    defaultSeverity: 'error',
    description:
      'A hardcoded webhook signing secret or live payment key literal appears in source code instead of being loaded from environment or secret management.',
    recommendation:
      'Rotate the exposed secret immediately and load signing secrets exclusively from environment variables or a secret vault.',
  },
  {
    id: 'PAY-008',
    family: 'money-math',
    title: 'IEEE-754 floating-point arithmetic on monetary values',
    defaultSeverity: 'error',
    description:
      'Monetary value (price, amount, total, tax, balance, fee, payout) uses binary IEEE-754 floating-point parsing or arithmetic (parseFloat/Number/float/double), causing penny drift and rounding bugs.',
    recommendation:
      'Represent monetary values as integer minor units (cents/BigInt) or arbitrary-precision Decimal / BigDecimal / C# decimal.',
  },
  {
    id: 'PAY-009',
    family: 'money-schema',
    title: 'Floating-point SQL/ORM column (FLOAT/DOUBLE/REAL) for monetary values',
    defaultSeverity: 'error',
    description:
      'Database schema or ORM model stores monetary columns (price, amount, total, tax, balance, fee) using binary FLOAT, DOUBLE, or REAL types.',
    recommendation:
      'Use fixed-point DECIMAL(19, 4) / NUMERIC(19, 4) or BIGINT integer minor units (e.g. amount_cents) for all financial columns.',
  },
  {
    id: 'PAY-010',
    family: 'money-currency',
    title: 'Monetary amount missing explicit ISO 4217 currency code',
    defaultSeverity: 'warning',
    description:
      'Payment payload or financial object specifies an amount/price without an explicit 3-letter ISO 4217 currency code (e.g. "USD", "EUR"), or uses an invalid currency symbol/code.',
    recommendation:
      'Always pair every monetary amount with a validated 3-letter uppercase ISO 4217 currency code (e.g. currency: "USD").',
  },
  {
    id: 'PAY-011',
    family: 'money-rounding',
    title: 'Unsafe Math.round / toFixed or unrounded division on financial splits',
    defaultSeverity: 'warning',
    description:
      'Financial calculation uses Math.round/Math.floor/Math.ceil/toFixed(2) or bare floating division on splits/tax without banker rounding or remainder allocation, silently dropping or duplicating cents.',
    recommendation:
      'Perform split calculations in integer minor units with explicit remainder allocation so sub-amounts sum exactly to the original total.',
  },
  {
    id: 'PAY-012',
    family: 'money-validation',
    title: 'Missing positive-amount validation on payment, charge, or refund endpoint',
    defaultSeverity: 'error',
    description:
      'Payment, charge, transfer, or refund handler accepts user-supplied amount without validating amount > 0, risking negative-amount refund/credit exploits or zero-amount bypasses.',
    recommendation:
      'Explicitly validate that amount is a finite integer > 0 (and within upper bounds) before invoking any payment SDK or ledger write.',
  },
  {
    id: 'PAY-013',
    family: 'webhook-reliability',
    title: 'Webhook returns HTTP 200 on signature failure or swallows processing errors',
    defaultSeverity: 'warning',
    description:
      'Webhook endpoint returns HTTP 200 inside a catch block or signature-failure branch, silently acknowledging failed events so providers never retry them.',
    recommendation:
      'Return HTTP 400/401 on invalid signatures and HTTP 500 on transient processing errors so the webhook provider retries safely.',
  },
  {
    id: 'PAY-014',
    family: 'money-serialization',
    title: 'Precision-losing narrowing cast on BigInt or Decimal money value',
    defaultSeverity: 'warning',
    description:
      'Converts a BigInt or Decimal/BigDecimal monetary value to IEEE-754 float/Number via Number(), parseFloat(...toFixed()), float(Decimal), or .doubleValue(), risking silent precision loss.',
    recommendation:
      'Serialize large integer/decimal monetary values as strings or exact decimal DTOs rather than narrowing to binary floating point.',
  },
]);

export const WEBHOOK_RULE_IDS = new Set([
  'PAY-001',
  'PAY-002',
  'PAY-003',
  'PAY-004',
  'PAY-005',
  'PAY-006',
  'PAY-007',
  'PAY-013',
]);

export const MONEY_RULE_IDS = new Set([
  'PAY-008',
  'PAY-009',
  'PAY-010',
  'PAY-011',
  'PAY-012',
  'PAY-014',
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((rule) => [rule.id, rule]));
