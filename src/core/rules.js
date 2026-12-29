import { RULE_MAP } from './catalog.js';
import { createFinding, isSuppressedAtLine } from './utils.js';

const CODE_KINDS = new Set(['js', 'python', 'go', 'java', 'csharp']);

const MONEY_IDENT =
  '(?:price|unitPrice|unit_price|amount|totalAmount|total_amount|subtotal|sub_total|total|tax|taxAmount|tax_amount|balance|fee|feeAmount|fee_amount|discount|payout|refundAmount|refund_amount|netAmount|net_amount|grossAmount|gross_amount|chargeAmount|charge_amount|paymentAmount|payment_amount|cost|revenue|salary|currencyAmount|currency_amount)';

const ISO_4217_CODES = new Set([
  'USD', 'EUR', 'GBP', 'JPY', 'CHF', 'CAD', 'AUD', 'NZD', 'CNY', 'HKD', 'SGD',
  'SEK', 'NOK', 'DKK', 'PLN', 'CZK', 'HUF', 'RON', 'BGN', 'TRY', 'INR', 'BRL',
  'MXN', 'ZAR', 'KRW', 'TWD', 'THB', 'MYR', 'IDR', 'PHP', 'VND', 'AED', 'SAR',
  'ILS', 'ARS', 'CLP', 'COP', 'PEN', 'NGN', 'KES', 'EGP', 'UAH', 'PKR',
]);

// Dynamic prefix patterns avoid literal secret token signatures inside source code
const SECRET_TOKEN_PATTERNS = [
  new RegExp(`['"\`](${['whsec', ''].join('_')}[A-Za-z0-9]{16,})['"\`]`),
  new RegExp(`['"\`](${['sk', 'live', ''].join('_')}[A-Za-z0-9]{16,})['"\`]`),
  new RegExp(`['"\`](${['rk', 'live', ''].join('_')}[A-Za-z0-9]{16,})['"\`]`),
  new RegExp(`['"\`](${['shpss', ''].join('_')}[A-Za-z0-9]{16,})['"\`]`),
  new RegExp(`['"\`](${['pdl', 'ntfset', ''].join('_')}[A-Za-z0-9]{12,})['"\`]`),
  new RegExp(`['"\`](${['polar', 'whs', ''].join('_')}[A-Za-z0-9]{12,})['"\`]`),
];

function isCommentLine(line, kind) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) return true;
  if ((kind === 'python' || kind === 'sql') && (trimmed.startsWith('#') || trimmed.startsWith('--'))) return true;
  return false;
}

function stripQuotedStrings(line) {
  return line.replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`/g, '""');
}

function pushFinding(findings, lines, ruleId, relPath, line, message, evidence, extra = {}) {
  if (isSuppressedAtLine(lines, line, ruleId)) return;
  const rule = RULE_MAP.get(ruleId);
  if (!rule) return;
  findings.push(
    createFinding(rule, {
      file: relPath,
      line,
      message,
      evidence,
      ...extra,
    }),
  );
}

function collectCallWindow(lines, startIdx, maxLines = 18) {
  const out = [];
  let depth = 0;
  let sawOpen = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + maxLines); i += 1) {
    const line = lines[i];
    out.push({ lineNo: i + 1, text: line });
    for (let c = 0; c < line.length; c += 1) {
      const ch = line[c];
      if (ch === '(' || ch === '{' || ch === '[') {
        depth += 1;
        sawOpen = true;
      } else if (ch === ')' || ch === '}' || ch === ']') {
        depth -= 1;
      }
    }
    if (sawOpen && depth <= 0) break;
  }
  return out;
}

function hasWebhookVerification(text) {
  return /\b(?:constructEvent|construct_event|createHmac|hmac\.new|hmac\.New|Mac\.getInstance|HMACSHA256|HMACSHA512|HMACSHA384|timingSafeEqual|compare_digest|hmac\.Equal|MessageDigest\.isEqual|FixedTimeEquals|verifySignature|verify_signature|validateRequest|verifyWebhook|verify_webhook|validateSignature|VerifyWebhookSignature|webhooks\.verify|Webhook\.verify)\b/i.test(
    text,
  );
}

function isWebhookFileOrContext(relPath, content) {
  return (
    /(?:webhook|stripe|shopify|twilio|slack|paddle|polar|paypal|svix)/i.test(relPath) ||
    /['"`][^'"`]*\/(?:webhooks?|stripe|hooks|shopify|twilio|slack\/events|paddle|polar|paypal)\b[^'"`]*['"`]/i.test(
      content,
    ) ||
    /\b(?:stripe-signature|x-hub-signature|x-shopify-hmac|x-slack-signature|x-twilio-signature|paddle-signature|webhook-signature|svix-signature|paypal-transmission-sig)\b/i.test(
      content,
    )
  );
}

function stripRegexAndStrings(text) {
  return String(text || '')
    .replace(/\/(?:\\.|[^/\\\n])+\/[gimsuy]*/g, '//')
    .replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`/g, '""');
}

// PAY-001: Webhook route parsing payload without HMAC verification
function checkWebhookMissingHmac(relPath, content, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const routeOrHandlerRe =
    /(?:\.(?:post|all|use)\s*\(\s*['"`][^'"`]*\/(?:webhooks?|stripe|hooks|shopify|twilio|slack\/events|paddle|polar|paypal)[^'"`]*['"`]|@(?:Post|PostMapping|app\.route|router\.post|HttpPost)\s*\([^)]*(?:webhook|stripe|hooks|shopify|twilio|slack|paddle|polar|paypal)|(?:function|def|func|public\s+\S+)\s+[A-Za-z0-9_]*(?:webhook|stripeHook|githubHook|shopifyHook|paddleHook|paypalHook|polarHook)[A-Za-z0-9_]*\s*\()/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (!routeOrHandlerRe.test(line)) continue;

    const handlerRaw = lines.slice(i, Math.min(lines.length, i + 45)).join('\n');
    const handlerCode = stripRegexAndStrings(handlerRaw);
    const parsesBody =
      /\b(?:req\.body|req\.json\s*\(|request\.get_json\s*\(|request\.json\b|JSON\.parse\s*\(|json\.loads\s*\(|json\.NewDecoder\s*\(|json\.Unmarshal\s*\(|JsonSerializer|@RequestBody|body\.)/.test(
        handlerCode,
      );

    if (parsesBody && !hasWebhookVerification(handlerCode)) {
      pushFinding(
        findings,
        lines,
        'PAY-001',
        relPath,
        i + 1,
        'Webhook endpoint parses incoming payload without cryptographic HMAC signature verification.',
        line.trim(),
      );
    }
  }
}

// PAY-002: Timing-unsafe signature comparison
function checkTimingUnsafeComparison(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const sigIdent =
    '(?:sig|signature|expectedSig|expected_sig|computedSig|computed_sig|receivedSig|received_sig|headerSig|header_sig|hmac|expectedHmac|expected_hmac|computedHmac|computed_hmac|digest|expectedDigest|expected_digest|computedDigest|computed_digest|stripeSig|slackSig|shopifyHmac|hubSig|v1Sig)';

  const eqRe = new RegExp(
    `(?:\\b${sigIdent}\\b\\s*(?:===|!==|==|!=)\\s*(?!(?:null|undefined|None|nil|true|false|''|"")\\b)[A-Za-z_][A-Za-z0-9_.()]*|\\b[A-Za-z_][A-Za-z0-9_.()]*\\s*(?:===|!==|==|!=)\\s*\\b${sigIdent}\\b|\\b${sigIdent}\\b\\.equals\\s*\\()`,
    'i',
  );

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const code = stripQuotedStrings(line);
    if (/\b(?:timingSafeEqual|compare_digest|hmac\.Equal|MessageDigest\.isEqual|FixedTimeEquals)\b/.test(code)) {
      continue;
    }
    if (/\.length\s*(?:===|!==|==|!=)/.test(code) || /\blen\s*\([^)]+\)\s*(?:==|!=)/.test(code)) {
      continue;
    }
    if (eqRe.test(code)) {
      pushFinding(
        findings,
        lines,
        'PAY-002',
        relPath,
        i + 1,
        'Timing-unsafe equality comparison on webhook signature/HMAC digest; use constant-time comparison.',
        line.trim(),
      );
    }
  }
}

// PAY-003: Parsed JSON body used for HMAC verification instead of raw bytes
function checkParsedBodyForHmac(relPath, content, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const explicitParsedPatterns = [
    /\b(?:constructEvent|construct_event|verifySignature|verifyWebhook)\s*\(\s*(?:JSON\.stringify\s*\(\s*req\.body\s*\)|json\.dumps\s*\(\s*request\.(?:get_json\(\)|json)\s*\)|request\.get_json\s*\(\s*\)|await\s+req\.json\s*\(\s*\))/,
    /\.update\s*\(\s*(?:JSON\.stringify\s*\(\s*req\.body\s*\)|req\.body\b(?!\s*instanceof\s+Buffer))/,
    /\bhmac\.new\s*\([^,]+,\s*(?:json\.dumps\s*\(\s*request\.(?:get_json\(\)|json)|request\.get_json\s*\(\s*\))/,
  ];

  const usesExpressJsonWithoutRaw =
    /\b(?:express\.json|bodyParser\.json)\s*\(/.test(content) &&
    !/\b(?:express\.raw|rawBody|verify\s*:\s*\()/.test(content);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    let hit = false;
    for (const re of explicitParsedPatterns) {
      if (re.test(line)) {
        hit = true;
        break;
      }
    }

    if (!hit && usesExpressJsonWithoutRaw && /\bconstructEvent\s*\(\s*req\.body\b/.test(line)) {
      hit = true;
    }

    if (hit) {
      pushFinding(
        findings,
        lines,
        'PAY-003',
        relPath,
        i + 1,
        'Webhook HMAC verification uses parsed req.body / JSON.stringify instead of the raw unparsed request byte buffer.',
        line.trim(),
      );
    }
  }
}

// PAY-004: Missing replay-attack timestamp tolerance check or skew > maxSkew
function checkReplayTimestampGuard(relPath, content, lines, kind, maxSkew, findings) {
  if (!CODE_KINDS.has(kind)) return;
  if (!isWebhookFileOrContext(relPath, content)) return;

  // Case B: Explicit excessive tolerance > maxSkew (e.g. constructEvent(..., 3600) or tolerance: 900)
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    const tolKey = line.match(/\b(?:tolerance|maxSkew|max_skew|timestampTolerance|replayWindow)\s*[:=]\s*(\d+)\b/i);
    if (tolKey && Number(tolKey[1]) > maxSkew) {
      pushFinding(
        findings,
        lines,
        'PAY-004',
        relPath,
        i + 1,
        `Webhook replay timestamp tolerance (${tolKey[1]}s) exceeds safe limit of ${maxSkew}s.`,
        line.trim(),
      );
      continue;
    }

    const construct4th = line.match(/\bconstructEvent\s*\([^,]+,[^,]+,[^,]+,\s*(\d+)\s*\)/);
    if (construct4th && Number(construct4th[1]) > maxSkew) {
      pushFinding(
        findings,
        lines,
        'PAY-004',
        relPath,
        i + 1,
        `Stripe constructEvent tolerance (${construct4th[1]}s) exceeds safe limit of ${maxSkew}s.`,
        line.trim(),
      );
      continue;
    }

    const absDiff = line.match(/(?:Math\.abs|abs)\s*\([^)]*(?:timestamp|ts|slackTs|reqTs|webhookTs)[^)]*\)\s*(?:>|>=)\s*(\d+)\b/i);
    if (absDiff) {
      const val = Number(absDiff[1]);
      // Distinguish seconds (> maxSkew and <= 86400) vs ms (> maxSkew * 1000)
      const isTooHigh = (val > maxSkew && val <= 86400) || val > maxSkew * 1000;
      if (isTooHigh) {
        pushFinding(
          findings,
          lines,
          'PAY-004',
          relPath,
          i + 1,
          `Webhook replay timestamp window (${val}) exceeds safe ${maxSkew}s tolerance.`,
          line.trim(),
        );
      }
    }
  }

  // Case A: Custom manual HMAC verification without timestamp freshness check
  const usesCustomHmac = /\b(?:createHmac|hmac\.new|hmac\.New|Mac\.getInstance|HMACSHA256|HMACSHA512)\b/.test(content);
  const usesSdkReplayGuard = /\b(?:constructEvent|construct_event|Webhook\.verify|svix\.verify)\b/i.test(content);
  if (usesCustomHmac && !usesSdkReplayGuard) {
    const hasTimestampCheck =
      /(?:Date\.now|time\.time|time\.Now|time\.Since|Instant\.now|DateTimeOffset\.UtcNow|System\.currentTimeMillis)/.test(
        content,
      ) &&
      /(?:timestamp|x-slack-request-timestamp|svix-timestamp|webhook-timestamp|paddle-signature|tolerance|skew|replay|300|5\s*\*\s*60|\bt\s*=)/i.test(
        content,
      );

    if (!hasTimestampCheck) {
      const hmacLineIdx = lines.findIndex(
        (l) => !isCommentLine(l, kind) && /\b(?:createHmac|hmac\.new|hmac\.New|Mac\.getInstance|HMACSHA)\b/.test(l),
      );
      if (hmacLineIdx >= 0) {
        pushFinding(
          findings,
          lines,
          'PAY-004',
          relPath,
          hmacLineIdx + 1,
          `Custom webhook HMAC verification lacks a replay-attack timestamp tolerance check (<= ${maxSkew}s window).`,
          lines[hmacLineIdx].trim(),
        );
      }
    }
  }
}

// PAY-005: Missing idempotency key on payment mutations or webhook event dedup
function checkIdempotency(relPath, content, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const paymentWriteRe =
    /\b(?:paymentIntents|charges|refunds|transfers|payouts|subscriptions|PaymentIntent|Charge|Refund|Transfer|Payout|orders|transactions)\.(?:create|Create|capture|Capture)\s*\(/;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (!paymentWriteRe.test(line)) continue;

    const callText = collectCallWindow(lines, i, 16)
      .map((e) => e.text)
      .join('\n');

    if (!/\b(?:idempotencyKey|idempotency_key|Idempotency-Key|IdempotencyKey|RequestOptions)\b/i.test(callText)) {
      pushFinding(
        findings,
        lines,
        'PAY-005',
        relPath,
        i + 1,
        'Payment charge/refund/transfer call omits an idempotencyKey, risking duplicate charges on network retries.',
        line.trim(),
      );
    }
  }

  // Webhook event processor mutating state without event.id deduplication
  if (isWebhookFileOrContext(relPath, content)) {
    const hasEventSwitch = /(?:event\.type|event\[['"]type['"]\]|evt\.Type)\s*(?:===|==)|case\s+['"](?:payment_intent\.succeeded|checkout\.session\.completed|invoice\.paid|charge\.refunded|order\.paid)['"]/.test(
      content,
    );
    const mutatesState = /\b(?:insert|update|create|credit|grant|fulfill|provision|save|execute|query)\s*\(/i.test(content);
    const hasDedup =
      /\b(?:processedEvents|processed_events|webhookEvents|webhook_events|idempotency|alreadyProcessed|dedup|onConflictDoNothing|ON\s+CONFLICT|event\.id|event\[['"]id['"]\]|evt\.ID|deliveryId|svix-id)\b/i.test(
        content,
      );

    if (hasEventSwitch && mutatesState && !hasDedup) {
      const idx = lines.findIndex((l) =>
        /(?:event\.type|event\[['"]type['"]\]|payment_intent\.succeeded|checkout\.session\.completed|invoice\.paid)/.test(l),
      );
      pushFinding(
        findings,
        lines,
        'PAY-005',
        relPath,
        idx >= 0 ? idx + 1 : 1,
        'Webhook event processor mutates state without event.id deduplication or idempotency guard.',
        idx >= 0 ? lines[idx].trim() : relPath,
      );
    }
  }
}

// PAY-006: Weak HMAC hash (md5 / sha1)
function checkWeakWebhookHash(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const weakPatterns = [
    /\bcreateHmac\s*\(\s*['"`](?:md5|sha1|sha-1)['"`]/i,
    /\bhmac\.new\s*\([^)]*(?:hashlib\.(?:md5|sha1)|['"](?:md5|sha1)['"])/i,
    /\bhmac\.New\s*\(\s*(?:md5|sha1)\.New\b/,
    /\bMac\.getInstance\s*\(\s*['"](?:HmacMD5|HmacSHA1)['"]/i,
    /\bnew\s+HMAC(?:MD5|SHA1)\s*\(/,
  ];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    for (const re of weakPatterns) {
      if (re.test(line)) {
        pushFinding(
          findings,
          lines,
          'PAY-006',
          relPath,
          i + 1,
          'Weak hash algorithm (MD5/SHA-1) used for webhook HMAC; upgrade to SHA-256 or stronger.',
          line.trim(),
        );
        break;
      }
    }
  }
}

// PAY-007: Hardcoded webhook signing secret or payment API secret
function checkHardcodedSecrets(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const assignSecretRe =
    /\b(?:webhookSecret|webhook_secret|WEBHOOK_SECRET|signingSecret|signing_secret|SIGNING_SECRET|STRIPE_WEBHOOK_SECRET|SLACK_SIGNING_SECRET|SHOPIFY_WEBHOOK_SECRET|GITHUB_WEBHOOK_SECRET)\s*[:=]\s*['"`]([^'"`\n]{12,})['"`]/;

  const placeholderRe = /^(?:your[_-]|example|placeholder|changeme|replace[_-]|test[_-]secret|dummy|xxxx|0000|<)/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    let hit = false;
    for (const re of SECRET_TOKEN_PATTERNS) {
      if (re.test(line)) {
        hit = true;
        break;
      }
    }

    if (!hit) {
      const am = line.match(assignSecretRe);
      if (am && !placeholderRe.test(am[1]) && !/process\.env|os\.environ|os\.Getenv/.test(line)) {
        hit = true;
      }
    }

    if (hit) {
      pushFinding(
        findings,
        lines,
        'PAY-007',
        relPath,
        i + 1,
        'Hardcoded webhook signing secret or live payment key detected in source code.',
        '[REDACTED SECRET LINE]',
      );
    }
  }
}

// PAY-008: IEEE-754 floating-point arithmetic on monetary values
function checkFloatMoneyMath(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const parseFloatMoneyRe = new RegExp(
    `\\b(?:parseFloat|Number|float)\\s*\\([^)]*\\b${MONEY_IDENT}\\b`,
    'i',
  );
  const floatDeclMoneyRe = new RegExp(
    `(?:\\b(?:float|double|Float|Double)\\s+[A-Za-z0-9_]*${MONEY_IDENT}[A-Za-z0-9_]*\\b|\\b[A-Za-z0-9_]*${MONEY_IDENT}[A-Za-z0-9_]*\\s+(?:float32|float64)\\b)`,
    'i',
  );
  const floatArithMoneyRe = new RegExp(
    `\\b${MONEY_IDENT}\\b\\s*(?:[+\\-*/]=?\\s*\\d+\\.\\d+|\\*\\s*(?:0\\.\\d+|1\\.\\d+)|[+\\-]\\s*\\b${MONEY_IDENT}\\b\\s*\\*\\s*\\d+\\.\\d+)`,
    'i',
  );

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const code = stripQuotedStrings(line);
    if (/\b(?:BigInt|Decimal|BigDecimal|Dinero|Money|cents|minorUnits|minor_units)\b/i.test(code)) {
      continue;
    }

    if (parseFloatMoneyRe.test(code) || floatDeclMoneyRe.test(code) || floatArithMoneyRe.test(code)) {
      pushFinding(
        findings,
        lines,
        'PAY-008',
        relPath,
        i + 1,
        'IEEE-754 floating-point parsing, typing, or arithmetic used on monetary value; use integer minor units (BigInt/cents) or Decimal.',
        line.trim(),
      );
    }
  }
}

// PAY-009: Floating-point SQL/Prisma/ORM columns for money
function checkFloatMoneySchema(relPath, lines, kind, findings) {
  const sqlColRe = new RegExp(
    `\\b[a-z0-9_]*${MONEY_IDENT}[a-z0-9_]*\\b\\s+(?:FLOAT(?:\\s*\\([^)]*\\))?|DOUBLE(?:\\s+PRECISION)?|REAL|BINARY_FLOAT|BINARY_DOUBLE)\\b`,
    'i',
  );
  const prismaColRe = new RegExp(
    `^\\s*[A-Za-z0-9_]*${MONEY_IDENT}[A-Za-z0-9_]*\\s+Float\\b`,
    'i',
  );
  const ormFloatRe = new RegExp(
    `\\b[A-Za-z0-9_]*${MONEY_IDENT}[A-Za-z0-9_]*\\b.*\\b(?:Column\\s*\\(\\s*Float\\b|type\\s*:\\s*['"](?:float|double|real)['"])`,
    'i',
  );

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    if (
      (kind === 'sql' && sqlColRe.test(line)) ||
      (kind === 'prisma' && prismaColRe.test(line)) ||
      (CODE_KINDS.has(kind) && (ormFloatRe.test(line) || (/\bCREATE\s+TABLE\b|\bALTER\s+TABLE\b/i.test(lines.slice(Math.max(0, i - 10), i + 1).join('\n')) && sqlColRe.test(line))))
    ) {
      pushFinding(
        findings,
        lines,
        'PAY-009',
        relPath,
        i + 1,
        'Floating-point column type (FLOAT/DOUBLE/REAL) used for monetary field; switch to DECIMAL/NUMERIC or BIGINT minor units.',
        line.trim(),
      );
    }
  }
}

// PAY-010: Missing or invalid ISO 4217 currency code alongside monetary amount
function checkCurrencyCode(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const payObjTrigger =
    /\b(?:paymentIntents|charges|invoices|payouts|transfers|PaymentIntent|Charge|Invoice|createPayment|createCharge|createInvoice)\.(?:create|Create)\s*\(|\b(?:createPayment|createCharge|createInvoice)\s*\(/;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    // Check invalid currency literal anywhere
    const currLiteral = line.match(/\b(?:currency|currencyCode|currency_code)\s*[:=]\s*['"]([^'"]+)['"]/i);
    if (currLiteral) {
      const code = currLiteral[1].trim();
      const upper = code.toUpperCase();
      if (!/^[A-Za-z]{3}$/.test(code) || !ISO_4217_CODES.has(upper)) {
        pushFinding(
          findings,
          lines,
          'PAY-010',
          relPath,
          i + 1,
          `Invalid or non-ISO-4217 currency code '${code}'; use a standard 3-letter ISO 4217 code (e.g. 'USD', 'EUR').`,
          line.trim(),
        );
      }
    }

    if (!payObjTrigger.test(line)) continue;
    const block = collectCallWindow(lines, i, 14)
      .map((e) => e.text)
      .join('\n');
    const hasAmount = /\b(?:amount|unit_amount|total)\s*[:=]/i.test(block);
    const hasCurrency = /\b(?:currency|currencyCode|currency_code)\b/i.test(block);
    if (hasAmount && !hasCurrency) {
      pushFinding(
        findings,
        lines,
        'PAY-010',
        relPath,
        i + 1,
        'Payment payload specifies an amount without an explicit ISO 4217 currency code.',
        line.trim(),
      );
    }
  }
}

// PAY-011: Unsafe Math.round / toFixed / unrounded division on financial splits
function checkUnsafeRoundingAndSplits(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const mathRoundMoneyRe = new RegExp(
    `\\b(?:Math\\.(?:round|floor|ceil)|round)\\s*\\([^)]*\\b${MONEY_IDENT}\\b`,
    'i',
  );
  const toFixedMoneyRe = new RegExp(
    `\\b${MONEY_IDENT}\\b[^;\\n]*\\.toFixed\\s*\\(\\s*2\\s*\\)`,
    'i',
  );
  const bareDivisionRe = new RegExp(
    `\\b${MONEY_IDENT}\\b\\s*/\\s*(?:[A-Za-z_][A-Za-z0-9_.]*|[2-9]\\d*)`,
    'i',
  );

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const code = stripQuotedStrings(line);

    if (mathRoundMoneyRe.test(code) || toFixedMoneyRe.test(code)) {
      pushFinding(
        findings,
        lines,
        'PAY-011',
        relPath,
        i + 1,
        'Unsafe Math.round/Math.floor/toFixed(2) on monetary calculation risks cent drift; use integer minor-unit remainder allocation or Decimal rounding mode.',
        line.trim(),
      );
      continue;
    }

    if (bareDivisionRe.test(code) && !/\b(?:BigInt|Decimal|BigDecimal)\b/i.test(code)) {
      const ctx = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 4)).join('\n');
      if (!/(?:%|\brem(?:ainder)?\b|\ballocate\b|\bdivmod\b|RoundingMode)/i.test(ctx)) {
        pushFinding(
          findings,
          lines,
          'PAY-011',
          relPath,
          i + 1,
          'Unrounded division on monetary value without remainder allocation or explicit rounding mode.',
          line.trim(),
        );
      }
    }
  }
}

// PAY-012: Missing positive-amount validation on payment/refund endpoint
function checkAmountValidation(relPath, content, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const endpointRe =
    /(?:\.(?:post|put)\s*\(\s*['"`][^'"`]*\/(?:pay|payments?|charges?|refunds?|transfers?|payouts?|checkout)[^'"`]*['"`]|(?:async\s+)?function\s+[A-Za-z0-9_]*(?:charge|refund|transfer|payout|createPayment)[A-Za-z0-9_]*\s*\(|def\s+[A-Za-z0-9_]*(?:charge|refund|transfer|payout|create_payment)[A-Za-z0-9_]*\s*\()/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (!endpointRe.test(line)) continue;

    const slice = lines.slice(i, Math.min(lines.length, i + 35)).join('\n');
    const usesInputAmount =
      /\b(?:req\.body\.amount|body\.amount|input\.amount|payload\.amount|amount)\b/.test(slice) &&
      /\b(?:paymentIntents|charges|refunds|transfers|payouts|PaymentIntent|Charge|Refund|ledger|credit|debit)\./i.test(
        slice,
      );

    if (!usesInputAmount) continue;

    const hasValidation =
      /(?:\bamount\s*(?:<=|>=|<|>)\s*0\b|\bamount\s*<\s*1\b|0\s*(?:>=|<=|<|>)\s*amount\b|\bNumber\.isSafeInteger\s*\(\s*amount|\bvalidateAmount\b|\bisPositive\b|\b@Positive\b|\bgt\s*=\s*0\b|\bMin\s*\(\s*1\s*\)|\bz\.number\(\)\.positive)/.test(
        slice,
      );

    if (!hasValidation) {
      pushFinding(
        findings,
        lines,
        'PAY-012',
        relPath,
        i + 1,
        'Payment/refund handler processes amount without positive-value validation (amount > 0), risking negative/zero amount exploits.',
        line.trim(),
      );
    }
  }
}

// PAY-013: Webhook returns HTTP 200 on invalid signature or inside catch block
function checkWebhookErrorSwallowing(relPath, content, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;
  if (!isWebhookFileOrContext(relPath, content)) return;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (!/\bcatch\s*\(/.test(line) && !/^\s*except\b/.test(line)) continue;

    const catchWindow = lines.slice(i, Math.min(lines.length, i + 10)).join('\n');
    if (/(?:\.status\s*\(\s*200\s*\)|status\s*:\s*200\b|statusCode\s*=\s*200\b|,\s*200\s*$|StatusOK)/.test(catchWindow)) {
      pushFinding(
        findings,
        lines,
        'PAY-013',
        relPath,
        i + 1,
        'Webhook error handler returns HTTP 200 inside catch/except block, silently dropping failed events instead of signaling retry.',
        line.trim(),
      );
    }
  }
}

// PAY-014: Precision-losing narrowing cast on BigInt or Decimal money
function checkPrecisionNarrowing(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const narrowingPatterns = [
    /\bNumber\s*\(\s*[A-Za-z0-9_]*(?:BigInt|Cents|Minor|Decimal|Amount|Balance|Price|Total)[A-Za-z0-9_]*\s*\)/i,
    /\bparseFloat\s*\([^)]*\.toFixed\s*\(/,
    /\bfloat\s*\(\s*Decimal\s*\(/,
    /\.\s*doubleValue\s*\(\s*\)/,
    /\(\s*double\s*\)\s*[A-Za-z0-9_]*(?:price|amount|total|balance|decimal|money)[A-Za-z0-9_]*/i,
  ];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const code = stripQuotedStrings(line);
    for (const re of narrowingPatterns) {
      if (re.test(code)) {
        pushFinding(
          findings,
          lines,
          'PAY-014',
          relPath,
          i + 1,
          'Precision-losing narrowing conversion to binary float/Number on monetary BigInt/Decimal value.',
          line.trim(),
        );
        break;
      }
    }
  }
}

export function scanFileRules(relPath, content, kind, config = {}) {
  if (!kind || kind === 'ignore') return [];
  const findings = [];
  const lines = String(content || '').split('\n');
  const maxSkew = Number(config.maxTimestampSkewSeconds) || 300;

  checkWebhookMissingHmac(relPath, content, lines, kind, findings);
  checkTimingUnsafeComparison(relPath, lines, kind, findings);
  checkParsedBodyForHmac(relPath, content, lines, kind, findings);
  checkReplayTimestampGuard(relPath, content, lines, kind, maxSkew, findings);
  checkIdempotency(relPath, content, lines, kind, findings);
  checkWeakWebhookHash(relPath, lines, kind, findings);
  checkHardcodedSecrets(relPath, lines, kind, findings);
  checkFloatMoneyMath(relPath, lines, kind, findings);
  checkFloatMoneySchema(relPath, lines, kind, findings);
  checkCurrencyCode(relPath, lines, kind, findings);
  checkUnsafeRoundingAndSplits(relPath, lines, kind, findings);
  checkAmountValidation(relPath, content, lines, kind, findings);
  checkWebhookErrorSwallowing(relPath, content, lines, kind, findings);
  checkPrecisionNarrowing(relPath, lines, kind, findings);

  return findings;
}
