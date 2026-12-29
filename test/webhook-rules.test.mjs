import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('PAY-001..007 & PAY-013 Webhook HMAC, Replay & Secret Rules', () => {
  it('PAY-001: flags webhook route parsing JSON without HMAC verification (JS & Python)', () => {
    const js = `
app.post('/webhooks/stripe', async (req, res) => {
  const event = req.body;
  await handleOrder(event.data);
  res.status(200).send('ok');
});
`;
    const py = `
@app.route('/hooks/shopify', methods=['POST'])
def shopify_hook():
    payload = request.get_json()
    process_order(payload)
    return 'ok', 200
`;
    assert.ok(scanContent('src/stripeWebhook.js', js).findings.some((f) => f.ruleId === 'PAY-001'));
    assert.ok(scanContent('app/shopify_webhook.py', py).findings.some((f) => f.ruleId === 'PAY-001'));
  });

  it('PAY-001: passes webhook endpoint that verifies signature with constructEvent', () => {
    const clean = `
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  const event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  if (await processedEvents.has(event.id)) return res.status(200).send('dup');
  await processedEvents.add(event.id);
  res.status(200).send('ok');
});
`;
    const report = scanContent('src/stripeWebhook.js', clean);
    assert.equal(report.findings.filter((f) => f.ruleId === 'PAY-001').length, 0);
  });

  it('PAY-002: flags timing-unsafe signature comparisons across JS, Python, Go, and Java', () => {
    const js = 'if (receivedSig === expectedSig) { return true; }\n';
    const py = 'if computed_hmac == header_sig:\n    return True\n';
    const go = 'if expectedDigest != receivedSig { return false }\n';
    const java = 'if (expectedSig.equals(receivedSig)) { return true; }\n';

    assert.ok(scanContent('a.js', js).findings.some((f) => f.ruleId === 'PAY-002'));
    assert.ok(scanContent('a.py', py).findings.some((f) => f.ruleId === 'PAY-002'));
    assert.ok(scanContent('a.go', go).findings.some((f) => f.ruleId === 'PAY-002'));
    assert.ok(scanContent('A.java', java).findings.some((f) => f.ruleId === 'PAY-002'));
  });

  it('PAY-002: passes constant-time comparison (timingSafeEqual, compare_digest, MessageDigest.isEqual)', () => {
    const js = 'const ok = crypto.timingSafeEqual(Buffer.from(receivedSig), Buffer.from(expectedSig));\n';
    const py = 'ok = hmac.compare_digest(computed_hmac, header_sig)\n';
    const lenCheck = 'if (receivedSig.length !== expectedSig.length) return false;\n';
    assert.equal(scanContent('a.js', js).findings.filter((f) => f.ruleId === 'PAY-002').length, 0);
    assert.equal(scanContent('a.py', py).findings.filter((f) => f.ruleId === 'PAY-002').length, 0);
    assert.equal(scanContent('b.js', lenCheck).findings.filter((f) => f.ruleId === 'PAY-002').length, 0);
  });

  it('PAY-003: flags HMAC verified over JSON.stringify(req.body) or express.json() parsed req.body', () => {
    const js1 = `
const hmac = crypto.createHmac('sha256', secret).update(JSON.stringify(req.body)).digest('hex');
`;
    const js2 = `
app.use(express.json());
app.post('/stripe', (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, sig, secret);
});
`;
    const py = `
sig = hmac.new(secret, json.dumps(request.get_json()).encode(), hashlib.sha256).hexdigest()
`;
    assert.ok(scanContent('w1.js', js1).findings.some((f) => f.ruleId === 'PAY-003'));
    assert.ok(scanContent('w2.js', js2).findings.some((f) => f.ruleId === 'PAY-003'));
    assert.ok(scanContent('w3.py', py).findings.some((f) => f.ruleId === 'PAY-003'));
  });

  it('PAY-003: passes rawBody / Buffer verification', () => {
    const js = `
const digest = crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex');
`;
    assert.equal(scanContent('w.js', js).findings.filter((f) => f.ruleId === 'PAY-003').length, 0);
  });

  it('PAY-004: flags custom webhook HMAC without timestamp check AND excessive tolerance (>300s)', () => {
    const noTs = `
export function verifySlackWebhook(rawBody, sig, secret) {
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}
`;
    const highTol = `
app.post('/webhooks/stripe', (req, res) => {
  const event = stripe.webhooks.constructEvent(req.rawBody, sig, secret, 3600);
  res.send('ok');
});
`;
    const slackHighSkew = `
export function verifySlackWebhook(rawBody, sig, ts, secret) {
  if (Math.abs(Date.now() / 1000 - ts) > 900) return false;
  const expected = crypto.createHmac('sha256', secret).update(ts + ':' + rawBody).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}
`;
    assert.ok(scanContent('slackWebhook.js', noTs).findings.some((f) => f.ruleId === 'PAY-004'));
    assert.ok(scanContent('stripeWebhook.js', highTol).findings.some((f) => f.ruleId === 'PAY-004'));
    assert.ok(scanContent('slackWebhook.js', slackHighSkew).findings.some((f) => f.ruleId === 'PAY-004'));
  });

  it('PAY-004: passes custom HMAC with <= 300s timestamp freshness guard', () => {
    const good = `
export function verifySlackWebhook(rawBody, sig, timestamp, secret) {
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 300) return false;
  const expected = crypto.createHmac('sha256', secret).update('v0:' + timestamp + ':' + rawBody).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}
`;
    assert.equal(scanContent('slackWebhook.js', good).findings.filter((f) => f.ruleId === 'PAY-004').length, 0);
  });

  it('PAY-005: flags payment charge/refund without idempotencyKey and webhook processor without event.id dedup', () => {
    const charge = `
await stripe.paymentIntents.create({
  amount: 2500,
  currency: 'USD',
  customer: cid,
});
`;
    const webhookNoDedup = `
export async function stripeWebhook(event) {
  if (event.type === 'payment_intent.succeeded') {
    await db.orders.update({ paid: true });
  }
}
`;
    assert.ok(scanContent('billing.js', charge).findings.some((f) => f.ruleId === 'PAY-005'));
    assert.ok(scanContent('stripeWebhook.js', webhookNoDedup).findings.some((f) => f.ruleId === 'PAY-005'));
  });

  it('PAY-005: passes payment mutation with idempotencyKey and webhook with event.id deduplication', () => {
    const goodCharge = `
await stripe.paymentIntents.create(
  { amount: 2500, currency: 'USD', customer: cid },
  { idempotencyKey: orderId },
);
`;
    const goodHook = `
export async function stripeWebhook(event) {
  if (await processedEvents.exists(event.id)) return;
  if (event.type === 'payment_intent.succeeded') {
    await db.orders.update({ paid: true });
  }
}
`;
    assert.equal(scanContent('billing.js', goodCharge).findings.filter((f) => f.ruleId === 'PAY-005').length, 0);
    assert.equal(scanContent('stripeWebhook.js', goodHook).findings.filter((f) => f.ruleId === 'PAY-005').length, 0);
  });

  it('PAY-006: flags weak md5/sha1 HMAC algorithms across JS, Python, Go, Java, and C#', () => {
    assert.ok(scanContent('a.js', "crypto.createHmac('sha1', key).update(raw);\n").findings.some((f) => f.ruleId === 'PAY-006'));
    assert.ok(scanContent('a.py', 'hmac.new(key, raw, hashlib.md5)\n').findings.some((f) => f.ruleId === 'PAY-006'));
    assert.ok(scanContent('a.go', 'mac := hmac.New(sha1.New, key)\n').findings.some((f) => f.ruleId === 'PAY-006'));
    assert.ok(scanContent('A.java', 'Mac.getInstance("HmacSHA1");\n').findings.some((f) => f.ruleId === 'PAY-006'));
    assert.ok(scanContent('A.cs', 'new HMACMD5(key);\n').findings.some((f) => f.ruleId === 'PAY-006'));
  });

  it('PAY-006: passes SHA-256 HMAC', () => {
    assert.equal(
      scanContent('a.js', "crypto.createHmac('sha256', key).update(raw);\n").findings.filter((f) => f.ruleId === 'PAY-006').length,
      0,
    );
  });

  it('PAY-007: flags hardcoded webhook signing secret (constructed dynamically in test for push-protection safety)', () => {
    const fakeStripeWh = `${['whsec', ''].join('_')}TestSyntheticToken0123456789abcd`;
    const fakeShopify = `${['shpss', ''].join('_')}TestSyntheticToken0123456789abcd`;
    const js = `const STRIPE_WEBHOOK_SECRET = "${fakeStripeWh}";\n`;
    const py = `SHOPIFY_SECRET = "${fakeShopify}"\n`;
    assert.ok(scanContent('webhook.js', js).findings.some((f) => f.ruleId === 'PAY-007'));
    assert.ok(scanContent('webhook.py', py).findings.some((f) => f.ruleId === 'PAY-007'));
  });

  it('PAY-007: passes env-loaded secrets and placeholder strings', () => {
    const js = 'const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;\nconst demo = "your_webhook_secret_here";\n';
    assert.equal(scanContent('webhook.js', js).findings.filter((f) => f.ruleId === 'PAY-007').length, 0);
  });

  it('PAY-013: flags webhook returning HTTP 200 inside catch block, passes HTTP 400/500', () => {
    const bad = `
app.post('/webhooks/stripe', (req, res) => {
  try {
    const ev = stripe.webhooks.constructEvent(req.rawBody, sig, secret);
  } catch (err) {
    return res.status(200).json({ ignored: true });
  }
});
`;
    const good = `
app.post('/webhooks/stripe', (req, res) => {
  try {
    const ev = stripe.webhooks.constructEvent(req.rawBody, sig, secret);
  } catch (err) {
    return res.status(400).json({ error: 'invalid signature' });
  }
});
`;
    assert.ok(scanContent('stripeWebhook.js', bad).findings.some((f) => f.ruleId === 'PAY-013'));
    assert.equal(scanContent('stripeWebhook.js', good).findings.filter((f) => f.ruleId === 'PAY-013').length, 0);
  });
});
