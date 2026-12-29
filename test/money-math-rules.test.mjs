import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('PAY-008..012 & PAY-014 Financial Money-Math Rules', () => {
  it('PAY-008: flags IEEE-754 parseFloat/Number/float/double arithmetic on money variables', () => {
    const js = `
const total = parseFloat(req.body.price) * 1.08;
const balance = Number(user.balance) + 0.01;
`;
    const py = 'tax = float(subtotal) * 0.18\n';
    const go = 'type Invoice struct { TotalAmount float64 }\n';
    const java = 'double refundAmount = 19.99;\n';
    const cs = 'double unitPrice = 9.95;\n';

    assert.ok(scanContent('calc.js', js).findings.filter((f) => f.ruleId === 'PAY-008').length >= 2);
    assert.ok(scanContent('calc.py', py).findings.some((f) => f.ruleId === 'PAY-008'));
    assert.ok(scanContent('inv.go', go).findings.some((f) => f.ruleId === 'PAY-008'));
    assert.ok(scanContent('Inv.java', java).findings.some((f) => f.ruleId === 'PAY-008'));
    assert.ok(scanContent('Inv.cs', cs).findings.some((f) => f.ruleId === 'PAY-008'));
  });

  it('PAY-008: passes BigInt minor units and Decimal arithmetic', () => {
    const js = 'const totalCents = BigInt(priceCents) * 108n / 100n;\n';
    const py = 'total = Decimal(price) * Decimal("1.08")\n';
    const cs = 'decimal unitPrice = 9.95m;\n';
    assert.equal(scanContent('calc.js', js).findings.filter((f) => f.ruleId === 'PAY-008').length, 0);
    assert.equal(scanContent('calc.py', py).findings.filter((f) => f.ruleId === 'PAY-008').length, 0);
    assert.equal(scanContent('Inv.cs', cs).findings.filter((f) => f.ruleId === 'PAY-008').length, 0);
  });

  it('PAY-009: flags FLOAT/DOUBLE/REAL columns for monetary fields in SQL, Prisma, and SQLAlchemy', () => {
    const sql = `
CREATE TABLE invoices (
  id BIGINT PRIMARY KEY,
  total_amount DOUBLE PRECISION NOT NULL,
  tax_amount REAL NOT NULL,
  unit_price FLOAT NOT NULL
);
`;
    const prisma = `
model Order {
  id Int @id
  totalAmount Float
  currency String
}
`;
    const py = 'balance = Column(Float, nullable=False)\n';
    assert.equal(scanContent('schema.sql', sql).findings.filter((f) => f.ruleId === 'PAY-009').length, 3);
    assert.equal(scanContent('schema.prisma', prisma).findings.filter((f) => f.ruleId === 'PAY-009').length, 1);
    assert.equal(scanContent('models.py', py).findings.filter((f) => f.ruleId === 'PAY-009').length, 1);
  });

  it('PAY-009: passes DECIMAL/NUMERIC/BIGINT SQL and Decimal/Int Prisma monetary columns', () => {
    const sql = `
CREATE TABLE invoices (
  id BIGINT PRIMARY KEY,
  total_amount NUMERIC(19, 4) NOT NULL,
  fee_cents BIGINT NOT NULL
);
`;
    const prisma = `
model Order {
  id Int @id
  totalAmount Decimal
  feeCents BigInt
}
`;
    assert.equal(scanContent('schema.sql', sql).findings.filter((f) => f.ruleId === 'PAY-009').length, 0);
    assert.equal(scanContent('schema.prisma', prisma).findings.filter((f) => f.ruleId === 'PAY-009').length, 0);
  });

  it('PAY-010: flags payment payload missing ISO 4217 currency or invalid currency literal', () => {
    const missing = `
await stripe.paymentIntents.create({
  amount: 4900,
  customer: cid,
}, { idempotencyKey: key });
`;
    const invalid = `const payload = { amount: 4900, currency: '$' };\n`;
    assert.ok(scanContent('pay.js', missing).findings.some((f) => f.ruleId === 'PAY-010'));
    assert.ok(scanContent('pay.js', invalid).findings.some((f) => f.ruleId === 'PAY-010'));
  });

  it('PAY-010: passes valid ISO 4217 currency code (USD/EUR/TRY)', () => {
    const good = `
await stripe.paymentIntents.create({
  amount: 4900,
  currency: 'USD',
}, { idempotencyKey: key });
`;
    assert.equal(scanContent('pay.js', good).findings.filter((f) => f.ruleId === 'PAY-010').length, 0);
  });

  it('PAY-011: flags unsafe Math.round, toFixed(2), and unrounded division on monetary splits', () => {
    const js = `
const share = Math.round(totalAmount / 3);
const display = subtotal.toFixed(2);
const perSeat = payout / seats;
`;
    const hits = scanContent('split.js', js).findings.filter((f) => f.ruleId === 'PAY-011');
    assert.equal(hits.length, 3);
  });

  it('PAY-011: passes integer minor-unit division with remainder allocation', () => {
    const good = `
const baseShare = Math.trunc(payoutCents / seats);
const remainder = payoutCents % seats;
`;
    assert.equal(scanContent('split.js', good).findings.filter((f) => f.ruleId === 'PAY-011').length, 0);
  });

  it('PAY-012: flags payment/refund endpoint missing positive-amount validation', () => {
    const bad = `
app.post('/api/refunds', async (req, res) => {
  const { amount, chargeId } = req.body;
  const refund = await stripe.refunds.create(
    { amount, charge: chargeId },
    { idempotencyKey: req.headers['x-idem'] },
  );
  res.json(refund);
});
`;
    const good = `
app.post('/api/refunds', async (req, res) => {
  const { amount, chargeId } = req.body;
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return res.status(400).json({ error: 'invalid amount' });
  }
  const refund = await stripe.refunds.create(
    { amount, charge: chargeId },
    { idempotencyKey: req.headers['x-idem'] },
  );
  res.json(refund);
});
`;
    assert.ok(scanContent('refunds.js', bad).findings.some((f) => f.ruleId === 'PAY-012'));
    assert.equal(scanContent('refunds.js', good).findings.filter((f) => f.ruleId === 'PAY-012').length, 0);
  });

  it('PAY-014: flags precision-losing narrowing cast on BigInt/Decimal money values', () => {
    const js = 'const out = Number(balanceBigInt);\nconst rounded = parseFloat(price.toFixed(2));\n';
    const py = 'val = float(Decimal("12.34"))\n';
    const java = 'double d = totalAmount.doubleValue();\n';
    assert.equal(scanContent('ser.js', js).findings.filter((f) => f.ruleId === 'PAY-014').length, 2);
    assert.equal(scanContent('ser.py', py).findings.filter((f) => f.ruleId === 'PAY-014').length, 1);
    assert.equal(scanContent('Ser.java', java).findings.filter((f) => f.ruleId === 'PAY-014').length, 1);
  });

  it('supports inline datadock-ignore suppression comments', () => {
    const js = '// datadock-ignore-next-line PAY-008\nconst previewPrice = parseFloat(priceStr);\n';
    assert.equal(scanContent('ui.js', js).findings.filter((f) => f.ruleId === 'PAY-008').length, 0);
  });
});
