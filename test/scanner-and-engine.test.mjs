import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ConfigError,
  RULES,
  listRules,
  resolveConfig,
  runPolicyGate,
  scanContent,
  scanDirectory,
} from '../src/index.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'pay-gate-test-'));
}

describe('Scanner, Config & Policy Engine', () => {
  it('exposes exactly 14 rules (PAY-001..PAY-014) via RULES and listRules()', () => {
    assert.equal(RULES.length, 14);
    assert.equal(RULES[0].id, 'PAY-001');
    assert.equal(RULES[13].id, 'PAY-014');
    const authRules = listRules({ family: 'webhook-auth' });
    assert.equal(authRules.total, 3);
    assert.equal(authRules.externalEgress, false);
  });

  it('scans nested directories, skips binary files and ignored paths', () => {
    const tmp = makeTempDir();
    try {
      fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
      fs.mkdirSync(path.join(tmp, 'legacy'), { recursive: true });
      fs.writeFileSync(path.join(tmp, 'src', 'verify.js'), 'if (receivedSig === expectedSig) {}\n');
      fs.writeFileSync(path.join(tmp, 'legacy', 'old.js'), 'if (receivedSig === expectedSig) {}\n');
      fs.writeFileSync(path.join(tmp, 'src', 'blob.bin'), Buffer.from([0x00, 0x05, 0x09]));

      const cfg = resolveConfig({ rootDir: tmp, overrides: { ignorePaths: ['legacy'] } });
      const report = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.equal(report.counts.errors, 1);
      assert.equal(report.counts.webhookRisks, 1);
      assert.equal(report.findings[0].file, 'src/verify.js');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('loads .datadock-policy.json and enforces custom maxTimestampSkewSeconds and ruleSeverities', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({
          maxTimestampSkewSeconds: 60,
          disableRules: ['PAY-011'],
          ruleSeverities: { 'PAY-010': 'error' },
        }),
      );
      const cfg = resolveConfig({ rootDir: tmp });
      assert.equal(cfg.maxTimestampSkewSeconds, 60);

      const report = scanContent(
        'stripeWebhook.js',
        'const ev = stripe.webhooks.constructEvent(rawBody, sig, secret, 120);\nconst x = { currency: "$" };\n',
        cfg,
      );
      assert.ok(report.findings.some((f) => f.ruleId === 'PAY-004'));
      assert.ok(report.findings.some((f) => f.ruleId === 'PAY-010' && f.severity === 'error'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('throws ConfigError on invalid failOn, invalid skew, or missing config file', () => {
    assert.throws(() => resolveConfig({ overrides: { failOn: 'nope' } }), ConfigError);
    assert.throws(() => resolveConfig({ overrides: { maxTimestampSkewSeconds: 2 } }), ConfigError);
    assert.throws(() => resolveConfig({ configPath: '/missing/policy.json' }), ConfigError);
  });

  it('produces deterministic SHA-256 summary digest across repeated scans', () => {
    const sql = 'CREATE TABLE orders (amount FLOAT);\n';
    const r1 = scanContent('schema.sql', sql);
    const r2 = scanContent('schema.sql', sql);
    assert.match(r1.summarySha256, /^[a-f0-9]{64}$/);
    assert.equal(r1.summarySha256, r2.summarySha256);
    assert.equal(r1.counts.moneyRisks, 1);
  });
});
