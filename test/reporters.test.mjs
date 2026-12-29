import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  scanContent,
} from '../src/index.js';

describe('Reporters (SARIF 2.1.0, RFC 4180 CSV, SHA-256 JSON, Markdown)', () => {
  it('formatSarif emits valid SARIF 2.1.0 with zero-egress metadata', () => {
    const report = scanContent('verify.js', 'if (receivedSig === expectedSig) {}\n');
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].tool.driver.name, 'webhook-hmac-money-gate');
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].results[0].ruleId, 'PAY-002');
  });

  it('formatCsv emits RFC 4180 CRLF lines and neutralizes CWE-1236 formulas', () => {
    const csv = formatCsv({
      findings: [
        {
          severity: 'error',
          ruleId: 'PAY-002',
          family: 'webhook-auth',
          file: '=CMD()',
          line: 3,
          message: '-1+1',
          recommendation: '@fix',
        },
      ],
    });
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes("'=CMD()"));
    assert.ok(csv.includes("'-1+1"));
    assert.ok(csv.includes("'@fix"));
  });

  it('formatJson embeds verifiable SHA-256 integrity digest', () => {
    const report = scanContent('schema.sql', 'CREATE TABLE t (price DOUBLE);\n');
    const parsed = JSON.parse(formatJson(report));
    const { integrity, ...payload } = parsed;
    const expected = crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    assert.equal(integrity.algorithm, 'SHA-256');
    assert.equal(integrity.sha256, expected);
  });

  it('formatMarkdown renders pass/fail tables with webhook & money risk counters', () => {
    const failReport = scanContent('schema.sql', 'CREATE TABLE t (price DOUBLE);\n');
    const md = formatMarkdown(failReport);
    assert.ok(md.includes('**FAIL**'));
    assert.ok(md.includes('Financial Money-Math Risks'));
    assert.ok(md.includes('`PAY-009`'));

    const passReport = scanContent('schema.sql', 'CREATE TABLE t (price_cents BIGINT);\n');
    assert.ok(formatMarkdown(passReport).includes('**PASS**'));
  });
});
