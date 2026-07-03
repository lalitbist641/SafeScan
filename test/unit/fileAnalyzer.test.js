const { test } = require('node:test');
const assert = require('node:assert/strict');
const { analyzeFile } = require('../../lib/fileAnalyzer');

function ruleIds(rules) {
  return rules.map(r => r.id);
}

test('benign PDF-looking file triggers no rules', () => {
  const buffer = Buffer.from('%PDF-1.4 fake content');
  const rules = analyzeFile({ originalName: 'report.pdf', buffer, size: buffer.length });
  assert.deepEqual(rules, []);
});

test('critical executable extension is flagged', () => {
  const buffer = Buffer.from([0x4d, 0x5a, 0x90, 0x00]);
  const rules = analyzeFile({ originalName: 'setup.exe', buffer, size: buffer.length });
  assert.ok(ruleIds(rules).includes('file-critical-extension'));
});

test('double-extension masquerade is flagged', () => {
  const buffer = Buffer.from([0x4d, 0x5a, 0x90, 0x00]);
  const rules = analyzeFile({ originalName: 'invoice.pdf.exe', buffer, size: buffer.length });
  assert.ok(ruleIds(rules).includes('file-double-extension'));
});

test('MZ content disguised with a benign extension is flagged as a magic mismatch', () => {
  const buffer = Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]);
  const rules = analyzeFile({ originalName: 'photo.jpg', buffer, size: buffer.length });
  assert.ok(ruleIds(rules).includes('file-magic-mismatch-executable'));
});

test('macro-enabled office extension is flagged', () => {
  const buffer = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
  const rules = analyzeFile({ originalName: 'budget.docm', buffer, size: buffer.length });
  assert.ok(ruleIds(rules).includes('file-macro-enabled'));
});
