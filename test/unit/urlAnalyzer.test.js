const { test } = require('node:test');
const assert = require('node:assert/strict');
const { analyzeUrl, levenshteinDistance } = require('../../lib/urlAnalyzer');

function ruleIds(rules) {
  return rules.map(r => r.id);
}

test('benign https URL triggers no rules', () => {
  const rules = analyzeUrl('https://example.com/path');
  assert.deepEqual(rules, []);
});

test('IP-literal URL is flagged', () => {
  const rules = analyzeUrl('http://192.168.1.1/login');
  assert.ok(ruleIds(rules).includes('url-ip-literal'));
  assert.ok(ruleIds(rules).includes('url-no-https'));
});

test('punycode domain is flagged', () => {
  const rules = analyzeUrl('http://xn--pypal-4ve.com/secure');
  assert.ok(ruleIds(rules).includes('url-punycode'));
});

test('URL shortener is flagged', () => {
  const rules = analyzeUrl('https://bit.ly/abc123');
  assert.ok(ruleIds(rules).includes('url-shortener'));
});

test('typosquatted brand domain is flagged', () => {
  const rules = analyzeUrl('https://paypa1.com/account');
  assert.ok(ruleIds(rules).includes('url-typosquat'));
});

test('suspicious keywords in path are flagged', () => {
  const rules = analyzeUrl('https://example.com/login/verify/account');
  assert.ok(ruleIds(rules).includes('url-suspicious-keywords'));
});

test('levenshteinDistance computes correct edit distance', () => {
  assert.equal(levenshteinDistance('paypal', 'paypal'), 0);
  assert.equal(levenshteinDistance('paypal', 'paypa1'), 1);
  assert.equal(levenshteinDistance('kitten', 'sitting'), 3);
});
