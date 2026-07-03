const { test } = require('node:test');
const assert = require('node:assert/strict');
const { analyzeEmail } = require('../../lib/emailAnalyzer');

function ruleIds(rules) {
  return rules.map(r => r.id);
}

test('legitimate sender with matching domain triggers no rules', () => {
  const rules = analyzeEmail({ senderEmail: 'support@paypal.com', displayName: 'PayPal Support' });
  assert.deepEqual(rules, []);
});

test('display name impersonating a brand with mismatched domain is flagged', () => {
  const rules = analyzeEmail({ senderEmail: 'support@paypa1-security.com', displayName: 'PayPal Support' });
  assert.ok(ruleIds(rules).includes('email-display-name-spoof'));
});

test('typosquatted sender domain is flagged', () => {
  const rules = analyzeEmail({ senderEmail: 'billing@micros0ft.com', displayName: 'Billing' });
  assert.ok(ruleIds(rules).includes('email-domain-typosquat'));
});

test('urgency language in subject is flagged', () => {
  const rules = analyzeEmail({ senderEmail: 'someone@example.com', subject: 'account suspended act now' });
  assert.ok(ruleIds(rules).includes('email-urgency-language'));
});

test('invalid email format is flagged and short-circuits', () => {
  const rules = analyzeEmail({ senderEmail: 'not-an-email' });
  assert.deepEqual(ruleIds(rules), ['email-invalid-format']);
});
