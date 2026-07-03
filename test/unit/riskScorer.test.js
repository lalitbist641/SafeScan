const { test } = require('node:test');
const assert = require('node:assert/strict');
const riskScorer = require('../../lib/riskScorer');

test('no triggered rules scores 0 and verdict Safe', () => {
  const result = riskScorer.score([]);
  assert.equal(result.score, 0);
  assert.equal(result.verdict, 'Safe');
  assert.equal(result.level, 'safe');
});

test('weights sum and clamp to 100', () => {
  const result = riskScorer.score([
    { id: 'a', description: 'a', weight: 60, mitreIds: [] },
    { id: 'b', description: 'b', weight: 60, mitreIds: [] }
  ]);
  assert.equal(result.score, 100);
  assert.equal(result.level, 'malicious');
});

test('verdict band boundaries', () => {
  assert.equal(riskScorer.verdictForScore(24).level, 'safe');
  assert.equal(riskScorer.verdictForScore(25).level, 'low');
  assert.equal(riskScorer.verdictForScore(49).level, 'low');
  assert.equal(riskScorer.verdictForScore(50).level, 'suspicious');
  assert.equal(riskScorer.verdictForScore(74).level, 'suspicious');
  assert.equal(riskScorer.verdictForScore(75).level, 'malicious');
});

test('topReasons picks the top 3 highest-weight descriptions', () => {
  const result = riskScorer.score([
    { id: 'a', description: 'low', weight: 5, mitreIds: [] },
    { id: 'b', description: 'high', weight: 30, mitreIds: [] },
    { id: 'c', description: 'mid', weight: 15, mitreIds: [] }
  ]);
  assert.deepEqual(result.topReasons, ['high', 'mid', 'low']);
});

test('mitre techniques are deduplicated and resolved', () => {
  const result = riskScorer.score([
    { id: 'a', description: 'a', weight: 10, mitreIds: ['T1566.002'] },
    { id: 'b', description: 'b', weight: 10, mitreIds: ['T1566.002', 'T1027'] }
  ]);
  const ids = result.mitre.map(m => m.id);
  assert.deepEqual(ids.sort(), ['T1027', 'T1566.002']);
});
