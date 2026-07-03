const { test } = require('node:test');
const assert = require('node:assert/strict');
const { shannonEntropy, classifyEntropy, segmentEntropy } = require('../../lib/entropyAnalyzer');

test('all-zero buffer has zero entropy', () => {
  const buffer = Buffer.alloc(256, 0);
  assert.equal(shannonEntropy(buffer), 0);
});

test('empty buffer has zero entropy', () => {
  assert.equal(shannonEntropy(Buffer.alloc(0)), 0);
});

test('uniformly distributed buffer has maximal entropy (8 bits/byte)', () => {
  const buffer = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
  assert.ok(Math.abs(shannonEntropy(buffer) - 8) < 0.001);
});

test('classifyEntropy thresholds', () => {
  assert.equal(classifyEntropy(0), 'low');
  assert.equal(classifyEntropy(4.9), 'low');
  assert.equal(classifyEntropy(5.0), 'medium');
  assert.equal(classifyEntropy(7.1), 'medium');
  assert.equal(classifyEntropy(7.2), 'high');
  assert.equal(classifyEntropy(8), 'high');
});

test('segmentEntropy splits buffer into the requested number of segments', () => {
  const buffer = Buffer.alloc(400, 0x41);
  const segments = segmentEntropy(buffer, 4);
  assert.equal(segments.length, 4);
  assert.equal(segments.reduce((sum, s) => sum + s.size, 0), 400);
});

test('segmentEntropy on empty buffer returns no segments', () => {
  assert.deepEqual(segmentEntropy(Buffer.alloc(0), 4), []);
});
