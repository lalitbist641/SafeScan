const { test } = require('node:test');
const assert = require('node:assert/strict');
const { computeHashes } = require('../../lib/hashUtils');

test('computeHashes matches known MD5/SHA256 test vectors for "abc"', () => {
  const { md5, sha256 } = computeHashes(Buffer.from('abc'));
  assert.equal(md5, '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('different inputs produce different hashes', () => {
  const a = computeHashes(Buffer.from('abc'));
  const b = computeHashes(Buffer.from('abd'));
  assert.notEqual(a.md5, b.md5);
  assert.notEqual(a.sha256, b.sha256);
});
