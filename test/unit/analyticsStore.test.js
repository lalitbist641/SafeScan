const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { freshRequire } = require('../../test-support/freshModule');

let tmpDir;
let analyticsStore;

function fakeResult(overrides = {}) {
  return {
    id: 'r' + Math.random().toString(36).slice(2),
    type: 'url',
    subject: 'https://example.com',
    timestamp: new Date().toISOString(),
    score: 10,
    verdict: 'Low Risk',
    level: 'low',
    mitre: [],
    ...overrides
  };
}

beforeEach(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'safescan-analytics-test-'));
  process.env.SAFESCAN_DATA_DIR = tmpDir;
  analyticsStore = freshRequire(require.resolve('../../lib/analyticsStore'));
});

afterEach(() => {
  delete process.env.SAFESCAN_DATA_DIR;
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('a user only sees their own scans in the summary', () => {
  analyticsStore.record(fakeResult({ subject: 'https://alice-scan.example' }), 'alice-id');
  analyticsStore.record(fakeResult({ subject: 'https://bob-scan.example' }), 'bob-id');

  const aliceSummary = analyticsStore.getSummary('alice-id');
  const bobSummary = analyticsStore.getSummary('bob-id');

  assert.equal(aliceSummary.total, 1);
  assert.equal(bobSummary.total, 1);
});

test('getRawLog never returns another user\'s entries', () => {
  analyticsStore.record(fakeResult({ subject: 'https://alice-scan.example' }), 'alice-id');
  analyticsStore.record(fakeResult({ subject: 'https://bob-scan.example' }), 'bob-id');

  const aliceLog = analyticsStore.getRawLog('alice-id');
  assert.equal(aliceLog.length, 1);
  assert.equal(aliceLog[0].subject, 'https://alice-scan.example');
});

test('a brand-new user with no scans gets an empty, zeroed summary', () => {
  analyticsStore.record(fakeResult(), 'alice-id');
  const summary = analyticsStore.getSummary('nobody-id');
  assert.equal(summary.total, 0);
  assert.deepEqual(summary.verdictBreakdown, { safe: 0, low: 0, suspicious: 0, malicious: 0 });
});

test('severity matrix is scoped per user', () => {
  analyticsStore.record(fakeResult({ type: 'file', level: 'malicious' }), 'alice-id');
  analyticsStore.record(fakeResult({ type: 'file', level: 'safe' }), 'bob-id');

  const aliceMatrix = analyticsStore.getSeverityMatrix('alice-id');
  assert.equal(aliceMatrix.file.malicious, 1);
  assert.equal(aliceMatrix.file.safe, 0);
});
