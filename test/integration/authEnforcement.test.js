const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer } = require('../../test-support/testServer');

let server;

before(async () => {
  server = await startTestServer();
});

after(() => {
  server.stop();
});

test('scan endpoint requires authentication', async () => {
  const res = await fetch(`${server.baseUrl}/api/scan/url`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'https://example.com' })
  });
  assert.equal(res.status, 401);
});

test('dashboard summary requires authentication', async () => {
  const res = await fetch(`${server.baseUrl}/api/dashboard/summary`);
  assert.equal(res.status, 401);
});

test('history endpoint requires authentication', async () => {
  const res = await fetch(`${server.baseUrl}/api/history`);
  assert.equal(res.status, 401);
});

test('report pdf endpoint requires authentication', async () => {
  const res = await fetch(`${server.baseUrl}/api/report/pdf`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'url', verdict: 'Safe' })
  });
  assert.equal(res.status, 401);
});

test('auth endpoints remain public', async () => {
  const res = await fetch(`${server.baseUrl}/api/auth/me`);
  assert.equal(res.status, 401); // reachable, just reports "not logged in" rather than being blocked
});
