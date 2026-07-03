const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { startTestServer } = require('../../test-support/testServer');
const { createClient } = require('../../test-support/cookieClient');

let server;

before(async () => {
  server = await startTestServer();
});

after(() => {
  server.stop();
});

test('one user\'s scans are invisible to another user', async () => {
  const alice = createClient(server.baseUrl);
  const bob = createClient(server.baseUrl);

  await alice.post('/api/auth/register', { username: 'iso-alice', password: 'alicepass123' });
  await bob.post('/api/auth/register', { username: 'iso-bob', password: 'bobpass123' });

  const scanRes = await alice.post('/api/scan/url', { url: 'https://example.com' });
  assert.equal(scanRes.status, 200);

  const aliceHistory = await (await alice.get('/api/history')).json();
  assert.equal(aliceHistory.length, 1);

  const bobHistory = await (await bob.get('/api/history')).json();
  assert.equal(bobHistory.length, 0);

  const aliceSummary = await (await alice.get('/api/dashboard/summary')).json();
  assert.equal(aliceSummary.total, 1);

  const bobSummary = await (await bob.get('/api/dashboard/summary')).json();
  assert.equal(bobSummary.total, 0);
});

test('clearing history only affects the requesting user', async () => {
  const alice = createClient(server.baseUrl);
  const bob = createClient(server.baseUrl);

  await alice.post('/api/auth/register', { username: 'iso-alice2', password: 'alicepass123' });
  await bob.post('/api/auth/register', { username: 'iso-bob2', password: 'bobpass123' });

  await alice.post('/api/scan/url', { url: 'https://example.com' });
  await bob.post('/api/scan/url', { url: 'https://example.org' });

  await alice.delete('/api/history');

  const aliceHistory = await (await alice.get('/api/history')).json();
  assert.equal(aliceHistory.length, 0);

  const bobHistory = await (await bob.get('/api/history')).json();
  assert.equal(bobHistory.length, 1);
});
