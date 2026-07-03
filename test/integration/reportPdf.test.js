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

test('authenticated scan result can be turned into a valid PDF report', async () => {
  const client = createClient(server.baseUrl);
  await client.post('/api/auth/register', { username: 'pdf-user', password: 'pdfuserpass1' });

  const scanRes = await client.post('/api/scan/url', { url: 'https://example.com' });
  assert.equal(scanRes.status, 200);
  const scanResult = await scanRes.json();

  const pdfRes = await client.post('/api/report/pdf', scanResult);
  assert.equal(pdfRes.status, 200);
  assert.equal(pdfRes.headers.get('content-type'), 'application/pdf');

  const buf = Buffer.from(await pdfRes.arrayBuffer());
  assert.equal(buf.subarray(0, 5).toString('ascii'), '%PDF-');
});

test('dashboard csv/pdf exports work for an authenticated user with data', async () => {
  const client = createClient(server.baseUrl);
  await client.post('/api/auth/register', { username: 'export-user', password: 'exportpass1' });
  await client.post('/api/scan/url', { url: 'https://example.com' });

  const csvRes = await client.get('/api/dashboard/export/csv');
  assert.equal(csvRes.status, 200);
  const csvText = await csvRes.text();
  assert.ok(csvText.startsWith('timestamp,type,subject,score,verdict,mitre'));

  const pdfRes = await client.get('/api/dashboard/export/pdf');
  assert.equal(pdfRes.status, 200);
  const buf = Buffer.from(await pdfRes.arrayBuffer());
  assert.equal(buf.subarray(0, 5).toString('ascii'), '%PDF-');
});
