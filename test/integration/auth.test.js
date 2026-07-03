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

test('register -> me reflects session -> logout -> me is 401', async () => {
  const client = createClient(server.baseUrl);

  const registerRes = await client.post('/api/auth/register', { username: 'carol', password: 'carolpass123' });
  assert.equal(registerRes.status, 200);
  const registerBody = await registerRes.json();
  assert.equal(registerBody.username, 'carol');

  const meRes = await client.get('/api/auth/me');
  assert.equal(meRes.status, 200);
  assert.equal((await meRes.json()).username, 'carol');

  const logoutRes = await client.post('/api/auth/logout');
  assert.equal(logoutRes.status, 200);

  const meAfterLogout = await client.get('/api/auth/me');
  assert.equal(meAfterLogout.status, 401);
});

test('duplicate username registration is rejected', async () => {
  const client = createClient(server.baseUrl);
  await client.post('/api/auth/register', { username: 'dave', password: 'davepass123' });

  const dupRes = await client.post('/api/auth/register', { username: 'dave', password: 'anotherpass1' });
  assert.equal(dupRes.status, 400);
});

test('short password registration is rejected', async () => {
  const client = createClient(server.baseUrl);
  const res = await client.post('/api/auth/register', { username: 'erin', password: 'short' });
  assert.equal(res.status, 400);
});

test('login with wrong password is rejected', async () => {
  const client = createClient(server.baseUrl);
  await client.post('/api/auth/register', { username: 'frank', password: 'frankpass123' });
  client.clearCookies();

  const res = await client.post('/api/auth/login', { username: 'frank', password: 'wrongpassword' });
  assert.equal(res.status, 401);
});

test('login with correct credentials succeeds after logout', async () => {
  const client = createClient(server.baseUrl);
  await client.post('/api/auth/register', { username: 'grace', password: 'gracepass123' });
  await client.post('/api/auth/logout');

  const loginRes = await client.post('/api/auth/login', { username: 'grace', password: 'gracepass123' });
  assert.equal(loginRes.status, 200);
});
