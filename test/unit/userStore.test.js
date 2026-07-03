const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { freshRequire } = require('../../test-support/freshModule');

let tmpDir;
let userStore;

beforeEach(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'safescan-userstore-test-'));
  process.env.SAFESCAN_DATA_DIR = tmpDir;
  userStore = freshRequire(require.resolve('../../lib/userStore'));
});

afterEach(() => {
  delete process.env.SAFESCAN_DATA_DIR;
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('register then verifyCredentials round-trips successfully', () => {
  const registered = userStore.register('alice', 'wonderland123');
  assert.equal(registered.username, 'alice');
  assert.ok(registered.id);

  const verified = userStore.verifyCredentials('alice', 'wonderland123');
  assert.ok(verified);
  assert.equal(verified.id, registered.id);
});

test('password is not stored in plaintext on disk', () => {
  userStore.register('alice', 'wonderland123');
  const raw = fs.readFileSync(path.join(tmpDir, 'users.json'), 'utf8');
  assert.ok(!raw.includes('wonderland123'));
});

test('duplicate username is rejected', () => {
  userStore.register('alice', 'wonderland123');
  assert.throws(() => userStore.register('alice', 'differentpass1'), /already taken/);
});

test('duplicate username check is case-insensitive', () => {
  userStore.register('Alice', 'wonderland123');
  assert.throws(() => userStore.register('alice', 'differentpass1'), /already taken/);
});

test('short password is rejected', () => {
  assert.throws(() => userStore.register('bob', 'short'), /at least 8 characters/);
});

test('verifyCredentials returns null for wrong password', () => {
  userStore.register('alice', 'wonderland123');
  assert.equal(userStore.verifyCredentials('alice', 'wrongpassword'), null);
});

test('verifyCredentials returns null for unknown username', () => {
  assert.equal(userStore.verifyCredentials('nobody', 'whatever123'), null);
});

test('data persists across a fresh require of the module (simulated restart)', () => {
  const registered = userStore.register('alice', 'wonderland123');
  const reloaded = freshRequire(require.resolve('../../lib/userStore'));
  const found = reloaded.findById(registered.id);
  assert.ok(found);
  assert.equal(found.username, 'alice');
});
