const { test } = require('node:test');
const assert = require('node:assert/strict');
const { analyzeStrings } = require('../../lib/stringExtractor');

test('planted strings are classified into their correct categories', () => {
  const parts = [
    'CreateRemoteThread',
    'WriteProcessMemory',
    'cmd.exe /c del',
    'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    'http://malware-c2-test.example/update',
    'ransom bitcoin payment'
  ];
  const buffer = Buffer.from(parts.join('\0'), 'ascii');
  const { categories } = analyzeStrings(buffer);

  assert.ok(categories.suspiciousApis.includes('CreateRemoteThread'));
  assert.ok(categories.suspiciousApis.includes('WriteProcessMemory'));
  assert.ok(categories.commands.includes('cmd.exe /c del'));
  assert.ok(categories.registry.includes('HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'));
  assert.ok(categories.network.includes('http://malware-c2-test.example/update'));
  assert.ok(categories.suspiciousKeywords.includes('ransom bitcoin payment'));
});

test('a clean buffer with no notable strings yields empty categories', () => {
  const buffer = Buffer.from('just some ordinary readable text content here', 'ascii');
  const { categories } = analyzeStrings(buffer);
  for (const items of Object.values(categories)) {
    assert.deepEqual(items, []);
  }
});
