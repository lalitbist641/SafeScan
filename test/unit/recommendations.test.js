const { test } = require('node:test');
const assert = require('node:assert/strict');
const recommendations = require('../../lib/recommendations');

test('safe file scan returns the safe/clean template', () => {
  const result = recommendations.build('file', 'safe', null);
  assert.ok(result.whatItCould[0].toLowerCase().includes('no risk indicators'));
  assert.ok(result.immediate.some(a => a.toLowerCase().includes('no action needed')));
});

test('malicious url scan returns url-specific malicious guidance', () => {
  const result = recommendations.build('url', 'malicious', null);
  assert.ok(result.immediate.some(a => a.toLowerCase().includes('do not click')));
});

test('unknown type falls back to a sane default instead of throwing', () => {
  assert.doesNotThrow(() => recommendations.build('bogus', 'malicious', null));
});

test('build() returns all three action tiers', () => {
  const result = recommendations.build('file', 'malicious', null);
  assert.ok(Array.isArray(result.immediate));
  assert.ok(Array.isArray(result.ifYouNeedToProceed));
  assert.ok(Array.isArray(result.forSecurityProfessionals));
  assert.ok(result.immediate.length > 0);
  assert.ok(result.ifYouNeedToProceed.length > 0);
  assert.ok(result.forSecurityProfessionals.length > 0);
});

test('low-risk verdicts have no proceed/pro tier content, only immediate', () => {
  const result = recommendations.build('file', 'low', null);
  assert.equal(result.ifYouNeedToProceed.length, 0);
  assert.equal(result.forSecurityProfessionals.length, 0);
  assert.ok(result.immediate.length > 0);
});

test('dynamic bullet is added to the immediate tier when forensics show a registry string and level is risky', () => {
  const forensics = {
    strings: {
      categories: {
        registry: ['HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'],
        network: []
      }
    }
  };
  const result = recommendations.build('file', 'malicious', forensics);
  assert.ok(result.immediate.some(a => a.includes('HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run')));
});

test('dynamic bullet is NOT added for a safe verdict even with forensics present', () => {
  const forensics = {
    strings: {
      categories: {
        registry: ['HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'],
        network: []
      }
    }
  };
  const result = recommendations.build('file', 'safe', forensics);
  assert.ok(!result.immediate.some(a => a.includes('HKLM')));
});

test('buildCapabilities returns nothing when forensics is missing', () => {
  assert.deepEqual(recommendations.buildCapabilities(null), []);
});

test('buildCapabilities returns nothing when no evidence matches a capability hint', () => {
  const forensics = { strings: { categories: { suspiciousApis: [] } } };
  assert.deepEqual(recommendations.buildCapabilities(forensics), []);
});

test('buildCapabilities prefers confirmed PE imports over string-heuristic hits', () => {
  const forensics = {
    pe: { imports: [{ dll: 'KERNEL32.DLL', functions: ['CreateRemoteThread', 'WriteProcessMemory'] }] },
    strings: { categories: { suspiciousApis: [] } }
  };
  const capabilities = recommendations.buildCapabilities(forensics);
  assert.equal(capabilities.length, 1);
  assert.equal(capabilities[0].source, 'confirmed import');
  assert.ok(capabilities[0].text.includes('CreateRemoteThread'));
});

test('buildCapabilities falls back to string references when no import table was parsed', () => {
  const forensics = {
    pe: null,
    strings: { categories: { suspiciousApis: ['CreateRemoteThread', 'WriteProcessMemory'] } }
  };
  const capabilities = recommendations.buildCapabilities(forensics);
  assert.equal(capabilities.length, 1);
  assert.ok(capabilities[0].source.includes('string reference'));
});

test('buildCapabilities never asserts what the file "is doing" — evidence-only phrasing', () => {
  const forensics = {
    pe: { imports: [{ dll: 'KERNEL32.DLL', functions: ['CreateRemoteThread', 'WriteProcessMemory'] }] },
    strings: { categories: { suspiciousApis: [] } }
  };
  const capabilities = recommendations.buildCapabilities(forensics);
  capabilities.forEach(cap => {
    assert.ok(!/is doing|was executed|connected to/i.test(cap.text));
  });
});
