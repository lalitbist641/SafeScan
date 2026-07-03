const { test } = require('node:test');
const assert = require('node:assert/strict');
const recommendations = require('../../lib/recommendations');

test('safe file scan returns the safe/clean template', () => {
  const result = recommendations.build('file', 'safe', null);
  assert.ok(result.whatItCould[0].toLowerCase().includes('no risk indicators'));
  assert.ok(result.actions.some(a => a.toLowerCase().includes('no action needed')));
});

test('malicious url scan returns url-specific malicious guidance', () => {
  const result = recommendations.build('url', 'malicious', null);
  assert.ok(result.actions.some(a => a.toLowerCase().includes('do not click')));
});

test('unknown type falls back to a sane default instead of throwing', () => {
  assert.doesNotThrow(() => recommendations.build('bogus', 'malicious', null));
});

test('dynamic bullet is added when forensics show a registry string and level is risky', () => {
  const forensics = {
    strings: {
      categories: {
        registry: ['HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'],
        network: []
      }
    }
  };
  const result = recommendations.build('file', 'malicious', forensics);
  assert.ok(result.actions.some(a => a.includes('HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run')));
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
  assert.ok(!result.actions.some(a => a.includes('HKLM')));
});
