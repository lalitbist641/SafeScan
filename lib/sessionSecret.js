const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { getDataDir } = require('./dataDir');

const SECRET_PATH = path.join(getDataDir(), 'session-secret.json');

function getOrCreateSessionSecret() {
  try {
    const raw = fs.readFileSync(SECRET_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.secret === 'string' && parsed.secret.length > 0) {
      return parsed.secret;
    }
  } catch {
    // no existing secret file — generate one below
  }
  const secret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_PATH, JSON.stringify({ secret }));
  return secret;
}

module.exports = { getOrCreateSessionSecret };
