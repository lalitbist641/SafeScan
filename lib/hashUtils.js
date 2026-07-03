const crypto = require('crypto');

function computeHashes(buffer) {
  return {
    md5: crypto.createHash('md5').update(buffer).digest('hex'),
    sha256: crypto.createHash('sha256').update(buffer).digest('hex')
  };
}

module.exports = { computeHashes };
