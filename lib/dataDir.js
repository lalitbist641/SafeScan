const path = require('path');

function getDataDir() {
  return process.env.SAFESCAN_DATA_DIR || path.join(__dirname, '..', 'data');
}

module.exports = { getDataDir };
