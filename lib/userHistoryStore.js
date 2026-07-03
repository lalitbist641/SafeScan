const fs = require('fs');
const path = require('path');
const { getDataDir } = require('./dataDir');

const HISTORY_PATH = path.join(getDataDir(), 'user-history.json');
const MAX_PER_USER = 50;

let historyByUser = {};

function load() {
  try {
    const raw = fs.readFileSync(HISTORY_PATH, 'utf8');
    historyByUser = JSON.parse(raw);
    if (!historyByUser || typeof historyByUser !== 'object' || Array.isArray(historyByUser)) {
      historyByUser = {};
    }
  } catch {
    historyByUser = {};
  }
}

function persist() {
  fs.writeFileSync(HISTORY_PATH, JSON.stringify(historyByUser));
}

function add(userId, result) {
  if (!historyByUser[userId]) historyByUser[userId] = [];
  historyByUser[userId].unshift(result);
  if (historyByUser[userId].length > MAX_PER_USER) {
    historyByUser[userId].length = MAX_PER_USER;
  }
  persist();
}

function getForUser(userId) {
  return historyByUser[userId] || [];
}

function clearForUser(userId) {
  historyByUser[userId] = [];
  persist();
}

load();

module.exports = { add, getForUser, clearForUser };
