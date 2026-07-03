const fs = require('fs');
const path = require('path');
const { getDataDir } = require('./dataDir');

const LOG_PATH = path.join(getDataDir(), 'analytics-log.json');
const MAX_ENTRIES = 5000;
const VERDICT_LEVELS = ['safe', 'low', 'suspicious', 'malicious'];
const SCAN_TYPES = ['url', 'file', 'email'];

let log = [];

function load() {
  try {
    const raw = fs.readFileSync(LOG_PATH, 'utf8');
    log = JSON.parse(raw);
    if (!Array.isArray(log)) log = [];
  } catch {
    log = [];
  }
}

function persist() {
  fs.writeFileSync(LOG_PATH, JSON.stringify(log));
}

function record(result, userId) {
  log.push({
    id: result.id,
    userId,
    type: result.type,
    subject: result.subject,
    timestamp: result.timestamp,
    score: result.score,
    verdict: result.verdict,
    level: result.level,
    mitre: (result.mitre || []).map(m => m.id)
  });
  if (log.length > MAX_ENTRIES) {
    log = log.slice(log.length - MAX_ENTRIES);
  }
  persist();
}

function logForUser(userId) {
  return log.filter(entry => entry.userId === userId);
}

function getRawLog(userId) {
  return logForUser(userId);
}

function getSummary(userId) {
  return {
    total: logForUser(userId).length,
    verdictBreakdown: getVerdictBreakdown(userId),
    timeSeries: getTimeSeries(userId),
    topDomains: getTopDomains(userId),
    mitreFrequency: getMitreFrequency(userId),
    severityMatrix: getSeverityMatrix(userId)
  };
}

function getVerdictBreakdown(userId) {
  const counts = { safe: 0, low: 0, suspicious: 0, malicious: 0 };
  for (const entry of logForUser(userId)) {
    if (counts[entry.level] !== undefined) counts[entry.level]++;
  }
  return counts;
}

function getTimeSeries(userId, days = 14) {
  const buckets = {};
  const now = new Date();
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(now);
    d.setDate(d.getDate() - i);
    const key = d.toISOString().slice(0, 10);
    buckets[key] = 0;
  }
  for (const entry of logForUser(userId)) {
    const key = entry.timestamp.slice(0, 10);
    if (buckets[key] !== undefined) buckets[key]++;
  }
  return Object.entries(buckets).map(([date, count]) => ({ date, count }));
}

function extractDomainFromSubject(subject) {
  try {
    const { parseUrl, extractRegistrableDomain, isIpLiteral } = require('./urlAnalyzer');
    const parsed = parseUrl(subject);
    if (!parsed) return subject;
    const hostname = parsed.hostname.toLowerCase();
    return isIpLiteral(hostname) ? hostname : extractRegistrableDomain(hostname);
  } catch {
    return subject;
  }
}

function getTopDomains(userId, limit = 10) {
  const counts = {};
  for (const entry of logForUser(userId)) {
    if (entry.type !== 'url') continue;
    if (entry.level !== 'suspicious' && entry.level !== 'malicious') continue;
    const domain = extractDomainFromSubject(entry.subject);
    counts[domain] = (counts[domain] || 0) + 1;
  }
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([domain, count]) => ({ domain, count }));
}

function getMitreFrequency(userId) {
  const mitreData = require('../data/mitre-attack.json');
  const counts = {};
  for (const entry of logForUser(userId)) {
    for (const id of entry.mitre) {
      counts[id] = (counts[id] || 0) + 1;
    }
  }
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([id, count]) => ({ id, count, name: mitreData[id] ? mitreData[id].name : id, tactic: mitreData[id] ? mitreData[id].tactic : '' }));
}

function getSeverityMatrix(userId) {
  const matrix = {};
  for (const type of SCAN_TYPES) {
    matrix[type] = { safe: 0, low: 0, suspicious: 0, malicious: 0 };
  }
  for (const entry of logForUser(userId)) {
    if (matrix[entry.type] && matrix[entry.type][entry.level] !== undefined) {
      matrix[entry.type][entry.level]++;
    }
  }
  return matrix;
}

load();

module.exports = {
  record,
  getRawLog,
  getSummary,
  getVerdictBreakdown,
  getTimeSeries,
  getTopDomains,
  getMitreFrequency,
  getSeverityMatrix,
  VERDICT_LEVELS,
  SCAN_TYPES
};
