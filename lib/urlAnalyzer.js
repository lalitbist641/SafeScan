const suspiciousTlds = require('../data/suspicious-tlds.json');
const knownBrands = require('../data/known-brands.json');

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm',
  'password', 'banking', 'wallet', 'suspended', 'unlock', 'invoice', 'billing'
];

function levenshteinDistance(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function parseUrl(rawUrl) {
  let candidate = rawUrl.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = 'http://' + candidate;
  }
  try {
    return new URL(candidate);
  } catch {
    return null;
  }
}

function extractRegistrableDomain(hostname) {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length <= 2) return hostname;
  return parts.slice(-2).join('.');
}

function isIpLiteral(hostname) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || /^[0-9a-fA-F:]+$/.test(hostname) && hostname.includes(':');
}

function findTyposquattedBrand(hostname) {
  const registrable = extractRegistrableDomain(hostname);
  const label = registrable.split('.')[0].toLowerCase();
  for (const brand of knownBrands) {
    if (label === brand) return null; // exact match to a known brand domain label = legitimate-looking, not typosquat
    const distance = levenshteinDistance(label, brand);
    if (distance > 0 && distance <= 2 && Math.abs(label.length - brand.length) <= 2) {
      return brand;
    }
  }
  return null;
}

function analyzeUrl(rawUrl) {
  const rules = [];
  const parsed = parseUrl(rawUrl);

  if (!parsed) {
    rules.push({
      id: 'url-unparseable',
      description: 'URL could not be parsed and may be malformed or obfuscated',
      weight: 20,
      mitreIds: ['T1027']
    });
    return rules;
  }

  const hostname = parsed.hostname.toLowerCase();
  const fullUrl = rawUrl.toLowerCase();

  if (isIpLiteral(hostname)) {
    rules.push({
      id: 'url-ip-literal',
      description: 'URL uses a raw IP address instead of a domain name',
      weight: 25,
      mitreIds: ['T1071.001']
    });
  }

  if (parsed.protocol !== 'https:') {
    rules.push({
      id: 'url-no-https',
      description: 'URL does not use HTTPS encryption',
      weight: 10,
      mitreIds: []
    });
  }

  if (suspiciousTlds.urlShorteners.some(shortener => hostname === shortener || hostname.endsWith('.' + shortener))) {
    rules.push({
      id: 'url-shortener',
      description: 'URL uses a link-shortening service, which can hide the true destination',
      weight: 15,
      mitreIds: ['T1027']
    });
  }

  if (suspiciousTlds.highRisk.some(tld => hostname.endsWith(tld))) {
    rules.push({
      id: 'url-suspicious-tld',
      description: `Domain uses a top-level domain frequently abused for malicious sites (${hostname.slice(hostname.lastIndexOf('.'))})`,
      weight: 15,
      mitreIds: ['T1583.001']
    });
  }

  const subdomainCount = hostname.split('.').length - 2;
  if (subdomainCount >= 3) {
    rules.push({
      id: 'url-excessive-subdomains',
      description: 'URL has an unusually high number of subdomains, often used to disguise the real domain',
      weight: 15,
      mitreIds: ['T1036.005']
    });
  }

  if (hostname.includes('xn--')) {
    rules.push({
      id: 'url-punycode',
      description: 'Domain uses punycode encoding, potentially disguising a homograph/lookalike character attack',
      weight: 25,
      mitreIds: ['T1036.005']
    });
  }

  const typosquattedBrand = findTyposquattedBrand(hostname);
  if (typosquattedBrand) {
    rules.push({
      id: 'url-typosquat',
      description: `Domain closely resembles "${typosquattedBrand}" but is not an official domain (possible typosquatting)`,
      weight: 30,
      mitreIds: ['T1566.002', 'T1583.001']
    });
  }

  if (fullUrl.includes('@') && parsed.username) {
    rules.push({
      id: 'url-userinfo-trick',
      description: 'URL contains an "@" before the host, a common trick to disguise the real destination',
      weight: 20,
      mitreIds: ['T1566.002']
    });
  }

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter(keyword => fullUrl.includes(keyword));
  if (matchedKeywords.length > 0) {
    rules.push({
      id: 'url-suspicious-keywords',
      description: `URL contains phishing-associated keywords: ${matchedKeywords.slice(0, 4).join(', ')}`,
      weight: Math.min(20, matchedKeywords.length * 6),
      mitreIds: ['T1566.002']
    });
  }

  if (rawUrl.length > 120) {
    rules.push({
      id: 'url-excessive-length',
      description: 'URL is unusually long, which can be used to hide malicious parameters or obscure the destination',
      weight: 5,
      mitreIds: []
    });
  }

  const percentEncodedCount = (rawUrl.match(/%[0-9a-fA-F]{2}/g) || []).length;
  if (percentEncodedCount >= 4) {
    rules.push({
      id: 'url-heavy-encoding',
      description: 'URL contains heavy percent-encoding, often used to obfuscate malicious content',
      weight: 10,
      mitreIds: ['T1027']
    });
  }

  return rules;
}

module.exports = { analyzeUrl, levenshteinDistance, extractRegistrableDomain, parseUrl, isIpLiteral };
