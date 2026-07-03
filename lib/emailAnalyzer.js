const knownBrands = require('../data/known-brands.json');
const suspiciousTlds = require('../data/suspicious-tlds.json');
const { levenshteinDistance, extractRegistrableDomain } = require('./urlAnalyzer');

const FREE_MAIL_DOMAINS = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com', 'icloud.com', 'protonmail.com', 'mail.com'];

const URGENCY_KEYWORDS = [
  'verify your account', 'account suspended', 'click here', 'act now', 'urgent action',
  'confirm your identity', 'wire transfer', 'gift card', 'password will expire',
  'unusual activity', 'limited time', 'claim your', 'you have won'
];

function parseSenderDomain(senderEmail) {
  const match = /@([^@]+)$/.exec(senderEmail.trim().toLowerCase());
  return match ? match[1] : null;
}

function findBrandInText(text) {
  const lower = text.toLowerCase();
  return knownBrands.find(brand => lower.includes(brand)) || null;
}

function analyzeEmail({ senderEmail = '', displayName = '', subject = '', body = '' }) {
  const rules = [];

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(senderEmail.trim())) {
    rules.push({
      id: 'email-invalid-format',
      description: 'Sender email address is not in a valid format',
      weight: 10,
      mitreIds: []
    });
    return rules;
  }

  const senderDomain = parseSenderDomain(senderEmail);
  const registrableDomain = extractRegistrableDomain(senderDomain);
  const domainLabel = registrableDomain.split('.')[0].toLowerCase();

  const brandInDisplayName = findBrandInText(displayName);
  if (brandInDisplayName && domainLabel !== brandInDisplayName) {
    rules.push({
      id: 'email-display-name-spoof',
      description: `Display name references "${brandInDisplayName}" but sender domain ("${registrableDomain}") does not match`,
      weight: 30,
      mitreIds: ['T1656', 'T1566.002']
    });
  }

  for (const brand of knownBrands) {
    if (domainLabel === brand) continue;
    const distance = levenshteinDistance(domainLabel, brand);
    if (distance > 0 && distance <= 2 && Math.abs(domainLabel.length - brand.length) <= 2) {
      rules.push({
        id: 'email-domain-typosquat',
        description: `Sender domain "${registrableDomain}" closely resembles "${brand}" (possible spoofed/typosquatted domain)`,
        weight: 30,
        mitreIds: ['T1583.001', 'T1566.002']
      });
      break;
    }
  }

  if (suspiciousTlds.highRisk.some(tld => senderDomain.endsWith(tld))) {
    rules.push({
      id: 'email-suspicious-tld',
      description: `Sender domain uses a top-level domain frequently abused for malicious sites (${senderDomain.slice(senderDomain.lastIndexOf('.'))})`,
      weight: 15,
      mitreIds: ['T1583.001']
    });
  }

  if (FREE_MAIL_DOMAINS.includes(registrableDomain) && (brandInDisplayName || /support|security|billing|admin|service/i.test(displayName))) {
    rules.push({
      id: 'email-freemail-business-claim',
      description: `Sender uses a free consumer email provider ("${registrableDomain}") while impersonating an official/business identity`,
      weight: 15,
      mitreIds: ['T1656']
    });
  }

  const combinedText = `${subject} ${body}`.toLowerCase();
  const matchedUrgency = URGENCY_KEYWORDS.filter(keyword => combinedText.includes(keyword));
  if (matchedUrgency.length > 0) {
    rules.push({
      id: 'email-urgency-language',
      description: `Message uses urgency/social-engineering language: "${matchedUrgency[0]}"`,
      weight: Math.min(20, matchedUrgency.length * 8),
      mitreIds: ['T1566.002']
    });
  }

  return rules;
}

module.exports = { analyzeEmail, parseSenderDomain };
