const express = require('express');
const multer = require('multer');
const { nanoid } = require('nanoid');

const { analyzeUrl, parseUrl, extractRegistrableDomain, isIpLiteral } = require('../lib/urlAnalyzer');
const { analyzeFile } = require('../lib/fileAnalyzer');
const { analyzeEmail, parseSenderDomain } = require('../lib/emailAnalyzer');
const riskScorer = require('../lib/riskScorer');
const analyticsStore = require('../lib/analyticsStore');
const userHistoryStore = require('../lib/userHistoryStore');
const recommendations = require('../lib/recommendations');
const { computeHashes } = require('../lib/hashUtils');
const { parsePE } = require('../lib/peAnalyzer');
const { segmentEntropy, shannonEntropy } = require('../lib/entropyAnalyzer');
const { analyzeStrings } = require('../lib/stringExtractor');

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024 } });

const NOT_CONNECTED = ['VirusTotal', 'AbuseIPDB', 'URLhaus', 'Sandbox execution', 'YARA engine'];

function buildFileForensics(buffer) {
  const hashes = computeHashes(buffer);
  const pe = parsePE(buffer);
  const overallEntropy = Math.round(shannonEntropy(buffer) * 100) / 100;
  const entropySegments = pe
    ? pe.sections.filter(s => s.entropy !== null).map(s => ({ label: s.name, offset: s.virtualAddress, size: s.sizeOfRawData, entropy: s.entropy, level: s.level }))
    : segmentEntropy(buffer, 4);
  const strings = analyzeStrings(buffer);

  return { hashes, pe, overallEntropy, entropySegments, strings, sizeBytes: buffer.length };
}

function buildIocs(type, subject, forensics) {
  if (type === 'file' && forensics) {
    const iocs = [
      { kind: 'MD5', value: forensics.hashes.md5 },
      { kind: 'SHA256', value: forensics.hashes.sha256 }
    ];
    for (const domain of forensics.strings.categories.network) {
      iocs.push({ kind: 'Network string found in file', value: domain });
    }
    return iocs;
  }
  if (type === 'url') {
    const parsed = parseUrl(subject);
    const hostname = parsed ? parsed.hostname.toLowerCase() : subject;
    const domain = parsed ? (isIpLiteral(hostname) ? hostname : extractRegistrableDomain(hostname)) : subject;
    return [{ kind: 'Domain', value: domain }];
  }
  if (type === 'email') {
    const domain = parseSenderDomain(subject);
    return domain ? [{ kind: 'Sender domain', value: domain }] : [];
  }
  return [];
}

function buildResult(type, subject, indicators, forensics) {
  const scored = riskScorer.score(indicators);
  const iocs = buildIocs(type, subject, forensics);
  const recs = recommendations.build(type, scored.level, forensics);
  const capabilities = recommendations.buildCapabilities(forensics);

  return {
    id: nanoid(10),
    type,
    subject,
    timestamp: new Date().toISOString(),
    ...scored,
    forensics: forensics || null,
    iocs,
    recommendations: recs,
    capabilities,
    notConnected: NOT_CONNECTED
  };
}

function finalizeResult(req, result) {
  const userId = req.session.userId;
  analyticsStore.record(result, userId);
  userHistoryStore.add(userId, result);
  req.app.get('io').to(`user:${userId}`).emit('scan:completed', result);
  return result;
}

router.post('/url', (req, res) => {
  const { url } = req.body || {};
  if (!url || typeof url !== 'string' || !url.trim()) {
    return res.status(400).json({ error: 'A "url" field is required' });
  }
  const indicators = analyzeUrl(url.trim());
  res.json(finalizeResult(req, buildResult('url', url.trim(), indicators)));
});

router.post('/file', upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'A file upload is required (field name "file")' });
  }
  const indicators = analyzeFile({
    originalName: req.file.originalname,
    buffer: req.file.buffer,
    size: req.file.size
  });
  const forensics = buildFileForensics(req.file.buffer);

  // Unsigned is common for legitimate freeware too, so this is a modest signal,
  // not a strong one — kept separate from analyzeFile's pure extension/magic-byte rules
  // since it depends on the PE parse that only happens here.
  if (forensics.pe && !forensics.pe.hasEmbeddedSignature) {
    indicators.push({
      id: 'file-unsigned-executable',
      description: 'Executable has no embedded digital signature (Authenticode certificate)',
      weight: 10,
      mitreIds: []
    });
  }

  res.json(finalizeResult(req, buildResult('file', req.file.originalname, indicators, forensics)));
});

router.post('/email', (req, res) => {
  const { senderEmail, displayName, subject, body } = req.body || {};
  if (!senderEmail || typeof senderEmail !== 'string' || !senderEmail.trim()) {
    return res.status(400).json({ error: 'A "senderEmail" field is required' });
  }
  const indicators = analyzeEmail({
    senderEmail: senderEmail.trim(),
    displayName: (displayName || '').trim(),
    subject: (subject || '').trim(),
    body: (body || '').trim()
  });
  res.json(finalizeResult(req, buildResult('email', senderEmail.trim(), indicators)));
});

module.exports = router;
