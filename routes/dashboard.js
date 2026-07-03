const express = require('express');
const PDFDocument = require('pdfkit');

const analyticsStore = require('../lib/analyticsStore');

const router = express.Router();

router.get('/summary', (req, res) => {
  res.json(analyticsStore.getSummary(req.session.userId));
});

function csvEscape(value) {
  const str = String(value === undefined || value === null ? '' : value);
  if (/[",\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

router.get('/export/csv', (req, res) => {
  const rows = analyticsStore.getRawLog(req.session.userId);
  const header = ['timestamp', 'type', 'subject', 'score', 'verdict', 'mitre'];
  const lines = [header.join(',')];
  for (const entry of rows) {
    lines.push([
      csvEscape(entry.timestamp),
      csvEscape(entry.type),
      csvEscape(entry.subject),
      csvEscape(entry.score),
      csvEscape(entry.verdict),
      csvEscape((entry.mitre || []).join('; '))
    ].join(','));
  }
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="safescan-report.csv"');
  res.send(lines.join('\n'));
});

router.get('/export/pdf', (req, res) => {
  const summary = analyticsStore.getSummary(req.session.userId);
  const doc = new PDFDocument({ margin: 40 });

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', 'attachment; filename="safescan-report.pdf"');
  doc.pipe(res);

  doc.fontSize(20).text('SafeScan Threat Report', { align: 'left' });
  doc.fontSize(10).fillColor('#666').text(`Generated: ${new Date().toISOString()}`);
  doc.moveDown(1.5);

  doc.fillColor('#000').fontSize(14).text('Overview');
  doc.fontSize(11).text(`Total scans: ${summary.total}`);
  doc.moveDown(0.5);

  doc.fontSize(14).text('Verdict Breakdown');
  doc.fontSize(11);
  Object.entries(summary.verdictBreakdown).forEach(([level, count]) => {
    doc.text(`${level}: ${count}`);
  });
  doc.moveDown(0.5);

  doc.fontSize(14).text('Top Malicious/Suspicious Domains');
  doc.fontSize(11);
  if (summary.topDomains.length === 0) {
    doc.text('No suspicious or malicious URL domains recorded yet.');
  } else {
    summary.topDomains.forEach((entry, i) => {
      doc.text(`${i + 1}. ${entry.domain} — ${entry.count} occurrence(s)`);
    });
  }
  doc.moveDown(0.5);

  doc.fontSize(14).text('MITRE ATT&CK Technique Frequency');
  doc.fontSize(11);
  if (summary.mitreFrequency.length === 0) {
    doc.text('No MITRE techniques recorded yet.');
  } else {
    summary.mitreFrequency.forEach(entry => {
      doc.text(`${entry.id} ${entry.name} (${entry.tactic}) — ${entry.count} occurrence(s)`);
    });
  }

  doc.end();
});

module.exports = router;
