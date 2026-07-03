const express = require('express');
const { buildReportPdf } = require('../lib/pdfReportBuilder');

const router = express.Router();

router.post('/pdf', (req, res) => {
  const result = req.body;
  if (!result || typeof result !== 'object' || !result.type || !result.verdict) {
    return res.status(400).json({ error: 'A full scan result object is required in the request body' });
  }

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="safescan-analyst-report-${result.id || 'report'}.pdf"`);

  const doc = buildReportPdf(result);
  doc.pipe(res);
});

module.exports = router;
