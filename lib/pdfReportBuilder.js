const PDFDocument = require('pdfkit');
const { classifyEntropy } = require('./entropyAnalyzer');

const LEVEL_COLORS = {
  safe: '#2ecc71',
  low: '#f1c40f',
  suspicious: '#e67e22',
  malicious: '#e74c3c'
};

const ENTROPY_LEVEL_COLORS = {
  low: '#2ecc71',
  medium: '#f1c40f',
  high: '#e74c3c'
};

const INK = '#161d2e';
const MUTED = '#6b7488';
const BORDER = '#e2e6ef';
const CARD_BG_ALT = '#f8f9fb';
const HEADER_BG = '#eef1f7';

const PRIVATE_IP_RE = /^(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})$/;
const DEFAULT_MITIGATION = 'Verify the source and treat with caution before proceeding.';
const SUSPICIOUS_API_NAMES = new Set([
  'CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx', 'VirtualAlloc',
  'InternetOpenUrlA', 'InternetOpenUrlW', 'URLDownloadToFileA', 'URLDownloadToFileW',
  'ShellExecuteA', 'ShellExecuteW', 'RegSetValueExA', 'RegSetValueExW', 'RegCreateKeyExA',
  'GetAsyncKeyState', 'SetWindowsHookExA', 'SetWindowsHookExW', 'CryptEncrypt',
  'CreateProcessA', 'CreateProcessW', 'WinExec', 'LoadLibraryA', 'GetProcAddress'
]);

function weightColor(weight) {
  if (weight >= 25) return LEVEL_COLORS.malicious;
  if (weight >= 15) return LEVEL_COLORS.suspicious;
  return LEVEL_COLORS.low;
}

function weightLabel(weight) {
  if (weight >= 25) return 'HIGH';
  if (weight >= 15) return 'MEDIUM';
  return 'LOW';
}

function findMitigation(rule, mitreList) {
  for (const id of rule.mitreIds || []) {
    const match = mitreList.find(m => m.id === id);
    if (match && match.mitigation) return match.mitigation;
  }
  return DEFAULT_MITIGATION;
}

function ipNote(value) {
  return PRIVATE_IP_RE.test(value) ? 'Private/internal IP (RFC 1918) — not routable on the public internet' : '';
}

// Draws a titled card: border + left accent bar around whatever renderBody() writes.
// Skips the border if the body spilled onto a new page (keeps things simple/robust).
function drawCard(doc, { title, accentColor = '#4f8cff' }, renderBody) {
  const marginX = doc.page.margins.left;
  const usableWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
  const contentX = marginX + 16;
  const contentWidth = usableWidth - 28;

  doc.moveDown(0.7);
  const startY = doc.y;
  const startPageCount = doc.bufferedPageRange().count;

  doc.font('Helvetica-Bold').fontSize(11.5).fillColor(INK).text(title, contentX, startY + 10, { width: contentWidth });
  doc.moveDown(0.4);
  doc.font('Helvetica').fontSize(9.5).fillColor('#333');
  doc.x = contentX;

  renderBody(contentX, contentWidth);

  const endPageCount = doc.bufferedPageRange().count;
  const endY = doc.y + 10;

  if (endPageCount === startPageCount && endY > startY) {
    doc.roundedRect(marginX, startY, usableWidth, endY - startY, 4).lineWidth(1).strokeColor(BORDER).stroke();
    doc.rect(marginX, startY, 4, endY - startY).fill(accentColor);
  }

  doc.y = endY + 6;
  doc.x = marginX;
}

function bulletItem(doc, x, width, text, color = '#4f8cff', fontSize = 9.5) {
  const startY = doc.y;
  doc.circle(x + 3, startY + fontSize / 2 - 1, 2.5).fill(color);
  doc.fillColor('#333').font('Helvetica').fontSize(fontSize).text(text, x + 14, startY, { width: width - 14 });
  doc.moveDown(0.2);
  doc.x = x;
}

function keyValueRow(doc, x, width, key, value) {
  const startY = doc.y;
  doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text(`${key}`, x, startY, { width: width * 0.35, continued: false });
  doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text(`${value}`, x + width * 0.35, startY, { width: width * 0.65 });
  doc.moveDown(0.15);
  doc.x = x;
}

function monoBlock(doc, x, width, label, value) {
  doc.font('Helvetica').fontSize(9).fillColor(MUTED).text(label, x, doc.y);
  doc.font('Courier').fontSize(8.5).fillColor(INK).text(value, x, doc.y + 1, { width });
  doc.moveDown(0.3);
  doc.x = x;
}

// Row-height fills (.rect().fill()) aren't subject to pdfkit's automatic
// pagination the way .text() is, so without an explicit page-break check here a
// row can get its background drawn on one page and its text pushed to the next —
// splitting a single row across pages and leaving a near-empty page behind it.
function drawTable(doc, x, width, headers, rows, colRatios) {
  const fontSize = 8.5;
  const rowHeight = 17;

  function drawHeaderRow(y) {
    doc.rect(x, y, width, rowHeight).fill(HEADER_BG);
    let cx = x;
    doc.font('Helvetica-Bold').fontSize(fontSize).fillColor(INK);
    headers.forEach((h, i) => {
      const w = width * colRatios[i];
      doc.text(h, cx + 5, y + 5, { width: w - 8 });
      cx += w;
    });
    return y + rowHeight;
  }

  function ensureSpace(y) {
    const maxY = doc.page.height - doc.page.margins.bottom;
    if (y + rowHeight > maxY) {
      doc.addPage();
      return drawHeaderRow(doc.page.margins.top);
    }
    return y;
  }

  let y = drawHeaderRow(doc.y);

  doc.font('Helvetica').fillColor('#333');
  rows.forEach((row, ri) => {
    y = ensureSpace(y);
    if (ri % 2 === 1) doc.rect(x, y, width, rowHeight).fill(CARD_BG_ALT);
    let cx2 = x;
    row.forEach((cell, i) => {
      const w = width * colRatios[i];
      doc.fillColor('#333').fontSize(fontSize).text(String(cell), cx2 + 5, y + 5, { width: w - 8 });
      cx2 += w;
    });
    y += rowHeight;
  });

  doc.y = y + 6;
  doc.x = x;
}

function drawEntropyChart(doc, x, width, segments) {
  if (!segments || segments.length === 0) {
    doc.fontSize(9.5).fillColor(MUTED).text('No entropy data available.');
    return;
  }
  const barHeight = 14;
  const gap = 8;
  const maxEntropy = 8;
  const labelWidth = 90;
  const valueWidth = 110;
  const barAreaWidth = width - labelWidth - valueWidth;

  segments.forEach(seg => {
    const y = doc.y;
    const barLength = Math.max(3, (seg.entropy / maxEntropy) * barAreaWidth);
    const color = ENTROPY_LEVEL_COLORS[seg.level] || '#4f8cff';

    doc.font('Helvetica').fontSize(8.5).fillColor('#333').text(seg.label, x, y + 3, { width: labelWidth });
    doc.roundedRect(x + labelWidth, y, barAreaWidth, barHeight, 3).fillColor(CARD_BG_ALT).fill();
    doc.roundedRect(x + labelWidth, y, barLength, barHeight, 3).fillColor(color).fill();
    doc.fillColor(INK).fontSize(8.5).text(`${seg.entropy.toFixed(2)} bits/byte (${seg.level})`, x + labelWidth + barAreaWidth + 6, y + 3, { width: valueWidth });

    doc.y = y + barHeight + gap;
    doc.x = x;
  });
}

function drawOverallEntropyGauge(doc, x, width, entropy) {
  const level = classifyEntropy(entropy);
  const color = ENTROPY_LEVEL_COLORS[level] || '#4f8cff';
  const barHeight = 16;
  const y = doc.y;
  const barAreaWidth = width - 130;
  const barLength = Math.max(3, (entropy / 8) * barAreaWidth);

  doc.roundedRect(x, y, barAreaWidth, barHeight, 4).fillColor(CARD_BG_ALT).fill();
  doc.roundedRect(x, y, barLength, barHeight, 4).fillColor(color).fill();
  doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text(`${entropy.toFixed(2)} bits/byte`, x + barAreaWidth + 8, y + 3, { width: 122 });
  doc.font('Helvetica').fontSize(8).fillColor(MUTED).text('Low', x, y + barHeight + 2).text('High', x + barAreaWidth - 24, y + barHeight + 2, { width: 40, align: 'right' });

  doc.y = y + barHeight + 16;
  doc.x = x;
}

function drawRiskSummary(doc, x, width, indicators) {
  const counts = { high: 0, medium: 0, low: 0 };
  indicators.forEach(rule => {
    if (rule.weight >= 25) counts.high++;
    else if (rule.weight >= 15) counts.medium++;
    else counts.low++;
  });
  const boxWidth = (width - 16) / 3;
  const boxHeight = 44;
  const y = doc.y;
  const items = [
    { label: 'HIGH', count: counts.high, color: LEVEL_COLORS.malicious },
    { label: 'MEDIUM', count: counts.medium, color: LEVEL_COLORS.suspicious },
    { label: 'LOW', count: counts.low, color: LEVEL_COLORS.low }
  ];
  items.forEach((item, i) => {
    const bx = x + i * (boxWidth + 8);
    doc.roundedRect(bx, y, boxWidth, boxHeight, 4).fillColor(CARD_BG_ALT).fill();
    doc.font('Helvetica-Bold').fontSize(18).fillColor(item.color).text(String(item.count), bx, y + 8, { width: boxWidth, align: 'center' });
    doc.font('Helvetica').fontSize(8).fillColor(MUTED).text(item.label, bx, y + 30, { width: boxWidth, align: 'center' });
  });
  doc.y = y + boxHeight + 8;
  doc.x = x;
}

function verdictStatusText(result) {
  if (result.indicators.length === 0) {
    return 'No risk indicators were detected in this scan.';
  }
  const top = [...result.indicators].sort((a, b) => b.weight - a.weight)[0];
  const plural = result.indicators.length === 1 ? 'rule' : 'rules';
  return `${result.indicators.length} heuristic ${plural} triggered — strongest signal: "${top.description}"`;
}

function addFooters(doc) {
  const range = doc.bufferedPageRange();
  const total = range.count;
  for (let i = range.start; i < range.start + total; i++) {
    doc.switchToPage(i);
    // Writing below the content area would otherwise trip pdfkit's overflow
    // check and silently insert a blank page — widen the writable area first.
    const originalBottomMargin = doc.page.margins.bottom;
    doc.page.margins.bottom = 0;
    const y = doc.page.height - 30;
    doc.font('Helvetica').fontSize(8).fillColor(MUTED)
      .text('SafeScan — local heuristic analysis only. Not a substitute for professional incident response.',
        doc.page.margins.left, y, { width: 340, lineBreak: false });
    doc.text(`Page ${i - range.start + 1} of ${total}`,
      doc.page.width - doc.page.margins.right - 120, y, { width: 120, align: 'right', lineBreak: false });
    doc.page.margins.bottom = originalBottomMargin;
  }
}

function buildReportPdf(result) {
  const doc = new PDFDocument({ margin: 40, bufferPages: true, size: 'A4' });
  const levelColor = LEVEL_COLORS[result.level] || '#4f8cff';
  const marginX = doc.page.margins.left;
  const usableWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;

  // ---- Header band ----
  const titleX = marginX + 34;
  const titleWidth = usableWidth - 170;
  const titleText = 'SAFESCAN MALWARE ANALYSIS REPORT';
  const subtitleText = `${result.type.toUpperCase()} SCAN — ${result.subject}`;
  const dateText = `Scanned ${result.timestamp}  •  Report generated ${new Date().toISOString()}`;

  doc.font('Helvetica-Bold').fontSize(15);
  const titleHeight = doc.heightOfString(titleText, { width: titleWidth });
  const titleY = 18;
  const subtitleY = titleY + titleHeight + 5;
  const dateY = subtitleY + 15;
  const headerHeight = Math.max(92, dateY + 22);

  doc.rect(0, 0, doc.page.width, headerHeight).fill(levelColor);

  const iconCy = 30;
  doc.circle(marginX + 12, iconCy, 11).lineWidth(2).strokeColor('#ffffff').stroke();
  doc.save().moveTo(marginX + 7, iconCy).lineTo(marginX + 11, iconCy + 4).lineTo(marginX + 18, iconCy - 5)
    .strokeColor('#ffffff').lineWidth(2).lineJoin('round').lineCap('round').stroke().restore();

  doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(15).text(titleText, titleX, titleY, { width: titleWidth });
  doc.font('Helvetica').fontSize(9.5).text(subtitleText, titleX, subtitleY, { width: titleWidth });
  doc.fontSize(8.5).fillOpacity(0.85).text(dateText, titleX, dateY, { width: titleWidth }).fillOpacity(1);

  const pillWidth = 118;
  const pillHeight = 30;
  const pillX = doc.page.width - doc.page.margins.right - pillWidth;
  const pillY = 22;
  doc.roundedRect(pillX, pillY, pillWidth, pillHeight, 15).fill('#ffffff');
  doc.font('Helvetica-Bold').fontSize(13).fillColor(levelColor).text(`${result.score}/100`, pillX, pillY + 8, { width: pillWidth, align: 'center' });

  doc.y = headerHeight + 14;
  doc.x = marginX;

  // ---- Verdict card ----
  drawCard(doc, { title: 'Verdict', accentColor: levelColor }, (x, width) => {
    doc.font('Helvetica-Bold').fontSize(16).fillColor(levelColor).text(result.verdict.toUpperCase(), x, doc.y, { width });
    doc.moveDown(0.25);
    doc.font('Helvetica').fontSize(9.5).fillColor('#333').text(verdictStatusText(result), x, doc.y, { width });
    doc.x = x;
  });

  // ---- Risk summary card ----
  drawCard(doc, { title: 'Risk Summary', accentColor: levelColor }, (x, width) => {
    drawRiskSummary(doc, x, width, result.indicators);
  });

  // ---- Scan details card ----
  drawCard(doc, { title: 'Scan Details', accentColor: '#4f8cff' }, (x, width) => {
    keyValueRow(doc, x, width, 'Type', result.type.toUpperCase());
    keyValueRow(doc, x, width, 'Subject', result.subject);
    keyValueRow(doc, x, width, 'Scanned At', result.timestamp);
  });

  if (result.forensics) {
    const f = result.forensics;

    drawCard(doc, { title: 'File Summary', accentColor: '#4f8cff' }, (x, width) => {
      keyValueRow(doc, x, width, 'Size', `${f.sizeBytes.toLocaleString()} bytes`);
      keyValueRow(doc, x, width, 'Format', f.pe ? `${f.pe.magic} executable (${f.pe.machine})` : 'Not a recognized PE executable');
      doc.moveDown(0.2);
      doc.font('Helvetica').fontSize(9).fillColor(MUTED).text('Overall entropy', x, doc.y);
      doc.moveDown(0.1);
      drawOverallEntropyGauge(doc, x, width, f.overallEntropy);
    });

    drawCard(doc, { title: 'File Hashes', accentColor: '#4f8cff' }, (x, width) => {
      monoBlock(doc, x, width, 'MD5', f.hashes.md5);
      monoBlock(doc, x, width, 'SHA256', f.hashes.sha256);
    });

    if (f.pe) {
      drawCard(doc, { title: 'Digital Signature', accentColor: '#4f8cff' }, (x, width) => {
        keyValueRow(doc, x, width, 'Embedded certificate', f.pe.hasEmbeddedSignature ? 'Present' : 'Not found');
        doc.moveDown(0.15);
        doc.font('Helvetica').fontSize(8).fillColor(MUTED).text(
          'Presence of an embedded certificate does not mean the signature is valid or trusted — SafeScan only checks whether one exists.',
          x, doc.y, { width }
        );
      });

      drawCard(doc, { title: 'PE Structure', accentColor: '#4f8cff' }, (x, width) => {
        keyValueRow(doc, x, width, 'Machine', f.pe.machine);
        keyValueRow(doc, x, width, 'Sections', f.pe.numberOfSections);
        if (f.pe.timeDateStamp) keyValueRow(doc, x, width, 'Compile Timestamp', f.pe.timeDateStamp);
        if (f.pe.addressOfEntryPoint) keyValueRow(doc, x, width, 'Entry Point', f.pe.addressOfEntryPoint);
        doc.moveDown(0.3);
        drawTable(
          doc, x, width,
          ['Section', 'Raw Size', 'Characteristics', 'Entropy'],
          f.pe.sections.map(s => [s.name, s.sizeOfRawData, s.characteristics.join(', ') || '—', s.entropy ?? 'n/a']),
          [0.22, 0.18, 0.4, 0.2]
        );
      });

      if (f.pe.imports && f.pe.imports.length > 0) {
        const importRows = [];
        f.pe.imports.forEach(entry => {
          entry.functions.forEach(fn => {
            importRows.push([entry.dll, fn, SUSPICIOUS_API_NAMES.has(fn) ? 'Yes' : '—']);
          });
        });
        if (importRows.length > 0) {
          drawCard(doc, { title: 'Imported APIs', accentColor: '#4f8cff' }, (x, width) => {
            doc.font('Helvetica').fontSize(8).fillColor(MUTED).text(
              "Confirmed imports from the file's Import Address Table — more reliable than a text search since a real import can't be a coincidental match.",
              x, doc.y, { width }
            );
            doc.moveDown(0.25);
            drawTable(doc, x, width, ['DLL', 'Function', 'Suspicious?'], importRows, [0.32, 0.48, 0.2]);
          });
        }
      }
    } else {
      drawCard(doc, { title: 'PE Structure', accentColor: MUTED }, (x, width) => {
        doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text('Not a valid PE executable — structural analysis not applicable.', x, doc.y, { width });
      });
    }

    drawCard(doc, { title: 'Entropy Profile', accentColor: '#4f8cff' }, (x, width) => {
      drawEntropyChart(doc, x, width, f.entropySegments);
    });

    const cats = f.strings.categories;
    const catLabels = {
      network: 'Network', filePaths: 'File Paths', registry: 'Registry',
      commands: 'Commands', suspiciousApis: 'Suspicious API References', suspiciousKeywords: 'Suspicious Keywords'
    };
    const hasSuspiciousStrings = Object.values(cats).some(items => items.length > 0);
    drawCard(doc, { title: 'Extracted Strings — Indicators', accentColor: hasSuspiciousStrings ? LEVEL_COLORS.suspicious : LEVEL_COLORS.safe }, (x, width) => {
      if (!hasSuspiciousStrings) {
        doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text('No notable strings extracted.', x, doc.y, { width });
        return;
      }
      Object.entries(catLabels).forEach(([key, label]) => {
        const items = cats[key];
        if (!items || items.length === 0) return;
        doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text(label, x, doc.y, { width });
        doc.moveDown(0.15);
        items.forEach(item => bulletItem(doc, x, width, item, LEVEL_COLORS.suspicious, 8.5));
        doc.moveDown(0.15);
      });
    });
  }

  drawCard(doc, { title: 'Indicators of Compromise (IOCs)', accentColor: '#4f8cff' }, (x, width) => {
    if (result.iocs.length === 0) {
      doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text('None recorded.', x, doc.y, { width });
      return;
    }
    drawTable(
      doc, x, width,
      ['Type', 'Indicator', 'Notes'],
      result.iocs.map(ioc => [ioc.kind, ioc.value, ipNote(ioc.value)]),
      [0.25, 0.45, 0.3]
    );
  });

  drawCard(doc, { title: 'SafeScan Heuristic Detections', accentColor: result.indicators.length === 0 ? LEVEL_COLORS.safe : levelColor }, (x, width) => {
    if (result.indicators.length === 0) {
      bulletItem(doc, x, width, 'No heuristic rules were triggered — file/URL/sender appears clean based on this local scan.', LEVEL_COLORS.safe);
      return;
    }
    result.indicators.forEach(rule => {
      bulletItem(doc, x, width, `[${weightLabel(rule.weight)} · weight ${rule.weight}] ${rule.description}`, weightColor(rule.weight));
      doc.font('Helvetica').fontSize(8).fillColor(MUTED).text(`Mitigation: ${findMitigation(rule, result.mitre)}`, x + 14, doc.y, { width: width - 14 });
      doc.moveDown(0.25);
      doc.x = x;
    });
  });

  drawCard(doc, { title: 'MITRE ATT&CK Techniques', accentColor: '#4f8cff' }, (x, width) => {
    if (result.mitre.length === 0) {
      doc.font('Helvetica').fontSize(9.5).fillColor(MUTED).text('None mapped.', x, doc.y, { width });
      return;
    }
    result.mitre.forEach(m => {
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text(`${m.id} — ${m.name}`, x, doc.y, { width });
      doc.font('Helvetica').fontSize(8).fillColor(MUTED).text(`Tactic: ${m.tactic}`, x, doc.y, { width });
      doc.moveDown(0.1);
      if (m.description) {
        doc.font('Helvetica').fontSize(8.5).fillColor('#333').text(m.description, x, doc.y, { width });
        doc.moveDown(0.08);
      }
      if (m.detection) {
        doc.font('Helvetica').fontSize(8.5).fillColor('#333').text(`Detection: ${m.detection}`, x, doc.y, { width });
        doc.moveDown(0.08);
      }
      if (m.mitigation) {
        doc.font('Helvetica').fontSize(8.5).fillColor('#333').text(`Mitigation: ${m.mitigation}`, x, doc.y, { width });
        doc.moveDown(0.08);
      }
      doc.font('Helvetica').fontSize(8).fillColor('#4f8cff').text(m.url, x, doc.y, { width });
      doc.moveDown(0.4);
      doc.x = x;
    });
  });

  if (result.capabilities && result.capabilities.length > 0) {
    drawCard(doc, { title: 'Technical Capabilities', accentColor: levelColor }, (x, width) => {
      doc.font('Helvetica').fontSize(8).fillColor(MUTED).text(
        'Based strictly on evidence found via static analysis — not a claim about what this file actually did, since it was never executed.',
        x, doc.y, { width }
      );
      doc.moveDown(0.25);
      result.capabilities.forEach(cap => {
        bulletItem(doc, x, width, `${cap.text} (${cap.source})`, levelColor, 9);
      });
    });
  }

  drawCard(doc, { title: 'Not Connected — External Integrations', accentColor: MUTED }, (x, width) => {
    doc.font('Helvetica').fontSize(9).fillColor(MUTED).text(
      `The following data sources are not connected in this local instance and are NOT reflected anywhere in this report: ${result.notConnected.join(', ')}. No results from these sources have been simulated or fabricated.`,
      x, doc.y, { width }
    );
  });

  drawCard(doc, { title: 'Recommendations', accentColor: levelColor }, (x, width) => {
    doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text('What this could do', x, doc.y, { width });
    doc.moveDown(0.15);
    result.recommendations.whatItCould.forEach(item => bulletItem(doc, x, width, item, LEVEL_COLORS.suspicious, 9));

    doc.moveDown(0.2);
    doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text('Immediate Actions', x, doc.y, { width });
    doc.moveDown(0.15);
    result.recommendations.immediate.forEach(item => bulletItem(doc, x, width, item, '#4f8cff', 9));

    if (result.recommendations.ifYouNeedToProceed.length > 0) {
      doc.moveDown(0.2);
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text('If You Need to Proceed', x, doc.y, { width });
      doc.moveDown(0.15);
      result.recommendations.ifYouNeedToProceed.forEach(item => bulletItem(doc, x, width, item, '#4f8cff', 9));
    }

    if (result.recommendations.forSecurityProfessionals.length > 0) {
      doc.moveDown(0.2);
      doc.font('Helvetica-Bold').fontSize(9.5).fillColor(INK).text('For Security Professionals', x, doc.y, { width });
      doc.moveDown(0.15);
      result.recommendations.forSecurityProfessionals.forEach(item => bulletItem(doc, x, width, item, '#4f8cff', 9));
    }
  });

  addFooters(doc);
  doc.end();
  return doc;
}

module.exports = { buildReportPdf };
