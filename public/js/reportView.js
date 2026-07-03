const SafeScanReportView = (() => {
  const LEVEL_META = {
    safe: { emoji: '🟢', title: 'SAFE' },
    low: { emoji: '🟡', title: 'LOW RISK' },
    suspicious: { emoji: '🟠', title: 'SUSPICIOUS' },
    malicious: { emoji: '🔴', title: 'DANGEROUS' }
  };

  const STRING_CATEGORY_LABELS = {
    network: 'Network',
    filePaths: 'File Paths',
    registry: 'Registry',
    commands: 'Commands',
    suspiciousApis: 'Suspicious API References',
    suspiciousKeywords: 'Suspicious Keywords'
  };

  const SUSPICIOUS_API_NAMES = new Set([
    'CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx', 'VirtualAlloc',
    'InternetOpenUrlA', 'InternetOpenUrlW', 'URLDownloadToFileA', 'URLDownloadToFileW',
    'ShellExecuteA', 'ShellExecuteW', 'RegSetValueExA', 'RegSetValueExW', 'RegCreateKeyExA',
    'GetAsyncKeyState', 'SetWindowsHookExA', 'SetWindowsHookExW', 'CryptEncrypt',
    'CreateProcessA', 'CreateProcessW', 'WinExec', 'LoadLibraryA', 'GetProcAddress'
  ]);

  const PRIVATE_IP_RE = /^(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})$/;

  const DEFAULT_MITIGATION = 'Verify the source and treat with caution before proceeding.';

  function fillList(el, items, emptyText) {
    el.innerHTML = '';
    if (!items || items.length === 0) {
      if (emptyText) {
        const li = document.createElement('li');
        li.textContent = emptyText;
        el.appendChild(li);
      }
      return;
    }
    items.forEach(text => {
      const li = document.createElement('li');
      li.textContent = text;
      el.appendChild(li);
    });
  }

  function renderNormal(result) {
    const meta = LEVEL_META[result.level] || LEVEL_META.low;
    document.getElementById('verdictEmoji').textContent = meta.emoji;
    document.getElementById('verdictTitle').textContent = meta.title;
    document.getElementById('verdictTitle').className = `verdict-title level-${result.level}`;
    document.getElementById('verdictSubjectLine').textContent = `${result.type.toUpperCase()}: ${result.subject}`;

    const risky = result.level === 'suspicious' || result.level === 'malicious';
    fillList(document.getElementById('whatItCouldList'), risky ? result.recommendations.whatItCould : [], null);
    fillList(document.getElementById('whyReasonsList'), result.topReasons, 'No risk indicators were detected.');
    fillList(document.getElementById('actionChecklist'), result.recommendations.immediate, 'No action needed.');

    SafeScanActions.buildButtonRow(result);
  }

  function renderKeyValue(el, pairs) {
    el.innerHTML = '';
    pairs.forEach(([key, value]) => {
      if (value === null || value === undefined || value === '') return;
      const row = document.createElement('div');
      row.className = 'kv-row';
      row.innerHTML = `<span class="kv-key">${key}</span><span class="kv-value">${value}</span>`;
      el.appendChild(row);
    });
  }

  function renderRiskSummary(result) {
    const counts = SafeScanSeverity.summarizeIndicators(result.indicators);
    const strip = document.getElementById('riskSummaryStrip');
    strip.innerHTML = '';
    [['high', 'High'], ['medium', 'Medium'], ['low', 'Low']].forEach(([bucket, label]) => {
      const chip = document.createElement('div');
      chip.className = `risk-chip risk-chip-${bucket}`;
      chip.innerHTML = `<span class="risk-chip-count">${counts[bucket]}</span><span class="risk-chip-label">${label}</span>`;
      strip.appendChild(chip);
    });
  }

  function renderFileInfo(result) {
    const section = document.getElementById('fileInfoSection');
    if (result.type !== 'file' || !result.forensics) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    renderKeyValue(document.getElementById('fileInfoTable'), [
      ['File Name', result.subject],
      ['Size', `${result.forensics.sizeBytes.toLocaleString()} bytes`],
      ['MD5', result.forensics.hashes.md5],
      ['SHA256', result.forensics.hashes.sha256],
      ['Overall Entropy', `${result.forensics.overallEntropy} bits/byte`]
    ]);
  }

  function renderSignatureSection(result) {
    const section = document.getElementById('signatureSection');
    const pe = result.forensics && result.forensics.pe;
    if (!pe) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    renderKeyValue(document.getElementById('signatureInfo'), [
      ['Embedded certificate', pe.hasEmbeddedSignature ? 'Present' : 'Not found']
    ]);
  }

  function renderPeSection(result) {
    const section = document.getElementById('peSection');
    const pe = result.forensics && result.forensics.pe;
    if (!pe) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    renderKeyValue(document.getElementById('peInfo'), [
      ['Machine', pe.machine],
      ['Format', pe.magic],
      ['Sections', pe.numberOfSections],
      ['Compile Timestamp', pe.timeDateStamp],
      ['Entry Point', pe.addressOfEntryPoint],
      ['Image Base', pe.imageBase]
    ]);
    const tbody = document.querySelector('#peSectionsTable tbody');
    tbody.innerHTML = '';
    pe.sections.forEach(s => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${s.name}</td><td>${s.sizeOfRawData}</td><td>${s.characteristics.join(', ') || '—'}</td><td>${s.entropy ?? 'n/a'}</td>`;
      tbody.appendChild(tr);
    });
  }

  function renderImportsSection(result) {
    const section = document.getElementById('importsSection');
    const pe = result.forensics && result.forensics.pe;
    if (!pe || !pe.imports || pe.imports.length === 0) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    const tbody = document.querySelector('#importsTable tbody');
    tbody.innerHTML = '';
    pe.imports.forEach(entry => {
      entry.functions.forEach(fn => {
        const suspicious = SUSPICIOUS_API_NAMES.has(fn);
        const tr = document.createElement('tr');
        if (suspicious) tr.className = 'row-suspicious';
        tr.innerHTML = `<td>${entry.dll}</td><td>${fn}</td><td>${suspicious ? 'Yes' : '—'}</td>`;
        tbody.appendChild(tr);
      });
    });
  }

  function renderEntropySection(result) {
    const section = document.getElementById('entropySection');
    const segments = result.forensics && result.forensics.entropySegments;
    if (!segments || segments.length === 0) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    SafeScanCharts.renderEntropyChart('entropyChart', segments);
  }

  function renderStringsSection(result) {
    const section = document.getElementById('stringsSection');
    const categories = result.forensics && result.forensics.strings && result.forensics.strings.categories;
    if (!categories) {
      section.hidden = true;
      return;
    }
    const container = document.getElementById('stringCategories');
    container.innerHTML = '';
    let anyItems = false;
    Object.entries(STRING_CATEGORY_LABELS).forEach(([key, label]) => {
      const items = categories[key];
      if (!items || items.length === 0) return;
      anyItems = true;
      const heading = document.createElement('h4');
      heading.textContent = label;
      container.appendChild(heading);
      const ul = document.createElement('ul');
      items.forEach(item => {
        const li = document.createElement('li');
        li.textContent = item;
        ul.appendChild(li);
      });
      container.appendChild(ul);
    });
    if (!anyItems) {
      container.innerHTML = '<p class="empty-state">No notable strings extracted.</p>';
    }
    section.hidden = false;
  }

  function ipNote(value) {
    return PRIVATE_IP_RE.test(value) ? 'Private/internal IP address (RFC 1918) — not routable on the public internet' : '';
  }

  function renderIocs(result) {
    const tbody = document.querySelector('#iocsTable tbody');
    tbody.innerHTML = '';
    if (!result.iocs || result.iocs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-state">None recorded.</td></tr>';
      return;
    }
    result.iocs.forEach(ioc => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${ioc.kind}</td><td>${ioc.value}</td><td>${ipNote(ioc.value)}</td>`;
      tbody.appendChild(tr);
    });
  }

  function findMitigation(rule, mitreList) {
    for (const id of rule.mitreIds || []) {
      const match = mitreList.find(m => m.id === id);
      if (match && match.mitigation) return match.mitigation;
    }
    return DEFAULT_MITIGATION;
  }

  function renderDetectionsTable(result) {
    const tbody = document.querySelector('#rulesTable tbody');
    tbody.innerHTML = '';
    result.indicators.forEach(rule => {
      const tr = document.createElement('tr');
      const mitreLabel = (rule.mitreIds || []).join(', ') || '—';
      const severity = SafeScanSeverity.weightLabel(rule.weight);
      const bucket = SafeScanSeverity.weightBucket(rule.weight);
      tr.innerHTML = `
        <td><span class="severity-pill severity-${bucket}">${severity}</span></td>
        <td>${rule.description}</td>
        <td>${rule.weight}</td>
        <td>${mitreLabel}</td>
        <td>${findMitigation(rule, result.mitre)}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  function renderMitreSection(result) {
    SafeScanCharts.renderMitreChart('mitreChart', result.mitre);
    const container = document.getElementById('mitreDetails');
    container.innerHTML = '';
    result.mitre.forEach(m => {
      const card = document.createElement('div');
      card.className = 'mitre-card';
      card.innerHTML = `
        <div class="mitre-card-header"><strong>${m.id}</strong> — ${m.name} <span class="mitre-tactic">(${m.tactic})</span></div>
        ${m.description ? `<p>${m.description}</p>` : ''}
        ${m.detection ? `<p><strong>Detection:</strong> ${m.detection}</p>` : ''}
        ${m.mitigation ? `<p><strong>Mitigation:</strong> ${m.mitigation}</p>` : ''}
        <a href="${m.url}" target="_blank" rel="noopener">View on attack.mitre.org</a>
      `;
      container.appendChild(card);
    });
  }

  function renderCapabilities(result) {
    const section = document.getElementById('capabilitiesSection');
    const capabilities = result.capabilities || [];
    if (capabilities.length === 0) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    const list = document.getElementById('capabilitiesList');
    list.innerHTML = '';
    capabilities.forEach(cap => {
      const li = document.createElement('li');
      li.innerHTML = `${cap.text} <span class="capability-source">(${cap.source})</span>`;
      list.appendChild(li);
    });
  }

  function renderNotConnected(result) {
    document.getElementById('notConnectedText').textContent =
      `The following data sources are not connected in this local instance and are NOT reflected anywhere in this report: ${result.notConnected.join(', ')}. No results from these sources have been simulated or fabricated.`;
  }

  function renderActionTier(blockId, listId, items) {
    const block = document.getElementById(blockId);
    if (!items || items.length === 0) {
      block.hidden = true;
      return;
    }
    block.hidden = false;
    fillList(document.getElementById(listId), items, null);
  }

  function renderRecommendations(result) {
    fillList(document.getElementById('expertWhatItCouldList'), result.recommendations.whatItCould, null);
    fillList(document.getElementById('actionsImmediateList'), result.recommendations.immediate, 'No action needed.');
    renderActionTier('actionsProceedBlock', 'actionsProceedList', result.recommendations.ifYouNeedToProceed);
    renderActionTier('actionsProBlock', 'actionsProList', result.recommendations.forSecurityProfessionals);
  }

  function renderExpert(result) {
    renderRiskSummary(result);
    renderFileInfo(result);
    renderSignatureSection(result);
    renderPeSection(result);
    renderImportsSection(result);
    renderEntropySection(result);
    renderStringsSection(result);
    renderIocs(result);
    renderDetectionsTable(result);
    renderMitreSection(result);
    renderCapabilities(result);
    renderNotConnected(result);
    renderRecommendations(result);
  }

  function render(result) {
    renderNormal(result);
    renderExpert(result);
  }

  return { render };
})();
