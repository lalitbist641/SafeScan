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
    fillList(document.getElementById('actionChecklist'), result.recommendations.actions, 'No action needed.');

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

  function renderIocs(result) {
    const list = document.getElementById('iocsList');
    list.innerHTML = '';
    if (!result.iocs || result.iocs.length === 0) {
      list.innerHTML = '<li class="empty-state">None recorded.</li>';
      return;
    }
    result.iocs.forEach(ioc => {
      const li = document.createElement('li');
      li.innerHTML = `<span class="ioc-kind">${ioc.kind}</span><span class="ioc-value">${ioc.value}</span>`;
      list.appendChild(li);
    });
  }

  function renderNotConnected(result) {
    document.getElementById('notConnectedText').textContent =
      `The following data sources are not connected in this local instance and are NOT reflected anywhere in this report: ${result.notConnected.join(', ')}. No results from these sources have been simulated or fabricated.`;
  }

  function renderRecommendations(result) {
    fillList(document.getElementById('expertWhatItCouldList'), result.recommendations.whatItCould, null);
    fillList(document.getElementById('expertActionsList'), result.recommendations.actions, null);
  }

  function renderExpert(result) {
    renderFileInfo(result);
    renderPeSection(result);
    renderEntropySection(result);
    renderStringsSection(result);
    renderIocs(result);
    renderNotConnected(result);
    renderRecommendations(result);
  }

  function render(result) {
    renderNormal(result);
    renderExpert(result);
  }

  return { render };
})();
