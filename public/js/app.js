(() => {
  let currentResult = null;
  let selectedFile = null;
  let lastScanFn = null;

  function initTabs() {
    const tabBtns = document.querySelectorAll('.tab-btn');
    tabBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        tabBtns.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        document.querySelectorAll('.tab-content').forEach(tc => tc.classList.remove('active'));
        document.querySelector(`[data-tab-content="${btn.dataset.tab}"]`).classList.add('active');
        clearError();
      });
    });
  }

  function showError(message) {
    const box = document.getElementById('scanError');
    box.textContent = message;
    box.hidden = false;
  }

  function clearError() {
    const box = document.getElementById('scanError');
    box.hidden = true;
    box.textContent = '';
  }

  function initDropZone() {
    const dropZone = document.getElementById('dropZone');
    const fileInput = document.getElementById('fileInput');
    const fileNameLabel = document.getElementById('fileNameLabel');

    dropZone.addEventListener('click', () => fileInput.click());

    dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropZone.classList.add('dragover');
    });
    dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
    dropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropZone.classList.remove('dragover');
      if (e.dataTransfer.files.length > 0) {
        selectedFile = e.dataTransfer.files[0];
        fileNameLabel.textContent = selectedFile.name;
      }
    });

    fileInput.addEventListener('change', () => {
      if (fileInput.files.length > 0) {
        selectedFile = fileInput.files[0];
        fileNameLabel.textContent = selectedFile.name;
      }
    });
  }

  async function submitScan(url, options) {
    const res = await fetch(url, options);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Scan failed');
    }
    return data;
  }

  function renderResult(result) {
    currentResult = result;
    document.getElementById('resultEmpty').hidden = true;
    document.getElementById('resultContent').hidden = false;

    const badge = document.getElementById('verdictBadge');
    badge.textContent = `${result.verdict}`;
    badge.className = `badge ${result.level}`;

    document.getElementById('scoreNumber').textContent = result.score;
    SafeScanCharts.renderGauge('scoreGauge', result.score, result.level);

    SafeScanReportView.render(result);

    const tbody = document.querySelector('#rulesTable tbody');
    tbody.innerHTML = '';
    result.indicators.forEach(rule => {
      const tr = document.createElement('tr');
      const mitreLabel = (rule.mitreIds || []).join(', ') || '—';
      tr.innerHTML = `<td>${rule.description}</td><td>${rule.weight}</td><td>${mitreLabel}</td>`;
      tbody.appendChild(tr);
    });

    SafeScanCharts.renderMitreChart('mitreChart', result.mitre);
    document.getElementById('rawJson').textContent = JSON.stringify(result, null, 2);

    renderHistory();
  }

  async function renderHistory() {
    const list = document.getElementById('historyList');
    const entries = await SafeScanHistory.getAll();
    list.innerHTML = '';
    if (entries.length === 0) {
      list.innerHTML = '<li class="empty-state">No scans yet.</li>';
      return;
    }
    entries.forEach(entry => {
      const li = document.createElement('li');
      li.className = 'history-item';
      const time = new Date(entry.timestamp).toLocaleString();
      li.innerHTML = `
        <div class="h-top">
          <span>${entry.type.toUpperCase()}</span>
          <span class="h-score badge ${entry.level}">${entry.score}</span>
        </div>
        <div class="h-subject">${escapeHtml(entry.subject)}</div>
        <div class="h-subject">${time}</div>
      `;
      li.addEventListener('click', () => renderResult(entry));
      list.appendChild(li);
    });
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  function initForms() {
    const scanUrl = async () => {
      const url = document.getElementById('urlInput').value.trim();
      if (!url) return;
      clearError();
      try {
        renderResult(await submitScan('/api/scan/url', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url })
        }));
      } catch (err) {
        showError(err.message);
      }
    };

    const scanFile = async () => {
      if (!selectedFile) {
        showError('Please select or drop a file first.');
        return;
      }
      clearError();
      const formData = new FormData();
      formData.append('file', selectedFile);
      try {
        renderResult(await submitScan('/api/scan/file', { method: 'POST', body: formData }));
      } catch (err) {
        showError(err.message);
      }
    };

    const scanEmail = async () => {
      const senderEmail = document.getElementById('senderEmailInput').value.trim();
      const displayName = document.getElementById('displayNameInput').value.trim();
      const subject = document.getElementById('subjectInput').value.trim();
      const body = document.getElementById('bodyInput').value.trim();
      if (!senderEmail) return;
      clearError();
      try {
        renderResult(await submitScan('/api/scan/email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ senderEmail, displayName, subject, body })
        }));
      } catch (err) {
        showError(err.message);
      }
    };

    document.getElementById('urlForm').addEventListener('submit', (e) => { e.preventDefault(); lastScanFn = scanUrl; scanUrl(); });
    document.getElementById('fileForm').addEventListener('submit', (e) => { e.preventDefault(); lastScanFn = scanFile; scanFile(); });
    document.getElementById('emailForm').addEventListener('submit', (e) => { e.preventDefault(); lastScanFn = scanEmail; scanEmail(); });
  }

  function initExport() {
    document.getElementById('exportJsonBtn').addEventListener('click', () => {
      if (currentResult) SafeScanExport.downloadJson(currentResult);
    });
    document.getElementById('exportSummaryBtn').addEventListener('click', async () => {
      if (!currentResult) return;
      const ok = await SafeScanExport.copySummary(currentResult);
      const btn = document.getElementById('exportSummaryBtn');
      const original = btn.textContent;
      btn.textContent = ok ? 'Copied!' : 'Copy failed';
      setTimeout(() => { btn.textContent = original; }, 1500);
    });
    document.getElementById('downloadPdfBtn').addEventListener('click', async () => {
      if (!currentResult) return;
      const btn = document.getElementById('downloadPdfBtn');
      const original = btn.textContent;
      btn.textContent = 'Generating…';
      try {
        const res = await fetch('/api/report/pdf', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(currentResult)
        });
        if (!res.ok) throw new Error('PDF generation failed');
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `safescan-analyst-report-${currentResult.id}.pdf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      } catch (err) {
        showError(err.message);
      } finally {
        btn.textContent = original;
      }
    });
  }

  function initHistoryControls() {
    document.getElementById('clearHistoryBtn').addEventListener('click', async () => {
      await SafeScanHistory.clear();
      renderHistory();
    });
  }

  document.addEventListener('DOMContentLoaded', async () => {
    const session = await SafeScanAuth.requireSession();
    if (!session) return;

    initTabs();
    initDropZone();
    initForms();
    initExport();
    initHistoryControls();
    SafeScanViews.init();
    renderHistory();
  });

  window.SafeScanApp = {
    rescan: () => { if (lastScanFn) lastScanFn(); }
  };
})();
