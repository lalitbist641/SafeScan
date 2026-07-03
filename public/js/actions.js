const SafeScanActions = (() => {
  function showDeleteGuidance() {
    const panel = document.getElementById('deleteGuidancePanel');
    panel.hidden = false;
    panel.innerHTML = `
      <h4>How to delete this file</h4>
      <p class="guidance-note">SafeScan analyzed a copy of your file — it has no access to delete files on your device. Follow these steps yourself:</p>
      <ol>
        <li>Close the file and any programs that might be using it.</li>
        <li>Find it in File Explorer (often in your <strong>Downloads</strong> folder).</li>
        <li>Right-click it and choose <strong>Delete</strong>, or select it and press <strong>Shift+Delete</strong> to skip the Recycle Bin.</li>
        <li>If you used a normal delete, empty the Recycle Bin afterward.</li>
        <li>Run a full antivirus scan afterward as an extra precaution.</li>
      </ol>
    `;
  }

  async function reportPhishing(result) {
    const summary = SafeScanExport.buildSummary(result);
    try {
      await navigator.clipboard.writeText(summary);
    } catch {
      // clipboard access may be blocked; the report page/email still opens below
    }
    if (result.type === 'email') {
      const subject = encodeURIComponent(`Phishing report: ${result.subject}`);
      const body = encodeURIComponent(summary);
      window.open(`mailto:?subject=${subject}&body=${body}`, '_blank');
    } else {
      window.open('https://safebrowsing.google.com/safebrowsing/report_phish/', '_blank', 'noopener');
    }
  }

  function openVirusTotal() {
    window.open('https://www.virustotal.com/gui/home/upload', '_blank', 'noopener');
  }

  function buildButtonRow(result) {
    const row = document.getElementById('actionButtonRow');
    row.innerHTML = '';
    document.getElementById('deleteGuidancePanel').hidden = true;

    const scanAgainBtn = document.createElement('button');
    scanAgainBtn.type = 'button';
    scanAgainBtn.textContent = 'Scan Again';
    scanAgainBtn.addEventListener('click', () => {
      if (window.SafeScanApp) window.SafeScanApp.rescan();
    });
    row.appendChild(scanAgainBtn);

    const risky = result.level === 'suspicious' || result.level === 'malicious';

    if (result.type === 'file' && risky) {
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.textContent = 'Delete This File';
      delBtn.addEventListener('click', showDeleteGuidance);
      row.appendChild(delBtn);

      const vtBtn = document.createElement('button');
      vtBtn.type = 'button';
      vtBtn.textContent = 'Open in VirusTotal';
      vtBtn.addEventListener('click', openVirusTotal);
      row.appendChild(vtBtn);
    }

    if ((result.type === 'url' || result.type === 'email') && risky) {
      const reportBtn = document.createElement('button');
      reportBtn.type = 'button';
      reportBtn.textContent = 'Report Phishing';
      reportBtn.addEventListener('click', () => reportPhishing(result));
      row.appendChild(reportBtn);
    }
  }

  return { buildButtonRow, showDeleteGuidance, reportPhishing, openVirusTotal };
})();
