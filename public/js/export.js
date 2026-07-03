const SafeScanExport = (() => {
  function downloadJson(result) {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `safescan-${result.type}-${result.id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function buildSummary(result) {
    const lines = [
      `SafeScan Report`,
      `Type: ${result.type.toUpperCase()}`,
      `Subject: ${result.subject}`,
      `Verdict: ${result.verdict} (score ${result.score}/100)`,
      `Scanned: ${result.timestamp}`,
      ``,
      `Top Reasons:`,
      ...result.topReasons.map(r => `  - ${r}`),
      ``,
      `MITRE ATT&CK Techniques:`,
      ...result.mitre.map(m => `  - ${m.id} ${m.name} (${m.tactic})`)
    ];
    return lines.join('\n');
  }

  async function copySummary(result) {
    const text = buildSummary(result);
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }

  return { downloadJson, buildSummary, copySummary };
})();
