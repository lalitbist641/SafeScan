const SafeScanSeverity = (() => {
  const LEVEL_COLORS = {
    safe: '#2ecc71',
    low: '#f1c40f',
    suspicious: '#e67e22',
    malicious: '#e74c3c'
  };

  // Mirrors lib/pdfReportBuilder.js's weightColor thresholds so web and PDF agree.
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

  function weightBucket(weight) {
    if (weight >= 25) return 'high';
    if (weight >= 15) return 'medium';
    return 'low';
  }

  function summarizeIndicators(indicators) {
    const counts = { high: 0, medium: 0, low: 0 };
    for (const rule of indicators) {
      counts[weightBucket(rule.weight)]++;
    }
    return counts;
  }

  return { LEVEL_COLORS, weightColor, weightLabel, weightBucket, summarizeIndicators };
})();
