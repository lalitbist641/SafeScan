const SafeScanCharts = (() => {
  let gaugeChart = null;
  let mitreChart = null;
  let entropyChart = null;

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

  function renderGauge(canvasId, score, level) {
    const ctx = document.getElementById(canvasId);
    if (gaugeChart) gaugeChart.destroy();
    const color = LEVEL_COLORS[level] || '#4f8cff';
    gaugeChart = new Chart(ctx, {
      type: 'doughnut',
      data: {
        datasets: [{
          data: [score, 100 - score],
          backgroundColor: [color, '#263049'],
          borderWidth: 0
        }]
      },
      options: {
        cutout: '75%',
        rotation: -90,
        circumference: 360,
        plugins: { legend: { display: false }, tooltip: { enabled: false } },
        animation: { duration: 400 }
      }
    });
  }

  function renderMitreChart(canvasId, techniques) {
    const ctx = document.getElementById(canvasId);
    if (mitreChart) mitreChart.destroy();
    if (!techniques || techniques.length === 0) {
      return;
    }
    mitreChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: techniques.map(t => t.id),
        datasets: [{
          label: 'MITRE ATT&CK Technique',
          data: techniques.map(() => 1),
          backgroundColor: '#4f8cff'
        }]
      },
      options: {
        indexAxis: 'y',
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: (context) => techniques[context.dataIndex].name
            }
          }
        },
        scales: {
          x: { display: false },
          y: { ticks: { color: '#e6ebf5' } }
        }
      }
    });
  }

  function renderEntropyChart(canvasId, segments) {
    const ctx = document.getElementById(canvasId);
    if (entropyChart) entropyChart.destroy();
    if (!segments || segments.length === 0) return;
    entropyChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: segments.map(s => s.label),
        datasets: [{
          label: 'Entropy (bits/byte)',
          data: segments.map(s => s.entropy),
          backgroundColor: segments.map(s => ENTROPY_LEVEL_COLORS[s.level] || '#4f8cff')
        }]
      },
      options: {
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { label: (c) => `${c.parsed.y} bits/byte (${segments[c.dataIndex].level})` } }
        },
        scales: {
          x: { ticks: { color: '#93a0bd' } },
          y: { min: 0, max: 8, ticks: { color: '#93a0bd' } }
        }
      }
    });
  }

  return { renderGauge, renderMitreChart, renderEntropyChart };
})();
