(() => {
  let trendChart = null;
  let breakdownChart = null;
  let mitreChart = null;

  const LEVEL_COLORS = {
    safe: '#2ecc71',
    low: '#f1c40f',
    suspicious: '#e67e22',
    malicious: '#e74c3c'
  };

  async function fetchSummary() {
    const res = await fetch('/api/dashboard/summary');
    return res.json();
  }

  function renderCounter(total) {
    document.getElementById('liveCounter').textContent = total;
  }

  function renderTrendChart(timeSeries) {
    const ctx = document.getElementById('trendChart');
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels: timeSeries.map(p => p.date.slice(5)),
        datasets: [{
          label: 'Scans',
          data: timeSeries.map(p => p.count),
          borderColor: '#4f8cff',
          backgroundColor: 'rgba(79,140,255,0.15)',
          fill: true,
          tension: 0.3
        }]
      },
      options: {
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: '#93a0bd' } },
          y: { beginAtZero: true, ticks: { color: '#93a0bd', precision: 0 } }
        }
      }
    });
  }

  function renderBreakdownChart(breakdown) {
    const ctx = document.getElementById('breakdownChart');
    if (breakdownChart) breakdownChart.destroy();
    const labels = Object.keys(breakdown);
    breakdownChart = new Chart(ctx, {
      type: 'pie',
      data: {
        labels,
        datasets: [{
          data: labels.map(l => breakdown[l]),
          backgroundColor: labels.map(l => LEVEL_COLORS[l])
        }]
      },
      options: {
        plugins: { legend: { position: 'bottom', labels: { color: '#e6ebf5' } } }
      }
    });
  }

  function renderDomains(topDomains) {
    const list = document.getElementById('domainsList');
    list.innerHTML = '';
    if (topDomains.length === 0) {
      list.innerHTML = '<li class="empty-state">No suspicious/malicious domains yet.</li>';
      return;
    }
    topDomains.forEach(entry => {
      const li = document.createElement('li');
      const domainSpan = document.createElement('span');
      domainSpan.textContent = entry.domain;
      const countSpan = document.createElement('span');
      countSpan.textContent = entry.count;
      li.appendChild(domainSpan);
      li.appendChild(countSpan);
      list.appendChild(li);
    });
  }

  function renderMitreChart(mitreFrequency) {
    const ctx = document.getElementById('mitreChart');
    if (mitreChart) mitreChart.destroy();
    if (mitreFrequency.length === 0) return;
    mitreChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: mitreFrequency.map(m => m.id),
        datasets: [{
          label: 'Occurrences',
          data: mitreFrequency.map(m => m.count),
          backgroundColor: '#4f8cff'
        }]
      },
      options: {
        indexAxis: 'y',
        plugins: {
          legend: { display: false },
          tooltip: { callbacks: { label: (c) => `${mitreFrequency[c.dataIndex].name} — ${c.parsed.x}` } }
        },
        scales: {
          x: { beginAtZero: true, ticks: { color: '#93a0bd', precision: 0 } },
          y: { ticks: { color: '#e6ebf5' } }
        }
      }
    });
  }

  function renderMatrix(matrix) {
    const tbody = document.querySelector('#matrixTable tbody');
    tbody.innerHTML = '';
    Object.entries(matrix).forEach(([type, counts]) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${type.toUpperCase()}</td><td>${counts.safe}</td><td>${counts.low}</td><td>${counts.suspicious}</td><td>${counts.malicious}</td>`;
      tbody.appendChild(tr);
    });
  }

  function renderAll(summary) {
    renderCounter(summary.total);
    renderTrendChart(summary.timeSeries);
    renderBreakdownChart(summary.verdictBreakdown);
    renderDomains(summary.topDomains);
    renderMitreChart(summary.mitreFrequency);
    renderMatrix(summary.severityMatrix);
  }

  function initSocket() {
    const statusEl = document.getElementById('connectionStatus');
    const socket = io();
    socket.on('connect', () => {
      statusEl.textContent = 'Live';
      statusEl.classList.add('connected');
    });
    socket.on('disconnect', () => {
      statusEl.textContent = 'Disconnected';
      statusEl.classList.remove('connected');
    });
    socket.on('scan:completed', async () => {
      const summary = await fetchSummary();
      renderAll(summary);
    });
  }

  document.addEventListener('DOMContentLoaded', async () => {
    const session = await SafeScanAuth.requireSession();
    if (!session) return;

    const summary = await fetchSummary();
    renderAll(summary);
    initSocket();
  });
})();
