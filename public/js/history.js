const SafeScanHistory = (() => {
  async function getAll() {
    const res = await fetch('/api/history');
    if (!res.ok) return [];
    return res.json();
  }

  async function clear() {
    await fetch('/api/history', { method: 'DELETE' });
  }

  return { getAll, clear };
})();
