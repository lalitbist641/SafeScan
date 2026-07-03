const mitreData = require('../data/mitre-attack.json');

function resolveTechniques(techniqueIds) {
  const seen = new Set();
  const resolved = [];
  for (const id of techniqueIds) {
    if (seen.has(id) || !mitreData[id]) continue;
    seen.add(id);
    resolved.push({ id, ...mitreData[id] });
  }
  return resolved;
}

module.exports = { resolveTechniques };
