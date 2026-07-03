const { resolveTechniques } = require('./mitreMapper');

const VERDICT_BANDS = [
  { max: 24, verdict: 'Safe', level: 'safe' },
  { max: 49, verdict: 'Low Risk', level: 'low' },
  { max: 74, verdict: 'Suspicious', level: 'suspicious' },
  { max: 100, verdict: 'Malicious', level: 'malicious' }
];

function verdictForScore(score) {
  return VERDICT_BANDS.find(band => score <= band.max) || VERDICT_BANDS[VERDICT_BANDS.length - 1];
}

// triggeredRules: array of { id, description, weight, mitreIds: string[] }
function score(triggeredRules) {
  const rawScore = triggeredRules.reduce((sum, rule) => sum + rule.weight, 0);
  const clamped = Math.max(0, Math.min(100, Math.round(rawScore)));
  const { verdict, level } = verdictForScore(clamped);

  const mitreIds = [...new Set(triggeredRules.flatMap(rule => rule.mitreIds || []))];
  const mitreTechniques = resolveTechniques(mitreIds);

  const topReasons = [...triggeredRules]
    .sort((a, b) => b.weight - a.weight)
    .slice(0, 3)
    .map(rule => rule.description);

  return {
    score: clamped,
    verdict,
    level,
    indicators: triggeredRules,
    mitre: mitreTechniques,
    topReasons
  };
}

module.exports = { score, verdictForScore };
