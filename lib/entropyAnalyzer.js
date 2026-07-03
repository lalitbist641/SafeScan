function shannonEntropy(buffer) {
  if (!buffer || buffer.length === 0) return 0;
  const counts = new Array(256).fill(0);
  for (let i = 0; i < buffer.length; i++) counts[buffer[i]]++;
  let entropy = 0;
  for (const count of counts) {
    if (count === 0) continue;
    const p = count / buffer.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function classifyEntropy(value) {
  if (value >= 7.2) return 'high';
  if (value >= 5.0) return 'medium';
  return 'low';
}

function segmentEntropy(buffer, segments = 4) {
  if (!buffer || buffer.length === 0) return [];
  const chunkSize = Math.ceil(buffer.length / segments);
  const results = [];
  for (let i = 0; i < segments; i++) {
    const start = i * chunkSize;
    if (start >= buffer.length) break;
    const end = Math.min(start + chunkSize, buffer.length);
    const chunk = buffer.subarray(start, end);
    const entropy = shannonEntropy(chunk);
    results.push({
      label: `Segment ${i + 1}`,
      offset: start,
      size: chunk.length,
      entropy: Math.round(entropy * 100) / 100,
      level: classifyEntropy(entropy)
    });
  }
  return results;
}

module.exports = { shannonEntropy, classifyEntropy, segmentEntropy };
