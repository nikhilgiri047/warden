// Baseline handling: a baseline is a JSON array of secretHash (or finding fingerprints).
// Current findings whose hash is in the baseline are considered "known" and filtered out
// unless options.includeKnown is set.

export function fingerprint(f) {
  return f.secretHash || (f.detectorId + '|' + f.file + '|' + f.line);
}

export function applyBaseline(findings, baseline, options = {}) {
  const known = new Set(Array.isArray(baseline) ? baseline : (baseline?.hashes || []));
  const fresh = [];
  const knownFound = [];
  for (const f of findings) {
    if (known.has(f.secretHash) && !options.includeKnown) {
      knownFound.push(f);
    } else {
      fresh.push(f);
    }
  }
  return { fresh, knownFound, baselineSize: known.size };
}

export function makeBaseline(findings) {
  return { version: 1, created: new Date().toISOString(), hashes: [...new Set(findings.map((f) => f.secretHash))] };
}
