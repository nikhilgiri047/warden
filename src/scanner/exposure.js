// Exposure graph: groups findings by secret identity (hash), computes blast radius.
// This is the "world-first" capability: a content-addressed graph of where each
// distinct secret appears, how many files/lines it touches, and a risk score that
// combines severity, confidence, and spread.

export function buildExposureGraph(findings) {
  const nodes = new Map(); // hash -> { hash, masked, detectorIds, severity, maxConfidence, occurrences: [{file,line,column,findingId}], files: Set, lines }
  for (const f of findings) {
    if (!nodes.has(f.secretHash)) {
      nodes.set(f.secretHash, {
        hash: f.secretHash,
        masked: f.secret,
        detectorIds: new Set(),
        categories: new Set(),
        severity: f.severity,
        severityRank: f.severityRank,
        maxConfidence: f.confidence,
        placeholder: f.placeholder,
        verified: f.verified,
        occurrences: [],
        files: new Set(),
        lines: 0,
      });
    }
    const n = nodes.get(f.secretHash);
    n.detectorIds.add(f.detectorId);
    n.categories.add(f.category);
    if (f.severityRank > n.severityRank) { n.severity = f.severity; n.severityRank = f.severityRank; }
    n.maxConfidence = Math.max(n.maxConfidence, f.confidence);
    n.occurrences.push({ file: f.file, line: f.line, column: f.column, findingId: f.id, confidence: f.confidence });
    n.files.add(f.file);
    n.lines++;
    if (f.placeholder) n.placeholder = true;
  }

  const nodeArr = [...nodes.values()].map((n) => {
    const spread = n.files.size;
    const occ = n.occurrences.length;
    // risk score 0-100
    let risk = n.severityRank * 20 + n.maxConfidence * 0.4 + Math.min(20, spread * 5) + Math.min(10, occ * 2);
    risk = Math.round(Math.min(100, risk));
    return {
      hash: n.hash,
      masked: n.masked,
      detectorIds: [...n.detectorIds],
      categories: [...n.categories],
      severity: n.severity,
      severityRank: n.severityRank,
      maxConfidence: n.maxConfidence,
      placeholder: n.placeholder,
      verified: n.verified,
      occurrences: n.occurrences,
      files: [...n.files],
      fileCount: n.files.size,
      occurrenceCount: n.occurrences.length,
      risk,
      // blast radius label
      blastRadius: n.files.size >= 5 ? 'wide' : n.files.size >= 2 ? 'moderate' : 'localized',
    };
  });

  // edges: secret -> file (for graph rendering). Also file co-occurrence edges.
  const edges = [];
  for (const n of nodeArr) {
    for (const occ of n.occurrences) {
      edges.push({ from: n.hash, to: 'file:' + occ.file, type: 'exposure', line: occ.line });
    }
  }
  // file nodes
  const fileSet = new Set();
  for (const f of findings) fileSet.add(f.file);
  const fileNodes = [...fileSet].map((fp) => ({ id: 'file:' + fp, type: 'file', label: fp }));

  const secretNodes = nodeArr.map((n) => ({ id: n.hash, type: 'secret', label: n.masked, severity: n.severity, risk: n.risk }));

  // summary
  const summary = {
    distinctSecrets: nodeArr.length,
    totalFindings: findings.length,
    filesAffected: fileSet.size,
    wideBlast: nodeArr.filter((n) => n.blastRadius === 'wide').length,
    avgRisk: nodeArr.length ? Math.round(nodeArr.reduce((a, b) => a + b.risk, 0) / nodeArr.length) : 0,
    topRisk: nodeArr.length ? Math.max(...nodeArr.map((n) => n.risk)) : 0,
  };

  return { nodes: nodeArr, secretNodes, fileNodes, edges, summary };
}

export function exposureMarkdown(graph) {
  const lines = [];
  lines.push('# Secret Exposure Report');
  lines.push('');
  lines.push(`Distinct secrets: ${graph.summary.distinctSecrets}`);
  lines.push(`Total findings: ${graph.summary.totalFindings}`);
  lines.push(`Files affected: ${graph.summary.filesAffected}`);
  lines.push(`Wide blast radius: ${graph.summary.wideBlast}`);
  lines.push(`Average risk: ${graph.summary.avgRisk}/100`);
  lines.push('');
  for (const n of graph.nodes.sort((a, b) => b.risk - a.risk)) {
    lines.push(`## ${n.masked}  (risk ${n.risk}/100, ${n.blastRadius})`);
    lines.push(`- detectors: ${n.detectorIds.join(', ')}`);
    lines.push(`- severity: ${n.severity}, confidence: ${n.maxConfidence}`);
    lines.push(`- files (${n.fileCount}): ${n.files.join(', ')}`);
    lines.push(`- occurrences: ${n.occurrenceCount}`);
    for (const o of n.occurrences) lines.push(`  - ${o.file}:${o.line}`);
    lines.push('');
  }
  return lines.join('\n');
}
