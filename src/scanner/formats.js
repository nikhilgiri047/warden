import { buildExposureGraph } from './exposure.js';

const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

export function toJSON(result) {
  const { findings, stats, file, graph } = result;
  return {
    version: '1.0.0',
    tool: 'warden',
    file,
    stats,
    findings: findings.map((f) => ({
      id: f.id,
      detectorId: f.detectorId,
      detectorName: f.detectorName,
      category: f.category,
      severity: f.severity,
      file: f.file,
      line: f.line,
      column: f.column,
      snippet: f.snippet,
      secret: f.secret,
      secretHash: f.secretHash,
      confidence: f.confidence,
      reasons: f.reasons,
      verified: f.verified,
      placeholder: f.placeholder,
      remediation: f.remediation,
      cwe: f.cwe,
      owasp: f.owasp,
      remediationSteps: f.remediationSteps,
    })),
    graph: graph || null,
  };
}

export function toSARIF(result) {
  const { findings, file } = result;
  const rules = new Map();
  for (const f of findings) {
    if (!rules.has(f.detectorId)) {
      rules.set(f.detectorId, {
        id: f.detectorId,
        name: f.detectorName,
        shortDescription: { text: f.detectorName },
        fullDescription: { text: f.remediation || f.detectorName },
        defaultConfiguration: { level: SARIF_LEVEL[f.severity] || 'warning' },
        properties: { category: f.category, severity: f.severity },
      });
    }
  }
  const results = findings.map((f) => ({
    ruleId: f.detectorId,
    level: SARIF_LEVEL[f.severity] || 'warning',
    message: { text: `${f.detectorName} (confidence ${f.confidence})` },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: f.file, uriBaseId: '%SRCROOT%' },
        region: { startLine: f.line, startColumn: f.column, snippet: { text: f.snippet } },
      },
    }],
    fingerprints: { secretHash: f.secretHash },
    properties: { confidence: f.confidence, verified: f.verified?.status, placeholder: f.placeholder },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'warden',
          version: '1.0.0',
          informationUri: 'https://github.com/warden',
          rules: [...rules.values()],
        },
      },
      artifacts: [{ location: { uri: file } }],
      results,
    }],
  };
}

export function toMarkdown(result) {
  const { findings, stats, file, graph } = result;
  const lines = [];
  lines.push('# Warden Secret Scan Report');
  lines.push('');
  lines.push(`- Source: \`${file}\``);
  lines.push(`- Findings: ${findings.length}`);
  lines.push(`- Detectors run: ${stats.detectorsRun}`);
  lines.push('');
  if (graph) {
    lines.push('## Exposure summary');
    lines.push(`- Distinct secrets: ${graph.summary.distinctSecrets}`);
    lines.push(`- Files affected: ${graph.summary.filesAffected}`);
    lines.push(`- Wide blast radius: ${graph.summary.wideBlast}`);
    lines.push(`- Average risk: ${graph.summary.avgRisk}/100`);
    lines.push('');
  }
  if (findings.length === 0) {
    lines.push('No findings.');
    return lines.join('\n');
  }
  // group by severity
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  for (const sev of order) {
    const group = findings.filter((f) => f.severity === sev);
    if (group.length === 0) continue;
    lines.push(`## ${sev.toUpperCase()} (${group.length})`);
    lines.push('');
    for (const f of group) {
      lines.push(`### ${f.detectorName} — \`${f.secret}\``);
      lines.push(`- Location: \`${f.file}:${f.line}:${f.column}\``);
      lines.push(`- Confidence: ${f.confidence}/100`);
      lines.push(`- Verified: ${f.verified?.status || 'unknown'} (${f.verified?.reason || ''})`);
      lines.push(`- Reasons: ${f.reasons.join('; ')}`);
      lines.push(`- Snippet: \`${f.snippet.trim()}\``);
      lines.push(`- Remediation: ${f.remediation}`);
      lines.push('');
    }
  }
  return lines.join('\n');
}

export function attachGraph(result) {
  result.graph = buildExposureGraph(result.findings);
  return result;
}
