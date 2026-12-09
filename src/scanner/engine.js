import crypto from 'node:crypto';
import { DETECTORS, SEVERITY_RANK, mask, shannon, isPlaceholder } from './detectors.js';
import { complianceFor } from './compliance.js';

function lineInfo(text, index) {
  // returns { line, column, lineText }
  let line = 1, col = 1;
  let lineStart = 0;
  for (let i = 0; i < index; i++) {
    if (text[i] === '\n') { line++; lineStart = i + 1; }
  }
  col = index - lineStart + 1;
  // line text
  let lineEnd = text.indexOf('\n', index);
  if (lineEnd === -1) lineEnd = text.length;
  const lineText = text.slice(lineStart, lineEnd);
  return { line, column: col, lineText, lineStart, lineEnd };
}

function snippetAround(text, lineStart, lineEnd, contextLines = 1) {
  const lines = text.split(/\n/);
  // line is 1-based index of the matched line; convert
  // We'll just return the single line text trimmed; context handled by caller if needed.
  return lines;
}

function keywordPresent(det, haystack) {
  if (!det.keywords || det.keywords.length === 0) return true;
  const low = haystack.toLowerCase();
  return det.keywords.some((k) => low.includes(k.toLowerCase()));
}

export function scanText(text, options = {}) {
  const file = options.file || '<input>';
  const findings = [];
  const seen = new Set(); // dedup by detector+hash+line
  const stats = { detectorsRun: 0, rawMatches: 0, suppressed: 0 };

  if (typeof text !== 'string' || text.length === 0) {
    return { findings, stats, file };
  }

  const lower = text.toLowerCase();

  for (const det of DETECTORS) {
    // keyword routing: skip detector if none of its keywords appear (only for gated detectors)
    if (det.keywordGated !== false && det.keywords && det.keywords.length > 0) {
      if (!keywordPresent(det, text)) continue;
    }
    if (det.requiresKeyword) {
      // require keyword on a per-match basis; checked below
    }
    stats.detectorsRun++;

    // reset regex lastIndex
    det.pattern.lastIndex = 0;
    let m;
    // guard against infinite loops
    let guard = 0;
    while ((m = det.pattern.exec(text)) !== null && guard < 100000) {
      guard++;
      stats.rawMatches++;
      const captureIdx = det.captureIndex || 0;
      const secret = captureIdx > 0 ? (m[captureIdx] || m[0]) : m[0];
      if (!secret || secret.length < 3) { 
        if (det.pattern.lastIndex === m.index) det.pattern.lastIndex++;
        continue;
      }

      // requiresKeyword per-match: for generic cloud tokens, require a keyword on the line
      const info = lineInfo(text, m.index);
      if (det.requiresKeyword) {
        if (!det.keywords.some((k) => info.lineText.toLowerCase().includes(k.toLowerCase()))) {
          if (det.pattern.lastIndex === m.index) det.pattern.lastIndex++;
          continue;
        }
      }

      // build finding via detector makeFinding logic (re-implemented here to attach ctx)
      // We replicate confidence logic by calling a factory. detectors.js exports makeFinding? No. Re-implement lightweight:
      // Instead, import makeFinding? It's not exported. Let's compute here using det.verify.
      const ctx = { file, lineText: info.lineText };
      // confidence
      let confidence = det.baseConfidence ?? 70;
      const reasons = [];
      if (det.keywords && det.keywords.length) {
        if (det.keywords.some((k) => info.lineText.toLowerCase().includes(k.toLowerCase()))) {
          confidence += 8; reasons.push('keyword context present on the same line');
        }
      }
      const ent = shannon(secret);
      if (det.minEntropy) {
        if (ent >= det.minEntropy) { confidence += 6; reasons.push(`entropy ${ent.toFixed(2)} bits/char >= ${det.minEntropy}`); }
        else { confidence -= 12; reasons.push(`low entropy ${ent.toFixed(2)} bits/char`); }
      }
      const v = det.verify ? det.verify(secret, ctx) : { status: 'unknown', reason: 'no verifier' };
      if (v.status === 'verified') { confidence += 12; reasons.push('offline format verification passed: ' + v.reason); }
      else if (v.status === 'failed') { confidence -= 25; reasons.push('offline format verification failed: ' + v.reason); }
      else { reasons.push('no offline format check: ' + v.reason); }

      const placeholder = isPlaceholder(secret) || isPlaceholder(info.lineText || '');
      if (placeholder) { confidence -= 30; reasons.push('looks like a placeholder/example value'); }
      if (inTestPathFile(file)) { confidence -= 18; reasons.push('located in a test/fixture/example path'); }

      confidence = Math.max(0, Math.min(100, confidence));

      const hash = crypto.createHash('sha256').update(secret).digest('hex');

      const dedupKey = `${det.id}:${hash}:${info.line}`;
      if (seen.has(dedupKey)) {
        if (det.pattern.lastIndex === m.index) det.pattern.lastIndex++;
        continue;
      }
      seen.add(dedupKey);

      // snippet: the line text with the secret portion; mask in snippet too? keep raw line for UI highlighting
      const finding = {
        id: crypto.randomUUID(),
        detectorId: det.id,
        detectorName: det.name,
        category: det.category,
        severity: det.severity,
        severityRank: SEVERITY_RANK[det.severity] ?? 0,
        file,
        line: info.line,
        column: info.column,
        snippet: info.lineText,
        secret: mask(secret),
        secretRaw: secret,
        secretHash: hash,
        confidence,
        reasons,
        verified: v,
        placeholder,
        remediation: det.remediation,
        cwe: complianceFor(det.id).cwe,
        owasp: complianceFor(det.id).owasp,
        remediationSteps: complianceFor(det.id).steps,
        // offsets within snippet for highlighting
        matchStart: info.column - 1,
        matchEnd: info.column - 1 + secret.length,
      };
      findings.push(finding);

      // advance
      if (det.pattern.lastIndex === m.index) det.pattern.lastIndex++;
    }
    det.pattern.lastIndex = 0;
  }

  // sort: severity desc, confidence desc, line asc
  findings.sort((a, b) => {
    if (b.severityRank !== a.severityRank) return b.severityRank - a.severityRank;
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    return a.line - b.line;
  });

  return { findings, stats, file };
}

function inTestPathFile(file) {
  if (!file) return false;
  const f = file.toLowerCase();
  return /(\btest\b|spec|fixture|example|sample|mock|__tests__|\.test\.|\.spec\.)/.test(f);
}

// Re-export shannon/isPlaceholder for external use
export { shannon, isPlaceholder, mask } from './detectors.js';

export function redactText(text, file = '<input>') {
  const findings = [];
  const intervals = [];
  if (typeof text !== 'string' || text.length === 0) return { redacted: text, findings };

  for (const det of DETECTORS) {
    if (det.keywordGated !== false && det.keywords && det.keywords.length > 0) {
      const low = text.toLowerCase();
      if (!det.keywords.some((k) => low.includes(k.toLowerCase()))) continue;
    }
    det.pattern.lastIndex = 0;
    let m;
    let guard = 0;
    while ((m = det.pattern.exec(text)) !== null && guard < 100000) {
      guard++;
      const captureIdx = det.captureIndex || 0;
      const secret = captureIdx > 0 ? (m[captureIdx] || m[0]) : m[0];
      if (!secret || secret.length < 3) { if (det.pattern.lastIndex === m.index) det.pattern.lastIndex++; continue; }
      // requiresKeyword per-match
      if (det.requiresKeyword) {
        const lineStart = text.lastIndexOf('\n', m.index) + 1;
        const lineEnd = text.indexOf('\n', m.index); const le = lineEnd === -1 ? text.length : lineEnd;
        const lineText = text.slice(lineStart, le);
        if (!det.keywords.some((k) => lineText.toLowerCase().includes(k.toLowerCase()))) { if (det.pattern.lastIndex === m.index) det.pattern.lastIndex++; continue; }
      }
      const idx = m[0].indexOf(secret);
      const start = m.index + (idx >= 0 ? idx : 0);
      const end = start + secret.length;
      intervals.push({ start, end, det, secret });
      if (det.pattern.lastIndex === m.index) det.pattern.lastIndex++;
    }
    det.pattern.lastIndex = 0;
  }

  // merge overlapping intervals, keep first by position
  intervals.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged = [];
  for (const iv of intervals) {
    const last = merged[merged.length - 1];
    if (last && iv.start < last.end) {
      if (iv.end > last.end) last.end = iv.end;
      // keep existing det
    } else {
      merged.push({ ...iv });
    }
  }

  let out = '';
  let cursor = 0;
  for (const iv of merged) {
    out += text.slice(cursor, iv.start);
    out += `[REDACTED:${iv.det.id}]`;
    cursor = iv.end;
  }
  out += text.slice(cursor);

  // findings via scanText (for metadata)
  const r = scanText(text, { file });
  return { redacted: out, findings: r.findings, count: merged.length };
}

export function severityCounts(findings) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) c[f.severity] = (c[f.severity] || 0) + 1;
  return c;
}
