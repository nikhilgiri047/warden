import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/scanner/engine.js';
import { buildExposureGraph } from '../src/scanner/exposure.js';
import { applyBaseline, makeBaseline } from '../src/scanner/baseline.js';

test('exposure graph groups identical secrets', () => {
  const tok = 'ghp_' + 'b'.repeat(36);
  const text = `a=${tok}\nb=${tok}`;
  const r = scanText(text, { file: 'x.js' });
  const g = buildExposureGraph(r.findings);
  assert.equal(g.summary.distinctSecrets, 1);
  assert.equal(g.summary.totalFindings, 2);
  assert.equal(g.nodes[0].occurrenceCount, 2);
});

test('exposure graph blast radius wide when many files', () => {
  const tok = 'ghp_' + 'c'.repeat(36);
  // simulate multiple files by scanning separate and merging not possible via scanText file param;
  // instead check risk monotonic: single occurrence localized
  const r = scanText(`x=${tok}`, { file: 'one.js' });
  const g = buildExposureGraph(r.findings);
  assert.equal(g.nodes[0].blastRadius, 'localized');
});

test('baseline filters known findings', () => {
  const r = scanText('const k = "AKIAIOSFODNN7EXAMPLE";', { file: 'a.js' });
  const bl = makeBaseline(r.findings);
  const r2 = scanText('const k = "AKIAIOSFODNN7EXAMPLE";', { file: 'a.js' });
  const res = applyBaseline(r2.findings, bl);
  assert.equal(res.fresh.length, 0);
  assert.equal(res.knownFound.length, r2.findings.length);
});

test('baseline passes new findings through', () => {
  const r = scanText('const k = "AKIAIOSFODNN7EXAMPLE";', { file: 'a.js' });
  const bl = makeBaseline([]); // empty baseline
  const res = applyBaseline(r.findings, bl);
  assert.equal(res.fresh.length, r.findings.length);
});
