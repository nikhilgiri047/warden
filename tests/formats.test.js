import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/scanner/engine.js';
import { attachGraph, toJSON, toSARIF, toMarkdown } from '../src/scanner/formats.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

test('toSARIF produces valid structure', () => {
  const r = scanText('const k = "AKIAIOSFODNN7EXAMPLE";', { file: 'a.js' });
  attachGraph(r);
  const s = toSARIF(r);
  assert.equal(s.version, '2.1.0');
  assert.ok(Array.isArray(s.runs) && s.runs.length === 1);
  assert.ok(s.runs[0].results.length >= 1);
});

test('toMarkdown includes findings', () => {
  const r = scanText('const k = "AKIAIOSFODNN7EXAMPLE";', { file: 'a.js' });
  attachGraph(r);
  const md = toMarkdown(r);
  assert.match(md, /AWS Access Key ID/);
  assert.match(md, /a\.js/);
});

test('toJSON includes graph', () => {
  const r = scanText('x=1', { file: 'a.js' });
  attachGraph(r);
  const j = toJSON(r);
  assert.ok(j.graph);
  assert.equal(j.graph.summary.totalFindings, 0);
});
