import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { scanText, redactText } from './scanner/engine.js';
import { DETECTORS, shannon } from './scanner/detectors.js';
import { complianceFor } from './scanner/compliance.js';
import { applyBaseline, makeBaseline } from './scanner/baseline.js';
import { attachGraph, toJSON, toSARIF, toMarkdown } from './scanner/formats.js';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

const SKIP_DIRS = new Set(['node_modules', '.git', '.svn', 'dist', 'build', 'target', 'vendor', '__pycache__', '.venv', 'venv']);
const TEXT_EXT = new Set(['.js','.mjs','.cjs','.ts','.tsx','.jsx','.py','.rb','.go','.rs','.java','.c','.cpp','.h','.hpp','.cs','.php','.sh','.bash','.zsh','.yml','.yaml','.json','.toml','.ini','.cfg','.conf','.env','.txt','.md','.html','.css','.scss','.sql','.xml','.gradle','.properties','.kt','.swift','.scala','.r','.lua','.pl','.pm','.ex','.exs','.dart','.vue','.svelte','.astro','.tf','.hcl','.dockerfile','.gitignore']);

function isBinary(buf) {
  // crude: check for null bytes in first 8KB
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function walkDir(root, maxFiles = 2000, maxBytes = 1_000_000) {
  const out = [];
  const stack = [root];
  while (stack.length && out.length < maxFiles) {
    const cur = stack.pop();
    let stat;
    try { stat = fs.statSync(cur); } catch { continue; }
    if (stat.isDirectory()) {
      const name = path.basename(cur);
      if (SKIP_DIRS.has(name)) continue;
      let entries;
      try { entries = fs.readdirSync(cur); } catch { continue; }
      for (const e of entries) stack.push(path.join(cur, e));
    } else if (stat.isFile()) {
      if (stat.size > maxBytes) continue;
      const ext = path.extname(cur).toLowerCase();
      if (!TEXT_EXT.has(ext) && path.basename(cur).toLowerCase() !== 'dockerfile') continue;
      out.push(cur);
    }
  }
  return out;
}

function readTextFile(fp) {
  try {
    const buf = fs.readFileSync(fp);
    if (isBinary(buf)) return null;
    return buf.toString('utf8');
  } catch { return null; }
}

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendText(res, status, body, type = 'text/plain; charset=utf-8') {
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

function serveStatic(req, res, root) {
  let urlPath = decodeURIComponent(req.url.split('?')[0]);
  if (urlPath === '/') urlPath = '/index.html';
  // prevent traversal
  const filePath = path.resolve(root, '.' + urlPath);
  if (!filePath.startsWith(root)) { res.writeHead(403); res.end(); return; }
  fs.stat(filePath, (err, st) => {
    if (err || !st.isFile()) { res.writeHead(404); res.end('not found'); return; }
    const ext = path.extname(filePath).toLowerCase();
    const type = MIME[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type, 'Content-Length': st.size, 'Cache-Control': 'no-cache' });
    fs.createReadStream(filePath).pipe(res);
  });
}

async function handleScan(req, res) {
  let body;
  try { body = JSON.parse(await readBody(req)); }
  catch { sendJson(res, 400, { error: 'invalid JSON' }); return; }

  const source = body.source || 'text';
  const baseline = body.baseline || null;
  const includeKnown = !!body.includeKnown;

  let allFindings = [];
  let scannedFiles = 0;
  let scannedBytes = 0;

  if (source === 'text') {
    const text = String(body.text || '');
    const file = body.file || '<input>';
    const r = scanText(text, { file });
    allFindings.push(...r.findings);
    scannedFiles = 1; scannedBytes = text.length;
  } else if (source === 'file') {
    const name = body.name || 'uploaded';
    let text = '';
    if (body.contentBase64) {
      try { text = Buffer.from(body.contentBase64, 'base64').toString('utf8'); }
      catch { sendJson(res, 400, { error: 'bad base64' }); return; }
    } else {
      text = String(body.content || '');
    }
    const r = scanText(text, { file: name });
    allFindings.push(...r.findings);
    scannedFiles = 1; scannedBytes = text.length;
  } else if (source === 'files') {
    const arr = Array.isArray(body.files) ? body.files : [];
    if (arr.length === 0) { sendJson(res, 400, { error: 'files required' }); return; }
    for (const it of arr) {
      const name = it.name || 'uploaded';
      let text = '';
      if (it.contentBase64) {
        try { text = Buffer.from(it.contentBase64, 'base64').toString('utf8'); }
        catch { continue; }
      } else {
        text = String(it.content || '');
      }
      const r = scanText(text, { file: name });
      allFindings.push(...r.findings);
      scannedFiles++;
      scannedBytes += text.length;
    }
  } else if (source === 'path') {
    const p = body.path;
    if (!p || typeof p !== 'string') { sendJson(res, 400, { error: 'path required' }); return; }
    let stat;
    try { stat = fs.statSync(p); } catch { sendJson(res, 400, { error: 'path not found' }); return; }
    if (stat.isFile()) {
      const text = readTextFile(p);
      if (text !== null) {
        const r = scanText(text, { file: p });
        allFindings.push(...r.findings);
        scannedFiles = 1; scannedBytes = text.length;
      }
    } else if (stat.isDirectory()) {
      const files = walkDir(p);
      for (const fp of files) {
        const text = readTextFile(fp);
        if (text === null) continue;
        const r = scanText(text, { file: fp });
        allFindings.push(...r.findings);
        scannedFiles++;
        scannedBytes += text.length;
      }
    } else {
      sendJson(res, 400, { error: 'not a file or directory' }); return;
    }
  } else if (source === 'git') {
    const p = body.path || '.';
    // scan current working tree files + recent history via git log -p (best effort)
    let files = [];
    try {
      if (fs.statSync(p).isDirectory()) files = walkDir(p);
    } catch {}
    for (const fp of files) {
      const text = readTextFile(fp);
      if (text === null) continue;
      const r = scanText(text, { file: fp });
      allFindings.push(...r.findings);
      scannedFiles++; scannedBytes += text.length;
    }
    // history scan: git log -p --all, scan added lines
    try {
      const { execSync } = await import('node:child_process');
      const out = execSync('git log -p --all --no-color -U0', { cwd: p, maxBuffer: 64 * 1024 * 1024, encoding: 'utf8', stdio: ['ignore','pipe','ignore'] });
      // extract added lines per file
      let curFile = null;
      const chunks = [];
      for (const line of out.split('\n')) {
        const fm = line.match(/^\+\+\+ b\/(.+)$/);
        if (fm) { curFile = fm[1]; continue; }
        if (line.startsWith('+') && !line.startsWith('+++')) {
          chunks.push({ file: curFile || '<history>', text: line.slice(1) });
        }
      }
      // group consecutive added lines into pseudo-files
      // Simple: scan each added line individually is noisy; instead concatenate per file
      const byFile = new Map();
      for (const c of chunks) {
        if (!byFile.has(c.file)) byFile.set(c.file, []);
        byFile.get(c.file).push(c.text);
      }
      for (const [f, lines] of byFile) {
        const text = lines.join('\n');
        const r = scanText(text, { file: f + ' (git history)' });
        // tag findings
        for (const fd of r.findings) fd.fromHistory = true;
        allFindings.push(...r.findings);
      }
    } catch (e) {
      // git not available or not a repo; ignore
    }
  } else {
    sendJson(res, 400, { error: 'unknown source' }); return;
  }

  // dedup across files by secretHash+file? keep all but dedup exact duplicates
  const dedup = new Map();
  for (const f of allFindings) {
    const key = f.secretHash + '|' + f.file + '|' + f.line;
    if (!dedup.has(key)) dedup.set(key, f);
  }
  allFindings = [...dedup.values()];

  // baseline
  let baselineResult = null;
  if (baseline) {
    baselineResult = applyBaseline(allFindings, baseline, { includeKnown });
    allFindings = baselineResult.fresh;
  }

  const result = { findings: allFindings, stats: { scannedFiles, scannedBytes, totalFindings: allFindings.length }, file: source === 'path' ? body.path : (source === 'git' ? body.path : '<scan>') };
  attachGraph(result);

  const payload = toJSON(result);
  payload.baseline = baselineResult;
  payload.markdown = toMarkdown(result);
  payload.sarif = toSARIF(result);
  payload.newBaseline = makeBaseline(result.findings);

  sendJson(res, 200, payload);
}

async function handleRedact(req, res) {
  let body;
  try { body = JSON.parse(await readBody(req)); }
  catch { sendJson(res, 400, { error: 'invalid JSON' }); return; }
  const text = String(body.text || '');
  const file = body.file || '<input>';
  const r = redactText(text, file);
  sendJson(res, 200, { redacted: r.redacted, count: r.count, findings: r.findings.map((f) => ({ detectorId: f.detectorId, detectorName: f.detectorName, line: f.line, secret: f.secret, confidence: f.confidence })) });
}

function handleEntropy(req, res, body) {
  // body already parsed
  const text = String(body.text || '');
  const lines = text.split(/\n/);
  const out = lines.map((ln, i) => {
    const h = ln.trim().length ? shannon(ln.trim()) : 0;
    const level = h >= 3.5 ? 'high' : h >= 2.5 ? 'medium' : 'low';
    return { line: i + 1, text: ln, entropy: Number(h.toFixed(3)), level };
  });
  const avg = out.length ? out.reduce((a, b) => a + b.entropy, 0) / out.length : 0;
  sendJson(res, 200, { lines: out, avg: Number(avg.toFixed(3)) });
}

function handleDetectors(res) {
  const list = DETECTORS.map((d) => ({
    id: d.id, name: d.name, category: d.category, severity: d.severity,
    keywords: d.keywords || [], minEntropy: d.minEntropy || 0,
    remediation: d.remediation,
    cwe: complianceFor(d.id).cwe,
    owasp: complianceFor(d.id).owasp,
    steps: complianceFor(d.id).steps,
    requiresKeyword: !!d.requiresKeyword,
    keywordGated: d.keywordGated !== false,
  }));
  sendJson(res, 200, { detectors: list, count: list.length });
}

async function handleDetectorTest(req, res) {
  let body;
  try { body = JSON.parse(await readBody(req)); }
  catch { sendJson(res, 400, { error: 'invalid JSON' }); return; }
  const name = body.name || 'custom';
  const patternStr = String(body.pattern || '');
  const keywords = Array.isArray(body.keywords) ? body.keywords : [];
  const minEntropy = Number(body.minEntropy || 0);
  const severity = body.severity || 'medium';
  const sample = String(body.sample || '');
  let regex;
  try { regex = new RegExp(patternStr, 'g'); }
  catch (e) { sendJson(res, 400, { error: 'invalid regex: ' + e.message }); return; }
  const matches = [];
  regex.lastIndex = 0;
  let m, guard = 0;
  while ((m = regex.exec(sample)) !== null && guard < 100000) {
    guard++;
    const secret = m[0];
    if (secret.length < 2) { if (regex.lastIndex === m.index) regex.lastIndex++; continue; }
    // keyword gate
    const lineStart = sample.lastIndexOf('\n', m.index) + 1;
    const lineEnd = sample.indexOf('\n', m.index); const le = lineEnd === -1 ? sample.length : lineEnd;
    const lineText = sample.slice(lineStart, le);
    if (keywords.length && !keywords.some((k) => lineText.toLowerCase().includes(String(k).toLowerCase()))) {
      if (regex.lastIndex === m.index) regex.lastIndex++; continue;
    }
    const ent = shannon(secret);
    let conf = 60;
    const reasons = [];
    if (keywords.length && keywords.some((k) => lineText.toLowerCase().includes(String(k).toLowerCase()))) { conf += 8; reasons.push('keyword context present'); }
    if (minEntropy && ent >= minEntropy) { conf += 6; reasons.push(`entropy ${ent.toFixed(2)} >= ${minEntropy}`); }
    else if (minEntropy) { conf -= 12; reasons.push(`low entropy ${ent.toFixed(2)}`); }
    const placeholder = isPlaceholderWord(secret) || isPlaceholderWord(lineText);
    if (placeholder) { conf -= 30; reasons.push('looks like placeholder'); }
    conf = Math.max(0, Math.min(100, conf));
    matches.push({ detectorName: name, severity, secret: maskSecret(secret), raw: secret, line: (sample.slice(0, m.index).match(/\n/g) || []).length + 1, column: m.index - lineStart + 1, snippet: lineText, confidence: conf, entropy: Number(ent.toFixed(3)), placeholder, reasons });
    if (regex.lastIndex === m.index) regex.lastIndex++;
  }
  regex.lastIndex = 0;
  sendJson(res, 200, { name, pattern: patternStr, matches, count: matches.length });
}

function isPlaceholderWord(v) {
  const low = String(v).toLowerCase();
  return ['example','sample','dummy','changeme','xxx','aaaa','0000','test','fake','placeholder','todo'].some((p) => low.includes(p));
}
function maskSecret(s) {
  if (!s) return '';
  if (s.length <= 8) return '*'.repeat(s.length);
  return s.slice(0, 4) + '*'.repeat(Math.max(4, s.length - 8)) + s.slice(-4);
}

function handleHook(res) {
  const bash = `#!/usr/bin/env bash
# Warden pre-commit hook — scans staged changes for secrets
set -euo pipefail
if ! command -v node >/dev/null 2>&1; then
  echo "warden: node not found; skipping" >&2
  exit 0
fi
# requires warden installed globally or via npx
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
git diff --cached --no-ext-diff -U0 > "$TMP"
node -e "
const fs=require('fs');
const txt=fs.readFileSync('$TMP','utf8');
const added=txt.split('\n').filter(l=>l.startsWith('+')&&!l.startsWith('+++')).map(l=>l.slice(1)).join('\n');
process.stdout.write(added);
" > "$TMP.added" 2>/dev/null || true
# Fallback: simple grep for common secret markers
if grep -nE '(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9_-]{20,}|-----BEGIN .*PRIVATE KEY-----)' "$TMP.added" >/dev/null 2>&1; then
  echo "warden: potential secret detected in staged changes. Run 'warden scan' to review." >&2
  exit 1
fi
exit 0
`;
  const powershell = `# Warden pre-commit hook (PowerShell)
$staged = git diff --cached --no-ext-diff -U0
$added = ($staged -split "\n") | Where-Object { $_ -like "+*" -and $_ -notlike "+++*" } | ForEach-Object { $_.Substring(1) }
$pattern = 'AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9_-]{20,}|-----BEGIN .*PRIVATE KEY-----'
if (($added -join "\n") -match $pattern) {
  Write-Host "warden: potential secret detected in staged changes." -ForegroundColor Red
  exit 1
}
exit 0
`;
  const install = 'cp .git/hooks/pre-commit.sample .git/hooks/pre-commit 2>/dev/null; chmod +x .git/hooks/pre-commit';
  sendJson(res, 200, { bash, powershell, install, note: 'Install into .git/hooks/pre-commit. Warden also ships a CLI: warden scan --path .' });
}

function createServer(staticRoot, port) {
  const server = http.createServer((req, res) => {
    // security headers
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', CSP);

    const url = req.url.split('?')[0];
    if (url === '/health') {
      const body = JSON.stringify({ status: 'ok', version: '1.0.0', detectors: DETECTORS.length });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(body);
      return;
    }
    if (url === '/api/scan' && req.method === 'POST') {
      handleScan(req, res);
      return;
    }
    if (url === '/api/redact' && req.method === 'POST') {
      handleRedact(req, res);
      return;
    }
    if (url === '/api/entropy' && req.method === 'POST') {
      readBody(req).then((raw) => {
        let body = {};
        try { body = JSON.parse(raw); } catch {}
        handleEntropy(req, res, body);
      }).catch(() => sendJson(res, 400, { error: 'bad body' }));
      return;
    }
    if (url === '/api/detectors' && req.method === 'GET') {
      handleDetectors(res);
      return;
    }
    if (url === '/api/detector/test' && req.method === 'POST') {
      handleDetectorTest(req, res);
      return;
    }
    if (url === '/api/hook' && req.method === 'GET') {
      handleHook(res);
      return;
    }
    if (req.method === 'GET') {
      serveStatic(req, res, staticRoot);
      return;
    }
    res.writeHead(405); res.end();
  });
  return server;
}

export function startServer(port, staticRoot) {
  const server = createServer(staticRoot, port);
  server.listen(port, '127.0.0.1', () => {
    process.stderr.write(`Warden listening on http://127.0.0.1:${port}\n`);
  });
  return server;
}
