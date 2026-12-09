import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { scanText } from './scanner/engine.js';
import { DETECTORS } from './scanner/detectors.js';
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
