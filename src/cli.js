import { startServer } from './server.js';
import { scanText } from './scanner/engine.js';
import { attachGraph, toJSON, toMarkdown, toSARIF } from './scanner/formats.js';
import fs from 'node:fs';
import path from 'node:path';

function arg(name, args) {
  const i = args.indexOf(name);
  if (i === -1) return null;
  return args[i + 1] ?? null;
}
function hasFlag(name, args) { return args.includes(name); }

const args = process.argv.slice(2);
const cmd = args[0] || 'serve';

if (cmd === 'serve') {
  const port = parseInt(arg('--port', args) || process.env.PORT || '8040', 10);
  const staticRoot = path.resolve(process.cwd(), 'static');
  // allow override
  const sr = arg('--static', args);
  const root = sr ? path.resolve(sr) : staticRoot;
  // fallback to relative to module
  const finalRoot = fs.existsSync(root) ? root : path.resolve(new URL('.', import.meta.url).pathname, '..', 'static');
  startServer(port, finalRoot);
} else if (cmd === 'scan') {
  const target = arg('--path', args) || arg('--text', args);
  const format = arg('--format', args) || 'markdown';
  const out = arg('--out', args);
  let result;
  if (arg('--text', args) !== null) {
    result = scanText(arg('--text', args), { file: '<stdin>' });
    result.file = '<stdin>';
    attachGraph(result);
  } else if (target) {
    // directory/file scan
    // reuse logic inline
    const SKIP = new Set(['node_modules','.git','dist','build','target','vendor','__pycache__','.venv','venv']);
    const TEXT_EXT = new Set(['.js','.mjs','.ts','.py','.go','.rs','.java','.c','.cpp','.h','.json','.yml','.yaml','.toml','.md','.html','.css','.sql','.sh','.env','.txt','.tf','.hcl']);
    function walk(root) {
      const out=[]; const st=[root];
      while(st.length){const c=st.pop();let s;try{s=fs.statSync(c);}catch{continue;}if(s.isDirectory()){if(SKIP.has(path.basename(c)))continue;try{for(const e of fs.readdirSync(c))st.push(path.join(c,e));}catch{}}else if(s.isFile()&&s.size<1e6){const e=path.extname(c).toLowerCase();if(TEXT_EXT.has(e)||path.basename(c).toLowerCase()==='dockerfile')out.push(c);}}
      return out;
    }
    const st = fs.statSync(target);
    let findings=[];
    let scannedFiles=0, scannedBytes=0;
    const files = st.isFile() ? [target] : walk(target);
    for (const fp of files) {
      let text; try { text=fs.readFileSync(fp,'utf8'); } catch { continue; }
      if (text.includes('\0')) continue;
      const r = scanText(text, { file: fp });
      findings.push(...r.findings);
      scannedFiles++; scannedBytes += text.length;
    }
    result = { findings, stats: { scannedFiles, scannedBytes, totalFindings: findings.length }, file: target };
    attachGraph(result);
  } else {
    // read stdin
    const chunks=[]; for await (const c of process.stdin) chunks.push(c);
    const text = Buffer.concat(chunks).toString('utf8');
    result = scanText(text, { file: '<stdin>' });
    result.file = '<stdin>';
    attachGraph(result);
  }

  let rendered;
  if (format === 'json') rendered = JSON.stringify(toJSON(result), null, 2);
  else if (format === 'sarif') rendered = JSON.stringify(toSARIF(result), null, 2);
  else rendered = toMarkdown(result);

  if (out) { fs.writeFileSync(out, rendered); console.error('wrote', out); }
  else process.stdout.write(rendered + '\n');

  // exit code: 1 if findings
  process.exit(result.findings.length > 0 ? 1 : 0);
} else if (cmd === 'benchmark') {
  const { performance } = await import('node:perf_hooks');
  const sizes = [100, 1000, 5000];
  const sample = `AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\nconst token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\npassword = "hunter2secret"\n`;
  for (const n of sizes) {
    const text = sample.repeat(n);
    const t0 = performance.now();
    const r = scanText(text, { file: 'bench' });
    const t1 = performance.now();
    console.log(`N=${n} repeats: scan ${(t1-t0).toFixed(1)}ms findings=${r.findings.length}`);
  }
} else if (cmd === 'version') {
  console.log('warden 1.0.0');
} else {
  console.error('Usage: warden serve [--port 8040] | scan [--path|--text] [--format md|json|sarif] [--out file] | benchmark | version');
  process.exit(2);
}
