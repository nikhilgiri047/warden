(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // ---- theme ----
  const root = document.documentElement;
  const saved = localStorage.getItem('warden-theme');
  if (saved) root.setAttribute('data-theme', saved);
  else if (window.matchMedia('(prefers-color-scheme: light)').matches) root.setAttribute('data-theme', 'light');
  $('#themeToggle').addEventListener('click', () => {
    const cur = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    root.setAttribute('data-theme', cur);
    localStorage.setItem('warden-theme', cur);
  });

  // ---- tabs ----
  const tabs = $$('.tab');
  function showTab(name) {
    tabs.forEach((t) => { const a = t.dataset.tab === name; t.classList.toggle('active', a); t.setAttribute('aria-selected', a); });
    $$('.panel').forEach((p) => { const a = p.id === 'tab-' + name; p.classList.toggle('active', a); p.hidden = !a; });
  }
  tabs.forEach((t) => t.addEventListener('click', () => showTab(t.dataset.tab)));

  // ---- input modes ----
  const modes = $$('.mode');
  function showMode(name) {
    modes.forEach((m) => m.classList.toggle('active', m.dataset.mode === name));
    $$('.mode-pane').forEach((p) => p.classList.toggle('active', p.id === 'mode-' + name));
  }
  modes.forEach((m) => m.addEventListener('click', () => showMode(m.dataset.mode)));

  // ---- state ----
  let lastResult = null;
  const state = { minConf: 0, sevFloor: 'info', sevFilter: 'all', search: '' };

  // ---- helpers ----
  function sevRank(s) { return { critical:4, high:3, medium:2, low:1, info:0 }[s] ?? 0; }
  const SEV_FLOOR_RANK = { info:0, low:1, medium:2, high:3, critical:4 };

  function setStatus(text, cls) {
    const el = $('#status'); el.textContent = text; el.className = 'status' + (cls ? ' ' + cls : '');
  }
  function setScanStatus(text) {
    $('#scanStatus').textContent = text;
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
  }

  // ---- scan ----
  const beam = $('#scanBeam');
  async function doScan(payload) {
    beam.classList.add('scanning');
    setScanStatus('scanning…');
    setStatus('scanning', 'busy');
    try {
      const res = await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      lastResult = data;
      renderStats(data);
      renderFindings();
      renderReport(data);
      renderGraph(data.graph);
      setScanStatus(`done · ${data.findings.length} findings`);
      setStatus('ready');
      // switch to findings
      showTab('findings');
    } catch (e) {
      setScanStatus('error: ' + e.message);
      setStatus('error', 'err');
    } finally {
      beam.classList.remove('scanning');
    }
  }

  function renderStats(data) {
    $('#stFiles').textContent = data.stats.scannedFiles ?? '—';
    $('#stBytes').textContent = (data.stats.scannedBytes ?? 0).toLocaleString();
    $('#stFindings').textContent = data.findings.length;
    $('#stDistinct').textContent = data.graph?.summary?.distinctSecrets ?? '—';
  }

  // ---- scan text ----
  $('#scanTextBtn').addEventListener('click', () => {
    const text = $('#textInput').value;
    const file = $('#fileName').value.trim() || '<paste>';
    const payload = buildPayload('text', { text, file });
    doScan(payload);
  });
  $('#textInput').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); $('#scanTextBtn').click(); }
  });

  // ---- file drop ----
  const dropzone = $('#dropzone');
  const fileInput = $('#fileInput');
  dropzone.addEventListener('click', () => fileInput.click());
  dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('drag'); });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault(); dropzone.classList.remove('drag');
    const f = e.dataTransfer.files[0];
    if (f) readFile(f);
  });
  fileInput.addEventListener('change', () => { if (fileInput.files[0]) readFile(fileInput.files[0]); });
  function readFile(f) {
    const reader = new FileReader();
    reader.onload = () => {
      const content = reader.result;
      const b64 = btoa(unescape(encodeURIComponent(content)));
      $('#fileInfo').textContent = `${f.name} · ${f.size.toLocaleString()} bytes`;
      const payload = buildPayload('file', { name: f.name, contentBase64: b64 });
      doScan(payload);
    };
    reader.readAsText(f);
  }

  // ---- path / git ----
  $('#scanPathBtn').addEventListener('click', () => {
    const p = $('#pathInput').value.trim();
    if (!p) return;
    doScan(buildPayload('path', { path: p }));
  });
  $('#scanGitBtn').addEventListener('click', () => {
    const p = $('#gitInput').value.trim();
    if (!p) return;
    doScan(buildPayload('git', { path: p }));
  });

  function buildPayload(source, extra) {
    const payload = { source, ...extra };
    if ($('#optBaseline').checked) {
      try { payload.baseline = JSON.parse($('#baselineInput').value); } catch { payload.baseline = null; }
    }
    if ($('#optIncludeKnown').checked) payload.includeKnown = true;
    return payload;
  }

  // ---- filters ----
  $('#minConf').addEventListener('input', (e) => {
    state.minConf = parseInt(e.target.value, 10);
    $('#minConfVal').textContent = state.minConf;
    renderFindings();
  });
  $('#sevFloor').addEventListener('change', (e) => { state.sevFloor = e.target.value; renderFindings(); });
  $('#searchFindings').addEventListener('input', (e) => { state.search = e.target.value.toLowerCase(); renderFindings(); });
  $$('#sevChips .chip').forEach((c) => c.addEventListener('click', () => {
    $$('#sevChips .chip').forEach((x) => x.classList.remove('active'));
    c.classList.add('active');
    state.sevFilter = c.dataset.sev;
    renderFindings();
  }));

  function filteredFindings() {
    if (!lastResult) return [];
    return lastResult.findings.filter((f) => {
      if (f.confidence < state.minConf) return false;
      if (sevRank(f.severity) < SEV_FLOOR_RANK[state.sevFloor]) return false;
      if (state.sevFilter !== 'all' && f.severity !== state.sevFilter) return false;
      if (state.search) {
        const hay = (f.detectorName + ' ' + f.file + ' ' + f.snippet + ' ' + f.secret).toLowerCase();
        if (!hay.includes(state.search)) return false;
      }
      return true;
    });
  }

  function renderFindings() {
    const list = $('#findingsList');
    if (!lastResult) { list.innerHTML = '<div class="empty">No scan yet. Run a scan to see findings.</div>'; return; }
    const items = filteredFindings();
    if (items.length === 0) { list.innerHTML = '<div class="empty">No findings match the current filters.</div>'; return; }
    list.innerHTML = items.map((f) => findingHtml(f)).join('');
    // attach expand handlers
    list.querySelectorAll('.finding').forEach((el) => {
      el.addEventListener('click', (e) => {
        if (e.target.closest('button,a')) return;
        el.classList.toggle('expanded');
      });
    });
  }

  function findingHtml(f) {
    const hlSnippet = highlightSecret(f.snippet, f.secret);
    const reasons = f.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('');
    return `
    <article class="finding sev-${f.severity}">
      <div class="finding-head">
        <span class="sev-badge ${f.severity}">${f.severity}</span>
        <span class="det-name">${escapeHtml(f.detectorName)}</span>
        <span class="verified ${f.verified?.status || 'unknown'}">${f.verified?.status || 'unknown'}</span>
        ${f.placeholder ? '<span class="placeholder-tag">placeholder?</span>' : ''}
        <span class="conf-meter">
          <span class="conf-bar"><span class="conf-fill" style="width:${f.confidence}%"></span></span>
          ${f.confidence}
        </span>
      </div>
      <div class="finding-loc">${escapeHtml(f.file)}:${f.line}:${f.column}</div>
      <div class="finding-secret">${hlSnippet}</div>
      <ul class="finding-reasons">${reasons}</ul>
      <div class="remediation">${escapeHtml(f.remediation || '')}</div>
    </article>`;
  }

  function highlightSecret(snippet, masked) {
    // highlight the masked secret substring if present
    const idx = snippet.indexOf(masked.slice(0, 6));
    if (idx === -1 || masked.length < 6) return escapeHtml(snippet);
    const before = snippet.slice(0, idx);
    const hit = snippet.slice(idx, idx + masked.length);
    const after = snippet.slice(idx + masked.length);
    return escapeHtml(before) + '<span class="hl">' + escapeHtml(hit) + '</span>' + escapeHtml(after);
  }

  // ---- report ----
  function renderReport(data) {
    $('#reportText').textContent = data.markdown || '';
  }
  $('#copyReport').addEventListener('click', () => {
    navigator.clipboard?.writeText($('#reportText').textContent).catch(() => {});
  });

  // ---- exports ----
  function download(name, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  $('#exportJson').addEventListener('click', () => {
    if (!lastResult) return;
    download('warden-report.json', JSON.stringify(lastResult, null, 2), 'application/json');
  });
  $('#exportSarif').addEventListener('click', () => {
    if (!lastResult) return;
    download('warden.sarif', JSON.stringify(lastResult.sarif, null, 2), 'application/json');
  });
  $('#exportMd').addEventListener('click', () => {
    if (!lastResult) return;
    download('warden-report.md', lastResult.markdown || '', 'text/markdown');
  });

  // ---- exposure graph (canvas force-directed) ----
  const canvas = $('#graphCanvas');
  const ctx = canvas.getContext('2d');
  let graphState = { nodes: [], edges: [], running: false, raf: null };
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function renderGraph(graph) {
    if (!graph) return;
    const nodes = [];
    const nodeMap = new Map();
    // secret nodes
    for (const s of graph.secretNodes) {
      const n = { id: s.id, type: 'secret', label: s.label, severity: s.severity, risk: s.risk, x: 0, y: 0, vx: 0, vy: 0, r: 8 + (s.risk / 100) * 10 };
      nodes.push(n); nodeMap.set(n.id, n);
    }
    // file nodes
    for (const f of graph.fileNodes) {
      const n = { id: f.id, type: 'file', label: f.label, x: 0, y: 0, vx: 0, vy: 0, r: 6 };
      nodes.push(n); nodeMap.set(n.id, n);
    }
    // edges
    const edges = graph.edges.map((e) => ({ from: nodeMap.get(e.from), to: nodeMap.get('file:' + e.to.split(':')[1] || e.to), line: e.line })).filter((e) => e.from && e.to);
    // Actually edges 'to' is 'file:path' already? check: exposure.js pushes to: 'file:' + occ.file. And edge.from = hash. So e.to node id = 'file:path'. Good.
    const edges2 = graph.edges.map((e) => ({ from: nodeMap.get(e.from), to: nodeMap.get(e.to), line: e.line })).filter((e) => e.from && e.to);

    // init positions in circle
    const cx = canvas.width / 2, cy = canvas.height / 2;
    nodes.forEach((n, i) => {
      const a = (i / nodes.length) * Math.PI * 2;
      const rad = 120 + Math.random() * 60;
      n.x = cx + Math.cos(a) * rad;
      n.y = cy + Math.sin(a) * rad;
    });

    graphState.nodes = nodes;
    graphState.edges = edges2;
    graphState.nodeMap = nodeMap;
    graphState.graph = graph;

    // node detail on click
    canvas.onclick = (ev) => {
      const rect = canvas.getBoundingClientRect();
      const scaleX = canvas.width / rect.width;
      const scaleY = canvas.height / rect.height;
      const mx = (ev.clientX - rect.left) * scaleX;
      const my = (ev.clientY - rect.top) * scaleY;
      let hit = null;
      for (const n of nodes) {
        if (Math.hypot(n.x - mx, n.y - my) <= n.r + 4) { hit = n; break; }
      }
      showNodeDetail(hit, graph);
    };

    if (graphState.raf) cancelAnimationFrame(graphState.raf);
    if (reducedMotion) {
      // single settle then draw
      for (let i = 0; i < 200; i++) step(nodes, edges2, cx, cy);
      drawGraph();
    } else {
      graphState.running = true;
      loop();
    }
  }

  function step(nodes, edges, cx, cy) {
    // forces
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        const dx = b.x - a.x, dy = b.y - a.y;
        const d = Math.hypot(dx, dy) || 1;
        const f = 900 / (d * d);
        const fx = (dx / d) * f, fy = (dy / d) * f;
        a.vx -= fx; a.vy -= fy;
        b.vx += fx; b.vy += fy;
      }
    }
    for (const e of edges) {
      const a = e.from, b = e.to;
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.hypot(dx, dy) || 1;
      const target = 110;
      const f = (d - target) * 0.02;
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx += fx; a.vy += fy;
      b.vx -= fx; b.vy -= fy;
    }
    for (const n of nodes) {
      // center gravity
      n.vx += (cx - n.x) * 0.003;
      n.vy += (cy - n.y) * 0.003;
      n.vx *= 0.85; n.vy *= 0.85;
      n.x += n.vx; n.y += n.vy;
      // bounds
      n.x = Math.max(n.r + 4, Math.min(canvas.width - n.r - 4, n.x));
      n.y = Math.max(n.r + 4, Math.min(canvas.height - n.r - 4, n.y));
    }
  }

  function loop() {
    if (!graphState.running) return;
    step(graphState.nodes, graphState.edges, canvas.width/2, canvas.height/2);
    drawGraph();
    graphState.raf = requestAnimationFrame(loop);
  }

  function drawGraph() {
    const nodes = graphState.nodes, edges = graphState.edges;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    // edges
    ctx.lineWidth = 1;
    for (const e of edges) {
      ctx.strokeStyle = 'rgba(110,168,254,0.25)';
      ctx.beginPath();
      ctx.moveTo(e.from.x, e.from.y);
      ctx.lineTo(e.to.x, e.to.y);
      ctx.stroke();
    }
    // nodes
    for (const n of nodes) {
      const isSecret = n.type === 'secret';
      const color = isSecret ? (n.risk >= 70 ? '#ff4d6d' : '#ff7a1a') : '#6ea8fe';
      // glow for wide blast
      if (isSecret && n.risk >= 70) {
        ctx.shadowColor = color;
        ctx.shadowBlur = 12;
      } else ctx.shadowBlur = 0;
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.shadowBlur = 0;
      ctx.strokeStyle = 'rgba(255,255,255,0.15)';
      ctx.stroke();
      // label
      ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--text').trim() || '#e6ecf5';
      ctx.font = '10px monospace';
      ctx.textAlign = 'center';
      const label = n.type === 'file' ? n.label.split('/').pop() : n.label;
      ctx.fillText(label.slice(0, 16), n.x, n.y + n.r + 12);
    }
  }

  function showNodeDetail(hit, graph) {
    const el = $('#nodeDetail');
    if (!hit) { el.innerHTML = '<h3>Select a node</h3><p class="hint">Click a secret or file node.</p>'; return; }
    if (hit.type === 'secret') {
      const node = graph.nodes.find((n) => n.hash === hit.id);
      if (!node) return;
      el.innerHTML = `
        <h3>${escapeHtml(node.masked)}</h3>
        <p><span class="sev-badge ${node.severity}">${node.severity}</span> risk ${node.risk}/100 · ${node.blastRadius} blast</p>
        <p class="hint">detectors: ${node.detectorIds.join(', ')}</p>
        <p class="hint">files: ${node.fileCount} · occurrences: ${node.occurrenceCount}</p>
        <p class="hint">confidence: ${node.maxConfidence}</p>
        <ul>${node.occurrences.map((o) => `<li>${escapeHtml(o.file)}:${o.line}</li>`).join('')}</ul>
      `;
    } else {
      const filePath = hit.id.replace(/^file:/, '');
      const related = graph.nodes.filter((n) => n.files.includes(filePath));
      el.innerHTML = `
        <h3>${escapeHtml(filePath.split('/').pop())}</h3>
        <p class="hint">${escapeHtml(filePath)}</p>
        <p>secrets touching this file: ${related.length}</p>
        <ul>${related.map((n) => `<li>${escapeHtml(n.masked)} (risk ${n.risk})</li>`).join('')}</ul>
      `;
    }
  }

  // ---- shortcuts ----
  const shortcutsModal = $('#shortcuts');
  function toggleShortcuts(show) {
    shortcutsModal.hidden = !show;
  }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { toggleShortcuts(false); return; }
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') return;
    if (e.key === '?') { toggleShortcuts(true); return; }
    if (e.key === 't' || e.key === 'T') { $('#themeToggle').click(); return; }
    if (['1','2','3','4'].includes(e.key)) {
      const names = ['scan','findings','exposure','report'];
      showTab(names[parseInt(e.key,10)-1]);
      return;
    }
  });
  $('#closeShortcuts').addEventListener('click', () => toggleShortcuts(false));
  shortcutsModal.addEventListener('click', (e) => { if (e.target === shortcutsModal) toggleShortcuts(false); });

  // ---- init ----
  showTab('scan');
  setStatus('ready');
})();
