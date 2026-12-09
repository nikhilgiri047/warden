(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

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
    if (name === 'lab') loadBuiltins();
    if (name === 'compliance') refreshCompliance();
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
  const state = { minConf: 0, sevFloor: 'info', sevFilter: 'all', search: '', sort: 'sev' };

  function sevRank(s) { return { critical:4, high:3, medium:2, low:1, info:0 }[s] ?? 0; }
  const SEV_FLOOR_RANK = { info:0, low:1, medium:2, high:3, critical:4 };
  function setStatus(text, cls) {
    const el = $('#status'); el.textContent = text; el.className = 'status' + (cls ? ' ' + cls : '');
  }
  function setScanStatus(text) { $('#scanStatus').textContent = text; }
  function escapeHtml(s) { return String(s).replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c])); }

  // ---- background particle field ----
  const bgCanvas = $('#bgCanvas');
  const bgCtx = bgCanvas.getContext('2d');
  let bgW = 0, bgH = 0;
  const particles = [];
  const PARTICLE_COUNT = 90;
  function resizeBg() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    bgW = window.innerWidth; bgH = window.innerHeight;
    bgCanvas.width = bgW * dpr; bgCanvas.height = bgH * dpr;
    bgCanvas.style.width = bgW + 'px'; bgCanvas.style.height = bgH + 'px';
    bgCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  function initParticles() {
    particles.length = 0;
    for (let i = 0; i < PARTICLE_COUNT; i++) {
      particles.push({
        x: Math.random() * bgW, y: Math.random() * bgH,
        vx: (Math.random() - 0.5) * 0.3, vy: (Math.random() - 0.5) * 0.3,
        r: Math.random() * 1.6 + 0.4,
        hue: Math.random() < 0.5 ? 25 : 340,
        a: Math.random() * 0.5 + 0.2,
      });
    }
  }
  let mouse = { x: -9999, y: -9999 };
  window.addEventListener('mousemove', (e) => { mouse.x = e.clientX; mouse.y = e.clientY; });
  window.addEventListener('resize', () => { resizeBg(); initParticles(); });
  resizeBg(); initParticles();

  function stepParticles() {
    for (const p of particles) {
      // mouse repulsion
      const dx = p.x - mouse.x, dy = p.y - mouse.y;
      const d = Math.hypot(dx, dy);
      if (d < 140 && d > 0) {
        const f = (140 - d) / 140 * 0.6;
        p.vx += (dx / d) * f;
        p.vy += (dy / d) * f;
      }
      p.vx *= 0.96; p.vy *= 0.96;
      // gentle drift
      p.vx += (Math.random() - 0.5) * 0.02;
      p.vy += (Math.random() - 0.5) * 0.02;
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0) p.x = bgW; if (p.x > bgW) p.x = 0;
      if (p.y < 0) p.y = bgH; if (p.y > bgH) p.y = 0;
    }
  }
  function drawParticles() {
    bgCtx.clearRect(0, 0, bgW, bgH);
    // connections
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const a = particles[i], b = particles[j];
        const d = Math.hypot(a.x - b.x, a.y - b.y);
        if (d < 110) {
          bgCtx.strokeStyle = `rgba(255,122,26,${(1 - d/110) * 0.18})`;
          bgCtx.lineWidth = 0.6;
          bgCtx.beginPath();
          bgCtx.moveTo(a.x, a.y);
          bgCtx.lineTo(b.x, b.y);
          bgCtx.stroke();
        }
      }
    }
    // dots
    for (const p of particles) {
      bgCtx.fillStyle = `hsla(${p.hue}, 90%, 60%, ${p.a})`;
      bgCtx.shadowColor = `hsla(${p.hue}, 90%, 60%, .6)`;
      bgCtx.shadowBlur = 8;
      bgCtx.beginPath();
      bgCtx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      bgCtx.fill();
      bgCtx.shadowBlur = 0;
    }
  }
  function bgLoop() {
    if (reducedMotion) return;
    stepParticles();
    drawParticles();
    requestAnimationFrame(bgLoop);
  }
  if (!reducedMotion) bgLoop();
  else { initParticles(); drawParticles(); }

  // ---- cursor glow ----
  const cursorGlow = $('#cursorGlow');
  if (!reducedMotion && window.matchMedia('(pointer:fine)').matches) {
    window.addEventListener('mousemove', (e) => {
      cursorGlow.style.left = e.clientX + 'px';
      cursorGlow.style.top = e.clientY + 'px';
    });
    window.addEventListener('mouseleave', () => { cursorGlow.style.opacity = '0'; });
    window.addEventListener('mouseenter', () => { cursorGlow.style.opacity = '1'; });
  } else {
    cursorGlow.style.display = 'none';
  }

  // ---- 3D tilt on cards ----
  function enableTilt() {
    if (reducedMotion) return;
    $$('.tilt').forEach((card) => {
      card.addEventListener('mousemove', (e) => {
        const rect = card.getBoundingClientRect();
        const x = (e.clientX - rect.left) / rect.width - 0.5;
        const y = (e.clientY - rect.top) / rect.height - 0.5;
        card.style.transform = `perspective(900px) rotateX(${(-y * 6).toFixed(2)}deg) rotateY(${(x * 8).toFixed(2)}deg) translateZ(4px)`;
        card.style.setProperty('--mx', ((x + 0.5) * 100).toFixed(1) + '%');
        card.style.setProperty('--my', ((y + 0.5) * 100).toFixed(1) + '%');
      });
      card.addEventListener('mouseleave', () => { card.style.transform = ''; });
    });
  }
  enableTilt();

  // ---- magnetic buttons ----
  function enableMagnetic() {
    if (reducedMotion) return;
    $$('.magnetic').forEach((btn) => {
      btn.addEventListener('mousemove', (e) => {
        const rect = btn.getBoundingClientRect();
        const x = e.clientX - rect.left - rect.width / 2;
        const y = e.clientY - rect.top - rect.height / 2;
        btn.style.transform = `translate(${(x * 0.25).toFixed(1)}px, ${(y * 0.25).toFixed(1)}px)`;
      });
      btn.addEventListener('mouseleave', () => { btn.style.transform = ''; });
    });
  }
  enableMagnetic();

  // ---- radar canvas ----
  const radarCanvas = $('#radarCanvas');
  const radarCtx = radarCanvas ? radarCanvas.getContext('2d') : null;
  let radarAngle = 0;
  let radarPulse = 0;
  function drawRadar() {
    if (!radarCtx) return;
    const w = radarCanvas.width, h = radarCanvas.height;
    const cx = w / 2, cy = h / 2, r = Math.min(w, h) / 2 - 4;
    radarCtx.clearRect(0, 0, w, h);
    // rings
    for (let i = 1; i <= 3; i++) {
      radarCtx.strokeStyle = `rgba(61,214,163,${0.15 + (i === 3 ? 0.1 : 0)})`;
      radarCtx.lineWidth = 1;
      radarCtx.beginPath();
      radarCtx.arc(cx, cy, r * (i / 3), 0, Math.PI * 2);
      radarCtx.stroke();
    }
    // cross
    radarCtx.strokeStyle = 'rgba(61,214,163,0.15)';
    radarCtx.beginPath();
    radarCtx.moveTo(cx - r, cy); radarCtx.lineTo(cx + r, cy);
    radarCtx.moveTo(cx, cy - r); radarCtx.lineTo(cx, cy + r);
    radarCtx.stroke();
    // sweep
    radarCtx.save();
    radarCtx.translate(cx, cy);
    radarCtx.rotate(radarAngle);
    const grad = radarCtx.createLinearGradient(0, 0, r, 0);
    grad.addColorStop(0, 'rgba(61,214,163,0.6)');
    grad.addColorStop(1, 'rgba(61,214,163,0)');
    radarCtx.fillStyle = grad;
    radarCtx.beginPath();
    radarCtx.moveTo(0, 0);
    radarCtx.arc(0, 0, r, -0.3, 0);
    radarCtx.closePath();
    radarCtx.fill();
    radarCtx.restore();
    // blips
    if (radarPulse > 0) {
      radarCtx.fillStyle = `rgba(255,122,26,${radarPulse})`;
      radarCtx.shadowColor = '#ff7a1a';
      radarCtx.shadowBlur = 10;
      radarCtx.beginPath();
      radarCtx.arc(cx + Math.cos(radarAngle) * r * 0.6, cy + Math.sin(radarAngle) * r * 0.6, 3, 0, Math.PI * 2);
      radarCtx.fill();
      radarCtx.shadowBlur = 0;
      radarPulse -= 0.02;
    }
    if (!reducedMotion) {
      radarAngle += 0.04;
      requestAnimationFrame(drawRadar);
    }
  }
  drawRadar();

  // ---- kinetic counter ----
  function animateCounter(el, target) {
    if (reducedMotion) { el.textContent = target.toLocaleString(); return; }
    const start = performance.now();
    const from = 0;
    const dur = 900;
    function tick(now) {
      const t = Math.min(1, (now - start) / dur);
      const eased = 1 - Math.pow(1 - t, 3);
      const val = Math.round(from + (target - from) * eased);
      el.textContent = val.toLocaleString();
      if (t < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  // ---- scan ----
  const beam = $('#scanBeam');
  async function doScan(payload) {
    beam.classList.add('scanning');
    setScanStatus('scanning…');
    setStatus('scanning', 'busy');
    radarPulse = 1;
    try {
      const res = await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      lastResult = data;
      renderStats(data);
      renderFindings();
      renderReport(data);
      renderGraph(data.graph);
      refreshCompliance();
      setScanStatus(`done · ${data.findings.length} findings`);
      setStatus('ready');
      showTab('findings');
    } catch (e) {
      setScanStatus('error: ' + e.message);
      setStatus('error', 'err');
    } finally {
      beam.classList.remove('scanning');
    }
  }

  function renderStats(data) {
    const files = data.stats.scannedFiles ?? 0;
    const bytes = data.stats.scannedBytes ?? 0;
    const findings = data.findings.length;
    const distinct = data.graph?.summary?.distinctSecrets ?? 0;
    animateCounter($('#stFiles'), files);
    animateCounter($('#stBytes'), bytes);
    animateCounter($('#stFindings'), findings);
    animateCounter($('#stDistinct'), distinct);
  }

  // ---- scan text ----
  $('#scanTextBtn').addEventListener('click', () => {
    const text = $('#textInput').value;
    const file = $('#fileName').value.trim() || '<paste>';
    doScan(buildPayload('text', { text, file }));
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
      doScan(buildPayload('file', { name: f.name, contentBase64: b64 }));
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
  $('#sortFindings').addEventListener('change', (e) => { state.sort = e.target.value; renderFindings(); });
  $$('#sevChips .chip').forEach((c) => c.addEventListener('click', () => {
    $$('#sevChips .chip').forEach((x) => x.classList.remove('active'));
    c.classList.add('active');
    state.sevFilter = c.dataset.sev;
    renderFindings();
  }));

  function filteredFindings() {
    if (!lastResult) return [];
    const items = lastResult.findings.filter((f) => {
      if (f.confidence < state.minConf) return false;
      if (sevRank(f.severity) < SEV_FLOOR_RANK[state.sevFloor]) return false;
      if (state.sevFilter !== 'all' && f.severity !== state.sevFilter) return false;
      if (state.search) {
        const hay = (f.detectorName + ' ' + f.file + ' ' + f.snippet + ' ' + f.secret).toLowerCase();
        if (!hay.includes(state.search)) return false;
      }
      return true;
    });
    const sort = state.sort;
    items.sort((a, b) => {
      if (sort === 'conf') return b.confidence - a.confidence;
      if (sort === 'file') return a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line;
      if (sort === 'line') return a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line;
      return (sevRank(b.severity) - sevRank(a.severity)) || (b.confidence - a.confidence) || (a.line - b.line);
    });
    return items;
  }

  function renderFindings() {
    const list = $('#findingsList');
    if (!lastResult) { list.innerHTML = '<div class="empty">No scan yet. Run a scan to see findings.</div>'; return; }
    const items = filteredFindings();
    if (items.length === 0) { list.innerHTML = '<div class="empty">No findings match the current filters.</div>'; return; }
    list.innerHTML = items.map((f, i) => findingHtml(f, i)).join('');
    enableTilt();
    list.querySelectorAll('.fix-btn').forEach((btn) => {
      btn.addEventListener('click', () => openRemediation(btn.getAttribute('data-id')));
    });
    // mouse tracking for glow
    list.querySelectorAll('.finding').forEach((el) => {
      el.addEventListener('mousemove', (e) => {
        const rect = el.getBoundingClientRect();
        el.style.setProperty('--mx', ((e.clientX - rect.left) / rect.width * 100).toFixed(1) + '%');
        el.style.setProperty('--my', ((e.clientY - rect.top) / rect.height * 100).toFixed(1) + '%');
      });
    });
  }

  function findingHtml(f, i) {
    const hlSnippet = highlightSecret(f.snippet, f.secret);
    const reasons = f.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('');
    return `
    <article class="finding sev-${f.severity}" style="animation-delay:${i * 60}ms">
      <div class="finding-head">
        <span class="sev-badge ${f.severity}">${f.severity}</span>
        <span class="det-name">${escapeHtml(f.detectorName)}</span>
        <span class="verified ${f.verified?.status || 'unknown'}">${f.verified?.status || 'unknown'}</span>
        ${f.placeholder ? '<span class="placeholder-tag">placeholder?</span>' : ''}
        <span class="conf-meter">
          <span class="conf-bar"><span class="conf-fill" style="width:0%" data-w="${f.confidence}"></span></span>
          ${f.confidence}
        </span>
      </div>
      <div class="finding-loc">${escapeHtml(f.file)}:${f.line}:${f.column}</div>
      <div class="finding-secret">${hlSnippet}</div>
      <ul class="finding-reasons">${reasons}</ul>
      <div class="remediation">${escapeHtml(f.remediation || '')}</div>
      <div class="row" style="margin-top:8px"><button class="ghost fix-btn" data-id="${f.id}">Fix wizard</button></div>
    </article>`;
  }
  // animate conf bars after render
  const _origRenderFindings = renderFindings;
  // patch: after innerHTML set, animate bars
  const observer = new MutationObserver(() => {
    document.querySelectorAll('.conf-fill[data-w]').forEach((el) => {
      const w = el.getAttribute('data-w');
      requestAnimationFrame(() => { el.style.width = w + '%'; });
      el.removeAttribute('data-w');
    });
  });
  observer.observe($('#findingsList'), { childList: true });

  function highlightSecret(snippet, masked) {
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
  $('#exportJson').addEventListener('click', () => { if (!lastResult) return; download('warden-report.json', JSON.stringify(lastResult, null, 2), 'application/json'); });
  $('#exportSarif').addEventListener('click', () => { if (!lastResult) return; download('warden.sarif', JSON.stringify(lastResult.sarif, null, 2), 'application/json'); });
  $('#exportMd').addEventListener('click', () => { if (!lastResult) return; download('warden-report.md', lastResult.markdown || '', 'text/markdown'); });
  $('#exportBaseline').addEventListener('click', () => {
    if (!lastResult) return;
    const b = lastResult.newBaseline || { version:1, created:new Date().toISOString(), hashes:[...(new Set((lastResult.findings||[]).map((f)=>f.secretHash)))] };
    download('warden-baseline.json', JSON.stringify(b, null, 2), 'application/json');
    toast('Baseline downloaded');
  });

  // ---- exposure graph (upgraded canvas) ----
  const canvas = $('#graphCanvas');
  const ctx = canvas.getContext('2d');
  let graphState = { nodes: [], edges: [], raf: null, running: false };
  function renderGraph(graph) {
    if (!graph) return;
    const nodes = [];
    const nodeMap = new Map();
    for (const s of graph.secretNodes) {
      const n = { id: s.id, type: 'secret', label: s.label, severity: s.severity, risk: s.risk, x: 0, y: 0, vx: 0, vy: 0, r: 10 + (s.risk / 100) * 12, trail: [] };
      nodes.push(n); nodeMap.set(n.id, n);
    }
    for (const f of graph.fileNodes) {
      const n = { id: f.id, type: 'file', label: f.label, x: 0, y: 0, vx: 0, vy: 0, r: 7, trail: [] };
      nodes.push(n); nodeMap.set(n.id, n);
    }
    const edges = graph.edges.map((e) => ({ from: nodeMap.get(e.from), to: nodeMap.get(e.to), line: e.line, pulse: 0 })).filter((e) => e.from && e.to);

    const cx = canvas.width / 2, cy = canvas.height / 2;
    nodes.forEach((n, i) => {
      const a = (i / nodes.length) * Math.PI * 2;
      const rad = 150 + Math.random() * 80;
      n.x = cx + Math.cos(a) * rad;
      n.y = cy + Math.sin(a) * rad;
    });

    graphState.nodes = nodes;
    graphState.edges = edges;
    graphState.nodeMap = nodeMap;
    graphState.graph = graph;

    canvas.onclick = (ev) => {
      const rect = canvas.getBoundingClientRect();
      const scaleX = canvas.width / rect.width;
      const scaleY = canvas.height / rect.height;
      const mx = (ev.clientX - rect.left) * scaleX;
      const my = (ev.clientY - rect.top) * scaleY;
      let hit = null;
      for (const n of nodes) {
        if (Math.hypot(n.x - mx, n.y - my) <= n.r + 6) { hit = n; break; }
      }
      showNodeDetail(hit, graph);
    };

    if (graphState.raf) cancelAnimationFrame(graphState.raf);
    if (reducedMotion) {
      for (let i = 0; i < 300; i++) stepGraph(nodes, edges, cx, cy);
      drawGraph();
    } else {
      graphState.running = true;
      graphLoop();
    }
  }

  function stepGraph(nodes, edges, cx, cy) {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        const dx = b.x - a.x, dy = b.y - a.y;
        const d = Math.hypot(dx, dy) || 1;
        const f = 1400 / (d * d);
        const fx = (dx / d) * f, fy = (dy / d) * f;
        a.vx -= fx; a.vy -= fy;
        b.vx += fx; b.vy += fy;
      }
    }
    for (const e of edges) {
      const a = e.from, b = e.to;
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.hypot(dx, dy) || 1;
      const target = 130;
      const f = (d - target) * 0.018;
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx += fx; a.vy += fy;
      b.vx -= fx; b.vy -= fy;
      // pulse propagation
      e.pulse = (e.pulse + 0.02) % 1;
    }
    for (const n of nodes) {
      n.vx += (cx - n.x) * 0.0025;
      n.vy += (cy - n.y) * 0.0025;
      n.vx *= 0.82; n.vy *= 0.82;
      n.x += n.vx; n.y += n.vy;
      n.x = Math.max(n.r + 6, Math.min(canvas.width - n.r - 6, n.x));
      n.y = Math.max(n.r + 6, Math.min(canvas.height - n.r - 6, n.y));
      // trail
      n.trail.push({ x: n.x, y: n.y });
      if (n.trail.length > 8) n.trail.shift();
    }
  }

  function graphLoop() {
    if (!graphState.running) return;
    stepGraph(graphState.nodes, graphState.edges, canvas.width / 2, canvas.height / 2);
    drawGraph();
    graphState.raf = requestAnimationFrame(graphLoop);
  }

  function drawGraph() {
    const nodes = graphState.nodes, edges = graphState.edges;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    // edges with pulse
    for (const e of edges) {
      const grad = ctx.createLinearGradient(e.from.x, e.from.y, e.to.x, e.to.y);
      grad.addColorStop(0, 'rgba(110,168,254,0.15)');
      grad.addColorStop(e.pulse, 'rgba(255,122,26,0.9)');
      grad.addColorStop(Math.min(1, e.pulse + 0.05), 'rgba(110,168,254,0.15)');
      grad.addColorStop(1, 'rgba(110,168,254,0.15)');
      ctx.strokeStyle = grad;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(e.from.x, e.from.y);
      ctx.lineTo(e.to.x, e.to.y);
      ctx.stroke();
    }
    // nodes
    for (const n of nodes) {
      const isSecret = n.type === 'secret';
      const color = isSecret ? (n.risk >= 70 ? '#ff4d6d' : '#ff7a1a') : '#6ea8fe';
      // trail
      if (n.trail.length > 1) {
        ctx.strokeStyle = color + '40';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(n.trail[0].x, n.trail[0].y);
        for (let i = 1; i < n.trail.length; i++) ctx.lineTo(n.trail[i].x, n.trail[i].y);
        ctx.stroke();
      }
      // glow
      const glow = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.r * 3);
      glow.addColorStop(0, color + 'cc');
      glow.addColorStop(1, color + '00');
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r * 3, 0, Math.PI * 2);
      ctx.fill();
      // core
      ctx.fillStyle = color;
      ctx.shadowColor = color;
      ctx.shadowBlur = 14;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.shadowBlur = 0;
      ctx.strokeStyle = 'rgba(255,255,255,0.3)';
      ctx.lineWidth = 1;
      ctx.stroke();
      // label
      ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--text').trim() || '#eaf0fa';
      ctx.font = '10px monospace';
      ctx.textAlign = 'center';
      const label = n.type === 'file' ? n.label.split('/').pop() : n.label;
      ctx.fillText(label.slice(0, 18), n.x, n.y + n.r + 14);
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
  function toggleShortcuts(show) { shortcutsModal.hidden = !show; }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { toggleShortcuts(false); return; }
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') return;
    if (e.key === '?') { toggleShortcuts(true); return; }
    if (e.key === 't' || e.key === 'T') { $('#themeToggle').click(); return; }
    if (['1','2','3','4','5','6','7','8','9'].includes(e.key)) {
      const names = ['scan','findings','exposure','redact','entropy','lab','compliance','hooks','report'];
      showTab(names[parseInt(e.key,10)-1]);
      return;
    }
  });
  $('#closeShortcuts').addEventListener('click', () => toggleShortcuts(false));
  shortcutsModal.addEventListener('click', (e) => { if (e.target === shortcutsModal) toggleShortcuts(false); });

  // ---- redact ----
  $('#redactBtn').addEventListener('click', async () => {
    const text = $('#redactInput').value;
    if (!text) return;
    setStatus('redacting', 'busy');
    try {
      const res = await fetch('/api/redact', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text, file: 'redact-input' }) });
      const data = await res.json();
      $('#redactOutput').value = data.redacted;
      $('#redactCount').textContent = `${data.count} secret(s) redacted`;
      const list = $('#redactFindings');
      if (!data.findings.length) list.innerHTML = '<div class="empty">No secrets found.</div>';
      else list.innerHTML = data.findings.map((f) => `<div class="finding sev-${f.severity || 'medium'}"><div class="finding-head"><span class="det-name">${escapeHtml(f.detectorName)}</span><span class="conf-meter">${f.confidence}</span></div><div class="finding-loc">line ${f.line}</div><div class="finding-secret">${escapeHtml(f.secret)}</div></div>`).join('');
      setStatus('ready');
    } catch (e) { setStatus('error', 'err'); }
  });
  $('#copyRedacted').addEventListener('click', () => {
    navigator.clipboard?.writeText($('#redactOutput').value).catch(() => {});
  });

  // ---- entropy ----
  $('#entropyBtn').addEventListener('click', async () => {
    const text = $('#entropyInput').value;
    if (!text) return;
    try {
      const res = await fetch('/api/entropy', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text }) });
      const data = await res.json();
      $('#entropyStats').textContent = `lines: ${data.lines.length} · avg entropy: ${data.avg} bits/char`;
      const bars = $('#entropyBars');
      bars.innerHTML = data.lines.map((l) => {
        const pct = Math.min(100, (l.entropy / 6) * 100);
        return `<div class="entropy-row"><span>L${l.line}</span><div class="entropy-bar"><div class="entropy-fill ${l.level}" style="width:${pct}%"></div></div><span>${l.entropy}</span></div>`;
      }).join('');
    } catch (e) { setStatus('error', 'err'); }
  });

  // ---- detector lab ----
  let builtinLoaded = false;
  async function loadBuiltins() {
    if (builtinLoaded) return;
    builtinLoaded = true;
    try {
      const res = await fetch('/api/detectors');
      const data = await res.json();
      const el = $('#builtinDetectors');
      el.innerHTML = data.detectors.map((d) => `<div class="finding sev-${d.severity}"><div class="finding-head"><span class="sev-badge ${d.severity}">${d.severity}</span><span class="det-name">${escapeHtml(d.name)}</span><span class="hint">${escapeHtml(d.id)}</span></div><div class="hint">${escapeHtml(d.category)} · CWE ${escapeHtml(d.cwe)} · ${escapeHtml(d.owasp)}</div><div class="remediation">${escapeHtml(d.remediation)}</div></div>`).join('');
    } catch {}
  }
  $('#testDetectorBtn').addEventListener('click', async () => {
    const payload = {
      name: $('#labName').value || 'custom',
      pattern: $('#labPattern').value,
      keywords: $('#labKeywords').value.split(',').map((s) => s.trim()).filter(Boolean),
      minEntropy: parseFloat($('#labMinEnt').value) || 0,
      severity: $('#labSev').value,
      sample: $('#labSample').value,
    };
    if (!payload.pattern) return;
    try {
      const res = await fetch('/api/detector/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      const data = await res.json();
      const el = $('#labResults');
      if (data.error) { el.innerHTML = `<div class="empty">${escapeHtml(data.error)}</div>`; return; }
      if (!data.matches.length) { el.innerHTML = '<div class="empty">No matches.</div>'; return; }
      el.innerHTML = data.matches.map((m) => `<div class="finding sev-${m.severity || 'medium'}"><div class="finding-head"><span class="det-name">${escapeHtml(m.detectorName)}</span><span class="conf-meter">${m.confidence}</span></div><div class="finding-loc">line ${m.line}:${m.column} · entropy ${m.entropy}</div><div class="finding-secret">${escapeHtml(m.snippet)}</div><ul class="finding-reasons">${m.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ul></div>`).join('');
    } catch (e) { setStatus('error', 'err'); }
  });

  // ---- compliance ----
  async function refreshCompliance() {
    if (!lastResult) {
      $('#complianceSummary').innerHTML = '<div class="empty">Run a scan first.</div>';
      $('#topRisky').innerHTML = '';
      $('#owaspBreakdown').innerHTML = '';
      return;
    }
    const findings = lastResult.findings || [];
    // top risky by risk? use confidence*severity? sort by confidence desc then severity
    const ranked = [...findings].sort((a, b) => (b.confidence - a.confidence) || (sevRank(b.severity) - sevRank(a.severity)));
    $('#topRisky').innerHTML = ranked.slice(0, 8).map((f) => `<div class="finding sev-${f.severity}"><div class="finding-head"><span class="sev-badge ${f.severity}">${f.severity}</span><span class="det-name">${escapeHtml(f.detectorName)}</span><span class="conf-meter">${f.confidence}</span></div><div class="finding-loc">${escapeHtml(f.file)}:${f.line} · ${escapeHtml(f.cwe || '')}</div><div class="finding-secret">${escapeHtml(f.secret)}</div><div class="remediation">${escapeHtml((f.remediationSteps || []).join(' → '))}</div></div>`).join('') || '<div class="empty">No findings.</div>';
    // owasp breakdown
    const counts = {};
    for (const f of findings) { const k = f.owasp || 'unknown'; counts[k] = (counts[k] || 0) + 1; }
    const max = Math.max(1, ...Object.values(counts));
    $('#owaspBreakdown').innerHTML = Object.entries(counts).map(([k, v]) => `<div class="owasp-row"><div><div>${escapeHtml(k)}</div><div class="bar" style="width:${(v/max*100).toFixed(0)}%"></div></div><div>${v}</div></div>`).join('') || '<div class="empty">No findings.</div>';
    // summary stats
    const crit = findings.filter((f) => f.severity === 'critical').length;
    const high = findings.filter((f) => f.severity === 'high').length;
    const distinct = lastResult.graph?.summary?.distinctSecrets ?? 0;
    const files = lastResult.graph?.summary?.filesAffected ?? 0;
    $('#complianceSummary').innerHTML = `
      <div class="stat"><span class="k">Critical</span><span class="v">${crit}</span></div>
      <div class="stat"><span class="k">High</span><span class="v">${high}</span></div>
      <div class="stat"><span class="k">Distinct secrets</span><span class="v">${distinct}</span></div>
      <div class="stat"><span class="k">Files affected</span><span class="v">${files}</span></div>`;
  }
  $('#refreshCompliance').addEventListener('click', refreshCompliance);

  // ---- hooks ----
  $('#loadHook').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/hook');
      const data = await res.json();
      $('#hookBash').textContent = data.bash;
      $('#hookPs').textContent = data.powershell;
      $('#hookInstall').textContent = 'Install: ' + data.install;
    } catch (e) { setStatus('error', 'err'); }
  });
  $('#copyHookBash').addEventListener('click', () => navigator.clipboard?.writeText($('#hookBash').textContent).catch(() => {}));
  $('#copyHookPs').addEventListener('click', () => navigator.clipboard?.writeText($('#hookPs').textContent).catch(() => {}));

  // ---- toast ----
  function toast(msg) {
    const c = $('#toastContainer');
    const t = document.createElement('div');
    t.className = 'toast';
    t.textContent = msg;
    c.appendChild(t);
    setTimeout(() => { t.style.opacity = '0'; t.style.transform = 'translateY(8px)'; setTimeout(() => t.remove(), 300); }, 2200);
  }

  // ---- remediation wizard ----
  function openRemediation(id) {
    const f = (lastResult?.findings || []).find((x) => x.id === id);
    if (!f) return;
    $('#remedTitle').textContent = `Remediate: ${f.detectorName}`;
    const steps = f.remediationSteps || [];
    $('#remedSteps').innerHTML = `
      <p class="hint">Secret: ${escapeHtml(f.secret)} · ${escapeHtml(f.file)}:${f.line}</p>
      <p class="hint">CWE ${escapeHtml(f.cwe || '')} · ${escapeHtml(f.owasp || '')}</p>
      <ol>${steps.map((s, i) => `<li style="margin:8px 0"><label class="opt"><input type="checkbox" class="remed-check" data-i="${i}"> ${escapeHtml(s)}</label></li>`).join('')}</ol>
      <div class="hint" id="remedProgress">0/${steps.length} complete</div>
    `;
    const checks = $$('#remedSteps .remed-check');
    function updateProg() {
      const done = checks.filter((c) => c.checked).length;
      $('#remedProgress').textContent = `${done}/${steps.length} complete`;
      if (done === steps.length && steps.length) toast('All remediation steps complete');
    }
    checks.forEach((c) => c.addEventListener('change', updateProg));
    $('#remediationModal').hidden = false;
  }
  $('#closeRemed').addEventListener('click', () => { $('#remediationModal').hidden = true; });
  $('#remediationModal').addEventListener('click', (e) => { if (e.target === $('#remediationModal')) $('#remediationModal').hidden = true; });

  // ---- command palette ----
  const cmdActions = [
    { label: 'Go to Scan', hint: 'tab', run: () => showTab('scan') },
    { label: 'Go to Findings', hint: 'tab', run: () => showTab('findings') },
    { label: 'Go to Exposure Graph', hint: 'tab', run: () => showTab('exposure') },
    { label: 'Go to Redact', hint: 'tab', run: () => showTab('redact') },
    { label: 'Go to Entropy', hint: 'tab', run: () => showTab('entropy') },
    { label: 'Go to Detector Lab', hint: 'tab', run: () => showTab('lab') },
    { label: 'Go to Compliance', hint: 'tab', run: () => showTab('compliance') },
    { label: 'Go to Hooks', hint: 'tab', run: () => showTab('hooks') },
    { label: 'Go to Report', hint: 'tab', run: () => showTab('report') },
    { label: 'Toggle theme', hint: 'action', run: () => $('#themeToggle').click() },
    { label: 'Scan text', hint: 'action', run: () => $('#scanTextBtn').click() },
    { label: 'Show shortcuts', hint: 'action', run: () => $('#shortcuts').hidden = false },
    { label: 'Copy report', hint: 'action', run: () => $('#copyReport').click() },
  ];
  function renderCmdList(q) {
    const ql = (q || '').toLowerCase();
    const filtered = cmdActions.filter((a) => a.label.toLowerCase().includes(ql));
    const el = $('#cmdList');
    el.innerHTML = filtered.map((a, i) => `<div class="cmd-item ${i === 0 ? 'active' : ''}" data-i="${i}"><div>${escapeHtml(a.label)}</div><div class="hint">${escapeHtml(a.hint)}</div></div>`).join('');
    el.querySelectorAll('.cmd-item').forEach((item, idx) => {
      item.addEventListener('click', () => { filtered[idx].run(); $('#cmdPalette').hidden = true; });
    });
  }
  $('#cmdInput').addEventListener('input', (e) => renderCmdList(e.target.value));
  $('#cmdPalette').addEventListener('click', (e) => { if (e.target === $('#cmdPalette')) $('#cmdPalette').hidden = true; });
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      $('#cmdPalette').hidden = false;
      $('#cmdInput').value = '';
      renderCmdList('');
      setTimeout(() => $('#cmdInput').focus(), 10);
      return;
    }
    if (e.key === 'Escape' && !$('#cmdPalette').hidden) { $('#cmdPalette').hidden = true; return; }
  });

  // ---- live scan ----
  let liveTimer = null;
  $('#liveScan').addEventListener('change', (e) => {
    if (e.target.checked) toast('Live scan enabled');
  });
  $('#textInput').addEventListener('input', () => {
    if (!$('#liveScan').checked) return;
    clearTimeout(liveTimer);
    liveTimer = setTimeout(() => {
      const text = $('#textInput').value;
      if (text.trim().length > 20) $('#scanTextBtn').click();
    }, 700);
  });

  // ---- multi-file ----
  $('#scanMultiBtn').addEventListener('click', () => $('#multiInput').click());
  $('#multiInput').addEventListener('change', async () => {
    const files = [...$('#multiInput').files];
    if (!files.length) return;
    setStatus('scanning', 'busy');
    const arr = [];
    for (const f of files) {
      const content = await f.text();
      const b64 = btoa(unescape(encodeURIComponent(content)));
      arr.push({ name: f.name, contentBase64: b64 });
    }
    try {
      const res = await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ source: 'files', files: arr }) });
      const data = await res.json();
      lastResult = data;
      renderStats(data);
      renderFindings();
      renderReport(data);
      renderGraph(data.graph);
      refreshCompliance();
      pushHistory(data);
      if ((data.findings||[]).length === 0) confetti();
      setScanStatus(`done · ${data.findings.length} findings (${files.length} files)`);
      setStatus('ready');
      showTab('findings');
      toast(`Scanned ${files.length} files`);
    } catch (e) { setStatus('error', 'err'); }
    $('#multiInput').value = '';
  });

  // ---- risk gauge update (patch refreshCompliance) ----
  const _origRefresh = refreshCompliance;
  refreshCompliance = async function() {
    await _origRefresh();
    if (!lastResult) {
      $('#riskArc').setAttribute('stroke-dashoffset', '314');
      $('#riskScore').textContent = '0';
      $('#riskLabel').textContent = 'No scan yet';
      return;
    }
    const findings = lastResult.findings || [];
    const crit = findings.filter((f) => f.severity === 'critical').length;
    const high = findings.filter((f) => f.severity === 'high').length;
    const med = findings.filter((f) => f.severity === 'medium').length;
    const low = findings.filter((f) => f.severity === 'low').length;
    const distinct = lastResult.graph?.summary?.distinctSecrets ?? 0;
    let score = Math.min(100, crit * 25 + high * 12 + med * 5 + low * 2 + distinct * 4);
    const avgRisk = lastResult.graph?.summary?.avgRisk ?? score;
    score = Math.round((score + avgRisk) / 2);
    const offset = 314 - (score / 100) * 314;
    $('#riskArc').setAttribute('stroke-dashoffset', offset.toFixed(1));
    $('#riskScore').textContent = score;
    const label = score >= 70 ? 'High risk' : score >= 40 ? 'Moderate risk' : score > 0 ? 'Low risk' : 'Clean';
    $('#riskLabel').textContent = label;
    $('#riskArc').setAttribute('stroke', score >= 70 ? 'var(--danger)' : score >= 40 ? 'var(--warn)' : 'var(--ok)');
  };

  // ---- scan history ----
  function loadHistory() {
    let h = [];
    try { h = JSON.parse(localStorage.getItem('warden-history') || '[]'); } catch {}
    const el = $('#historyList');
    if (!h.length) { el.innerHTML = 'No scans yet.'; return; }
    el.innerHTML = h.map((x) => `<div style="padding:6px 0;border-bottom:1px solid var(--border);font-size:12px"><strong>${escapeHtml(x.file)}</strong> · ${x.findings} findings · ${escapeHtml(x.when)}</div>`).join('');
  }
  function pushHistory(data) {
    let h = [];
    try { h = JSON.parse(localStorage.getItem('warden-history') || '[]'); } catch {}
    h.unshift({ file: data.file || 'scan', findings: (data.findings||[]).length, when: new Date().toLocaleString() });
    h = h.slice(0, 6);
    localStorage.setItem('warden-history', JSON.stringify(h));
    loadHistory();
  }
  $('#clearHistory').addEventListener('click', () => { localStorage.removeItem('warden-history'); loadHistory(); });
  loadHistory();

  // push history + confetti in doScan: monkeypatch not possible, so wrap by redefining? We'll hook via overriding doScan.
  const _doScanOrig = doScan;
  doScan = async function(payload) {
    await _doScanOrig(payload);
    if (lastResult) {
      pushHistory(lastResult);
      if ((lastResult.findings||[]).length === 0) confetti();
    }
  };

  // ---- confetti ----
  function confetti() {
    if (reducedMotion) return;
    const c = document.createElement('canvas');
    c.style.cssText = 'position:fixed;inset:0;z-index:999;pointer-events:none';
    c.width = innerWidth; c.height = innerHeight;
    document.body.appendChild(c);
    const ctx = c.getContext('2d');
    const pieces = [];
    for (let i = 0; i < 120; i++) pieces.push({ x: innerWidth/2, y: innerHeight/2, vx: (Math.random()-0.5)*12, vy: (Math.random()-1)*10, r: Math.random()*6+2, color: `hsl(${Math.random()*360},90%,60%)`, life: 60 + Math.random()*40 });
    let frame = 0;
    function step() {
      ctx.clearRect(0,0,c.width,c.height);
      let alive = false;
      for (const p of pieces) {
        p.x += p.vx; p.y += p.vy; p.vy += 0.35; p.life--;
        if (p.life > 0) { alive = true; ctx.fillStyle = p.color; ctx.globalAlpha = Math.max(0, p.life/100); ctx.beginPath(); ctx.arc(p.x,p.y,p.r,0,Math.PI*2); ctx.fill(); }
      }
      ctx.globalAlpha = 1;
      frame++;
      if (alive && frame < 120) requestAnimationFrame(step); else c.remove();
    }
    requestAnimationFrame(step);
  }

  // ---- init ----
  showTab('scan');
  setStatus('ready');
  // re-enable tilt/magnetic after dynamic content
  enableTilt();
  enableMagnetic();
})();
