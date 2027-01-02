(function () {
  let wasmExports = null;
  let latestSarif = {};
  let selectedNodeId = null;

  const PRESET_URLS = {
    checkout: 'fixtures/checkout_incident_explain.json',
    hash_subplan: 'fixtures/hash_spill_subplan_explain.json',
    jit_parallel: 'fixtures/jit_parallel_starvation_explain.json',
    healthy: 'fixtures/healthy_partitioned_explain.json'
  };

  const statusEl = document.getElementById('wasmStatus');
  const inputEl = document.getElementById('jsonInput');
  const sarifEl = document.getElementById('sarifOutput');
  const treeEl = document.getElementById('treeContainer');
  const findingsEl = document.getElementById('findingsContainer');
  const metricsEl = document.getElementById('metricsGrid');

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  async function initWasm() {
    const resp = await fetch('pgplanvet_wasm.wasm');
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    wasmExports = instance.exports;
    statusEl.textContent = 'Rust->WASM Engine Active (' + Math.round(bytes.byteLength / 1024) + ' KB)';
    statusEl.classList.add('ok');
  }

  function runWasmAnalyze(jsonText) {
    const enc = new TextEncoder().encode(jsonText);
    const inPtr = wasmExports.wasm_alloc(enc.length);
    new Uint8Array(wasmExports.memory.buffer, inPtr, enc.length).set(enc);
    const outPtr = wasmExports.wasm_analyze(inPtr, enc.length, 1);
    wasmExports.wasm_free(inPtr, enc.length);
    const outLen = wasmExports.wasm_last_len();
    const outCap = wasmExports.wasm_last_cap();
    const outStr = new TextDecoder().decode(new Uint8Array(wasmExports.memory.buffer, outPtr, outLen));
    wasmExports.wasm_free(outPtr, outCap);
    return JSON.parse(outStr);
  }

  function renderMetrics(s) {
    const exec = s.execution_time_ms != null ? s.execution_time_ms.toFixed(2) + ' ms' : 'Cost-only';
    const plan = s.planning_time_ms != null ? 'Planning: ' + s.planning_time_ms.toFixed(2) + ' ms' : 'Total cost: ' + s.root_total_cost.toFixed(1);
    const hitColor = s.buffer_cache_hit_ratio_pct >= 90 ? 'var(--green)' : (s.buffer_cache_hit_ratio_pct >= 60 ? 'var(--amber)' : 'var(--red)');
    const hazardColor = s.error_count > 0 ? 'var(--red)' : (s.warning_count > 0 ? 'var(--amber)' : 'var(--green)');

    metricsEl.innerHTML = [
      `<div class="metric-card"><div class="metric-label">Execution Time</div><div class="metric-val">${esc(exec)}</div><div class="metric-sub">${esc(plan)}</div></div>`,
      `<div class="metric-card"><div class="metric-label">Buffer Cache Hit Ratio</div><div class="metric-val" style="color:${hitColor}">${s.buffer_cache_hit_ratio_pct.toFixed(1)}%</div><div class="metric-sub">${s.total_shared_hit_blocks} hit / ${s.total_shared_read_blocks} read blks</div></div>`,
      `<div class="metric-card"><div class="metric-label">Temp Disk Spill</div><div class="metric-val" style="color:${s.temp_spill_mb > 0 ? 'var(--red)' : 'var(--green)'}">${s.temp_spill_mb.toFixed(2)} MB</div><div class="metric-sub">${s.total_temp_written_blocks} x 8KB temp blocks</div></div>`,
      `<div class="metric-card"><div class="metric-label">Hazards (PV001-PV010)</div><div class="metric-val" style="color:${hazardColor}">${s.error_count} Err / ${s.warning_count} Warn</div><div class="metric-sub">Across ${s.node_count} plan nodes (SARIF 2.1.0)</div></div>`
    ].join('');

    const totalMb = Math.max(0.001, s.shared_hit_mb + s.shared_read_mb + s.temp_spill_mb);
    const pHit = (s.shared_hit_mb / totalMb) * 100;
    const pRead = (s.shared_read_mb / totalMb) * 100;
    const pSpill = (s.temp_spill_mb / totalMb) * 100;
    document.getElementById('barHit').style.width = (s.shared_hit_mb + s.shared_read_mb + s.temp_spill_mb === 0 ? 100 : pHit) + '%';
    document.getElementById('barRead').style.width = pRead + '%';
    document.getElementById('barSpill').style.width = pSpill + '%';
    document.getElementById('ioLegend').textContent =
      `Shared Hit: ${s.shared_hit_mb.toFixed(2)} MB (green) | Physical Read: ${s.shared_read_mb.toFixed(2)} MB (amber) | Temp Disk Spill: ${s.temp_spill_mb.toFixed(2)} MB (red)`;
  }

  function flattenNodes(node, out, findingsByNode) {
    out.push({ node, nodeFindings: findingsByNode.get(node.node_id) || [] });
    for (const c of node.children || []) flattenNodes(c, out, findingsByNode);
  }

  function renderTree(root, findings) {
    const byNode = new Map();
    for (const f of findings) {
      if (!byNode.has(f.node_id)) byNode.set(f.node_id, []);
      byNode.get(f.node_id).push(f);
    }
    const flat = [];
    flattenNodes(root, flat, byNode);
    document.getElementById('nodeCounter').textContent = flat.length + ' operators';

    treeEl.innerHTML = flat.map(({ node, nodeFindings }) => {
      const indent = Math.min(node.depth * 18, 90);
      const rel = node.relation ? ` on <span style="color:var(--accent)">${esc(node.relation)}</span>` : '';
      const idx = node.index_name ? ` <span style="color:var(--muted)">[${esc(node.index_name)}]</span>` : '';
      const sub = node.parent_relationship === 'SubPlan' ? `<span class="pill err">SubPlan</span>` : '';
      const ratio = node.cardinality_ratio != null ? node.cardinality_ratio : 1;
      let skewPill = '';
      if (node.actual_rows != null) {
        const cls = (ratio >= 10 || (node.actual_rows >= 1 && ratio <= 0.1)) ? 'err' : 'good';
        skewPill = `<span class="pill ${cls}">est ${Math.round(node.plan_rows)} -> act ${Math.round(node.actual_rows)} (${ratio.toFixed(1)}x)</span>`;
      }
      const rulePills = nodeFindings.map(f =>
        `<span class="pill ${f.severity === 'error' ? 'err' : 'warn'}">${esc(f.rule_id)}</span>`
      ).join(' ');
      const pct = Math.max(0, Math.min(100, node.time_share_pct || 0));
      const hot = pct >= 35 || nodeFindings.some(f => f.severity === 'error');
      const sel = selectedNodeId === node.node_id ? 'selected' : '';
      return `
        <div class="tree-node ${sel}" data-node="${node.node_id}" style="margin-left:${indent}px">
          <div class="node-top">
            <div class="node-title">#${node.node_id} ${esc(node.node_type)}${rel}${idx} ${sub}</div>
            <div style="display:flex;gap:5px;flex-wrap:wrap;">${rulePills} ${skewPill}</div>
          </div>
          <div class="flame-track"><div class="flame-fill ${hot ? 'hot' : ''}" style="width:${Math.max(2, pct)}%"></div></div>
          <div class="node-stats">
            <span>self: ${node.exclusive_time_ms.toFixed(2)}ms (${pct.toFixed(1)}%)</span>
            <span>loops: ${node.actual_loops}</span>
            <span>hit/read: ${node.shared_hit_blocks}/${node.shared_read_blocks}</span>
            ${node.temp_written_blocks > 0 ? `<span style="color:#fca5a5">temp_write: ${node.temp_written_blocks} blks</span>` : ''}
            ${node.heap_fetches > 0 ? `<span style="color:#fde68a">heap_fetches: ${node.heap_fetches}</span>` : ''}
            ${node.lossy_heap_blocks > 0 ? `<span style="color:#fca5a5">lossy_blks: ${node.lossy_heap_blocks}</span>` : ''}
          </div>
        </div>`;
    }).join('');

    treeEl.querySelectorAll('.tree-node').forEach(el => {
      el.addEventListener('click', () => {
        const id = Number(el.getAttribute('data-node'));
        selectedNodeId = selectedNodeId === id ? null : id;
        renderTree(root, findings);
        renderFindings(findings);
      });
    });
  }

  function renderFindings(findings) {
    const visible = selectedNodeId ? findings.filter(f => f.node_id === selectedNodeId) : findings;
    const counter = document.getElementById('findingCounter');
    counter.textContent = selectedNodeId
      ? `${visible.length} on node #${selectedNodeId} (click node to clear)`
      : `${findings.length} total`;
    counter.className = 'pill ' + (findings.some(f => f.severity === 'error') ? 'err' : (findings.length ? 'warn' : 'good'));

    if (!visible.length) {
      findingsEl.innerHTML = `<div style="color:var(--green);font-size:13px;font-family:'JetBrains Mono',monospace;">Zero execution hazards detected on ${selectedNodeId ? 'node #' + selectedNodeId : 'this plan'} (PV001-PV010 clean).</div>`;
      return;
    }

    findingsEl.innerHTML = visible.map(f => `
      <div class="finding ${esc(f.severity)}">
        <div class="finding-head">
          <span><span class="pill ${f.severity === 'error' ? 'err' : 'warn'}">${esc(f.rule_id)}</span> &nbsp;${esc(f.title)}</span>
          <span style="color:var(--muted);font-family:'JetBrains Mono',monospace;font-size:11px;">node #${f.node_id}</span>
        </div>
        <div class="finding-msg">${esc(f.message)}</div>
        <div class="finding-fix">${esc(f.remediation)}</div>
      </div>
    `).join('');
  }

  function analyzeCurrent() {
    if (!wasmExports) return;
    const res = runWasmAnalyze(inputEl.value);
    if (!res.ok) {
      findingsEl.innerHTML = `<div class="finding error"><div class="finding-head">Parse Error</div><div class="finding-msg">${esc(res.error)}</div></div>`;
      return;
    }
    latestSarif = res.sarif || {};
    sarifEl.textContent = JSON.stringify(latestSarif, null, 2);
    renderMetrics(res.report.summary);
    renderTree(res.report.root, res.report.findings);
    renderFindings(res.report.findings);
  }

  async function loadPreset(name) {
    selectedNodeId = null;
    const r = await fetch(PRESET_URLS[name]);
    inputEl.value = await r.text();
    document.querySelectorAll('[data-preset]').forEach(b => {
      b.classList.toggle('active-preset', b.getAttribute('data-preset') === name);
    });
    analyzeCurrent();
  }

  document.querySelectorAll('[data-preset]').forEach(btn => {
    btn.addEventListener('click', () => loadPreset(btn.getAttribute('data-preset')));
  });
  document.getElementById('runBtn').addEventListener('click', () => {
    selectedNodeId = null;
    analyzeCurrent();
  });
  document.getElementById('tabInput').addEventListener('click', () => {
    inputEl.style.display = '';
    sarifEl.style.display = 'none';
    document.getElementById('tabInput').classList.add('active-preset');
    document.getElementById('tabSarif').classList.remove('active-preset');
  });
  document.getElementById('tabSarif').addEventListener('click', () => {
    inputEl.style.display = 'none';
    sarifEl.style.display = '';
    document.getElementById('tabSarif').classList.add('active-preset');
    document.getElementById('tabInput').classList.remove('active-preset');
  });

  initWasm().then(() => loadPreset('checkout')).catch(err => {
    statusEl.textContent = 'WASM Load Error: ' + err.message;
  });
})();
