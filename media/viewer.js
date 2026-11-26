/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'servers',
    maskSecrets: true,
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const errChip = s.errorCount > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.errorCount}</span>` : '<span class="chip"><b>Checks:</b> OK</span>';
    const warnChip = s.warningCount > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.warningCount}</span>` : '';
    const secChip = s.secretCount > 0 ? `<span class="chip bad"><b>Hardcoded Secrets:</b> ${s.secretCount}</span>` : '<span class="chip"><b>Secrets:</b> Clean</span>';
    const transportOpts = (s.transports || []).map(([t, n]) => `<option value="${esc(t)}">${esc(t)} (${n})</option>`).join('');

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(s.rootKey)} · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Servers:</b> ${s.serverCount}</span>
          <span class="chip"><b>Env / Headers:</b> ${s.envCount}</span>
          ${secChip}${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by server name, command, URL, args or env key..." />
          <select id="transportFilter">
            <option value="">All transports</option>
            ${transportOpts}
          </select>
          <select id="statusFilter">
            <option value="">All statuses</option>
            <option value="secrets">Has hardcoded secrets</option>
            <option value="error">Has errors</option>
            <option value="warning">Has warnings</option>
            <option value="ok">Clean</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <button id="maskBtn" type="button">${state.maskSecrets ? 'Secrets: Masked' : 'Secrets: Visible'}</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="servers" type="button">Servers (${s.serverCount})</button>
          <button class="tab" data-tab="env" type="button">Environment &amp; Secrets (${s.envCount})</button>
          <button class="tab" data-tab="findings" type="button">Validation Findings (${s.errorCount + s.warningCount})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select an MCP server to inspect its command, arguments, masked environment variables and validation findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const trSel = document.getElementById('transportFilter');
    const stSel = document.getElementById('statusFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, transport: trSel.value, status: stSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    trSel.addEventListener('change', runFilter);
    stSel.addEventListener('change', runFilter);

    document.getElementById('maskBtn').addEventListener('click', () => {
      post({ type: 'toggleMask', mask: !state.maskSecrets, selected: state.selected });
    });

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'env') {
      pager.style.display = 'none';
      const rows = (s.envEntries || []).map((e) => `<tr>
        <td><strong>${esc(e.server)}</strong></td>
        <td>${esc(e.source)}</td>
        <td><code>${esc(e.key)}</code></td>
        <td class="${e.isSecret ? 'bad' : 'ok'}">${e.isSecret ? esc(e.reason || 'SECRET') : 'OK'}</td>
        <td><code>${esc(e.value)}</code></td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid"><thead><tr><th>Server</th><th>Source</th><th>Key</th><th>Detection</th><th>Value</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="muted">No environment variables or headers defined in this file.</td></tr>'}</tbody></table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const fRows = (s.findings || []).map((f) => `<tr>
        <td class="${f.severity === 'error' ? 'bad' : ''}">${esc(f.severity.toUpperCase())}</td>
        <td>${esc(f.category)}</td>
        <td><code>${esc(f.server)}</code></td>
        <td>${esc(f.finding)}</td>
      </tr>`).join('');
      left.innerHTML = fRows
        ? `<table id="grid"><thead><tr><th>Severity</th><th>Category</th><th>Server</th><th>Finding</th></tr></thead><tbody>${fRows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">All MCP configuration and secret checks passed.</p>';
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const secBadge = r.hasSecrets ? `<span class="badge-mismatch">SECRET (${r.secretCount})</span>` : '';
      const disBadge = r.disabled ? '<span class="badge-muted">DISABLED</span>' : '';
      const statusCls = r.riskStatus === 'error' ? 'bad' : (r.riskStatus === 'ok' ? 'ok' : '');
      return `<tr data-idx="${r.index}"${sel}>
        <td class="num">${r.index}</td>
        <td><strong>${esc(r.name)}</strong>${secBadge}${disBadge}</td>
        <td><code>${esc(r.transport)}</code></td>
        <td><code>${esc(r.target)}</code></td>
        <td class="num">${r.argsCount}</td>
        <td class="num">${r.envCount + r.headerCount}</td>
        <td class="${statusCls}">${esc(r.riskStatus.toUpperCase())}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">#</th><th>Server Name</th><th>Transport</th><th>Command / URL</th><th class="num">Args</th><th class="num">Env</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="7" class="muted">No matching MCP servers.</td></tr>'}</tbody>
    </table>`;

    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} servers)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No server selected.</p>';
      return;
    }
    const pairs = [
      ['Server', d.name],
      ['Transport', d.transport],
      ['Command', d.command || '-'],
      ['URL', d.url || '-'],
      ['Working Dir', d.cwd || '-'],
      ['Disabled', d.disabled ? 'YES' : 'no'],
      ['Hardcoded Secrets', String(d.secretCount)],
      ['Status', d.riskStatus.toUpperCase()],
    ];
    const rows = pairs.map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td><code>${esc(v)}</code></td></tr>`).join('');
    const detailJson = JSON.stringify({ args: d.args, env: d.env, headers: d.headers }, null, 2);
    const fItems = (d.findings || []).map((f) => `<li class="${f.severity === 'error' ? 'bad' : ''}"><strong>[${esc(f.severity.toUpperCase())}] ${esc(f.category)}:</strong> ${esc(f.finding)}</li>`).join('');
    el.innerHTML = `
      <div class="dhead"><strong>#${d.index}: ${esc(d.name)}</strong><span class="muted">${d.masked ? 'Secrets Masked' : 'Secrets Visible'}</span></div>
      <table class="splits"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
      ${fItems ? `<div class="attr-head"><strong>Findings (${d.findings.length})</strong></div><ul class="findings-list">${fItems}</ul>` : ''}
      <div class="attr-head"><strong>Args, Env &amp; Headers JSON</strong></div>
      <pre class="attr-json">${esc(detailJson)}</pre>
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    switch (m.type) {
      case 'init':
        if (m.error) {
          app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}</strong><p>${esc(m.error)}</p></div>`;
          return;
        }
        state.name = m.name;
        state.summary = m.summary;
        state.maskSecrets = m.summary.maskSecrets !== false;
        state.pageSize = m.pageSize || 100;
        state.page = 0;
        renderShell();
        loadPage();
        return;
      case 'pageResult':
        state.total = m.total;
        state.rows = m.rows || [];
        renderPane();
        if (state.rows.length && state.selected == null) {
          state.selected = state.rows[0].index;
          post({ type: 'detail', index: state.selected });
        }
        return;
      case 'filterResult':
        state.total = m.count;
        document.getElementById('hint').textContent = m.count < m.total ? `Showing ${m.count} of ${m.total} servers.` : '';
        loadPage();
        return;
      case 'detailResult':
        renderDetail(m.detail);
        return;
      case 'maskResult':
        state.maskSecrets = Boolean(m.maskSecrets);
        if (state.summary && Array.isArray(m.envEntries)) state.summary.envEntries = m.envEntries;
        if (document.getElementById('maskBtn')) {
          document.getElementById('maskBtn').textContent = state.maskSecrets ? 'Secrets: Masked' : 'Secrets: Visible';
        }
        if (state.tab === 'env') renderPane();
        if (m.detail) renderDetail(m.detail);
        return;
      case 'zovoAlso': {
        const anchor = m.anchor && document.getElementById(m.anchor);
        if (anchor && m.html) {
          const old = document.querySelector('.zovo-also');
          if (old) old.remove();
          anchor.insertAdjacentHTML('afterend', m.html);
        }
        return;
      }
      case 'hint':
        if (document.getElementById('hint')) document.getElementById('hint').textContent = m.text || '';
        return;
      default:
    }
  });

  post({ type: 'ready' });
})();
