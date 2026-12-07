/* SQLI//SCANNER — front-end controller */
(() => {
  'use strict';

  const TECH_ORDER = ['error', 'boolean', 'time', 'union'];
  const TECH_FALLBACK = {
    error: '错误回显',
    boolean: '布尔盲注',
    time: '时间盲注',
    union: 'UNION 联合查询',
  };

  const $ = (id) => document.getElementById(id);
  const els = {
    form: $('scanForm'),
    url: $('urlInput'),
    cookie: $('cookieInput'),
    param: $('paramInput'),
    method: $('methodInput'),
    techList: $('techList'),
    sleep: $('sleepInput'),
    timeout: $('timeoutInput'),
    delay: $('delayInput'),
    extract: $('extractInput'),
    runBtn: $('runBtn'),
    resetBtn: $('resetBtn'),
    clearBtn: $('clearBtn'),
    terminal: $('terminal'),
    results: $('results'),
    statusChip: $('statusChip'),
    statusText: $('statusText'),
  };

  const state = {
    jobId: null,
    polling: null,
    logCount: 0,
    running: false,
    payload: null,
    startedAt: 0,
  };

  let techniqueNames = { ...TECH_FALLBACK };

  /* ----------------------------------------------------------------------
     Small DOM helpers (all dynamic values go through textContent)
     ---------------------------------------------------------------------- */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function panel(title, body, extraClass) {
    const section = el('section', 'panel result-panel' + (extraClass ? ' ' + extraClass : ''));
    const head = el('div', 'panel-head');
    const heading = el('h2');
    heading.append(el('span', 'prompt', '>_'), document.createTextNode(' ' + title));
    head.append(heading);
    section.append(head, body);
    return section;
  }

  /* ----------------------------------------------------------------------
     Terminal
     ---------------------------------------------------------------------- */
  function addLog(message, kind) {
    const line = el('div', 'term-line' + (kind ? ' ' + kind : ''), message);
    const nearBottom =
      els.terminal.scrollHeight - els.terminal.scrollTop - els.terminal.clientHeight < 48;
    els.terminal.append(line);
    while (els.terminal.children.length > 600) {
      els.terminal.firstElementChild.remove();
    }
    if (nearBottom) els.terminal.scrollTop = els.terminal.scrollHeight;
  }

  function clearLog() {
    els.terminal.replaceChildren();
    addLog('[system] 日志已清空', 'system');
  }

  function setStatus(stateName, text) {
    els.statusChip.dataset.state = stateName;
    els.statusText.textContent = text;
  }

  function stopRunning() {
    state.running = false;
    if (state.polling) {
      clearTimeout(state.polling);
      state.polling = null;
    }
    els.runBtn.disabled = false;
    els.runBtn.classList.remove('loading');
    els.runBtn.querySelector('.run-text').textContent = '开始扫描';
  }

  /* ----------------------------------------------------------------------
     Defaults / technique chips
     ---------------------------------------------------------------------- */
  function buildTechniques(selected) {
    els.techList.replaceChildren();
    const chosen = new Set(selected);
    for (const key of TECH_ORDER) {
      const label = el('label', 'tech-chip');
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.name = 'tech';
      input.value = key;
      input.checked = chosen.has(key);

      const box = el('span', 'chip-box');
      box.setAttribute('aria-hidden', 'true');

      const text = el('span', 'chip-text', techniqueNames[key] || key);
      text.append(el('small', '', key));
      label.append(input, box, text);
      els.techList.append(label);
    }
  }

  async function loadDefaults(notify) {
    try {
      const response = await fetch('/api/defaults', { cache: 'no-store' });
      if (!response.ok) throw new Error(`读取默认配置失败 (HTTP ${response.status})`);
      const data = await response.json();
      techniqueNames = data.technique_names || { ...TECH_FALLBACK };

      els.url.value = data.url || '';
      els.cookie.value = data.cookie || '';
      els.param.value = data.param || 'id';
      els.method.value = data.method || 'GET';
      els.sleep.value = data.sleep ?? 3;
      els.timeout.value = data.timeout ?? 10;
      els.delay.value = data.delay ?? 0.2;
      buildTechniques(data.techniques || TECH_ORDER);
      if (notify) addLog('[ui] 已恢复默认配置', 'system');
    } catch (error) {
      addLog(`[ui] ${error.message}，请手动填写目标与 Cookie`, 'error');
      buildTechniques(TECH_ORDER);
    }
  }

  /* ----------------------------------------------------------------------
     Submit / poll
     ---------------------------------------------------------------------- */
  function collectRequest() {
    const techniques = [...els.techList.querySelectorAll('input[name="tech"]:checked')].map(
      (input) => input.value
    );
    return {
      url: els.url.value.trim(),
      cookie: els.cookie.value,
      param: els.param.value.trim() || 'id',
      method: els.method.value,
      techniques,
      sleep: Number(els.sleep.value),
      timeout: Number(els.timeout.value),
      delay: Number(els.delay.value),
      extract: els.extract.checked,
    };
  }

  async function startScan(event) {
    event.preventDefault();
    if (state.running) return;

    const request = collectRequest();
    if (!request.url) {
      addLog('[ui] 目标 URL 不能为空', 'warn');
      els.url.focus();
      return;
    }
    if (!request.techniques.length) {
      addLog('[ui] 至少选择一种检测技术', 'warn');
      return;
    }

    state.running = true;
    state.payload = null;
    state.jobId = null;
    state.logCount = 0;
    state.startedAt = performance.now();

    els.runBtn.disabled = true;
    els.runBtn.classList.add('loading');
    els.runBtn.querySelector('.run-text').textContent = '扫描中';
    els.results.hidden = true;
    els.results.replaceChildren();
    setStatus('running', 'SCANNING');
    document.title = 'SCANNING… — SQLI//SCANNER';
    addLog(`[ui] 提交扫描任务: ${request.method} ${request.url}`, 'system');

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      if (!data.job_id) throw new Error('服务端未返回任务编号');

      state.jobId = data.job_id;
      state.polling = setTimeout(poll, 150);
    } catch (error) {
      fail(error.message);
    }
  }

  async function poll() {
    if (!state.jobId) return;

    try {
      const response = await fetch(
        `/api/scan/${encodeURIComponent(state.jobId)}?since=${state.logCount}`,
        { cache: 'no-store' }
      );
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);

      if (Array.isArray(data.logs)) {
        data.logs.forEach((line) => addLog(line));
      }
      if (typeof data.log_count === 'number') state.logCount = data.log_count;

      if (data.status === 'done') {
        finish(data.payload);
        return;
      }
      if (data.status === 'error') {
        fail(data.error || '扫描失败');
        return;
      }
      state.polling = setTimeout(poll, 450);
    } catch (error) {
      fail(error.message);
    }
  }

  function finish(payload) {
    stopRunning();
    if (!payload) {
      fail('扫描完成但没有返回结果');
      return;
    }

    state.payload = payload;
    const seconds = ((performance.now() - state.startedAt) / 1000).toFixed(1);
    setStatus(
      payload.vulnerable ? 'danger' : 'safe',
      payload.vulnerable ? 'VULNERABLE' : 'CLEAN'
    );
    document.title = payload.vulnerable
      ? 'VULNERABLE — SQLI//SCANNER'
      : 'CLEAN — SQLI//SCANNER';
    addLog(`[ui] 扫描完成，用时 ${seconds}s`, 'success');

    renderResults(payload, seconds);
    els.results.hidden = false;
    els.results.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function fail(message) {
    stopRunning();
    setStatus('error', 'ERROR');
    document.title = 'ERROR — SQLI//SCANNER';
    addLog(`[error] ${message}`, 'error');

    const verdict = el('div', 'verdict error');
    const copy = el('div', 'verdict-copy');
    copy.append(el('div', 'verdict-label', '// SCAN FAILED'));
    copy.append(el('div', 'verdict-meta', message));
    if (/login|登录|cookie|重定向/i.test(message)) {
      copy.append(
        el(
          'div',
          'verdict-tip',
          '在浏览器登录目标后，打开开发者工具 → Network → 任意请求 → 复制请求头里的 Cookie，粘贴到上方 Cookie 输入框。'
        )
      );
    }
    verdict.append(copy);
    els.results.replaceChildren(verdict);
    els.results.hidden = false;
  }

  /* ----------------------------------------------------------------------
     Results rendering
     ---------------------------------------------------------------------- */
  function stat(label, value, tone) {
    const box = el('div', 'stat');
    box.append(el('div', 'stat-label', label));
    box.append(el('div', 'stat-value' + (tone ? ' ' + tone : ''), value));
    return box;
  }

  function renderResults(payload, seconds) {
    const fragment = document.createDocumentFragment();

    /* verdict */
    const verdict = el('div', 'verdict ' + (payload.vulnerable ? 'danger' : 'safe'));
    const copy = el('div', 'verdict-copy');
    copy.append(
      el(
        'div',
        'verdict-label',
        payload.vulnerable ? '// SQL INJECTION DETECTED' : '// NO INJECTION DETECTED'
      )
    );
    const server = (payload.extraction && payload.extraction.server) || {};
    const metaParts = [
      `${payload.findings.length} 项命中 / ${payload.techniques.length} 项技术`,
      `${payload.method} ${payload.param}`,
      server.database ? `DB: ${server.database}` : '',
      `用时 ${seconds}s`,
      payload.scanned_at,
    ].filter(Boolean);
    copy.append(el('div', 'verdict-meta', metaParts.join('  ·  ')));
    verdict.append(copy);

    const actions = el('div', 'verdict-actions');
    const download = el('button', 'ghost-btn', '↓ 下载 JSON');
    download.type = 'button';
    download.addEventListener('click', () => downloadJson(payload));
    actions.append(download);
    verdict.append(actions);
    fragment.append(verdict);

    /* summary stats */
    const stats = el('div', 'summary-grid');
    stats.append(
      stat(
        '目标状态',
        payload.vulnerable ? 'VULNERABLE' : 'CLEAN',
        payload.vulnerable ? 'danger' : 'safe'
      )
    );
    stats.append(stat('命中技术', `${payload.findings.length} / ${payload.techniques.length}`, 'cyan'));
    stats.append(stat('UNION 列数', payload.column_count ?? '—', 'cyan'));
    stats.append(stat('当前数据库', server.database || '—', 'small'));
    stats.append(stat('DBMS', server.version || '—', 'small'));
    stats.append(stat('数据库用户', server.user || '—', 'small'));
    fragment.append(stats);

    /* findings */
    if (Array.isArray(payload.findings) && payload.findings.length) {
      fragment.append(renderFindings(payload.findings));
    }

    /* database hierarchy */
    if (payload.extraction) {
      fragment.append(renderExtraction(payload.extraction));
    }

    els.results.replaceChildren(fragment);
  }

  function renderFindings(findings) {
    const body = el('div', 'finding-list');
    findings.forEach((finding, index) => {
      const card = el('article', 'finding');
      const head = el('div', 'finding-head');
      head.append(el('span', 'finding-index', String(index + 1).padStart(2, '0')));
      head.append(el('h3', 'finding-title', finding.label));
      const confidence = finding.confidence === '高' ? 'high' : 'medium';
      head.append(el('span', 'badge ' + confidence, finding.confidence));
      card.append(head);
      card.append(kv('PAYLOAD', finding.payload, 'code'));
      card.append(kv('EVIDENCE', finding.evidence, 'text'));
      body.append(card);
    });
    return panel('检测命中', body);
  }

  function kv(label, value, kind) {
    const row = el('div', 'kv');
    row.append(el('div', 'kv-label', label));
    row.append(el(kind === 'code' ? 'code' : 'p', kind === 'code' ? '' : '', value));
    return row;
  }

  function dbCard(label, value) {
    const card = el('div', 'db-card');
    card.append(el('div', 'k', label));
    card.append(el('div', 'v', value));
    return card;
  }

  function renderExtraction(extraction) {
    const body = el('div');
    const server = extraction.server || {};

    const summary = el('div', 'db-summary');
    summary.append(dbCard('当前数据库 / DATABASE', server.database || '—'));
    summary.append(dbCard('数据库用户 / USER', server.user || '—'));
    summary.append(
      dbCard(
        'DBMS',
        [server.version, server.version_comment].filter(Boolean).join(' ') || '—'
      )
    );
    body.append(summary);

    if (Array.isArray(extraction.databases) && extraction.databases.length) {
      const list = el('div', 'db-list');
      list.append(el('span', 'db-list-label', 'DATABASES'));
      extraction.databases.forEach((name) => list.append(el('span', 'db-chip', name)));
      body.append(list);
    }

    const tree = el('div', 'db-tree');
    tree.append(el('div', 'db-root', server.database || 'database'));

    const tables = Array.isArray(extraction.tables) ? extraction.tables : [];
    if (!tables.length) {
      tree.append(el('p', 'muted-note', '未获取到表结构'));
    } else {
      tables.forEach((table) => tree.append(renderTableBlock(table)));
    }
    body.append(tree);

    if (Array.isArray(extraction.errors) && extraction.errors.length) {
      const errors = el('ul', 'extraction-errors');
      extraction.errors.forEach((message) => errors.append(el('li', '', message)));
      body.append(errors);
    }

    return panel('数据库结构', body);
  }

  function renderTableBlock(table) {
    const block = el('div', 'table-block' + (table.is_user_table ? ' user-table' : ''));
    const head = el('div', 'table-block-head');
    head.append(el('span', 'table-caret', '▸'));
    head.append(el('span', 'table-name', table.name));
    head.append(el('span', 'muted-note', `${(table.columns || []).length} 列`));
    if (table.is_user_table) head.append(el('span', 'user-table-badge', 'USER TABLE'));
    if (table.total_rows !== null && table.total_rows !== undefined) {
      head.append(el('span', 'muted-note', `共 ${table.total_rows} 行`));
    }
    block.append(head);

    const chips = el('div', 'col-chips');
    (table.columns || []).forEach((column) => chips.append(el('span', 'col-chip', column)));
    block.append(chips);

    if (Array.isArray(table.rows) && table.rows.length) {
      block.append(renderRows(table));
    }
    return block;
  }

  function renderRows(table) {
    const wrap = el('div', 'data-table-wrap');
    const tableEl = el('table', 'data-table');
    const headRow = el('tr');
    table.columns.forEach((column) => headRow.append(el('th', '', column)));
    const thead = el('thead');
    thead.append(headRow);
    tableEl.append(thead);

    const tbody = el('tbody');
    table.rows.forEach((row) => {
      const tr = el('tr');
      table.columns.forEach((column) => {
        const value = row[column] ?? '';
        const cell = el('td', '', value === '' ? '∅' : value);
        cell.title = value;
        tr.append(cell);
      });
      tbody.append(tr);
    });
    tableEl.append(tbody);
    wrap.append(tableEl);

    if (
      typeof table.total_rows === 'number' &&
      table.rows.length < table.total_rows
    ) {
      wrap.append(
        el('div', 'table-note', `仅显示前 ${table.rows.length} 行（共 ${table.total_rows} 行）`)
      );
    }
    return wrap;
  }

  function downloadJson(payload) {
    const stamp = (payload.scanned_at || 'result').replace(/[^0-9A-Za-z_-]+/g, '-');
    const blob = new Blob([JSON.stringify(payload, null, 2) + '\n'], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sqlscan-${stamp}.json`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    addLog('[ui] 已导出 JSON 报告', 'system');
  }

  /* ----------------------------------------------------------------------
     Events / init
     ---------------------------------------------------------------------- */
  els.form.addEventListener('submit', startScan);

  els.resetBtn.addEventListener('click', () => {
    if (state.running) {
      addLog('[ui] 扫描进行中，暂时不能重置配置', 'warn');
      return;
    }
    loadDefaults(true);
  });

  els.clearBtn.addEventListener('click', clearLog);

  document.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
      event.preventDefault();
      els.form.requestSubmit();
    }
  });

  loadDefaults(false);
})();
