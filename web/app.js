(() => {
  const $ = (selector) => document.querySelector(selector);

  const status = (name, state) => {
    document.body.classList.remove('connected', 'disconnected');
    if (name) {
      document.body.classList.add(name);
    }
    $('#status-label').textContent = state;
    $('#session-state').textContent = state;
  };

  const container = $('#terminal');
  if (typeof Terminal === 'undefined' || !container) {
    status('disconnected', 'TERMINAL INIT FAILED');
    if (container) {
      container.textContent = 'xterm.js assets could not be loaded. Check network connectivity and reload.';
    }
    return;
  }

  const term = new Terminal({
    cursorBlink: true,
    convertEol: true,
    scrollback: 3000,
    fontFamily: 'IBM Plex Mono, monospace',
    fontSize: 16,
    lineHeight: 1.25,
    theme: {
      background: '#07141a',
      foreground: '#c0d9d6',
      cursor: '#67e1d1',
      selectionBackground: '#1c4b50',
      black: '#102127',
      red: '#ef7777',
      green: '#78d6a2',
      yellow: '#d9bd75',
      blue: '#78a9d5',
      magenta: '#c49bd7',
      cyan: '#67d9cf',
      white: '#d5e6e2',
      brightBlack: '#527078',
      brightRed: '#ff9292',
      brightGreen: '#a0edbb',
      brightYellow: '#f0d58e',
      brightBlue: '#9ac5ec',
      brightMagenta: '#d9b0eb',
      brightCyan: '#8cf0e6',
      brightWhite: '#f3fbf8',
    },
  });

  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(container);

  let socket;
  let reconnectTimer;
  let manuallyClosed = false;
  let selectedScenario = new URLSearchParams(location.search).get('scenario') || '';
  let scenariosList = [];
  let sessionId = '';
  let scenarioData = null;
  let hintCount = 0;

  const sendResize = () => {
    if (socket?.readyState === WebSocket.OPEN && term.cols > 0 && term.rows > 0) {
      socket.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    }
  };

  const connect = () => {
    const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const query = selectedScenario ? `?scenario=${encodeURIComponent(selectedScenario)}` : '';
    const currentSocket = new WebSocket(`${scheme}//${location.host}/ws${query}`);
    socket = currentSocket;
    status('', 'CONNECTING');

    currentSocket.onopen = () => {
      if (socket !== currentSocket) return;
      status('connected', 'CONNECTED');
      fit.fit();
      sendResize();
    };

    currentSocket.onmessage = (event) => {
      if (socket !== currentSocket) return;
      let frame;
      try {
        frame = JSON.parse(event.data);
      } catch {
        return;
      }
      if (frame.type === 'output') {
        term.write(frame.data || '');
      } else if (frame.type === 'error') {
        term.writeln(`\r\n\x1b[31m[link error] ${frame.message || 'unknown error'}\x1b[0m`);
      } else if (frame.type === 'session') {
        sessionId = frame.data || '';
        $('#session-state').textContent = sessionId ? sessionId.slice(0, 12) : 'CONNECTED';
      } else if (frame.type === 'status') {
        if (frame.data === 'connected') {
          status('connected', 'CONNECTED');
        } else if (frame.data === 'closed') {
          status('disconnected', 'SESSION CLOSED');
        }
      }
    };

    currentSocket.onclose = () => {
      if (socket !== currentSocket) return;
      if (!manuallyClosed) {
        status('disconnected', 'RECONNECTING');
        reconnectTimer = setTimeout(connect, 1800);
      }
    };

    currentSocket.onerror = () => {
      if (socket === currentSocket) {
        status('disconnected', 'LINK ERROR');
      }
    };
  };

  const resetHost = () => {
    manuallyClosed = true;
    clearTimeout(reconnectTimer);
    if (socket) {
      socket.close();
    }
    term.reset();
    sessionId = '';
    $('#debrief').replaceChildren();
    manuallyClosed = false;
    connect();
    term.focus();
  };

  const renderScenario = (scenario) => {
    scenarioData = scenario || {};
    hintCount = 0;
    $('#scenario-meta').replaceChildren();
    [
      ['CATEGORY', scenarioData.category],
      ['DIFFICULTY', scenarioData.difficulty],
      ['EST. TIME', scenarioData.estimated_minutes ? `${scenarioData.estimated_minutes} min` : ''],
    ].forEach(([label, value]) => {
      if (!value) return;
      const item = document.createElement('div');
      item.innerHTML = `<span>${label}</span><b></b>`;
      item.querySelector('b').textContent = value;
      $('#scenario-meta').append(item);
    });
    $('#scenario-brief').textContent = scenarioData.brief || 'No mission brief is available.';
    const footerEl = $('#scenario-footer');
    if (footerEl) {
      footerEl.textContent = scenarioData.title
        ? `▴ ${scenarioData.title.toUpperCase()}`
        : '▴ INCIDENT RESPONSE SIMULATOR';
    }
    $('#hint-list').replaceChildren();
    $('#next-hint').disabled = !(scenarioData.hints || []).length;

    const fields = $('#report-fields');
    fields.replaceChildren();
    (scenarioData.report_fields || []).forEach((field) => {
      const name = typeof field === 'string' ? field : field.id;
      const labelText = typeof field === 'string'
        ? field.replaceAll('_', ' ')
        : field.label || name.replaceAll('_', ' ');
      const label = document.createElement('label');
      label.className = 'field-label';
      label.textContent = labelText;
      const input = document.createElement('input');
      input.name = name;
      input.autocomplete = 'off';
      input.required = true;
      if (field.placeholder) {
        input.placeholder = field.placeholder;
      }
      label.append(input);
      fields.append(label);
    });
    $('#debrief').replaceChildren();
  };

  const api = async (url, options) => {
    const response = await fetch(url, options);
    if (!response.ok) {
      throw new Error(`Request failed (${response.status})`);
    }
    return response.json();
  };

  const loadScenarios = async () => {
    try {
      const result = await api('/api/scenarios');
      scenariosList = Array.isArray(result) ? result : result.scenarios || [];
      renderIncidentList();
      if (!scenariosList.length) return;
      selectedScenario = scenariosList.some((item) => item.id === selectedScenario)
        ? selectedScenario
        : scenariosList[0].id;
      renderIncidentList();
      renderScenario(scenariosList.find((item) => item.id === selectedScenario));
    } catch (error) {
      $('#scenario-brief').textContent = `Scenario list unavailable: ${error.message}`;
    }
  };

  const selectScenario = (id) => {
    selectedScenario = id;
    const nextUrl = `${location.pathname}?scenario=${encodeURIComponent(selectedScenario)}`;
    history.replaceState(null, '', nextUrl);
    renderScenario(scenariosList.find((item) => item.id === selectedScenario));
    renderIncidentList();
    resetHost();
  };

  // ---- Case-file drawer -------------------------------------------------
  const drawer = $('#incident-drawer');
  const backdrop = $('#drawer-backdrop');
  const openButton = $('#open-incidents');
  let detailScenario = null;
  let backdropTimer;

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  };

  const metaFor = (scenario) => [
    scenario.category,
    scenario.difficulty,
    scenario.estimated_minutes ? `~${scenario.estimated_minutes} min` : '',
  ].filter(Boolean);

  function renderIncidentList() {
    const list = $('#incident-list');
    if (!list) return;
    list.replaceChildren();
    if (!scenariosList.length) {
      list.append(el('li', 'incident-empty', 'No incidents are available right now.'));
      return;
    }
    scenariosList.forEach((scenario, index) => {
      const item = el('li');
      const card = el('button', 'incident-card');
      card.type = 'button';
      const active = scenario.id === selectedScenario;
      card.classList.toggle('active', active);
      const top = el('span', 'incident-card-top');
      top.append(el('span', 'case-no', `CASE ${String(index + 1).padStart(3, '0')}`));
      if (active) top.append(el('span', 'active-stamp', 'ACTIVE'));
      card.append(top, el('span', 'incident-title', scenario.title || scenario.id));
      const meta = el('span', 'incident-meta');
      metaFor(scenario).forEach((value) => meta.append(el('span', 'chip', value)));
      card.append(meta);
      card.addEventListener('click', () => showDetail(scenario));
      item.append(card);
      list.append(item);
    });
  }

  const showList = () => {
    detailScenario = null;
    $('#drawer-detail').hidden = true;
    $('#drawer-list').hidden = false;
    $('#drawer-title').textContent = 'Select an incident';
    const activeCard = drawer.querySelector('.incident-card.active') || drawer.querySelector('.incident-card');
    (activeCard || $('#close-incidents')).focus();
  };

  function showDetail(scenario) {
    detailScenario = scenario;
    $('#drawer-title').textContent = scenario.title || scenario.id;
    const chips = $('#detail-chips');
    chips.replaceChildren();
    metaFor(scenario).forEach((value) => chips.append(el('span', 'chip', value)));
    if (scenario.id === selectedScenario) chips.append(el('span', 'chip chip-active', 'ACTIVE'));
    $('#detail-brief').textContent = scenario.brief || 'No briefing is available for this incident.';
    const objectives = $('#detail-objectives');
    objectives.replaceChildren();
    const fields = scenario.report_fields || [];
    if (!fields.length) {
      objectives.append(el('li', '', 'Investigate the host and document what you find.'));
    }
    fields.forEach((field) => {
      const label = typeof field === 'string'
        ? field.replaceAll('_', ' ')
        : field.label || String(field.id || '').replaceAll('_', ' ');
      const li = el('li');
      li.append(el('span', 'objective-verb', 'Identify: '), document.createTextNode(label));
      objectives.append(li);
    });
    const begin = $('#detail-begin');
    begin.textContent = scenario.id === selectedScenario ? 'Resume Investigation' : 'Begin Investigation';
    $('#drawer-list').hidden = true;
    $('#drawer-detail').hidden = false;
    drawer.querySelector('.folder-body').scrollTop = 0;
    begin.focus();
  }

  const isDrawerOpen = () => drawer.classList.contains('open');

  const openDrawer = () => {
    clearTimeout(backdropTimer);
    backdrop.hidden = false;
    drawer.setAttribute('aria-hidden', 'false');
    openButton.setAttribute('aria-expanded', 'true');
    renderIncidentList();
    requestAnimationFrame(() => {
      backdrop.classList.add('open');
      drawer.classList.add('open');
      showList();
    });
  };

  const closeDrawer = () => {
    if (!isDrawerOpen()) return;
    drawer.classList.remove('open');
    backdrop.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
    openButton.setAttribute('aria-expanded', 'false');
    backdropTimer = setTimeout(() => { backdrop.hidden = true; }, 300);
    term.focus();
  };

  openButton.addEventListener('click', () => (isDrawerOpen() ? closeDrawer() : openDrawer()));
  $('#close-incidents').addEventListener('click', closeDrawer);
  backdrop.addEventListener('click', closeDrawer);
  $('#detail-back').addEventListener('click', showList);
  $('#detail-begin').addEventListener('click', () => {
    const scenario = detailScenario;
    if (scenario && scenario.id !== selectedScenario) {
      selectScenario(scenario.id);
    }
    closeDrawer();
  });

  document.addEventListener('keydown', (event) => {
    if (!isDrawerOpen()) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      closeDrawer();
      return;
    }
    if (event.key === 'Tab') {
      const focusable = [...drawer.querySelectorAll('button:not([disabled])')]
        .filter((node) => node.offsetParent !== null);
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && (document.activeElement === first || !drawer.contains(document.activeElement))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (document.activeElement === last || !drawer.contains(document.activeElement))) {
        event.preventDefault();
        first.focus();
      }
    }
  }, true);

  $('#reset-host').addEventListener('click', resetHost);

  $('#toggle-console').addEventListener('click', (event) => {
    const hidden = document.body.classList.toggle('console-hidden');
    event.currentTarget.textContent = hidden ? 'Show Console' : 'Hide Console';
    event.currentTarget.setAttribute('aria-expanded', String(!hidden));
    requestAnimationFrame(() => {
      fit.fit();
      sendResize();
    });
  });

  document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((item) => {
        const active = item === tab;
        item.classList.toggle('active', active);
        item.setAttribute('aria-selected', String(active));
      });
      document.querySelectorAll('.tab-panel').forEach((panel) => {
        const active = panel.id === tab.dataset.panel;
        panel.hidden = !active;
        panel.classList.toggle('active', active);
      });
    });
  });

  $('#next-hint').addEventListener('click', () => {
    const hints = scenarioData?.hints || [];
    if (hintCount >= hints.length) return;
    const hint = hints[hintCount++];
    const item = document.createElement('li');
    item.textContent = typeof hint === 'string'
      ? hint
      : `${hint.title ? `${hint.title}: ` : ''}${hint.body || ''}`;
    $('#hint-list').append(item);
    if (hintCount >= hints.length) {
      $('#next-hint').disabled = true;
    }
  });

  $('#report-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type=submit]');
    if (!sessionId || socket?.readyState !== WebSocket.OPEN) {
      $('#debrief').textContent = 'Active host session required — click Reset Host to reconnect before submitting.';
      return;
    }
    button.disabled = true;
    $('#debrief').textContent = 'Evaluating report…';
    const answers = Object.fromEntries(new FormData(event.currentTarget).entries());
    try {
      const result = await api('/api/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId, answers }),
      });
      renderDebrief(result);
    } catch (error) {
      $('#debrief').textContent = `Report could not be evaluated: ${error.message}`;
    } finally {
      button.disabled = false;
    }
  });

  function renderDebrief(result) {
    const root = $('#debrief');
    root.replaceChildren();
    const heading = document.createElement('h2');
    heading.textContent = result.passed ? 'After-Action Debrief · Passed' : 'After-Action Debrief';
    heading.className = result.passed ? 'passed' : 'failed';
    root.append(heading);

    const score = document.createElement('p');
    score.textContent = `Score: ${result.score ?? 0} / ${result.maxScore ?? result.max_score ?? 0}`;
    root.append(score);

    if (result.summary) {
      const summary = document.createElement('p');
      summary.textContent = result.summary;
      root.append(summary);
    }

    const checks = document.createElement('ul');
    (result.checks || []).forEach((check) => {
      const li = document.createElement('li');
      const ok = typeof check === 'object' ? Boolean(check.passed) : false;
      const label = typeof check === 'string' ? check : (check.label || check.name || '');
      const detail = typeof check === 'object' && check.detail ? check.detail : '';
      li.textContent = `${ok ? '✓' : '✗'} ${label}${label && detail ? ' — ' : ''}${detail}`;
      checks.append(li);
    });
    root.append(checks);

    (result.collateralDamage || result.collateral_damage || []).forEach((warning) => {
      const item = document.createElement('p');
      item.className = 'warning';
      const text = typeof warning === 'string'
        ? warning
        : warning.message || warning.description || JSON.stringify(warning);
      item.textContent = `Collateral damage: ${text}`;
      root.append(item);
    });
  }

  term.onData((data) => {
    if (socket?.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: 'input', data }));
    }
  });

  window.addEventListener('resize', () => {
    fit.fit();
    sendResize();
  });

  term.onResize(({ cols, rows }) => {
    if (socket?.readyState === WebSocket.OPEN && cols > 0 && rows > 0) {
      socket.send(JSON.stringify({ type: 'resize', cols, rows }));
    }
  });

  const hadScenarioParam = new URLSearchParams(location.search).has('scenario');
  loadScenarios().finally(() => {
    connect();
    if (!hadScenarioParam) openDrawer();
  });

  window.addEventListener('beforeunload', () => {
    manuallyClosed = true;
    clearTimeout(reconnectTimer);
    socket?.close();
  });

  setTimeout(() => { if (!isDrawerOpen()) term.focus(); }, 80);
})();
