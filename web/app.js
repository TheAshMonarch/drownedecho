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
  const hadScenarioParam = new URLSearchParams(location.search).has('scenario');
  let selectedScenario = new URLSearchParams(location.search).get('scenario') || '';
  let scenariosList = [];
  let sessionId = '';
  let scenarioData = null;
  let hintCount = 0;

  // ---- Mission timer ----------------------------------------------------
  const timerEl = $('#mission-timer');
  let timerInterval = null;
  let timerStartedAt = 0;
  let timerAccumMs = 0;
  let timerFrozen = false;
  let timerPausedForIntro = !hadScenarioParam;

  const formatTime = (totalSeconds) => {
    const safe = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const mins = Math.floor(safe / 60);
    const secs = safe % 60;
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  };

  const getElapsedSeconds = () => {
    const runningMs = timerStartedAt ? (Date.now() - timerStartedAt) : 0;
    return Math.max(0, Math.floor((timerAccumMs + runningMs) / 1000));
  };

  const updateTimerDisplay = () => {
    if (!timerEl) return;
    timerEl.textContent = formatTime(getElapsedSeconds());
    timerEl.classList.toggle('solved', timerFrozen);
    timerEl.classList.toggle('paused', !timerFrozen && !timerStartedAt);
  };

  const startTimer = () => {
    if (timerFrozen) return;
    if (!timerStartedAt) {
      timerStartedAt = Date.now();
    }
    if (!timerInterval) {
      timerInterval = setInterval(updateTimerDisplay, 500);
    }
    updateTimerDisplay();
  };

  const freezeTimer = () => {
    if (!timerFrozen) {
      if (timerStartedAt) {
        timerAccumMs += Date.now() - timerStartedAt;
        timerStartedAt = 0;
      }
      timerFrozen = true;
      clearInterval(timerInterval);
      timerInterval = null;
      updateTimerDisplay();
    }
    return getElapsedSeconds();
  };

  const resetTimer = ({ start = true } = {}) => {
    clearInterval(timerInterval);
    timerInterval = null;
    timerStartedAt = 0;
    timerAccumMs = 0;
    timerFrozen = false;
    updateTimerDisplay();
    if (start) {
      startTimer();
    }
  };

  // ---- Saved progress (localStorage) ------------------------------------
  const PROGRESS_KEY = 'eotd_progress_v1';

  const loadProgress = () => {
    try {
      const raw = localStorage.getItem(PROGRESS_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  };

  const saveProgress = (map) => {
    try {
      localStorage.setItem(PROGRESS_KEY, JSON.stringify(map));
    } catch {
      // Ignore storage errors (private browsing / blocked storage)
    }
  };

  let progressMap = loadProgress();

  const updateProgressUI = () => {
    const total = scenariosList.length;
    const solved = scenariosList.filter((item) => progressMap[item.id]?.passed).length;
    const allSolved = total > 0 && solved === total;

    const badge = $('#incidents-progress');
    if (badge) {
      badge.hidden = total === 0;
      badge.textContent = `${solved}/${total}`;
      badge.classList.toggle('all-solved', allSolved);
    }

    const drawerProgress = $('#drawer-progress');
    if (drawerProgress) {
      drawerProgress.hidden = total === 0;
      drawerProgress.classList.toggle('all-solved', allSolved);
      const pct = total > 0 ? Math.round((solved / total) * 100) : 0;
      const textEl = $('#drawer-progress-text');
      const pctEl = $('#drawer-progress-pct');
      const fillEl = $('#drawer-progress-fill');
      if (textEl) textEl.textContent = `${solved} / ${total} INCIDENTS RESOLVED`;
      if (pctEl) pctEl.textContent = `${pct}%`;
      if (fillEl) fillEl.style.width = `${total > 0 ? (solved / total) * 100 : 0}%`;
    }
  };

  const recordSolved = (scenarioId, { elapsedSec, score, maxScore, hintsUsed, collateralCount }) => {
    if (!scenarioId) return;
    const prev = progressMap[scenarioId];
    const hasPrev = Boolean(prev && prev.passed && typeof prev.bestTimeSec === 'number');
    const isFaster = !hasPrev || elapsedSec < prev.bestTimeSec;
    const isTieBetterHints = hasPrev && elapsedSec === prev.bestTimeSec && hintsUsed < (prev.hintsUsed ?? Infinity);

    const next = (isFaster || isTieBetterHints)
      ? {
          passed: true,
          bestTimeSec: elapsedSec,
          score,
          maxScore,
          hintsUsed,
          collateralCount,
          completedAt: new Date().toISOString(),
        }
      : {
          ...prev,
          passed: true,
        };

    progressMap = { ...progressMap, [scenarioId]: next };
    saveProgress(progressMap);
    updateProgressUI();
    renderIncidentList();
  };

  const copyToClipboard = async (text) => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall through to textarea fallback
      }
    }
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.top = '-9999px';
    area.style.left = '-9999px';
    document.body.append(area);
    area.select();
    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }
    area.remove();
    return copied;
  };

  const findNextScenario = () => {
    const others = scenariosList.filter((item) => item.id !== selectedScenario);
    if (!others.length) return null;
    const firstUnsolved = others.find((item) => !progressMap[item.id]?.passed);
    if (firstUnsolved) return firstUnsolved;
    const currentIdx = scenariosList.findIndex((item) => item.id === selectedScenario);
    return currentIdx >= 0
      ? scenariosList[(currentIdx + 1) % scenariosList.length]
      : others[0];
  };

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
    timerPausedForIntro = false;
    resetTimer({ start: true });
    manuallyClosed = false;
    connect();
    term.focus();
  };

  const renderScenario = (scenario) => {
    scenarioData = scenario || {};
    hintCount = 0;
    resetTimer({ start: !timerPausedForIntro });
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
    timerPausedForIntro = false;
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
    updateProgressUI();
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
      const record = progressMap[scenario.id];
      const solved = Boolean(record && record.passed);
      card.classList.toggle('active', active);
      card.classList.toggle('solved', solved);
      const top = el('span', 'incident-card-top');
      top.append(el('span', 'case-no', `CASE ${String(index + 1).padStart(3, '0')}`));
      if (solved || active) {
        const stamps = el('span', 'card-stamps');
        if (solved) stamps.append(el('span', 'solved-stamp', 'RESOLVED'));
        if (active) stamps.append(el('span', 'active-stamp', 'ACTIVE'));
        top.append(stamps);
      }
      card.append(top, el('span', 'incident-title', scenario.title || scenario.id));
      const meta = el('span', 'incident-meta');
      metaFor(scenario).forEach((value) => meta.append(el('span', 'chip', value)));
      if (solved) {
        meta.append(el('span', 'chip chip-solved', `✓ ${formatTime(record.bestTimeSec ?? 0)}`));
        if (record.hintsUsed === 0) {
          meta.append(el('span', 'chip chip-clean', '0 HINTS'));
        }
      }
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
    const record = progressMap[scenario.id];
    if (record && record.passed) {
      chips.append(el('span', 'chip chip-solved', `✓ RESOLVED · ${formatTime(record.bestTimeSec ?? 0)}`));
    }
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

  const openDrawer = (targetScenario = null) => {
    clearTimeout(backdropTimer);
    backdrop.hidden = false;
    drawer.setAttribute('aria-hidden', 'false');
    openButton.setAttribute('aria-expanded', 'true');
    renderIncidentList();
    requestAnimationFrame(() => {
      backdrop.classList.add('open');
      drawer.classList.add('open');
      if (targetScenario && targetScenario.id) {
        showDetail(targetScenario);
      } else {
        showList();
      }
    });
  };

  const closeDrawer = () => {
    if (!isDrawerOpen()) return;
    drawer.classList.remove('open');
    backdrop.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
    openButton.setAttribute('aria-expanded', 'false');
    backdropTimer = setTimeout(() => { backdrop.hidden = true; }, 300);
    if (timerPausedForIntro) {
      timerPausedForIntro = false;
      if (scenarioData) {
        startTimer();
      }
    }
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

    const passed = Boolean(result.passed);
    const elapsedSec = passed ? freezeTimer() : getElapsedSeconds();
    const elapsedStr = formatTime(elapsedSec);
    const scoreVal = result.score ?? 0;
    const maxScoreVal = result.maxScore ?? result.max_score ?? 0;
    const checkItems = Array.isArray(result.checks) ? result.checks : [];
    const collateralItems = result.collateralDamage || result.collateral_damage || [];
    const collateralCount = collateralItems.length;

    if (passed) {
      recordSolved(selectedScenario, {
        elapsedSec,
        score: scoreVal,
        maxScore: maxScoreVal,
        hintsUsed: hintCount,
        collateralCount,
      });
    }

    const heading = document.createElement('h2');
    heading.textContent = passed ? 'After-Action Debrief · Passed' : 'After-Action Debrief';
    heading.className = passed ? 'passed' : 'failed';
    root.append(heading);

    const checkGrid = checkItems
      .map((check) => (typeof check === 'object' && check && check.passed ? '🟩' : '🟥'))
      .join('');
    const passedChecks = checkItems.filter((check) => typeof check === 'object' && check && check.passed).length;
    const scenarioTitle = scenarioData?.title || selectedScenario || 'Incident';
    const shareUrl = `${location.origin}${location.pathname}?scenario=${encodeURIComponent(selectedScenario)}`;
    const statusLabel = passed ? 'RESOLVED' : 'IN PROGRESS';
    const checksLine = checkGrid ? `${checkGrid} (${scoreVal}/${maxScoreVal})` : `(${scoreVal}/${maxScoreVal})`;
    const scorecardText = [
      'Echoes of the Drowned — SOC Triage',
      scenarioTitle,
      `Status: ${statusLabel} | Time: ${elapsedStr} | Hints: ${hintCount} | Collateral: ${collateralCount}`,
      `Checks: ${checksLine}`,
      shareUrl,
    ].join('\n');

    const scorecard = el('div', passed ? 'scorecard passed-card' : 'scorecard');
    const stats = el('div', 'scorecard-stats');
    [
      ['Time', elapsedStr],
      ['Score', `${scoreVal}/${maxScoreVal}`],
      ['Hints', String(hintCount)],
      ['Collateral', String(collateralCount)],
    ].forEach(([label, value]) => {
      const pill = el('div', 'scorecard-stat');
      pill.append(el('span', '', label), el('b', '', value));
      stats.append(pill);
    });
    scorecard.append(stats);

    if (checkGrid) {
      const gridEl = el('div', 'scorecard-grid', checkGrid);
      gridEl.setAttribute('aria-label', `${passedChecks} of ${checkItems.length} checks passed`);
      scorecard.append(gridEl);
    }

    const actions = el('div', 'scorecard-actions');
    const copyBtn = el('button', 'scorecard-btn', 'Copy Scorecard');
    copyBtn.type = 'button';
    let copyResetTimer;
    copyBtn.addEventListener('click', async () => {
      const ok = await copyToClipboard(scorecardText);
      clearTimeout(copyResetTimer);
      copyBtn.textContent = ok ? 'Copied!' : 'Copy Failed';
      copyBtn.classList.toggle('copied', ok);
      copyResetTimer = setTimeout(() => {
        copyBtn.textContent = 'Copy Scorecard';
        copyBtn.classList.remove('copied');
      }, 2000);
    });
    actions.append(copyBtn);

    if (passed) {
      const nextScenario = findNextScenario();
      if (nextScenario) {
        const nextBtn = el('button', 'scorecard-btn primary', 'Next Incident →');
        nextBtn.type = 'button';
        nextBtn.addEventListener('click', () => openDrawer(nextScenario));
        actions.append(nextBtn);
      }
    }

    scorecard.append(actions);
    root.append(scorecard);

    if (result.summary) {
      const summary = document.createElement('p');
      summary.textContent = result.summary;
      root.append(summary);
    }

    const checks = document.createElement('ul');
    checkItems.forEach((check) => {
      const li = document.createElement('li');
      const ok = typeof check === 'object' && check ? Boolean(check.passed) : false;
      const label = typeof check === 'string' ? check : (check.label || check.name || '');
      const detail = typeof check === 'object' && check && check.detail ? check.detail : '';
      li.textContent = `${ok ? '✓' : '✗'} ${label}${label && detail ? ' — ' : ''}${detail}`;
      checks.append(li);
    });
    root.append(checks);

    collateralItems.forEach((warning) => {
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

  loadScenarios().finally(() => {
    connect();
    if (!hadScenarioParam) openDrawer();
  });

  window.addEventListener('beforeunload', () => {
    manuallyClosed = true;
    clearTimeout(reconnectTimer);
    clearInterval(timerInterval);
    timerInterval = null;
    socket?.close();
  });

  setTimeout(() => { if (!isDrawerOpen()) term.focus(); }, 80);
})();
