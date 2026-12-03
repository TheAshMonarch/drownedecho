(() => {
  const status = (name, state) => {
    document.body.className = name;
    const label = document.getElementById('status-label');
    const session = document.getElementById('session-state');
    if (label) label.textContent = state;
    if (session) session.textContent = state;
  };

  const container = document.getElementById('terminal');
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
    fontSize: 14,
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

  const sendResize = () => {
    if (socket?.readyState === WebSocket.OPEN && term.cols > 0 && term.rows > 0) {
      socket.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    }
  };

  const connect = () => {
    const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
    socket = new WebSocket(`${scheme}//${location.host}/ws`);
    status('', 'CONNECTING');

    socket.onopen = () => {
      status('connected', 'CONNECTED');
      fit.fit();
      sendResize();
    };

    socket.onmessage = (event) => {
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
      } else if (frame.type === 'status') {
        if (frame.data === 'connected') {
          status('connected', 'CONNECTED');
        } else if (frame.data === 'closed') {
          status('disconnected', 'SESSION CLOSED');
        }
      }
    };

    socket.onclose = () => {
      if (!manuallyClosed) {
        status('disconnected', 'RECONNECTING');
        reconnectTimer = setTimeout(connect, 1800);
      }
    };

    socket.onerror = () => status('disconnected', 'LINK ERROR');
  };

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

  connect();

  window.addEventListener('beforeunload', () => {
    manuallyClosed = true;
    clearTimeout(reconnectTimer);
    socket?.close();
  });

  setTimeout(() => term.focus(), 80);
})();
