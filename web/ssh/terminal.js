'use strict';

const byId = id => document.getElementById(id);
const login = byId('login');
const method = byId('method');
const connect = byId('connect');
const disconnect = byId('disconnect');
const forget = byId('forget');
const status = byId('status');
const trust = byId('trust');
const fingerprint = byId('fingerprint');
const frame = byId('terminal');
const nodePath = location.pathname.split('/')[2];
const pinKey = 'nodeloom:ssh-host-key:' + nodePath;
const secure = location.protocol === 'https:';
const direct = document.body.dataset.mode === 'terminal';
const label = direct ? '在线终端' : 'SSH 终端';

const terminal = new Terminal({
  cursorBlink: true,
  fontFamily: 'ui-monospace, SFMono-Regular, Consolas, monospace',
  fontSize: 14,
  scrollback: 3000,
  allowProposedApi: false,
  theme: { background: '#ffffff', foreground: '#172640', cursor: '#2854d5', selectionBackground: '#dae6ff' },
});
const fit = new FitAddon.FitAddon();
terminal.loadAddon(fit);
terminal.open(frame);
// Terminal output must never write to the browser clipboard.
terminal.parser.registerOscHandler(52, () => true);
new ResizeObserver(() => requestAnimationFrame(() => fit.fit())).observe(frame);
const encoder = new TextEncoder();
let socket = null;
let connected = false;
let verifiedKey = '';

function setStatus(message, failed = false) {
  status.textContent = message;
  status.toggleAttribute('data-error', failed);
}

function savedKey() {
  try { return localStorage.getItem(pinKey) || ''; }
  catch { return ''; }
}

function rememberKey(key) {
  try { localStorage.setItem(pinKey, key); }
  catch { /* Private browsing may disable storage. */ }
}

function size() {
  return { rows: Math.min(256, terminal.rows), cols: Math.min(512, terminal.cols) };
}

function clearCredentials() {
  for (const id of ['password', 'key', 'passphrase']) byId(id).value = '';
}

method?.addEventListener('change', () => {
  const key = method.value === 'key';
  byId('key-fields').hidden = !key;
  byId('password-field').hidden = key;
  byId('key').disabled = byId('passphrase').disabled = !key;
  byId('key').required = key;
  byId('password').disabled = key;
  byId('password').required = !key;
  clearCredentials();
});

forget?.addEventListener('click', () => {
  try { localStorage.removeItem(pinKey); }
  catch { /* No stored key to remove. */ }
  forget.hidden = true;
  setStatus('下次连接时需核对 SSH 主机指纹');
});

disconnect.addEventListener('click', () => socket?.close());
byId('confirm')?.addEventListener('click', () => {
  if (socket?.readyState !== WebSocket.OPEN || !verifiedKey) return;
  socket.send(JSON.stringify({ type: 'confirm', fingerprint: verifiedKey }));
  trust.hidden = true;
  setStatus('正在登录 SSH');
});

login?.addEventListener('submit', event => {
  event.preventDefault();
  const credentials = { user: byId('user').value.trim(), fingerprint: savedKey() };
  if (method.value === 'password') credentials.password = byId('password').value;
  else {
    credentials.private_key = byId('key').value;
    credentials.passphrase = byId('passphrase').value;
  }
  clearCredentials();
  openConsole(credentials);
});

function openConsole(request = {}) {
  if (!secure || socket) return;
  fit.fit();
  terminal.reset();
  connected = false;
  verifiedKey = '';
  connect.disabled = true;
  if (direct) connect.hidden = true;
  disconnect.hidden = false;
  if (forget) forget.hidden = true;
  setStatus('正在建立探针连接');
  request.type = direct ? 'start' : 'login';
  Object.assign(request, size());
  const path = 'wss://' + location.host + '/api/nodes/' + nodePath + (direct ? '/terminal/socket' : '/ssh/socket');
  socket = new WebSocket(path);
  socket.binaryType = 'arraybuffer';
  socket.addEventListener('open', () => {
    socket.send(JSON.stringify(request));
    delete request.password;
    delete request.private_key;
    delete request.passphrase;
  }, { once: true });
  socket.addEventListener('message', event => {
    if (typeof event.data !== 'string') {
      terminal.write(new Uint8Array(event.data));
      return;
    }
    const message = JSON.parse(event.data);
    switch (message.type) {
      case 'fingerprint':
        if (direct) break;
        verifiedKey = message.fingerprint;
        fingerprint.textContent = verifiedKey;
        trust.hidden = false;
        login.hidden = true;
        setStatus('等待确认 SSH 主机指纹');
        byId('confirm').focus();
        break;
      case 'connected':
        if (verifiedKey) rememberKey(verifiedKey);
        connected = true;
        if (login) trust.hidden = login.hidden = true;
        setStatus(direct ? '已通过探针进入终端' : '已通过探针连接 SSH');
        fit.fit();
        terminal.focus();
        break;
      case 'error':
        setStatus(message.message || label + '会话出错', true);
        break;
    }
  });
  socket.addEventListener('error', () => {
    if (!status.hasAttribute('data-error')) setStatus('无法连接' + label + '，请检查面板登录状态和探针在线状态', true);
  });
  socket.addEventListener('close', () => {
    delete request.password;
    delete request.private_key;
    delete request.passphrase;
    connected = false;
    socket = null;
    connect.disabled = false;
    disconnect.hidden = true;
    if (direct) connect.hidden = false;
    else {
      login.hidden = false;
      trust.hidden = true;
      forget.hidden = !savedKey();
    }
    if (!status.hasAttribute('data-error')) setStatus(label + '已断开');
  }, { once: true });
}

terminal.onData(data => {
  if (!connected || socket?.readyState !== WebSocket.OPEN) return;
  const bytes = encoder.encode(data);
  if (socket.bufferedAmount + bytes.length > 1024 * 1024) {
    setStatus('终端输入积压，连接已断开', true);
    socket.close();
    return;
  }
  for (let offset = 0; offset < bytes.length; offset += 32768) {
    socket.send(bytes.subarray(offset, offset + 32768));
  }
});
terminal.onResize(() => {
  if (connected && socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: 'resize', ...size() }));
});
window.addEventListener('pagehide', () => socket?.close());
if (forget) forget.hidden = !savedKey();
if (direct) connect.addEventListener('click', () => openConsole());
if (secure) {
  connect.disabled = false;
  if (direct) openConsole();
} else setStatus('请通过面板的 HTTPS 地址打开' + label, true);
