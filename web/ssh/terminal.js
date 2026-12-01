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

method.addEventListener('change', () => {
  const key = method.value === 'key';
  byId('key-fields').hidden = !key;
  byId('password-field').hidden = key;
  byId('key').disabled = byId('passphrase').disabled = !key;
  byId('key').required = key;
  byId('password').disabled = key;
  byId('password').required = !key;
  clearCredentials();
});

forget.addEventListener('click', () => {
  try { localStorage.removeItem(pinKey); }
  catch { /* No stored key to remove. */ }
  forget.hidden = true;
  setStatus('下次连接时需核对 SSH 主机指纹');
});

disconnect.addEventListener('click', () => socket?.close());
byId('confirm').addEventListener('click', () => {
  if (socket?.readyState !== WebSocket.OPEN || !verifiedKey) return;
  socket.send(JSON.stringify({ type: 'confirm', fingerprint: verifiedKey }));
  trust.hidden = true;
  setStatus('正在登录 SSH');
});

login.addEventListener('submit', event => {
  event.preventDefault();
  if (!secure || socket) return;
  fit.fit();
  terminal.reset();
  connected = false;
  verifiedKey = '';
  connect.disabled = true;
  disconnect.hidden = false;
  forget.hidden = true;
  setStatus('正在建立探针连接');
  const request = {
    type: 'login', user: byId('user').value.trim(), fingerprint: savedKey(), ...size(),
  };
  if (method.value === 'password') request.password = byId('password').value;
  else {
    request.private_key = byId('key').value;
    request.passphrase = byId('passphrase').value;
  }
  clearCredentials();
  const path = 'wss://' + location.host + '/api/nodes/' + nodePath + '/ssh/socket';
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
        trust.hidden = login.hidden = true;
        setStatus('已通过探针连接 SSH');
        fit.fit();
        terminal.focus();
        break;
      case 'error':
        setStatus(message.message || 'SSH 会话出错', true);
        break;
    }
  });
  socket.addEventListener('error', () => {
    if (!status.hasAttribute('data-error')) setStatus('无法建立 SSH 连接，请检查面板登录状态和探针在线状态', true);
  });
  socket.addEventListener('close', () => {
    delete request.password;
    delete request.private_key;
    delete request.passphrase;
    connected = false;
    socket = null;
    connect.disabled = login.hidden = false;
    trust.hidden = disconnect.hidden = true;
    forget.hidden = !savedKey();
    if (!status.hasAttribute('data-error')) setStatus('SSH 会话已断开');
  }, { once: true });
});

terminal.onData(data => {
  if (!connected || socket?.readyState !== WebSocket.OPEN) return;
  const bytes = encoder.encode(data);
  if (socket.bufferedAmount + bytes.length > 1024 * 1024) {
    setStatus('SSH 输入积压，连接已断开', true);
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
forget.hidden = !savedKey();
if (secure) connect.disabled = false;
else setStatus('请通过面板的 HTTPS 地址打开 SSH 终端', true);
