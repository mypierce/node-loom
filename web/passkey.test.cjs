const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const vm = require('node:vm');

const script = readFileSync(require('node:path').join(__dirname, 'dashboard', 'dashboard.js'), 'utf8');
const passkey = { id: 'device', name: '测试设备', created_at: 1700000000, last_used_at: 0 };
const bytes = Uint8Array.of(255, 254, 128, 0, 42);
const encoded = Buffer.from(bytes).toString('base64url');

function setup() {
  const window = { isSecureContext: true, PublicKeyCredential: class {}, confirm: () => true };
  const location = { hostname: 'panel.example', protocol: 'https:' };
  const navigator = { credentials: { get() {}, create() {} } };
  let dashboard;
  const context = vm.createContext({
    window, location, navigator, atob, btoa, DOMException, URLSearchParams,
    document: { addEventListener: (_, callback) => callback() },
    Alpine: { data: (_, factory) => { dashboard = factory(); } },
  });
  vm.runInContext(script, context, { filename: 'dashboard.js' });
  const dialog = {
    open: false,
    showModal() { this.open = true; },
    close() { this.open = false; dashboard.mode = ''; },
  };
  const input = { focus() {} };
  Object.assign(dashboard, {
    $refs: { dialog, password: input, passkeyName: input },
    $nextTick: callback => callback(),
    refresh: async () => {},
  });
  return { dashboard, navigator, location, window, context };
}

function credential(response) {
  return {
    id: encoded, rawId: bytes.buffer, type: 'public-key', authenticatorAttachment: 'platform',
    getClientExtensionResults: () => ({}),
    response: { clientDataJSON: bytes.buffer, ...response },
  };
}

test('the dashboard converts binary WebAuthn options and response fields', () => {
  const { context } = setup();
  context.encoded = encoded;
  assert.equal(vm.runInContext('toBase64url(fromBase64url(encoded))', context), encoded);
  const { publicKey } = vm.runInContext(`passkeyOptions({ publicKey: {
    challenge: encoded, user: { id: encoded },
    allowCredentials: [{ id: encoded }], excludeCredentials: [{ id: encoded }]
  } })`, context);
  for (const field of [publicKey.challenge, publicKey.user.id, publicKey.allowCredentials[0].id, publicKey.excludeCredentials[0].id]) {
    assert.deepEqual(new Uint8Array(field), bytes);
  }
  context.credential = credential({ authenticatorData: bytes.buffer, signature: bytes.buffer, userHandle: null });
  const result = vm.runInContext('passkeyResponse(credential)', context);
  assert.equal(result.rawId, encoded);
  assert.equal(result.response.clientDataJSON, encoded);
  assert.equal(result.response.authenticatorData, encoded);
  assert.equal(result.response.signature, encoded);
  assert.equal('userHandle' in result.response, false);
});

test('the installation command propagates a download failure without running sudo', () => {
  const { dashboard } = setup();
  dashboard.settings = { panel_external_url: 'https://panel.example.test' };
  const command = dashboard.installCommand({ token: 'fixture' });
  assert.match(command, /https:\/\/panel\.example\.test\/install\.sh\?token=fixture/);
  const result = spawnSync('sh', ['-c', `curl() { return 7; }; sudo() { echo 'unexpected sudo'; }; ${command}`], { encoding: 'utf8' });
  assert.equal(result.status, 7);
  assert.equal(result.stdout, '');
});

test('a root console can run the downloaded installer without sudo', () => {
  const { dashboard } = setup();
  dashboard.settings = { panel_external_url: 'https://panel.example.test' };
  const command = dashboard.installCommand({ token: 'fixture' });
  const mocks = `curl() { while [ "$1" != '-o' ]; do shift; done; echo 'echo fixture-installed' > "$2"; }
id() { echo 0; }
sudo() { return 99; }`;
  const result = spawnSync('sh', ['-c', mocks + '\n' + command], { encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), 'fixture-installed');
});

test('login reads the public count, reports cancellation, and shares the password success flow', async () => {
  const { dashboard, navigator } = setup();
  const calls = [];
  dashboard.request = async (path, method, input) => {
    calls.push([path, method]);
    switch (path) {
      case '/api/auth/status': return { authenticated: false, passkey_count: 1 };
      case '/api/login/passkey/begin': return { challenge_id: 'login', options: { publicKey: { challenge: encoded } } };
      case '/api/login/passkey/finish':
        assert.equal(input.challenge_id, 'login');
        assert.equal(input.credential.response.userHandle, encoded);
        return null;
      case '/api/login':
        assert.equal(input.password, 'password');
        return null;
      default: assert.fail('Unexpected path ' + path);
    }
  };
  dashboard.show('login');
  await new Promise(setImmediate);
  assert.equal(dashboard.passkeyCount, 1);
  assert.equal(dashboard.passkeyUnavailable, '');

  navigator.credentials.get = async () => { throw new DOMException('cancelled', 'NotAllowedError'); };
  await dashboard.loginWithPasskey();
  assert.match(dashboard.dialogError, /取消/);
  assert.equal(dashboard.auth, false);
  assert.equal(dashboard.busy, false);
  assert.deepEqual(calls, [['/api/auth/status', undefined], ['/api/login/passkey/begin', 'POST']]);

  navigator.credentials.get = async options => {
    assert.deepEqual(new Uint8Array(options.publicKey.challenge), bytes);
    return credential({ userHandle: bytes.buffer, authenticatorData: bytes.buffer, signature: bytes.buffer });
  };
  dashboard.password = 'unused';
  await dashboard.loginWithPasskey();
  assert.equal(dashboard.auth, true);
  assert.equal(dashboard.password, '');
  assert.equal(dashboard.dialogError, '');
  assert.equal(dashboard.$refs.dialog.open, false);
  assert.deepEqual(calls.at(-1), ['/api/login/passkey/finish', 'POST']);

  dashboard.requireLogin();
  dashboard.password = 'password';
  await dashboard.login();
  assert.equal(dashboard.auth, true);
  assert.equal(dashboard.password, '');
  assert.deepEqual(calls.at(-1), ['/api/login', 'POST']);
});

test('management registers and deletes a passkey and explains unsupported contexts', async () => {
  const { dashboard, navigator, window, location } = setup();
  dashboard.auth = true;
  const calls = [];
  dashboard.request = async (path, method, input) => {
    calls.push([path, method]);
    switch (path) {
      case '/api/passkeys': return [];
      case '/api/passkeys/register/begin':
        assert.equal(input.name, passkey.name);
        return { challenge_id: 'register', options: { publicKey: { challenge: encoded, user: { id: encoded } } } };
      case '/api/passkeys/register/finish':
        assert.equal(input.challenge_id, 'register');
        assert.equal(input.credential.response.attestationObject, encoded);
        assert.equal(input.credential.response.transports[0], 'internal');
        return passkey;
      case '/api/passkeys/device': return null;
      default: assert.fail('Unexpected path ' + path);
    }
  };
  navigator.credentials.create = async options => {
    assert.deepEqual(new Uint8Array(options.publicKey.user.id), bytes);
    return credential({ attestationObject: bytes.buffer, getTransports: () => ['internal'] });
  };
  await dashboard.openPasskeys();
  assert.equal(dashboard.mode, 'passkeys');
  assert.equal(dashboard.passkeys.length, 0);

  dashboard.passkeyName = passkey.name;
  location.hostname = '127.0.0.1';
  location.protocol = 'http:';
  assert.match(dashboard.passkeyUnavailable, /localhost/);
  await dashboard.registerPasskey();
  assert.equal(calls.length, 1);

  location.hostname = '192.168.0.2';
  window.isSecureContext = false;
  assert.match(dashboard.passkeyUnavailable, /HTTPS/);
  location.hostname = 'localhost';
  window.isSecureContext = true;
  assert.equal(dashboard.passkeyUnavailable, '');
  await dashboard.registerPasskey();
  assert.equal(dashboard.passkeyName, '');
  assert.equal(dashboard.passkeyCount, 1);
  assert.equal(dashboard.passkeys[0], passkey);

  window.confirm = () => false;
  await dashboard.removePasskey(passkey);
  assert.equal(dashboard.passkeyCount, 1);
  window.confirm = () => true;
  await dashboard.removePasskey(passkey);
  assert.equal(dashboard.passkeys.length, 0);
  assert.equal(dashboard.passkeyCount, 0);
  assert.deepEqual(calls.at(-1), ['/api/passkeys/device', 'DELETE']);
});
