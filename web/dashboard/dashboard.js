const emptyInbound = () => ({ name: '', protocol: 'vless-reality', listen_port: 443, enabled: true, config_json: {} });

const emptyRoute = () => ({ name: '', mode: 'direct', entry_node_id: '', entry_listen_port: '',
  entry_inbound_id: '', landing_node_id: '', landing_inbound_id: '', entry_type: 'managed',
  entry_external_id: '', landing_type: 'managed', landing_external_id: '', enabled: true, sort_order: 0 });

const emptyExternalSource = () => ({ name: '', url: '', format: 'auto', auto_sync_hours: 0 });
const emptyShare = () => ({ id: '', name: '', route_ids: [], enabled: true, expires_at: 0 });

function fromBase64url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, '='));
  return Uint8Array.from(binary, character => character.charCodeAt(0)).buffer;
}

function toBase64url(buffer) {
  let binary = '';
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function passkeyOptions(options) {
  const publicKey = { ...options.publicKey, challenge: fromBase64url(options.publicKey.challenge) };
  if (publicKey.user) publicKey.user = { ...publicKey.user, id: fromBase64url(publicKey.user.id) };
  for (const key of ['allowCredentials', 'excludeCredentials']) {
    if (publicKey[key]) {
      publicKey[key] = publicKey[key].map(item => ({ ...item, id: fromBase64url(item.id) }));
    }
  }
  return { publicKey };
}

function passkeyResponse(credential) {
  const response = credential.response;
  const encoded = { clientDataJSON: toBase64url(response.clientDataJSON) };
  for (const key of ['attestationObject', 'authenticatorData', 'signature', 'userHandle']) {
    if (response[key] != null) encoded[key] = toBase64url(response[key]);
  }
  if (response.getTransports) encoded.transports = response.getTransports();
  return {
    id: credential.id, rawId: toBase64url(credential.rawId), type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(), response: encoded,
  };
}

function passkeyError(error) {
  return {
    AbortError: 'Passkey 操作已中断，请重试。',
    TimeoutError: 'Passkey 请求超时，请重试。',
    NotAllowedError: 'Passkey 操作已取消、超时，或此设备上没有可用的 Passkey。',
    InvalidStateError: '此 Passkey 可能已绑定，请查看设备列表。',
    NotSupportedError: '当前浏览器或安全密钥不支持所需的 Passkey 功能。',
    SecurityError: '浏览器拒绝了当前地址的 Passkey 请求，请检查面板访问地址。',
  }[error.name] || 'Passkey 操作失败，请重试。';
}

document.addEventListener('alpine:init', () => {
  Alpine.data('dashboard', () => ({
    nodes: [], ready: false, auth: false, busy: false, mode: '', password: '',
    nodeFilter: 'all', nodeQuery: '', expandedNodeID: '',
    pageError: '', dialogError: '', updatedAt: 0, copyStatus: '', poll: null,
    target: null, setup: null, form: {}, generation: 0, refreshing: false,
    serviceNode: null, inbounds: [], servicesLoaded: false, serviceView: 'list',
    draft: emptyInbound(), serviceToDelete: null,
    view: 'nodes', routes: [], routesLoaded: false, routeDraft: emptyRoute(), routeToDelete: null,
    selectedRouteIDs: [], routeBatchAction: '', routeBatchRoutes: [], routeBatchMessage: '',
    routeNameAuto: false, routeExport: null, routeExportStatus: '',
    routeInbounds: [], routeExternalNodes: [], routeExisting: [], routeOptionsLoaded: false, routeSaved: null,
    routeResource: { side: '', nodeID: '' },
    externalSources: [], externalNodes: [], externalLoaded: false,
    externalLinks: '', externalRole: 'landing', sourceDraft: emptyExternalSource(),
    externalStatus: '', externalPending: '', externalDeleteKind: '', externalToDelete: null,
    routeModes: { direct: '直连', relay_realm: 'Realm 透明中转', relay_singbox: 'sing-box 链式中转', client_chain: '客户端链式' },
    routeModeHelp: {
      direct: '客户端直接连接选定的入口端点。',
      relay_realm: '入口主机监听指定端口，并将原始流量转发给落地端点。',
      relay_singbox: '入口主机接收客户端连接，再通过 sing-box 连接落地端点。',
      client_chain: '由 Clash / Mihomo 客户端通过入口连接落地端点。',
    },
    viewTitles: { nodes: '探针总览', routes: '链路编排', external: '外部资源', subscriptions: '订阅中心' },
    settings: null, panelURLDraft: '', settingsStatus: '', subscriptionStatus: '', publishedRoutes: null,
    clashRules: 'cn-split', shareClashRules: 'cn-split',
    enrollRole: 'both', enrollName: '',
    shares: null, shareDraft: emptyShare(), shareExpiry: '', shareRouteID: '', shareRoutes: [], shareRoutesLoaded: false,
    shareTarget: null, shareToken: '', shareCopyStatus: '',
    passkeyCount: 0, passkeyName: '', passkeys: null,

    init() {
      this.refresh();
      this.poll = setInterval(() => this.refresh(), 2000);
    },
    destroy() { clearInterval(this.poll); },
    get nodeFilters() {
      const online = this.nodes.filter(node => node.online).length;
      return [
        { id: 'all', label: '全部主机', count: this.nodes.length, tone: '' },
        { id: 'online', label: '在线', count: online, tone: 'online' },
        { id: 'offline', label: '离线', count: this.nodes.length - online, tone: 'muted' },
        { id: 'error', label: '配置失败', count: this.nodes.filter(node => node.sync_status === 'error').length, tone: 'danger' },
      ];
    },
    get filteredNodes() {
      const query = this.nodeQuery.trim().toLowerCase();
      return this.nodes.filter(node => {
        if (this.nodeFilter === 'online' && !node.online || this.nodeFilter === 'offline' && node.online ||
            this.nodeFilter === 'error' && node.sync_status !== 'error') return false;
        return !query || [node.name, node.public_ipv4, node.public_ipv6, node.local_ipv4, node.override_host, node.tags]
          .some(value => value?.toLowerCase().includes(query));
      });
    },
    get dialogTitle() {
      return { login: '登录面板', 'node-new': '新增节点', 'node-connect': '接入主机',
        edit: this.target ? '编辑主机' : '新增主机', setup: '接入 Agent', install: '安装命令',
        remove: '删除主机', services: '节点服务', 'route-edit': this.routeDraft.id ? '编辑链路' : '新增链路',
        'route-resource': this.routeResource.side === 'landing' ? '新增落地端点' : '新增入口端点', 'route-created': '链路已创建',
        'route-export': '导出节点链接', 'route-remove': '删除链路',
        'route-batch': this.routeBatchAction === 'delete' ? '批量删除链路' : '批量停用链路',
        'external-import': '批量导入单节点', 'external-source': '添加订阅源',
        'external-remove': this.externalDeleteKind === 'source' ? '删除订阅源' : '删除外部节点', 'rotate-sub-token': '重置订阅密钥',
        'share-edit': this.shareDraft.id ? '编辑分享' : '新增分享', 'share-links': '个人订阅链接', 'share-rotate': '更换个人订阅链接',
        enroll: '一键接入新主机', 'rotate-enroll-token': '重置接入密钥', passkeys: 'Passkey 管理' }[this.mode] || '';
    },
    get panelOrigin() { return this.settings?.panel_external_url || location.origin; },
    get agentPanelOrigin() {
      const origin = this.settings?.panel_external_url || '';
      return origin.startsWith('https://') ? origin : '';
    },
    installCommand(params) {
      if (!this.agentPanelOrigin) return '';
      const url = this.agentPanelOrigin + '/install.sh?' + new URLSearchParams(params);
      return `( installer=$(mktemp) && trap 'rm -f -- "$installer"' EXIT && curl -q --proto '=https' --proto-redir '=https' --max-time 30 -fsSL '${url}' -o "$installer" && if [ "$(id -u)" -eq 0 ]; then bash "$installer"; else sudo bash "$installer"; fi )`;
    },
    get enrollCommand() {
      if (!this.settings?.enroll_token) return '';
      const params = { enroll: this.settings.enroll_token, role: this.enrollRole };
      if (this.enrollName) params.name = this.enrollName;
      return this.installCommand(params);
    },
    get setupCommand() {
      if (!this.setup || !this.agentPanelOrigin) return '';
      if (this.mode === 'install') return this.installCommand({ token: this.setup.token });
      return './agent --server ' + this.agentPanelOrigin + ' --token ' + this.setup.token;
    },
    async request(path, method = 'GET', data, timeout = 10000) {
      const options = { method, cache: 'no-store', signal: AbortSignal.timeout(timeout) };
      if (data !== undefined) {
        options.headers = { 'Content-Type': 'application/json' };
        options.body = JSON.stringify(data);
      }
      const response = await fetch(path, options);
      if (!response.ok) {
        const body = await response.json().catch(() => ({}));
        throw Object.assign(new Error(body.error || '请求失败（' + response.status + '）'), { status: response.status });
      }
      return response.status === 204 ? null : response.json();
    },
    async refresh(force = false) {
      if (!force && (this.refreshing || (this.$refs.dialog?.open && this.mode !== 'install') ||
          (this.ready && !this.auth && !this.pageError))) return;
      const generation = ++this.generation;
      this.refreshing = true;
      try {
        const inSubscriptions = this.view === 'subscriptions';
        const inExternal = this.view === 'external';
        const inRoutes = this.view === 'routes';
        const [nodes, routes, settings, publishedRoutes, externalSources, externalNodes, shares] = await Promise.all([
          this.request('/api/nodes/metrics'),
          inRoutes ? this.request('/api/routes') : null,
          inSubscriptions && !this.settings ? this.request('/api/settings') : null,
          inSubscriptions ? this.request('/api/subscription/preview') : null,
          inExternal ? this.request('/api/external-sources') : null,
          inExternal || inRoutes ? this.request('/api/external-nodes') : null,
          inSubscriptions && this.shares === null ? this.request('/api/subscription/shares') : null,
        ]);
        if (generation !== this.generation) return;
        this.nodes = nodes;
        if (routes) {
          this.routes = routes;
          if (this.selectedRouteIDs.length) {
            const available = new Set(routes.map(route => route.id));
            this.selectedRouteIDs = this.selectedRouteIDs.filter(id => available.has(id));
          }
          this.routesLoaded = true;
        }
        if (settings) {
          this.settings = settings;
          this.panelURLDraft = settings.panel_external_url;
        }
        if (publishedRoutes) this.publishedRoutes = publishedRoutes;
        if (shares) this.shares = shares;
        if (externalNodes) this.externalNodes = externalNodes;
        if (externalSources) {
          this.externalSources = externalSources;
          this.externalLoaded = true;
        }
        this.auth = true;
        this.pageError = '';
        this.updatedAt = Date.now();
      } catch (error) {
        if (generation !== this.generation) return;
        if (error.status === 401) this.requireLogin();
        else this.pageError = '无法刷新' + this.viewTitles[this.view] + '数据，正在重试。';
      } finally {
        if (generation === this.generation) {
          this.ready = true;
          this.refreshing = false;
        }
      }
    },
    requireLogin() {
      this.generation++;
      this.refreshing = false;
      this.ready = true;
      this.auth = false;
      this.passkeys = null;
      this.passkeyName = '';
      this.nodes = [];
      this.nodeFilter = 'all';
      this.nodeQuery = '';
      this.expandedNodeID = '';
      this.routes = [];
      this.routesLoaded = false;
      this.selectedRouteIDs = [];
      this.routeBatchMessage = '';
      this.clearSubscriptions();
      this.clearShareDraft();
      this.externalSources = [];
      this.externalNodes = [];
      this.externalLoaded = false;
      this.externalStatus = '';
      this.clearExternalDraft();
      this.view = 'nodes';
      this.clearRouteDraft();
      this.updatedAt = 0;
      this.pageError = '';
      this.setup = null;
      this.clearServices();
      if (this.mode !== 'login') this.show('login');
    },
    show(mode) {
      this.dialogError = '';
      this.mode = mode;
      if (!this.$refs.dialog.open) this.$refs.dialog.showModal();
      if (mode === 'login') this.loadPasskeyCount();
      this.$nextTick(() => {
        if (this.mode === 'login') this.$refs.password.focus();
        if (this.mode === 'edit') this.$refs.name.focus();
        if (this.mode === 'enroll') this.$refs.enrollRole.focus();
        if (this.mode === 'external-import') this.$refs.externalLinks.focus();
        if (this.mode === 'external-source') this.$refs.externalSourceName.focus();
        if (this.mode === 'route-batch') this.$refs.cancelRouteBatch.focus();
        if (this.mode === 'passkeys' && !this.passkeyUnavailable) this.$refs.passkeyName.focus();
      });
    },
    close() {
      if (!this.busy) this.$refs.dialog.close();
    },
    closeActionMenu(menu) {
      if (!this.$refs.dialog.open) menu.querySelector('summary').focus();
      menu.open = false;
    },
    async action(callback, fallback) {
      if (this.busy) return;
      this.busy = true;
      this.dialogError = '';
      try {
        await callback();
      } catch (error) {
        if (error.status === 401 && this.mode !== 'login') this.requireLogin();
        else {
          const message = error.status ? this.errorText(error) : (typeof fallback === 'function' ? fallback(error) : fallback);
          if (this.$refs.dialog.open) this.dialogError = message;
          else this.pageError = message;
        }
      } finally {
        this.busy = false;
      }
    },
    login() {
      return this.action(async () => {
        await this.request('/api/login', 'POST', { password: this.password });
        await this.loggedIn();
      }, '登录失败，请重试。');
    },
    async loggedIn() {
      this.password = '';
      this.$refs.dialog.close();
      this.auth = true;
      await this.refresh(true);
    },
    get passkeyUnavailable() {
      if (location.hostname === '127.0.0.1') {
        return '请将地址中的 127.0.0.1 改为 localhost，保留原端口后再使用 Passkey。';
      }
      if (!window.isSecureContext || (location.protocol !== 'https:' && location.hostname !== 'localhost')) {
        return 'Passkey 需通过 HTTPS 域名或 localhost 访问方可使用。';
      }
      if (!window.PublicKeyCredential || !navigator.credentials?.get || !navigator.credentials?.create) {
        return '当前浏览器不支持 Passkey，可使用管理员密码登录。';
      }
      return '';
    },
    async loadPasskeyCount() {
      const generation = this.generation;
      try {
        const status = await this.request('/api/auth/status');
        if (generation === this.generation && this.mode === 'login') this.passkeyCount = status.passkey_count;
      } catch {
        // The password form remains usable when the status request fails.
      }
    },
    loginWithPasskey() {
      if (this.passkeyUnavailable || !this.passkeyCount) return;
      return this.action(async () => {
        const { challenge_id, options } = await this.request('/api/login/passkey/begin', 'POST');
        const credential = await navigator.credentials.get(passkeyOptions(options));
        if (!credential) throw new DOMException('', 'NotAllowedError');
        await this.request('/api/login/passkey/finish', 'POST', { challenge_id, credential: passkeyResponse(credential) });
        await this.loggedIn();
      }, passkeyError);
    },
    openPasskeys() {
      return this.action(async () => {
        this.passkeys = null;
        this.show('passkeys');
        this.passkeys = await this.request('/api/passkeys');
        this.passkeyCount = this.passkeys.length;
      }, '无法读取已绑定的 Passkey，请重试。');
    },
    registerPasskey() {
      if (this.passkeyUnavailable || !this.passkeyName) return;
      return this.action(async () => {
        const { challenge_id, options } = await this.request('/api/passkeys/register/begin', 'POST', { name: this.passkeyName });
        const credential = await navigator.credentials.create(passkeyOptions(options));
        if (!credential) throw new DOMException('', 'NotAllowedError');
        const passkey = await this.request('/api/passkeys/register/finish', 'POST', { challenge_id, credential: passkeyResponse(credential) });
        this.passkeyName = '';
        this.passkeys = this.passkeys ? [...this.passkeys, passkey] : await this.request('/api/passkeys');
        this.passkeyCount = this.passkeys.length;
      }, passkeyError);
    },
    removePasskey(passkey) {
      if (this.busy || !window.confirm('解绑「' + passkey.name + '」？')) return;
      return this.action(async () => {
        await this.request('/api/passkeys/' + encodeURIComponent(passkey.id), 'DELETE');
        this.passkeys = this.passkeys.filter(item => item.id !== passkey.id);
        this.passkeyCount = this.passkeys.length;
      }, '无法解绑 Passkey，请重试。');
    },
    logout() {
      return this.action(async () => {
        await this.request('/api/logout', 'POST');
        this.requireLogin();
      }, '退出失败，请重试。');
    },
    openEnroll() {
      return this.action(async () => {
        this.settings = await this.request('/api/settings');
        this.copyStatus = '';
        this.enrollName = '';
        this.show('enroll');
      }, '无法获取接入命令。');
    },
    rotateEnrollToken() {
      return this.action(async () => {
        this.settings = await this.request('/api/settings/enroll-token/rotate', 'POST');
        this.copyStatus = '已生成新的接入命令';
        this.show('enroll');
      }, '无法重置接入密钥。');
    },
    async copyEnrollCommand() {
      this.copyStatus = await this.copyField(this.$refs.enrollCommand);
    },
    nodeGeoLabel(node) {
      const code = node.country_code || '';
      const flag = /^[A-Z]{2}$/.test(code)
        ? String.fromCodePoint(...Array.from(code, letter => 0x1F1E6 + letter.charCodeAt(0) - 65))
        : '';
      const label = [[flag, code].filter(Boolean).join(' '), node.isp].filter(Boolean).join(' · ');
      return node.name.includes(label) ? '' : label;
    },
    edit(node = null) {
      this.target = node;
      this.form = { name: node?.name || '', role: node?.role || 'both', region: node?.region || '',
        tags: node?.tags || '', override_host: node?.override_host || '', nat_mode: node?.nat_mode || '' };
      this.show('edit');
    },
    suggestNodeName() {
      return this.action(async () => {
        const node = await this.request('/api/nodes/' + encodeURIComponent(this.target.id) + '/suggested-name');
        this.form.name = node.name;
      }, '无法获取主机名称，请重试。');
    },
    save() {
      return this.action(async () => {
        if (this.target) {
          await this.request('/api/nodes/' + this.target.id, 'PUT', this.form);
          this.$refs.dialog.close();
        } else {
          this.settings = await this.request('/api/settings');
          this.setup = await this.request('/api/nodes', 'POST', this.form);
          this.copyStatus = '';
          this.show('install');
        }
        await this.refresh(true);
      }, '保存失败，请重试。');
    },
    access(node, mode = 'setup') {
      return this.action(async () => {
        const [setup, settings] = await Promise.all([
          this.request('/api/nodes/' + node.id),
          mode === 'install' ? this.request('/api/settings') : null,
        ]);
        this.setup = setup;
        if (settings) this.settings = settings;
        this.copyStatus = '';
        this.show(mode);
      }, '无法获取接入命令。');
    },
    confirmRemoval(node) {
      this.target = node;
      this.show('remove');
    },
    remove() {
      return this.action(async () => {
        await this.request('/api/nodes/' + this.target.id, 'DELETE');
        this.$refs.dialog.close();
        await this.refresh(true);
      }, '删除失败，请重试。');
    },
    openServices(node) {
      this.clearServices();
      this.serviceNode = node;
      this.show('services');
      return this.action(async () => {
        const inbounds = await this.request('/api/nodes/' + node.id + '/inbounds');
        if (this.mode === 'services') {
          this.inbounds = inbounds;
          this.servicesLoaded = true;
        }
      }, '无法加载入站服务。');
    },
    clearServices() {
      this.serviceNode = null;
      this.inbounds = [];
      this.servicesLoaded = false;
      this.backToServices();
    },
    backToServices() {
      this.serviceView = 'list';
      this.draft = emptyInbound();
      this.serviceToDelete = null;
      this.dialogError = '';
    },
    randomServicePort() {
      const used = new Set(this.inbounds.map(inbound => Number(inbound.listen_port)));
      for (let attempt = 0; attempt < 64; attempt++) {
        const port = 20000 + Math.floor(Math.random() * 40000);
        if (!used.has(port)) return port;
      }
      return 20443;
    },
    editService(inbound = null) {
      this.dialogError = '';
      this.serviceView = 'edit';
      if (inbound) {
        this.draft = { ...inbound, config_json: { ...inbound.config_json } };
        this.$nextTick(() => this.$refs.serviceName.focus());
        return;
      }
      const port = this.randomServicePort();
      this.draft = { name: 'VLESS-Reality-' + port, protocol: 'vless-reality', listen_port: port,
        enabled: true, config_json: {} };
      this.$nextTick(() => this.$refs.serviceName.focus());
      return this.generateService(true);
    },
    randomizeNewService() {
      if (this.draft.id) return;
      const port = this.randomServicePort();
      if (!this.draft.name || /^(VLESS-Reality|HY2|SS2022)-\d+$/.test(this.draft.name)) {
        const labels = { 'vless-reality': 'VLESS-Reality', hy2: 'HY2', ss2022: 'SS2022' };
        this.draft.name = (labels[this.draft.protocol] || this.draft.protocol) + '-' + port;
      }
      this.draft.listen_port = port;
      return this.generateService(true);
    },
    changeProtocol(protocol) {
      this.draft.protocol = protocol;
      this.draft.config_json = {};
      this.dialogError = '';
      if (!this.draft.id) {
        if (!this.draft.name || /^(VLESS-Reality|HY2|SS2022)-\d+$/.test(this.draft.name)) {
          const labels = { 'vless-reality': 'VLESS-Reality', hy2: 'HY2', ss2022: 'SS2022' };
          this.draft.name = (labels[protocol] || protocol) + '-' + this.draft.listen_port;
        }
        return this.generateService(true);
      }
    },
    generateService(randomize = false) {
      return this.action(async () => {
        const { protocol, config_json } = this.draft;
        const node = this.serviceNode;
        let serverName = randomize && protocol === 'vless-reality' ? '' : (config_json.server_name || '');
        if (!serverName && (protocol === 'hy2' || protocol === 'trojan')) {
          const host = node.override_host?.replace(/^\[(.*)\]$/, '$1');
          serverName = (/^[a-z\d.-]+$/i.test(host || '') || /^[a-f\d:.]*:[a-f\d:.]*$/i.test(host || '') ? host : '')
            || node.public_ipv4 || node.public_ipv6 || '';
        }
        const result = await this.request('/api/tools/keygen', 'POST', { protocol, server_name: serverName });
        if (this.mode === 'services') this.draft.config_json = result.config_json;
      }, '无法生成协议配置。');
    },
    servicePayload(inbound) {
      const { name, protocol, listen_port, enabled, config_json } = inbound;
      const config = Object.fromEntries(Object.entries(config_json).filter(([, value]) => value !== '' && value != null));
      return { name, protocol, listen_port, enabled, config_json: config };
    },
    saveService() {
      return this.action(async () => {
        const { id } = this.draft;
        const path = id ? '/api/inbounds/' + id : '/api/nodes/' + this.serviceNode.id + '/inbounds';
        const saved = await this.request(path, id ? 'PUT' : 'POST', this.servicePayload(this.draft));
        if (this.routeResource.side && !id) {
          const { id, node_id, name, protocol, listen_port, enabled } = saved;
          this.routeInbounds.push({ id, node_id, name, protocol, listen_port, enabled, nodeName: this.serviceNode.name });
          this.selectRouteEndpoint(this.routeResource.side, 'managed:' + saved.id);
          this.returnToRoute();
          return;
        }
        if (this.mode === 'services') {
          this.updateServices(saved);
          this.servicesLoaded = true;
          this.backToServices();
        }
        await this.refresh(true);
      }, '无法保存入站服务。');
    },
    toggleService(inbound) {
      return this.action(async () => {
        const fields = this.servicePayload({ ...inbound, enabled: !inbound.enabled });
        const saved = await this.request('/api/inbounds/' + inbound.id, 'PUT', fields);
        if (this.mode === 'services') this.updateServices(saved);
        await this.refresh(true);
      }, '无法切换入站状态。');
    },
    removeService() {
      return this.action(async () => {
        const id = this.serviceToDelete.id;
        await this.request('/api/inbounds/' + id, 'DELETE');
        if (this.mode === 'services') {
          this.inbounds = this.inbounds.filter(inbound => inbound.id !== id);
          this.backToServices();
        }
        await this.refresh(true);
      }, '无法删除入站服务。');
    },
    updateServices(saved) {
      this.inbounds = [...this.inbounds.filter(inbound => inbound.id !== saved.id), saved]
        .sort((a, b) => a.listen_port - b.listen_port);
    },
    switchView(view) {
      if (this.view === view) return;
      if (this.view === 'routes') {
        this.selectedRouteIDs = [];
        this.routeBatchMessage = '';
      }
      this.view = view;
      this.routesLoaded = false;
      if (view === 'subscriptions') this.clearSubscriptions();
      this.refresh(true);
    },
    clearSubscriptions() {
      this.settings = null;
      this.panelURLDraft = '';
      this.settingsStatus = '';
      this.subscriptionStatus = '';
      this.publishedRoutes = null;
      this.shares = null;
    },
    subscriptionURL(target, token = this.settings?.sub_token, rules = '') {
      if (!token) return '';
      const query = new URLSearchParams({ target });
      if (target === 'clash' && rules) query.set('rules', rules);
      return this.panelOrigin + '/sub/' + encodeURIComponent(token) + '?' + query;
    },
    clashPartyURL(subscription, label, rules) {
      if (!subscription) return null;
      const name = (label || 'Node-Loom') + (rules === 'cn-split' ? ' · 在线分流' : ' · 完整配置');
      return 'clash://install-config?' + new URLSearchParams({ url: subscription, name });
    },
    saveSettings() {
      return this.action(async () => {
        this.settings = await this.request('/api/settings', 'PUT', { panel_external_url: this.panelURLDraft });
        this.panelURLDraft = this.settings.panel_external_url;
        this.settingsStatus = '已保存';
        this.subscriptionStatus = '';
      }, '无法保存面板外部访问地址。');
    },
    rotateSubToken() {
      return this.action(async () => {
        this.settings = await this.request('/api/settings/sub-token/rotate', 'POST');
        this.subscriptionStatus = '已生成新的订阅地址';
        this.$refs.dialog.close();
      }, '无法重置订阅密钥。');
    },
    clearShareDraft() {
      this.shareDraft = emptyShare();
      this.shareExpiry = '';
      this.shareRouteID = '';
      this.shareRoutes = [];
      this.shareRoutesLoaded = false;
      this.shareTarget = null;
      this.shareToken = '';
      this.shareCopyStatus = '';
    },
    shareStatus(share) {
      if (!share?.enabled) return { tone: 'muted', label: '已停用' };
      const now = this.mode || !this.updatedAt ? Date.now() : this.updatedAt;
      if (share.expires_at && share.expires_at * 1000 <= now) return { tone: 'warning', label: '已到期' };
      return { tone: 'online', label: '已启用' };
    },
    setShareDraft(share) {
      const draft = share || emptyShare();
      const routeIDs = [...draft.route_ids];
      if (this.shareRouteID && !routeIDs.includes(this.shareRouteID)) routeIDs.push(this.shareRouteID);
      this.shareDraft = { ...draft, route_ids: routeIDs };
      this.shareExpiry = '';
      if (draft.expires_at) {
        const expiry = new Date(draft.expires_at * 1000);
        if (Number.isFinite(expiry.getTime())) {
          this.shareExpiry = new Date(expiry.getTime() - expiry.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
        }
      }
    },
    pickShare(id) {
      this.setShareDraft(this.shares?.find(share => share.id === id));
    },
    async openShareEditor(share = null, routeID = '') {
      this.clearShareDraft();
      this.shareRouteID = routeID;
      this.setShareDraft(share);
      this.show('share-edit');
      await this.action(async () => {
        const [routes, shares] = await Promise.all([
          this.request('/api/routes'),
          routeID ? this.request('/api/subscription/shares') : null,
        ]);
        this.shareRoutes = routes;
        if (shares) this.shares = shares;
        this.shareRoutesLoaded = true;
      }, '无法获取可分享链路。');
      this.$nextTick(() => {
        if (this.mode === 'share-edit' && this.shareRoutesLoaded) this.$refs.shareName.focus();
      });
    },
    saveShare() {
      return this.action(async () => {
        const { id, name, route_ids, enabled } = this.shareDraft;
        const expires_at = this.shareExpiry ? Math.floor(new Date(this.shareExpiry).getTime() / 1000) : 0;
        if (!Number.isFinite(expires_at)) {
          this.dialogError = '请输入有效的到期时间。';
          return;
        }
        const path = '/api/subscription/shares';
        const saved = await this.request(id ? path + '/' + id : path, id ? 'PUT' : 'POST', { name, route_ids, enabled, expires_at });
        if (this.shares) {
          this.shares = id ? this.shares.map(share => share.id === id ? saved : share) : [...this.shares, saved];
        }
        await this.loadShareLinks(saved);
      }, '无法保存分享或读取订阅链接。');
    },
    openShareLinks(share) {
      return this.action(() => this.loadShareLinks(share), '无法读取订阅链接。');
    },
    async loadShareLinks(share) {
      this.shareTarget = share;
      this.shareToken = '';
      this.shareCopyStatus = '';
      this.show('share-links');
      const [{ token }, settings] = await Promise.all([
        this.request('/api/subscription/shares/' + share.id + '/token'),
        this.settings ? null : this.request('/api/settings'),
      ]);
      if (settings) this.settings = settings;
      this.shareToken = token;
    },
    rotateShare() {
      return this.action(async () => {
        const result = await this.request('/api/subscription/shares/' + this.shareTarget.id + '/rotate', 'POST');
        this.shareToken = result.token;
        this.shareCopyStatus = '已生成新链接';
        this.show('share-links');
      }, '无法更换订阅链接。');
    },
    async copyShareLink(field) {
      this.shareCopyStatus = await this.copyField(field);
    },
    clearExternalDraft() {
      this.externalLinks = '';
      this.externalRole = 'landing';
      this.sourceDraft = emptyExternalSource();
      this.externalToDelete = null;
      this.externalDeleteKind = '';
    },
    openExternalImport() {
      this.clearExternalDraft();
      this.show('external-import');
    },
    addExternalSource() {
      this.clearExternalDraft();
      this.show('external-source');
    },
    importExternalNodes() {
      return this.action(async () => {
        const nodes = await this.request('/api/external-nodes/import', 'POST',
          { links: this.externalLinks, role: this.externalRole });
        this.$refs.dialog.close();
        this.externalStatus = '已导入 ' + nodes.length + ' 个节点。';
        await this.refresh(true);
      }, '无法导入外部节点。');
    },
    saveExternalSource() {
      return this.action(async () => {
        await this.request('/api/external-sources', 'POST', this.sourceDraft);
        this.$refs.dialog.close();
        this.externalStatus = '已添加订阅源。';
        await this.refresh(true);
      }, '无法添加订阅源。');
    },
    syncSource(source) {
      return this.action(async () => {
        this.externalPending = source.id;
        this.externalStatus = '';
        try {
          await this.request('/api/external-sources/' + source.id + '/sync', 'POST', undefined, 22000);
          this.externalStatus = '已同步 ' + source.name + '。';
        } finally {
          this.externalPending = '';
          await this.refresh(true);
        }
      }, '订阅同步失败。');
    },
    updateExternalNode(node, fields) {
      return this.action(async () => {
        try {
          await this.request('/api/external-nodes/' + node.id, 'PUT', fields);
        } finally {
          await this.refresh(true);
        }
      }, '无法更新外部节点。');
    },
    probeExternalNode(node) {
      return this.action(async () => {
        this.externalPending = node.id;
        this.externalStatus = '';
        try {
          await this.request('/api/external-nodes/' + node.id + '/probe', 'POST');
          await this.refresh(true);
        } finally {
          this.externalPending = '';
        }
      }, '无法测活外部节点。');
    },
    confirmExternalDelete(kind, resource) {
      this.externalDeleteKind = kind;
      this.externalToDelete = resource;
      this.show('external-remove');
    },
    removeExternalResource() {
      return this.action(async () => {
        const collection = this.externalDeleteKind === 'source' ? 'external-sources' : 'external-nodes';
        await this.request('/api/' + collection + '/' + this.externalToDelete.id, 'DELETE');
        this.$refs.dialog.close();
        this.externalStatus = '已删除。';
        await this.refresh(true);
      }, '无法删除外部资源。');
    },
    sourceHost(value) { return new URL(value).host; },
    sourceName(id) {
      return id ? this.externalSources.find(source => source.id === id)?.name || '订阅源' : '手动导入';
    },
    resourceTime(timestamp) { return new Date(timestamp * 1000).toLocaleString(); },
    externalProbeLabel(node) {
      if (!node.last_checked_at) return '未测活';
      return node.latency_ms < 0 ? '探测失败' : node.latency_ms.toFixed(1) + ' ms';
    },
    clearRouteDraft() {
      this.routeDraft = emptyRoute();
      this.routeInbounds = [];
      this.routeExternalNodes = [];
      this.routeExisting = [];
      this.routeOptionsLoaded = false;
      this.routeResource = { side: '', nodeID: '' };
      this.routeSaved = null;
      this.routeToDelete = null;
      this.routeNameAuto = false;
    },
    async editRoute(route = null, mode = 'direct', inbound = null) {
      this.clearRouteDraft();
      if (route) {
        this.routeDraft = { ...route };
      } else {
        this.routeDraft.mode = mode;
        this.routeNameAuto = true;
        if (inbound) {
          const side = mode === 'direct' ? 'entry' : 'landing';
          this.routeDraft[side + '_node_id'] = inbound.node_id;
          this.routeDraft[side + '_inbound_id'] = inbound.id;
        }
      }
      this.show('route-edit');
      await this.loadRouteOptions();
      this.$nextTick(() => {
        if (this.mode === 'route-edit' && this.routeOptionsLoaded) this.$refs.routeMode.focus();
      });
    },
    loadRouteOptions() {
      return this.action(async () => {
        const [options, routes] = await Promise.all([this.request('/api/route-options'), this.request('/api/routes')]);
        this.routeInbounds = options.filter(option => option.type === 'managed').map(option => ({
          ...option, listen_port: option.port, nodeName: option.node_name,
        }));
        this.routeExternalNodes = options.filter(option => option.type === 'external');
        this.routeExisting = routes;
        if (this.routeDraft.id) {
          const expected = this.computedRouteName();
          this.routeNameAuto = !this.routeDraft.name || this.routeDraft.name === expected;
        }
        this.syncAutoRouteName();
        this.routeOptionsLoaded = true;
      }, '无法加载入站选项。');
    },
    usesRealmHost(side) {
      return side === 'entry' && this.routeDraft.mode === 'relay_realm';
    },
    pickRouteResource(side) {
      this.routeResource = { side, nodeID: this.routeDraft[side + '_node_id'] || (this.nodes.length === 1 ? this.nodes[0].id : '') };
      this.show('route-resource');
    },
    newRouteHost() {
      this.edit();
      this.form.role = this.routeResource.side === 'entry' && this.routeDraft.mode !== 'direct' ? 'line' : 'landing';
    },
    async useRouteHost(node) {
      if (!node?.id || this.busy) return;
      if (this.usesRealmHost(this.routeResource.side)) {
        this.routeDraft.entry_node_id = node.id;
        this.onRealmEntryNodeChange();
        this.returnToRoute();
        return;
      }
      this.routeResource.nodeID = node.id;
      await this.openServices(node);
      if (this.mode === 'services' && this.servicesLoaded) await this.editService();
    },
    returnToRoute() {
      this.routeResource = { side: '', nodeID: '' };
      this.setup = null;
      this.clearServices();
      this.show('route-edit');
    },
    allowsExternalEntry(mode) { return mode === 'direct' || mode === 'client_chain'; },
    randomRealmPort(nodeID = this.routeDraft.entry_node_id) {
      const used = new Set([
        ...this.routeInbounds.filter(inbound => !nodeID || inbound.node_id === nodeID).map(inbound => Number(inbound.listen_port)),
        ...this.routeExisting.filter(route => route.mode === 'relay_realm' && route.id !== this.routeDraft.id &&
          (!nodeID || route.entry_node_id === nodeID)).map(route => Number(route.entry_port)),
      ]);
      for (let attempt = 0; attempt < 64; attempt++) {
        const port = 20000 + Math.floor(Math.random() * 40000);
        if (!used.has(port)) return port;
      }
      return 30443;
    },
    randomizeRealmPort() {
      this.routeDraft.entry_listen_port = this.randomRealmPort();
    },
    routeSideName(side) {
      const route = this.routeDraft;
      if (side === 'entry' && route.mode === 'relay_realm') {
        return this.nodes.find(node => node.id === route.entry_node_id)?.name || '';
      }
      if (route[side + '_type'] === 'external') {
        return this.routeExternalNodes.find(node => node.id === route[side + '_external_id'])?.name || '';
      }
      const inboundID = route[side + '_inbound_id'];
      return this.routeInbounds.find(inbound => inbound.id === inboundID)?.nodeName || '';
    },
    computedRouteName() {
      const entry = this.routeSideName('entry');
      if (this.routeDraft.mode === 'direct') return entry;
      const landing = this.routeSideName('landing');
      if (entry && landing) return entry + ' → ' + landing;
      return entry || landing;
    },
    syncAutoRouteName() {
      if (!this.routeNameAuto) return;
      const generated = this.computedRouteName();
      if (generated) this.routeDraft.name = generated;
    },
    onRealmEntryNodeChange() {
      if (!this.routeDraft.entry_listen_port) {
        this.routeDraft.entry_listen_port = this.randomRealmPort();
      }
      this.syncAutoRouteName();
    },
    changeRouteMode(mode) {
      this.routeDraft.mode = mode;
      if (!this.allowsExternalEntry(mode) && this.routeDraft.entry_type === 'external') this.selectRouteEndpoint('entry', '');
      if (mode === 'relay_realm') {
        this.routeDraft.entry_inbound_id = '';
        if (!this.routeDraft.entry_listen_port) {
          this.routeDraft.entry_listen_port = this.randomRealmPort();
        }
      }
      if (mode === 'direct') this.selectRouteEndpoint('landing', '');
      this.syncAutoRouteName();
    },
    routeSelection(side) {
      const route = this.routeDraft;
      if (route[side + '_type'] === 'external') return 'external:' + route[side + '_external_id'];
      return route[side + '_inbound_id'] ? 'managed:' + route[side + '_inbound_id'] : '';
    },
    get routeConflict() {
      const entry = this.routeSelection('entry');
      if (this.routeDraft.mode !== 'direct' && entry && entry === this.routeSelection('landing')) {
        return '入口和落地需选择不同的端点。';
      }
      if (this.routeDraft.mode !== 'relay_realm') return '';
      const { id, entry_node_id, entry_listen_port } = this.routeDraft;
      if (this.routeInbounds.some(inbound => inbound.node_id === entry_node_id && inbound.listen_port === entry_listen_port) ||
          this.routeExisting.some(route => route.id !== id && route.entry_node_id === entry_node_id && route.mode === 'relay_realm' && route.entry_port === entry_listen_port)) {
        return '转发监听端口已被该主机的入站或 Realm 链路占用。';
      }
      return '';
    },
    get routeActivationIssue() {
      const draft = this.routeDraft;
      for (const side of draft.mode === 'direct' ? ['entry'] : ['entry', 'landing']) {
        const [type, id] = this.routeSelection(side).split(':');
        const options = type === 'external' ? this.routeExternalNodes : this.routeInbounds;
        if (options.some(option => option.id === id && !option.enabled)) {
          return '选中的端点已停用。可先保存，启用端点后再启用链路。';
        }
      }
      if (draft.entry_inbound_id && (draft.mode === 'direct' || draft.mode === 'relay_singbox') &&
          this.routeExisting.some(route => route.id !== draft.id && route.enabled && route.entry_inbound_id === draft.entry_inbound_id &&
            (route.mode === 'direct' || route.mode === 'relay_singbox'))) {
        return '入口入站已被启用的直连或 sing-box 链路占用。可先保存或更换入口。';
      }
      return '';
    },
    selectRouteEndpoint(side, selection) {
      const [type, id] = selection.split(':');
      const inbound = type === 'managed' ? this.routeInbounds.find(inbound => inbound.id === id) : null;
      this.routeDraft[side + '_type'] = type || 'managed';
      this.routeDraft[side + '_external_id'] = type === 'external' ? id : '';
      this.routeDraft[side + '_node_id'] = inbound?.node_id || '';
      this.routeDraft[side + '_inbound_id'] = inbound?.id || '';
      this.syncAutoRouteName();
    },
    routeInboundLabel(inbound) {
      return inbound.nodeName + ' / ' + inbound.name + ' · ' + this.protocolLabel(inbound.protocol) + ' · ' +
        inbound.listen_port + (inbound.enabled ? '' : '（已停用）');
    },
    externalOptionLabel(node) {
      return node.name + ' · ' + this.protocolLabel(node.protocol) + ' · ' + this.formatEndpoint(node.server, node.port) +
        (node.enabled ? '' : '（已停用）');
    },
    routePayload(route) {
      const { name, mode, entry_node_id, entry_inbound_id, landing_node_id, landing_inbound_id, enabled, sort_order } = route;
      return { name, mode, entry_node_id, enabled, sort_order,
        entry_type: route.entry_type, entry_external_id: route.entry_external_id,
        entry_listen_port: mode === 'relay_realm' ? route.entry_listen_port : 0,
        entry_inbound_id: mode === 'relay_realm' ? '' : entry_inbound_id,
        landing_type: mode === 'direct' ? 'managed' : route.landing_type,
        landing_external_id: mode === 'direct' ? '' : route.landing_external_id,
        landing_node_id: mode === 'direct' ? '' : landing_node_id,
        landing_inbound_id: mode === 'direct' ? '' : landing_inbound_id };
    },
    saveRoute(action = 'enable') {
      return this.action(async () => {
        const { id } = this.routeDraft;
        const draft = { ...this.routeDraft, enabled: id ? this.routeDraft.enabled : action !== 'draft' };
        const saved = await this.request(id ? '/api/routes/' + id : '/api/routes', id ? 'PUT' : 'POST', this.routePayload(draft));
        if (id) this.$refs.dialog.close();
        else {
          this.routeSaved = saved;
          this.show('route-created');
        }
        await this.refresh(true);
      }, '无法保存链路。');
    },
    toggleRoute(route) {
      return this.action(async () => {
        await this.request('/api/routes/' + route.id, 'PUT', this.routePayload({ ...route, enabled: !route.enabled }));
        await this.refresh(true);
      }, '无法切换链路状态。');
    },
    removeRoute() {
      return this.action(async () => {
        await this.request('/api/routes/' + this.routeToDelete.id, 'DELETE');
        this.$refs.dialog.close();
        await this.refresh(true);
      }, '无法删除链路。');
    },
    get selectedRoutes() {
      const selected = new Set(this.selectedRouteIDs);
      return this.routes.filter(route => selected.has(route.id));
    },
    selectAllRoutes(checked) {
      this.selectedRouteIDs = checked ? this.routes.map(route => route.id) : [];
    },
    openRouteBatch(action) {
      const routes = this.selectedRoutes.filter(route => action === 'delete' || route.enabled);
      if (!routes.length) return;
      this.routeBatchAction = action;
      this.routeBatchRoutes = routes;
      this.routeBatchMessage = '';
      this.show('route-batch');
    },
    applyRouteBatch() {
      const action = this.routeBatchAction;
      const routeIDs = this.routeBatchRoutes.map(route => route.id);
      return this.action(async () => {
        await this.request('/api/routes/batch', 'POST', { action, route_ids: routeIDs });
        this.selectedRouteIDs = [];
        this.$refs.dialog.close();
        await this.refresh(true);
        if (this.view === 'routes') {
          const verb = action === 'delete' ? '删除' : '停用';
          this.routeBatchMessage = `已${verb} ${routeIDs.length} 条链路。`;
        }
      }, '无法批量处理链路，请刷新列表后重试。');
    },
    exportRoute(route) {
      this.routeExport = null;
      this.routeExportStatus = '';
      this.show('route-export');
      return this.action(async () => {
        const exported = await this.request('/api/routes/' + route.id + '/export');
        if (this.mode === 'route-export') this.routeExport = exported;
      }, '无法导出节点链接。');
    },
    async copyRouteText(text) {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        this.routeExportStatus = '已复制到剪贴板';
      } catch {
        this.routeExportStatus = '复制失败，请手动选中文本框复制';
      }
    },
    routeEndpointLabel(route, side) {
      const port = route[side + '_port'];
      const external = route[side + '_type'] === 'external';
      const node = external
        ? this.externalNodes.find(node => node.id === route[side + '_external_id'])
        : this.nodes.find(node => node.id === route[side + '_node_id']);
      return (node?.name || (external ? '外部节点' : '未知主机')) + (port ? ':' + port : '') + (external ? ' · 外部' : '');
    },
    routeEndpointAddress(route, side) {
      const port = route[side + '_port'];
      if (route[side + '_type'] === 'external') {
        const node = this.externalNodes.find(node => node.id === route[side + '_external_id']);
        return this.formatEndpoint(node?.server, port);
      }
      const node = this.nodes.find(node => node.id === route[side + '_node_id']);
      if (!node || !port) return '';
      if (node.override_host) return this.formatEndpoint(node.override_host, port);
      return [node.public_ipv4, node.public_ipv6].filter(Boolean).map(host => this.formatEndpoint(host, port)).join(' · ');
    },
    formatEndpoint(host, port) {
      if (!host || !port) return '';
      host = host.replace(/^\[(.*)\]$/, '$1');
      return (host.includes(':') ? '[' + host + ']' : host) + ':' + port;
    },
    routeStatus(route) {
      if (!route.enabled) return { label: '已从订阅撤下', tone: 'muted' };
      if (!route.entry_enabled || (route.mode !== 'direct' && !route.landing_enabled)) {
        return { label: '端点已停用', tone: 'warning' };
      }
      if (!this.routeEndpointAddress(route, 'entry')) return { label: '等待入口地址', tone: 'warning' };
      if (route.mode !== 'direct' && !this.routeEndpointAddress(route, 'landing')) {
        return { label: '等待落地地址', tone: 'warning' };
      }
      if (route.mode === 'client_chain') return { label: '由客户端建立', tone: 'muted' };
      if (route.entry_type === 'external') return { label: '由外部节点提供', tone: 'muted' };
      const node = this.nodes.find(node => node.id === route.entry_node_id);
      if (!node?.online) return { label: '入口 Agent 离线', tone: 'warning' };
      if (node.sync_status === 'error') return { label: '配置下发失败', tone: 'danger', detail: node.sync_error };
      if (node.sync_status === 'synced') return { label: '入口配置已同步', tone: 'online' };
      return { label: '等待配置下发', tone: 'warning' };
    },
    routeProbe(route) {
      if (!route.enabled || route.mode === 'direct' || route.entry_type === 'external' ||
          !route.entry_enabled || !route.landing_enabled || !this.routeEndpointAddress(route, 'landing')) return '';
      const node = this.nodes.find(node => node.id === route.entry_node_id);
      if (!node?.online) return '';
      const latency = node.sync_version && node.metrics?.ping_version === node.sync_version
        ? node.metrics.pings?.[route.id] : null;
      if (latency == null) return '等待落地探测';
      const transport = route.landing_protocol === 'hy2' ? 'QUIC' : 'TCP';
      return '落地探测 · ' + transport + ' ' + (latency < 0 ? '无响应' : latency.toFixed(1) + ' ms');
    },
    protocolLabel(protocol) {
      return { 'vless-reality': 'VLESS + Reality', hy2: 'Hysteria2', ss2022: 'SS-2022', trojan: 'Trojan', vless: 'VLESS', ss: 'Shadowsocks', socks5: 'SOCKS5', http: 'HTTP(S)' }[protocol] || protocol;
    },
    protocolFields() {
      if (this.draft.protocol === 'vless-reality') return [
        { key: 'server_name', label: 'Reality SNI', placeholder: 'www.microsoft.com', required: true },
        { key: 'handshake_server', label: '握手目标（默认与 SNI 相同）' },
        { key: 'handshake_port', label: '握手端口', type: 'port' },
        { key: 'uuid', label: 'UUID', required: true },
        { key: 'flow', label: 'Flow', placeholder: 'xtls-rprx-vision' },
        { key: 'private_key', label: 'Reality 私钥', required: true },
        { key: 'public_key', label: 'Reality 公钥（供客户端使用）' },
        { key: 'short_id', label: 'Short ID', required: true },
      ];
      if (this.draft.protocol === 'ss2022') return [
        { key: 'method', label: '加密方式', placeholder: '2022-blake3-aes-128-gcm', required: true },
        { key: 'password', label: 'Base64 密钥', required: true },
      ];
      return [
        { key: 'server_name', label: 'TLS 证书名称' },
        { key: 'password', label: '密码', required: true },
        { key: 'certificate', label: 'TLS 证书（PEM）', type: 'pem', required: true },
        { key: 'key', label: 'TLS 私钥（PEM）', type: 'pem', required: true },
      ];
    },
    syncLabel(node) {
      return { synced: '配置已同步', error: '配置同步失败' }[node.sync_status] || '配置待同步';
    },
    async copyField(field) {
      try {
        await navigator.clipboard.writeText(field.value);
        return '已复制';
      } catch {
        field.focus();
        field.select();
        if (document.execCommand('copy')) return '已复制';
        return '已选中，可手动复制';
      }
    },
    async copyCommand() {
      this.copyStatus = await this.copyField(this.$refs.command);
    },
    async copySubscription(field) {
      this.subscriptionStatus = await this.copyField(field);
    },
    errorText(error) {
      const messages = {
        'invalid password': '密码不正确。',
        'too many password attempts': '密码登录尝试过多，请稍后重试。',
        'invalid or expired passkey challenge': 'Passkey 验证已过期或已使用，请重新操作。',
        'passkey requires the panel HTTPS origin or localhost': '请使用面板配置的 HTTPS 地址或 localhost 访问。',
        'use localhost instead of 127.0.0.1 for passkeys': '请将地址中的 127.0.0.1 改为 localhost 后重试。',
        'passkey origin changed during authentication': 'Passkey 验证期间访问地址发生变化，请在同一地址重新操作。',
        'passkey name must be between 1 and 120 characters': '请输入 1 至 120 个字符的设备别名。',
        'invalid passkey registration': 'Passkey 注册验证失败，请重新添加。',
        'invalid passkey assertion': 'Passkey 登录验证失败，请重试或使用管理员密码登录。',
        'passkey already registered': '此 Passkey 已绑定。',
        'passkey request failed': '服务器无法完成 Passkey 验证，请重试。',
        'not found': '资源已删除或不存在。',
        'node name is required': '请输入主机名称。',
        'node GeoIP name unavailable': '暂时无法识别完整的地区和服务商，请确认节点已上报公网地址后重试。',
        'role must be line, landing, or both': '请选择有效角色。',
        'nat_mode must be auto, direct, or nat': '请选择有效的网络类型。',
        'inbound name is required': '请输入入站名称。',
        'Trojan is only available for existing inbounds': 'Trojan 仅供维护已有入站，请选择其他协议。',
        'listen_port must be between 1 and 65535': '监听端口必须在 1–65535 之间。',
        'listen_port already in use on this node': '该主机的入站或 Realm 链路已占用此端口。',
        'route name is required': '请输入链路名称。',
        'one or more selected routes no longer exist': '所选链路中有链路已删除。请关闭此窗口，刷新列表后重新选择。',
        'invalid subscription share name or expiration': '请输入对象名称和有效的到期时间。',
        'invalid route reference: route_ids does not exist': '部分链路已删除。请重新打开分享并勾选链路。',
        'panel_external_url must be an HTTP or HTTPS origin': '请输入 HTTP 或 HTTPS 地址，地址中无需填写路径。',
        'entry_inbound_id already used by an enabled direct or relay_singbox route': '该入口入站已被启用的直连或 sing-box 链路占用。',
        'route has no exportable endpoint': '该链路尚未绑定可用的入口主机地址或落地端。',
      };
      return messages[error.message] || error.message;
    },
    roleLabel(role) { return { line: '线路', landing: '落地', both: '双角色' }[role] || role; },
    natDetail(node) {
      if (!node?.is_nat) return '';
      if (node.local_ipv4 && node.public_ipv4) return 'NAT 映射：本机 ' + node.local_ipv4 + ' → 公网 ' + node.public_ipv4;
      return node.local_ipv4 ? 'NAT（本机 IPv4：' + node.local_ipv4 + '）' : 'NAT';
    },
    address(node) {
      if (node.override_host) return node.override_host;
      const parts = [node.public_ipv4, node.public_ipv6].filter(Boolean);
      if (node.is_nat && node.local_ipv4) parts.push('内网 ' + node.local_ipv4);
      return parts.join(' · ');
    },
    bytes(value) {
      if (value == null) return '—';
      const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
      const index = value > 0 ? Math.min(Math.floor(Math.log2(value) / 10), units.length - 1) : 0;
      return (value / 1024 ** index).toFixed(index ? 1 : 0) + ' ' + units[index];
    },
    readings(metrics) {
      if (!metrics) return [];
      const cpu = metrics.cpu_pct;
      const memory = metrics.mem_total ? metrics.mem_used / metrics.mem_total * 100 : 0;
      const disk = metrics.disk_total ? metrics.disk_used / metrics.disk_total * 100 : 0;
      return [
        { label: 'CPU', value: cpu, text: cpu.toFixed(1) + '%' },
        { label: '内存', value: memory, text: memory.toFixed(1) + '%', detail: this.bytes(metrics.mem_used) + ' / ' + this.bytes(metrics.mem_total) },
        { label: '硬盘', value: disk, text: disk.toFixed(1) + '%', detail: this.bytes(metrics.disk_used) + ' / ' + this.bytes(metrics.disk_total) },
      ];
    },
    uptime(seconds) {
      if (seconds == null) return '—';
      const days = Math.floor(seconds / 86400);
      const hours = Math.floor(seconds / 3600) % 24;
      return days ? days + ' 天 ' + hours + ' 小时' : hours + ' 小时 ' + Math.floor(seconds / 60) % 60 + ' 分';
    },
    dateTime(value) { return value ? new Date(value).toLocaleString() : '—'; },
  }));
});
