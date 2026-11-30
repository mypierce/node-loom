# PulseRelay — 超轻量化探针与多节点代理编排面板工程蓝图

> **定位**：由 `agy` 完成系统架构、数据模型、通信协议与验收标准规划，交由 **GPT / Codex** 按 Phase 分步实现的单二进制轻量化运维面板。
> **核心理念**：极简部署、单 Agent 双用途（探针 + 配置守护）、**主机不锁死单一角色**（线路鸡可兼任落地鸡）。

---

## 1. 核心架构决策（已锁定）

| 维度 | 选型方案 | 设计理由 |
| :--- | :--- | :--- |
| **后端 & Agent** | **Go 1.23+**（纯 Go，零 CGO） | 单二进制编译，交叉编译支持 `linux/amd64` 与 `linux/arm64`，Agent 常驻内存 `< 15MB` |
| **数据库** | **SQLite**（`modernc.org/sqlite`） | 零外部数据库进程，单文件备份迁移，无 CGO 依赖 |
| **前端面板** | **原生 HTML + Tailwind CDN + Alpine.js**（`//go:embed` 内嵌） | **无需 Node.js / npm 构建链**，直接打包进 Server 单二进制，避免 GPT 陷入前端依赖配置泥潭 |
| **控制通道** | **WebSocket 双向长连接**（Agent 主动反连 Server） | 完美穿透 NAT 鸡、纯 IPv6 鸡、无公网固定 IP 鸡；同时承担心跳探针上报与配置下发 |
| **代理与转发内核** | **`sing-box`**（全协议栈落地 & 链式出站）+ **`realm`**（可选 L4 极简透明转发） | `sing-box` 单一 JSON 统一管理多种入站与出站；`realm` 承担纯端口转发时零加解密开销、最省线路鸡 CPU |

---

## 2. 解决「线路鸡兼任落地鸡」的统一节点模型

**关键设计原则：物理主机（Node）不硬编码绑定为“只能中转”或“只能落地”，而是通过【角色标签 + 入站实例 + 导出链路】解耦。**

1. **物理主机（Node）**：
   * 每台 VPS 只装 **1 个 `pulserelay-agent`**。
   * 面板给主机打角色标签：`line`（线路鸡）、`landing`（落地鸡）、`both`（双修：线路兼落地）。这只是视图分组与拓扑提示，底层能力完全一致。
2. **单机入站服务（Inbound）**：
   * 任何一台鸡都可以按需创建多个独立的协议入站（如 `VLESS+Reality`、`Hysteria2`、`Shadowsocks-2022`、`Trojan`）。
   * 例如：一台香港 CN2 线路鸡，既可以开 `443` 端口做直连落地（直接 `direct` 出网），也可以开 `10001` 端口专门接流量中转去美国落地鸡，**互不冲突**。
3. **综合链路编排（Route）**：由面板把“入口 + 出口”组合成用户实际使用的节点，支持 **4 种工作模式**：
   * **`direct`（直连模式）**：客户端直接连目标机的某个 Inbound 出网。适用于**纯落地鸡直连**，也适用于**线路鸡兼任落地鸡**。
   * **`relay_realm`（L4 透明中转，推荐主力中转）**：线路鸡用 `realm` 监听一个转发端口，将加密流量原封不动透明转给落地鸡的 Inbound 端口。线路鸡不解密，极省 CPU，且兼容所有客户端。
   * **`relay_singbox`（协议转换中转）**：客户端先以 A 协议（如 Hysteria2 抗丢包）连到线路鸡的 `sing-box`，线路鸡解包后再通过 `sing-box` 的 `detour`/出站以 B 协议（如 Reality）发给落地鸡。
   * **`client_chain`（客户端链式订阅）**：线路鸡和落地鸡各自只跑标准直连节点，面板在生成 Clash (Mihomo) / sing-box 订阅时自动注入 `dialer-proxy` 字段，由客户端完成套娃连接。

---

## 3. 目录结构规划

```text
pulse-relay/
├── go.mod
├── cmd/
│   ├── server/main.go          # 主控面板入口（HTTP + WS + SQLite + Embed 前端）
│   └── agent/main.go           # 被控端 Agent 入口（采集 + WS + sing-box/realm 守护）
├── internal/
│   ├── db/
│   │   ├── sqlite.go           # 初始化连接、WAL 模式、自动建表迁移
│   │   └── models.go           # Node, Inbound, Route, Settings 结构与 CRUD
│   ├── proto/
│   │   └── ws.go               # Server <-> Agent WebSocket JSON 消息定义
│   ├── hub/
│   │   └── hub.go              # 在线 Agent 会话池、心跳缓存、配置版本分发与 ACK 等待
│   ├── compiler/
│   │   ├── singbox.go          # 根据 Node 的 Inbounds + Routes 编译完整 sing-box config.json
│   │   ├── realm.go            # 根据 relay_realm 规则生成 realm.toml
│   │   └── sub.go              # 生成 Clash(Mihomo) YAML & Base64 URI (Shadowrocket/v2rayN)
│   ├── agent/
│   │   ├── metrics.go          # gopsutil 采集 CPU/Mem/Disk/NetSpeed/Traffic + TCP Ping 延迟探测
│   │   ├── supervisor.go       # sing-box / realm 进程生命周期管理、check 校验、原子重载
│   │   └── client.go           # WS 断线指数退避重连、接收 apply_config 与 ping_probe
│   └── api/
│       ├── router.go           # REST API + Panel Auth + 订阅端点 (/sub/{token})
│       └── handlers_*.go       # 节点、入站、链路、安装脚本生成等接口
├── web/
│   ├── embed.go                # //go:embed index.html static/*
│   └── index.html              # 单页综合控制台（探针看板 / 节点服务 / 链路编排 / 订阅中心）
└── scripts/
    ├── install-agent.sh.tmpl   # 主控动态渲染的一键安装脚本（自动下载二进制 + 写 systemd）
    └── build.sh                # 交叉编译 linux/amd64, linux/arm64, darwin/arm64 脚本
```

---

## 4. 数据库 Schema（SQLite）

```sql
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'both',      -- 'line' | 'landing' | 'both'
    region TEXT DEFAULT '',                 -- 如 HK, JP, US, KR
    tags TEXT DEFAULT '',                   -- 逗号分隔标签，如 CN2-GIA,原生IP
    public_ipv4 TEXT DEFAULT '',
    public_ipv6 TEXT DEFAULT '',
    arch TEXT DEFAULT '',                   -- amd64 | arm64
    override_host TEXT DEFAULT '',          -- 面板手动覆盖连接域名/IP（如填优选域名或 DDNS）
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inbounds (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,                 -- 'vless-reality' | 'hy2' | 'ss2022' | 'trojan'
    listen_port INTEGER NOT NULL,
    config_json TEXT NOT NULL,              -- 存 UUID/密码/Reality私钥公钥/SNI/ShortID/自签证书参数
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    UNIQUE(node_id, listen_port)
);

CREATE TABLE IF NOT EXISTS routes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,                     -- 最终出现在订阅里的节点名称
    mode TEXT NOT NULL,                     -- 'direct' | 'relay_realm' | 'relay_singbox' | 'client_chain'
    entry_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    entry_listen_port INTEGER DEFAULT 0,    -- relay_realm / relay_singbox 在入口机开放的端口
    entry_inbound_id TEXT DEFAULT '',       -- direct / relay_singbox / client_chain 使用的入口入站
    landing_node_id TEXT DEFAULT '',        -- 中转或链式模式下的落地机 ID
    landing_inbound_id TEXT DEFAULT '',     -- 中转或链式模式下的落地机入站 ID
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- settings 初始包含: admin_password_hash, sub_token, panel_external_url
```

*(注：实时监控指标 `metrics` 和 `last_seen` 放在 Server 内存并发安全 Map 中供前端每秒/每2秒轮询或 WS 推送，避免高频写 SQLite 磨损小鸡磁盘；仅流量累计值每隔 60 秒落盘一次即可。)*

---

## 5. Agent <-> Server WebSocket 协议规范

* 连接地址：`ws(s)://<panel>/ws/agent`
* 鉴权 Header：`Authorization: Bearer <node_token>`

### 5.1 Agent 上报消息
1. **`register`**（连上立即发一次）：
   ```json
   {
     "type": "register",
     "data": {
       "hostname": "kr-seoul",
       "os": "linux",
       "arch": "arm64",
       "ipv4": "203.0.113.10",
       "ipv6": "2603:...",
       "singbox_version": "1.10.x",
       "realm_version": "2.7.0"
     }
   }
   ```
2. **`metrics`**（每 3 秒发一次）：
   ```json
   {
     "type": "metrics",
     "data": {
       "cpu_pct": 12.4,
       "mem_used": 268435456,
       "mem_total": 1073741824,
       "disk_used": 4294967296,
       "disk_total": 42949672960,
       "rx_bps": 1048576,
       "tx_bps": 2097152,
       "rx_total": 10737418240,
       "tx_total": 21474836480,
       "uptime_sec": 86400,
       "tcp_conns": 42,
       "pings": {
         "ct_gd": 38.5,
         "cu_bj": 45.2,
         "cm_sh": 41.0,
         "landing_us_1": 132.4
       }
     }
   }
   ```
3. **`apply_ack`**（收到配置下发并 reload 完毕后回复）：
   ```json
   {
     "type": "apply_ack",
     "data": {
       "version": "sha256-xxxx",
       "success": true,
       "error": ""
     }
   }
   ```

### 5.2 Server 下发消息
1. **`apply_config`**（节点入站或链路变更时实时下发，以及 Agent 刚连上时校对下发）：
   ```json
   {
     "type": "apply_config",
     "data": {
       "version": "sha256-xxxx",
       "singbox_config": { ... },
       "realm_config": "[[endpoints]]\nlisten = \"0.0.0.0:20001\"\nremote = \"1.2.3.4:443\"\n",
       "ping_targets": {
         "landing_us_1": "1.2.3.4:443"
       }
     }
   }
   ```

---

## 6. 订阅生成引擎规范 (`/sub/{sub_token}`)

支持查询参数：`?target=clash`（Clash Meta / Mihomo YAML）或 `?target=v2ray`（Base64 编码的 `vless://`, `hysteria2://`, `ss://`, `trojan://` 列表，兼容 Shadowrocket / v2rayN）。

* **节点地址解析优先级**：`override_host`（手动填的域名/优选IP） > `public_ipv4` > `[public_ipv6]`。
* **各模式输出规则**：
  * `direct`：输出 `entry_node` + `entry_inbound` 对应的单跳节点。
  * `relay_realm`：输出 `entry_node` IP + `entry_listen_port`，但**协议和鉴权参数使用 `landing_inbound`**（因为线路鸡只是透明转发，实际握手的是落地鸡！）。
  * `relay_singbox`：输出 `entry_node` IP + `entry_inbound` 的协议参数（客户端只需直连线路鸡，线路鸡内部自动转发给落地鸡）。
  * `client_chain`：
    * Clash (Mihomo) 下自动输出两个 Proxy，并在落地 Proxy 上自动附加 `dialer-proxy: "<线路鸡节点名>"`；
    * v2ray/Shadowrocket URI 模式下提示或自动回退/跳过纯链式（或在 URI 注释说明仅 Clash/sing-box 支持客户端套娃）。

---

## 7. 安全与运维底线

1. **主控鉴权**：控制台 API 与 WebSocket 管理页需密码登录（Cookie Session / JWT），密码哈希存 SQLite。
2. **端口冲突校验**：新增 Inbound 或 `relay_realm` 监听端口时，后端强制校验同一 `node_id` 下不得端口冲突。
3. **安全热重载（防失联）**：Agent 收到 `singbox_config` 后必须先写入临时文件并执行 `singbox check -c tmp.json`，校验通过才覆盖正式配置并重启/热载进程；若失败则保留旧配置正常运行，并把错误日志回传给面板展示。
4. **一键部署体验**：面板上点击“添加主机”，选择角色并填写别名后，直接生成一条复制即用的 `curl -fsSL https://<panel>/install.sh?token=xxx | sudo bash` 命令，自动完成 `pulserelay-agent`、`sing-box`、`realm` 的下载与 `systemd` 守护。

---

## 8. 分阶段交付任务书（直接投喂给 GPT / Codex）

为防止单次上下文过长导致代码遗漏或质量下滑，请按以下 **4 个独立 Phase** 顺序让 GPT 逐个完成并验收：

* **Phase 1 — 项目骨架 + 探针闭环**：
  * 初始化 Go module、SQLite schema、管理鉴权、WebSocket Hub、Agent 采集（`gopsutil` + TCP Ping）、前端探针实时总览页（含每 2 秒自动刷新、角色徽章、在线离线状态）。
* **Phase 2 — 代理内核守护与单机落地配置（支持双修）**：
  * 实现 `inbounds` CRUD + 面板一键生成 UUID / Reality X25519 密钥对 / 自签 Hy2 证书参数；实现 Agent 端 `sing-box` 进程管理、`check` 校验、原子替换热重载与 `apply_ack` 状态回显。
* **Phase 3 — 线路与落地链路编排（`direct` / `relay_realm` / `relay_singbox` / `client_chain`）**：
  * 实现 `routes` CRUD、端口冲突校验、Server 端混合编译器（同时为双修机生成直连出站 + 中转出站 + Realm 转发配置）、以及线路鸡到落地鸡的连通性 & 延迟展示。
* **Phase 4 — 订阅导出 + 一键安装脚本 + 交叉编译**：
  * 实现 `/sub/{token}?target=clash|v2ray` 订阅生成（含 `dialer-proxy` 链式生成和 `relay_realm` 参数透传）、动态 `/install.sh` 渲染、以及 `scripts/build.sh` 多架构编译脚本与完整单元测试。


---

## 9. Phase 5 扩展规划：全局一键自动注册 + GeoIP 国家/运营商自动识别

### 9.1 数据库变更
* `settings` 新增键：`enroll_token`（初次启动自动生成随机 Token，支持面板轮换 `POST /api/settings/enroll-token/rotate`）。
* `nodes` 新增列（`sqlite.go` 启动时做幂等 `ALTER TABLE` 迁移兼容已有库）：
  * `machine_id TEXT DEFAULT ''`
  * `country_code TEXT DEFAULT ''`（两位 ISO 国家代码，如 `HK`, `KR`, `US`, `JP`）
  * `country TEXT DEFAULT ''`（国家名称或带国旗展示名）
  * `isp TEXT DEFAULT ''`（清洗后的运营商短名，如 `Oracle`, `DMIT`, `Vultr`, `Cloudflare`）

### 9.2 GeoIP 识别器 (`internal/geoip/geoip.go`)
* 纯 Go HTTP 客户端（4 秒超时 + 内存 IP 缓存），按优先级回退查询多源接口（如 `ip-api.com` / `ipinfo.io`），提取 `country_code`、`country`、清洗后的 `isp` 短名，并提供国家代码转国旗 Emoji 辅助函数。
* 支持注入自定义 Resolver / Mock Server URL，保证单元测试 100% 离线可测。

### 9.3 免先建档一键注册流程
* 新增公开注册端点 `POST /api/agent/enroll`（校验 `enroll_token`）：
  * 入参：`enroll_token`, `machine_id`, `hostname`, `os`, `arch`, `role` (`line|landing|both`, 默认 `both`), `name` (可选), `ipv4`, `ipv6`。
  * 若 `ipv4`/`ipv6` 未传，尝试从请求来源 IP 提取。
  * 幂等防重：若 `machine_id` 非空且库中已存在对应主机，则更新其 IP/架构及缺失的 GeoIP 信息，直接返回原有 `node_id` 与持久化 `node_token`（绝不重复建档）。
  * 新主机自动调用 GeoIP 获取 `country_code`/`isp`，自动生成清晰主机名（如 `🇰🇷 KR · Oracle` 或 `hostname`），写入 `nodes` 并返回 `{node_id, node_token, name, country_code, country, isp}`。
* 同时在 WebSocket `register` 处理中：若该主机 `country_code` 或 `isp` 为空，也会利用其上报 IP 自动补全 GeoIP 信息。
* 扩展 `GET /install.sh`：同时支持 `?token=<node_token>` 与 `?enroll=<enroll_token>&role=<role>&name=<name>`；在 `enroll` 模式下脚本自动读取 `/etc/machine-id` 调 `POST /api/agent/enroll` 换取永久 `node_token` 并写入 `/etc/pulserelay/agent.env` 启动 `systemd`。
* 面板总览页顶部常驻**「一键接入新主机」**按钮，弹窗直接展示可复制的通用命令（支持切换预设角色和重置 `enroll_token`），主机卡片展示国旗、国家与运营商标签。

---

## 10. Phase 6 扩展规划：外部订阅源 & 单节点接入 + 全链路打通

### 10.1 数据库变更（兼容现有 Schema，幂等迁移）
* 新增 `external_sources` 表：
  * `id, name, url, format ('auto'|'clash'|'v2ray'), auto_sync_hours, last_synced_at, last_error, created_at`
* 新增 `external_nodes` 表：
  * `id, source_id (空表示手动导入单节点), name, role ('line'|'landing'|'both', 默认 'landing'), protocol ('vless-reality'|'vless'|'hy2'|'ss2022'|'ss'|'trojan'|'socks5'|'http'), server, port, config_json, enabled, latency_ms, last_checked_at, last_error, created_at`
* 扩展 `routes` 表（默认值保持 `'managed'` 完全向后兼容）：
  * `entry_type TEXT NOT NULL DEFAULT 'managed'` (`'managed' | 'external'`)
  * `entry_external_id TEXT DEFAULT ''`
  * `landing_type TEXT NOT NULL DEFAULT 'managed'` (`'managed' | 'external'`)
  * `landing_external_id TEXT DEFAULT ''`

### 10.2 外部节点与订阅解析 (`internal/compiler/extparse.go`)
* **单节点链接解析**：支持批量解析多行 `vless://`（含 Reality/TLS/WS/gRPC）、`hysteria2://` / `hy2://`、`trojan://`、`ss://`（SIP002 及旧版 Base64）、`socks5://` / `socks://`、`http://` / `https://`。
* **外部订阅拉取与解析**：支持自动识别 Base64 文本订阅与 Clash/Mihomo YAML `proxies:` 订阅格式，保留协议关键参数。

### 10.3 全链路编译、测活与订阅汇总打通
* **托管线路鸡 → 外部落地节点**：
  * `relay_singbox`：支持将 `external_nodes` 编译为托管线路鸡的 `sing-box` outbound（含 VLESS/Hy2/Trojan/SS/SOCKS5/HTTP）并转发；
  * `relay_realm`：支持将 `external_nodes` 的 `server:port` 编译为托管线路鸡的 `realm` 转发目标；
  * `client_chain`：Clash 订阅自动生成 `dialer-proxy: <线路代理>` + 外部落地代理。
* **外部线路前置 → 托管落地鸡**：支持在 `client_chain` 下选择 `entry_type='external'`、指向托管落地鸡。
* **外部节点直出汇总 (`direct`)**：支持将选中的外部节点通过 `direct` 链路或直出开关直接合并输出到 `/sub/{sub_token}`（Clash 与 v2ray 订阅均支持）。
* **真连接探测 (`POST /api/external-nodes/{id}/probe`)**：对外部节点执行真实 TCP/QUIC/TLS 握手可用性与延迟探测，反馈结果至面板。
* **前端 UI**：新增「外部资源」视图（单节点批量导入框、订阅源管理与一键同步、节点启用开关与延迟探测按钮），并在「链路编排」选择器中同时提供“托管主机入站”与“外部节点”。


---

## 11. Phase 7 扩展规划：Passkey (WebAuthn) 无密码安全登录

### 11.1 架构与安全设计
* **依赖库**：`github.com/go-webauthn/webauthn`（纯 Go，零 CGO，仅编译进 `server` 二进制，不增加 `agent` 体积）。
* **HTTPS & 内网双兼容**：
  * Passkey 仅在浏览器安全上下文（`https://` 如 Cloudflare Tunnel，或 `http://localhost` / `http://127.0.0.1`）下可用；
  * 保留原有管理员密码登录作为兜底（方便纯内网 `http://192.168.x.x:9420` 应急登录）。
* **RPID 与 Origin 解析（适配反向代理 / CF Tunnel）**：
  * 若已配置 `panel_external_url`（如 `https://pulse.example.com`），将其 Hostname 作为首选 RPID、Origin 纳入允许列表；
  * 同时允许当前请求的权威域名（当 `panel_external_url` 未配置或本地 `localhost` / `127.0.0.1` 调试时），从 `r.Host`（去掉端口）与 `Origin`（校验与 `Host` / `X-Forwarded-Proto` 一致）动态构建 `webauthn.WebAuthn` 实例，避免用户还没设外部地址时无法在 CF Tunnel 域名下绑定 Passkey。
  * **注意同步/云端 Passkey**：启用/允许 iCloud 钥匙串、Google 密码管理器、1Password 等多端同步 Passkey（`BackupEligible` / `BackupState` 兼容，`ResidentKey: preferred/required` + `UserVerification: preferred`）。

### 11.2 数据库变更（幂等迁移）
* 新增 `passkeys` 表：
  ```sql
  CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      credential_id BLOB NOT NULL UNIQUE,
      credential_json TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER DEFAULT 0
  );
  ```

### 11.3 API 设计
* **公开鉴权状态**：`GET /api/auth/status` -> 返回 `{ authenticated: bool, passkey_count: int }`（登录页据此决定是否显示“使用 Passkey 一键登录”按钮）。
* **Passkey 登录流程（公开端点）**：
  * `POST /api/login/passkey/begin`：生成单次有效（5 分钟 TTL）、绑定当前 Origin/RPID 的 challenge（`BeginDiscoverableLogin` 或 `BeginLogin`），返回 `challenge_id` + `publicKey` 选项。
  * `POST /api/login/passkey/finish`：校验单次 challenge（用后立即作废防重放），验证签名与反克隆 `SignCount`，更新 `credential_json` 与 `last_used_at`，签发与密码登录完全一致的 HttpOnly Cookie Session。
* **Passkey 管理流程（严格要求已登录 `requireLogin`）**：
  * `GET /api/passkeys`：列出已绑定 Passkey（`id`, `name`, `created_at`, `last_used_at`，不暴露敏感私钥材料）。
  * `POST /api/passkeys/register/begin`：生成注册 challenge（`ResidentKeyRequirementRequired` + `AuthenticatorAttachment` 不限，支持 Touch ID / Face ID / 硬件 Key）。
  * `POST /api/passkeys/register/finish`：验证注册响应，保存设备别名与完整 `webauthn.Credential` 到 `passkeys` 表。
  * `DELETE /api/passkeys/{id}`：解绑指定 Passkey。

### 11.4 前端 UI（`web/index.html`）
* **登录弹窗**：保留密码框，当 `window.PublicKeyCredential && window.isSecureContext && passkeyCount > 0` 时，显示醒目的 **「使用 Passkey 一键登录」** 按钮（支持 base64url <-> ArrayBuffer 编解码，一键唤起 Touch ID / Face ID）。
* **Passkey 管理**：在顶部栏（或订阅/系统设置区域）增加 **「Passkey 管理」** 入口与弹窗，支持输入设备别名并点击「添加 Passkey」、查看绑定设备与最后使用时间、以及移除设备（若处于非 HTTPS 非 localhost 环境，给出清晰友好提示“Passkey 需通过 HTTPS 域名或 localhost 访问方可使用”）。
