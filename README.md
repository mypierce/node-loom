# Node-Loom

轻量级单二进制节点遥测与链路编排管理面板（Go + SQLite + WebSocket + `sing-box` / `realm`）。

## 核心特性

- **极轻量化零 CGO**：后端与 Agent 均为纯 Go 静态编译，内嵌 SQLite 与单页管理面板。
- **一键自动接入**：通过全局 `enroll_token` 一条命令部署 Agent，自动识别服务器国家/地区、国旗与运营商名称，并持久防重。
- **主机双修 & 链路编排**：同一台主机可同时承载直连落地与中转转发，支持 `direct`、`relay_realm`（L4 透明转发）、`relay_singbox`（协议转换中转）与 `client_chain`（Mihomo `dialer-proxy`）。
- **落地入站**：新建入站默认使用 VLESS + Reality，也可以选择 Hysteria2 或 SS-2022。已有 Trojan 入站可继续使用和维护。
- **外部节点与订阅源**：支持批量粘贴多行单节点链接与拉取外部 Clash/Base64 订阅源，支持真实连接握手测活并参与链路编排。
- **订阅导出**：原生生成 Clash (Mihomo YAML) 与 Shadowrocket / v2rayN (Base64 URI) 订阅。

在「订阅中心」选择 Clash / Mihomo 的「在线分流（国内直连）」可获取国内域名与 IP 直连、其余流量经「节点选择」的配置。Mihomo 通过所选代理下载 [MetaCubeX 规则集](https://github.com/MetaCubeX/meta-rules-dat)，每 24 小时更新。现有 Clash 订阅可在原链接末尾加上 `&rules=cn-split` 启用。使用 Clash Party 时，点击「在 Clash Party 打开完整配置」，再在客户端的「配置」区选择该订阅并切换到「规则」模式。

---

## Dockge 部署（推荐）

在 Dockge 中新建 Stack，粘贴 [compose.yaml](compose.yaml)。首次部署或从旧默认密码升级时，在 Stack 的 `.env` 中设置 `NODELOOM_ADMIN_PASS`，使用至少 12 个字符的独有密码，例如用 `openssl rand -hex 24` 生成。

```yaml
services:
  node-loom:
    image: ghcr.io/mypierce/node-loom:latest
    container_name: node-loom
    restart: unless-stopped
    ports:
      - "9420:8080"
    environment:
      - TZ=Asia/Shanghai
      - NODELOOM_ADMIN_PASS=${NODELOOM_ADMIN_PASS:-}
    volumes:
      - ./data:/data
```

> 镜像内部已内置 `linux/amd64` 与 `linux/arm64` 两个架构的 Agent 二进制（`/app/dist`），部署后即可直接为远端 VPS 提供一键安装脚本下载。

旧数据库如果仍使用 `admin` 或 `change_me_please`，请在升级前设置新密码，服务启动时会替换旧密码。已有自定义密码的数据库继续使用原密码。密码登录按连接来源和面板总量限流，同一个反向代理后方的客户端会共享该代理的额度。

---

## 配合 Cloudflare Tunnel 使用说明

如果你通过自己新建的 Cloudflare Tunnel 将内网面板暴露到公网（例如 `https://panel.example.com`）：

1. **Public Hostname 指向**：`HTTP` -> `http://<你的Docker宿主机内网IP>:9420`（需确保域名已开启 WebSockets，Cloudflare 默认开启）。
2. **配置 HTTPS 外部访问地址**。进入 **「订阅中心」**，将 **「面板外部访问地址 (`panel_external_url`)」** 填写为 `https://你的域名` 并保存。新安装命令只走 HTTPS，新 Agent 默认通过 WSS 连接。
3. **Cloudflare Access 放行提醒**：如域名启用了 Cloudflare Access 门禁，请务必放行 `/ws/agent`、`/ws/agent/ssh`、`/api/agent/enroll`、`/install.sh`、`/dl/*` 与 `/sub/*`。

---

## 旧探针与自签证书迁移

- 更新面板后，对每台旧探针打开已有节点的「安装命令」，在节点上运行新生成的 HTTPS 命令。此操作沿用节点的现有令牌和配置。从新版探针开始，自动更新要求 WSS 控制连接，并通过同源 HTTPS 下载及校验 SHA256。仅用于可信本地测试的明文连接可显式传入 `--allow-insecure`。
- 面板签发的自签 Hysteria2 / Trojan 证书会随链路配置推送；Mihomo 订阅会携带证书指纹。原来通过 URI 导入的自签节点请改为重新导入 Clash / Mihomo 配置，或为入站换用客户端信任的 CA 证书，并设置与证书匹配的 SNI。更换自签证书后请刷新订阅。

## 通过探针使用 SSH 终端

通过 HTTPS 登录面板后，访问 `/nodes/<节点ID>/ssh` 可打开 SSH 终端。探针通过 WSS 回连面板，并把 SSH 字节转发到所在主机的回环端口。面板与节点的 SSH 服务执行标准握手和认证。首次连接时，通过已有的可信连接核对主机指纹。浏览器只保存已确认的主机指纹，密码和私钥仅用于当前会话。

探针默认连接本机端口 22。使用自定义 SSH 端口时，在 Agent 服务环境中设置 `NODELOOM_SSH_PORT` 并重启服务。设为 `0` 可关闭该节点的 SSH 转发终端。

## 点开即用的在线终端

从面板复制的一键安装命令默认启用在线终端，并创建专用普通账户 `nodeloom-term`。已安装的节点可以从该节点的「安装命令」重新复制并执行，沿用原有令牌。通过 HTTPS 登录面板后，在节点的「更多」菜单选择「在线终端」。终端使用 Agent 的 WSS 连接和面板会话，可在没有 SSH 服务的节点上运行。

在节点的 Agent 服务环境中设置 `NODELOOM_TERMINAL_USER` 可以改用已有的普通账户。显式设为空值并重启 Agent 可关闭该节点的在线终端。

使用 systemd 的节点可以运行 `sudo systemctl edit nodeloom-agent`，保存以下配置后执行 `sudo systemctl restart nodeloom-agent`。

```ini
[Service]
Environment=NODELOOM_TERMINAL_USER=ubuntu
```

## 本地编译与测试

```bash
go test -race ./...
node --test web/*.test.cjs
./scripts/build.sh
```

可用 `nodeloom-server --version` 或 `nodeloom-agent --version` 检查正在使用的二进制版本。Docker 发布在 Go 和前端测试及 Go 漏洞检查通过后构建镜像，二进制版本对应发布提交。
