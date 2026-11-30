# Node-Loom

轻量级单二进制节点遥测与链路编排管理面板（Go + SQLite + WebSocket + `sing-box` / `realm`）。

## 核心特性

- **极轻量化零 CGO**：后端与 Agent 均为纯 Go 静态编译，内嵌 SQLite 与单页管理面板。
- **一键自动接入**：通过全局 `enroll_token` 一条命令部署 Agent，自动识别服务器国家/地区、国旗与运营商名称，并持久防重。
- **主机双修 & 链路编排**：同一台主机可同时承载直连落地与中转转发，支持 `direct`、`relay_realm`（L4 透明转发）、`relay_singbox`（协议转换中转）与 `client_chain`（Mihomo `dialer-proxy`）。
- **外部节点与订阅源**：支持批量粘贴多行单节点链接与拉取外部 Clash/Base64 订阅源，支持真实连接握手测活并参与链路编排。
- **订阅导出**：原生生成 Clash (Mihomo YAML) 与 Shadowrocket / v2rayN (Base64 URI) 订阅。

---

## Dockge 部署（推荐）

在 Dockge 中新建 Stack，直接粘贴 [compose.yaml](compose.yaml)（记得修改 `PULSERELAY_ADMIN_PASS`）：

```yaml
services:
  node-loom:
    image: ghcr.io/mypierce/node-loom:latest
    container_name: node-loom
    restart: unless-stopped
    ports:
      - "8080:8080"
    environment:
      - TZ=Asia/Shanghai
      - PULSERELAY_ADMIN_PASS=change_me_please
    volumes:
      - ./data:/data
```

> 镜像内部已内置 `linux/amd64` 与 `linux/arm64` 两个架构的 Agent 二进制（`/app/dist`），部署后即可直接为远端 VPS 提供一键安装脚本下载。

---

## 配合 Cloudflare Tunnel 使用说明

如果你通过自己新建的 Cloudflare Tunnel 将内网面板暴露到公网（例如 `https://panel.example.com`）：

1. **Public Hostname 指向**：`HTTP` -> `http://<你的Docker宿主机内网IP>:8080`（需确保域名已开启 WebSockets，Cloudflare 默认开启）。
2. **设置外部访问地址（必做）**：首次通过域名登录后，进入 **「订阅中心」**，将 **「面板外部访问地址 (`panel_external_url`)」** 填写为 `https://你的域名` 并保存，这样一键安装命令和订阅地址才会自动使用 `https://` 与 `wss://`。
3. **Cloudflare Access 放行提醒**：如域名启用了 Cloudflare Access 门禁，请务必放行 `/ws/agent`、`/api/agent/enroll`、`/install.sh`、`/dl/*` 与 `/sub/*`。

---

## 本地编译与测试

```bash
go test -race ./...
./scripts/build.sh
```
