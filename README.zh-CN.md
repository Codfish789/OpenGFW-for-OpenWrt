# OpenGFW-for-OpenWrt

[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

**面向 OpenWrt 及主流路由器发行版的 L3–L7 深度包检测（DPI）、可编程流量分类与多 WAN / 旁路由策略路由防火墙，采用四级解耦流水线架构。**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)

---

## 工作原理

OpenGFW-for-OpenWrt 通过四级解耦流水线（**`Layer 0 → Layer 1 → Layer 2 → Layer 3`**）处理路由器流量，将访问控制、协议识别、流量分类与策略路由清晰分层：

```mermaid
flowchart LR
    PKT["LAN / WAN 流量"] --> L0["Layer 0\n全局黑白名单\n(静态 UCI/文件 + 运行时自动名单)"]
    L0 -- "命中白名单" --> ALLOW["立即放行\n(快通卸载)"]
    L0 -- "命中黑名单" --> BLOCK0["立即阻断"]
    L0 -- "未命中" --> L1["Layer 1\n协议深度检测\n(共享解析器 + 专用分析器\n+ 可选 Stage-2.5 ML)"]
    L1 --> L2["Layer 2\n可编程分类器\n& GeoIP / GeoSite\n(翻墙 / 游戏加速器 / VPN / 其他)"]
    L2 --> L3["Layer 3\n路由与策略处置\n(阻断 / 多 WAN / 旁路由 IP / 放行 / 审计)"]
    L3 -. "可选 auto_list" .-> L0
```

- **Layer 0 — 全局黑白名单**：在所有 DPI 阶段之前最高优先级执行，支持 IPv4/IPv6、CIDR、方向限定（`src:` / `dst:`）、泛域名（`*.example.com`）与精确域名（`full:`）。支持 UCI 结构化表格、批量文本文件（`/etc/opengfw/whitelist.txt`、`/etc/opengfw/blacklist.txt`）及 Layer 3 运行时自动名单，并内置回环与路由器本机接口 IP 防误封保护。
- **Layer 1 — 协议深度检测**：先由 **Stage-1 共享解析器**（`dns`、`tls`、`quic`、`http`）对每条流仅解析一次并写入 `SharedFlowState`，再由 **Stage-2 专用分析器**（21 个模块，覆盖 30+ 协议）及可选 **Stage-2.5 机器学习侧车**（`opengfw-ml`）完成识别；结合路由器第一跳优势（按客户端隔离的 DNS 响应嗅探、异步非阻塞核验、双向 TCP 重组与标准五元组 UDP 跟踪）。
- **Layer 2 — 可编程分类器与 GeoIP/GeoSite**：内置 4 个有序分类——`circumvention`（主流代理协议，默认排除国内 CN IP）、`accelerator`（商业游戏加速器）、`vpn`（企业与组网 VPN，默认审计）与 `other`（常规隧道）——并支持按协议、GeoIP、GeoSite 标签、域名与 CIDR 自定义分类。
- **Layer 3 — 路由与策略处置**：基于 `expr-lang` 规则执行 `block`/`drop`（支持 TCP RST）、`route`（多 WAN 接口或局域网旁路由网关 IP，支持 DNS 预分流）、`modify`（DNS Sinkhole）、`allow` 与零干扰 `audit`；规则可按需通过 `auto_list` 将命中 IP 回写至 Layer 0 运行时名单。

---

## 支持的协议检测能力

| 类别 / 分析器 | 覆盖协议 | 核心检测机理 |
|---|---|---|
| **游戏加速器** (`game_accel`) | 网易 UU、雷神、奇游、迅游、Biubiu、腾讯网游加速器、GearUP、ExitLag、Mudfish、游戏 KCP、RakNet、Steam SDR、Discord 语音 | DNS 厂商库 + 线级协议魔数与小包游戏帧画像，避免误杀或分流至游戏 WAN |
| **VLESS / XUDP / Vision / mKCP** (`vless`) | 原生 VLESS（TCP / UDP / XUDP `cmd=0x03`）、VLESS+TLS+XTLS-Vision、VLESS+TLS+XUDP、加密 XHTTP/SplitHTTP、VLESS/VMess mKCP | 确定性 VLESS/XUDP 帧解析、TLS 握手后填充跃迁、双向分流通道关联与代理 mKCP 识别 |
| **VLESS + REALITY / ShadowTLS** (`reality`) | VLESS+REALITY、ShadowTLS v3 | 按客户端隔离的 DNS–SNI–IP 核验、TLS 1.3 SessionID 熵值、伪造 Ed25519 证书帧长分析（兼容 ECH 与 PSK）及 RTT 断层检测 |
| **Hysteria 2 / TUIC / Juicity / MASQUE** (`hysteria2`, `tuic`) | Hysteria 2（QUIC / 后量子分片 Initial / Salamander / 端口跳跃）、TUIC v4/v5、Juicity、MASQUE | 纯 Go RFC 9001/9369 QUIC Initial 解密、连续 CRYPTO 重组、RFC 9221 数据报参数、UDP 端口跳跃跟踪与 SRTP/uTP 豁免 |
| **AnyTLS / ShadowTLS v3** (`anytls`) | AnyTLS、ShadowTLS v3 填充 TLS 隧道 | 共享 TLS 记录帧跟踪、同航班多记录填充突发与共享 CDN 保护 |
| **XHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP、NaiveProxy | 请求/响应 `X-Padding`、UUID 分流通道关联与 `CONNECT` 填充特征 |
| **混淆代理 / Tor / MTProto / DNS 隧道** (`obfs`, `tor`, `mtproto`, `dns`) | `simple-obfs`（HTTP/TLS）、Tor（ORPort/Bridge TLS）、Telegram MTProto FakeTLS、DNS 隧道（`iodine`、`dnstt`、`dnscat2`） | SessionTicket 伪造、514B Tor 单元周期性、64B Obfuscated2-in-TLS 及去重高熵子域名突发检测（内置 CDN 调度域豁免） |
| **全加密流** (`fet`, `udp_fet`, `mieru`) | Shadowsocks、SS-2022、裸 VMess/VLESS、Mieru（TCP/UDP） | 比特汉明重、包长自适应香农熵、P2P 扇出抑制及有状态 SRTP/uTP/游戏帧豁免 |
| **TLS-in-TLS 嵌套代理** (`trojan`) | Trojan、VMess+TLS、WS/gRPC+TLS | 字节对齐 TLS 记录帧跟踪、TLS 1.3 `NewSessionTicket` 过滤与双向滑窗突发包长序列 |
| **企业/组网 VPN 与常规隧道** (`wireguard`, `openvpn`, `ipsec`, `http`, `socks`, `ssh`) | WireGuard、AmneziaWG、Cloudflare WARP、Tailscale（Disco/DERP）、ZeroTier、OpenVPN（Classic / `tls-crypt-v2`）、SoftEther、SSTP、AnyConnect、IPsec（IKEv1/v2 / NAT-T / ESP / GRE）、L2TP、PPTP、SOCKS4/4a/5、HTTP CONNECT、SSH | 双向握手状态机、索引/地址交换关联与 L3 ESP（proto 50）/ GRE（proto 47）隧道检测 |

---

## 核心特性

- **双数据面自动适配**：优先启用 Linux 内联 `NFQUEUE`（支持 `ct mark` 位掩码无损共存与快通卸载）；在缺少 `kmod-nft-queue` 的内核上自动回退为零 kmod **`AF_PACKET + nftables`**（严格单流五元组 `blocked_flow_v4/v6` 封禁 + 4 元组 TCP RST 重连）。
- **多发行版与全架构支持**：支持 **OpenWrt（23.05 / 24.10 / 25.12+）、iStoreOS、ImmortalWrt、LEDE**；兼容 `firewall4 (nftables)`、`firewall3 (iptables + ipset)`、`apk` 与 `opkg`；静态零 CGO 编译支持 `amd64`、`arm64`、`armv7`、`mipsle`、`mips`、`riscv64`。
- **零闪存磨损与 Fail-Open 安全设计**：运行配置生成在 RAM（`/var/etc/opengfw/`），审计日志驻留在定长内存环形缓冲区，NFQUEUE 启用 fail-open 旁路，启动和重载前自动执行 `opengfwd validate` 校验。
- **7 页现代 LuCI 界面与 4 语言支持**：原生 JS + `rpcd`/`ubus` 架构，完整内置 **English / 简体中文 / 繁體中文 / 日本語** 翻译、实时 SVG 趋势图、规则模拟器、Webhook/Syslog 告警与 Prometheus `/metrics`。
- **可选 Stage-2.5 机器学习识别**：解耦式 C++20 边车 `opengfw-ml`（LightGBM + ONNX Runtime），采用二进制 Unix Socket 通信、Ed25519 签名 `.ogml2` 模型包、独立正交 `ml.shadow` 影子模式与严格识别/策略解耦，详见 [机器学习识别指南](docs/zh-CN/ML_DETECTION.md)。

---

## 快速开始

> 本项目不提供预编译 GitHub Release，请根据路由器 CPU 架构（`uname -m`：`aarch64` → `arm64`，`x86_64` → `amd64`，`armv7l` → `armv7`，`mipsel` → `mipsle`，`mips` → `mips`，`riscv64` → `riscv64`）从源码自行编译。

### 1. 从源码编译

需要 Go 1.26+（纯静态 `CGO_ENABLED=0`，无需 C 交叉编译工具链）：

```sh
git clone https://github.com/Codfish789/OpenGFW-for-OpenWrt.git
cd OpenGFW-for-OpenWrt

# 一键交叉编译全部 6 种架构的压缩包（.tar.gz）与 .ipk 软件包到 dist/release/
sh openwrt/scripts/build-packages.sh

# 或仅编译单一目标架构二进制（以 ARM64 为例）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/opengfwd ./cmd/opengfwd

# 离线校验配置与规则语法
make build
./dist/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml
```

### 2. 在路由器上安装

将本地编译生成的 `dist/release/` 对应架构压缩包上传至路由器（同时兼容 `apk` / `opkg` 与 `fw4` / `fw3`）：

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

或在 `opkg` 环境中直接安装本地构建的 `.ipk` 软件包：

```sh
opkg install opengfw_*.ipk luci-app-opengfw_*.ipk
/etc/init.d/opengfw start
```

安装完成后打开 LuCI **服务 → OpenGFW**。建议先在 **`Audit Only`（仅审计）** 模式下观察流量分类结果，确认符合预期后再切换为 **`Smart`** 模式。

### 3. 常用 CLI 命令

```sh
opengfwd ctl status                       # 查看运行状态、模式、数据面后端、内存与 GeoIP 状态
opengfwd ctl mode audit                   # 运行时切换模式（smart | audit | strict）
opengfwd ctl -dst 1.1.1.1 geo-lookup      # 查询 IP 归属国家/地区、CDN 与服务标签
opengfwd ctl geo-update                   # 在线下载并热重载 geoip.dat / geosite.dat
opengfwd ctl audit -limit 50              # 查看最近 50 条内存审计事件
opengfwd ctl autolist all                 # 查看 Layer 3 自动加入 Layer 0 的运行时名单
opengfwd ctl routes                       # 查看当前生效的动态策略路由表
opengfwd ctl doctor                       # 运行只读环境健康自检
opengfwd ctl reload                       # 无断网热重载配置与规则
```

---

## 详细文档

- [架构与工作原理](docs/zh-CN/ARCHITECTURE.md)
- [安装、配置与使用指南](docs/zh-CN/USAGE.md)
- [多 WAN 与旁路由策略路由（PBR）指南](docs/zh-CN/MULTI_WAN_PBR.md)
- [机器学习加密流量识别（`opengfw-ml`）](docs/zh-CN/ML_DETECTION.md)

---

## 免责声明

- **与 GFW 无任何关联**：本项目为独立的源码可用本地路由器流量检测与策略路由软件。本项目及作者与任何国家防火墙（GFW）、政府机构、电信运营商或审查组织**均无任何隶属、合作或关联关系**。
- **仅限合法合规用途**：本软件仅供个人/局域网网络运维、家庭与实验室路由器流量观测、多 WAN 策略分流以及网络协议学习研究使用。使用者必须自行确保其部署与使用行为严格遵守所在国家或地区的一切适用法律法规及网络管理规定。
- **无担保与风险自担**：本软件按**“现状（AS IS）”**提供，不附带任何明示或默示担保（详见 [MITNC-1.0](LICENSE) 第 3 条）。因安装、配置、修改或使用本软件所导致的任何直接或间接后果——包括但不限于网络中断、误判/漏判、流量阻断、设备失联、数据损失以及任何法律或合规责任——**均由使用者自行承担**，项目作者与贡献者**概不负责**，请勿追究作者责任。

---

## 许可协议

本项目采用 **MIT + NO CLAUDE License（[`MITNC-1.0` / `LicenseRef-MITNC-1.0`](LICENSE)）** 许可协议（[上游协议](https://github.com/the-shop/mitnc)）。
