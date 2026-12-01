# OpenGFW-for-OpenWrt

**简体中文** | [English](README.en.md)

**面向 OpenWrt 及主流路由器发行版的四层深度包检测（DPI）、可编程流量分类与多 WAN / 旁路由策略路由防火墙。**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg)](go.mod)

---

## 系统架构（Layer 0 → Layer 1 → Layer 2 → Layer 3）

OpenGFW-for-OpenWrt 采用四级解耦流水线，将访问控制、协议识别、业务分类与路由处置清晰分层，每一层均可按需独立配置：

```mermaid
flowchart LR
    PKT["LAN / WAN 流量"] --> L0["Layer 0\n全局黑白名单\n(静态 UCI/文件 + 运行时自动名单)"]
    L0 -- "命中白名单" --> ALLOW["直接放行 (快通)"]
    L0 -- "命中黑名单" --> BLOCK0["立即阻断"]
    L0 -- "未命中" --> L1["Layer 1\n两阶段协议深度检测\n(共享 TLS/QUIC 解析 + 21 个模块 / 30+ 协议)"]
    L1 --> L2["Layer 2\n可编程分类器 & GeoIP/GeoSite\n(翻墙 / 游戏加速器 / 其他 / 自定义)"]
    L2 --> L3["Layer 3\n策略路由与处置\n(阻断 / 多 WAN / 旁路由 IP / 放行 / 审计)"]
    L3 -. "可选 auto_list 反馈" .-> L0
```

### 各层职责概览

- **Layer 0 — 全局黑白名单（Access Lists）**：最高优先级执行，支持 IPv4/IPv6、CIDR、方向限定（`src:` / `dst:`）、泛域名（`*.example.com`）与精确域名（`full:`）。支持 UCI 结构化表格、批量文本文件（`/etc/opengfw/whitelist.txt`、`/etc/opengfw/blacklist.txt`）及由 Layer 3 规则动态写入的内存运行时名单（自动保护回环与路由器本机 IP）。
- **Layer 1 — 两阶段协议深度检测（Protocol Detection）**：采用 **Stage-1 共享解析器（DNS/TLS/QUIC/HTTP，每条流仅解析/解密一次写入 `SharedFlowState`）→ Stage-2 专用协议检测器** 架构，消除多分析器重复解析开销；充分利用路由器第一跳网关优势（DNS 响应旁路捕获 + 异步非阻塞核验 + 双向流状态机 + 跨流端点风险融合），按需覆盖 21 个检测模块 / 30+ 主流协议。
- **Layer 2 — 可编程流量分类器与 GeoIP/GeoSite**：内置 `circumvention`（翻墙，默认白名单国内 CN IP 且仅匹配主流翻墙协议）、`accelerator`（游戏加速器）与 `other`（其他隧道）三条规则；用户可自由增删、排序或组合协议、GeoIP 国家/地区/服务类别、GeoSite 标签、域名与 CIDR。内置纯 Go `O(log M)` 扁平区间 GeoIP 索引、定时 HTTPS 自动更新与 IP 归属反查工具。
- **Layer 3 — 路由与策略处置（Routing & Policies）**：支持 `block` / `drop`（含 TCP RST 快速断连）、`route`（多 WAN 接口或局域网旁路由网关 IP 策略路由 + Pre-Route DNS 预分流）、`modify`（DNS Sinkhole 改写）、`allow` 与 `audit`（严格零阻断旁路观察）。每条规则均可独立配置 `auto_list` 将命中源/目标 IP 自动写入 Layer 0 运行时黑白名单。

---

## 支持的协议检测能力

| 类别 / 分析器 | 覆盖协议 | 核心检测机理 |
|---|---|---|
| **游戏加速器防误杀** (`game_accel`) | 网易 UU、雷神、奇游、迅游、Biubiu、腾讯网游加速器、GearUP、ExitLag、Mudfish 及游戏 KCP / RakNet / Steam SDR / Discord 语音 | 跨层 DNS 厂商库 + 线级协议魔数与小包游戏帧画像（与海外大包高熵代理 mKCP 严格区分），支持独立豁免或分流至游戏 WAN |
| **VLESS / XUDP / Vision / mKCP** (`vless`) | 原生 VLESS（TCP / UDP / **XUDP `cmd=0x03`**）、VLESS+TLS+XTLS-Vision、VLESS+TLS+XUDP、加密 XHTTP/SplitHTTP、VLESS/VMess+mKCP（raw / wechat-video / dtls） | 零误报原生 VLESS+XUDP 帧解析（含 Protobuf Addons）+ 共享 TLS 握手后填充跃迁与双向 UDP-in-TLS 簇画像 + 跨流上传/下载配对 + 代理 mKCP 识别 |
| **VLESS + REALITY / ShadowTLS** (`reality`) | VLESS+REALITY（含 443 端口与同云厂商 VPS）、ShadowTLS v3 | 异步非阻塞 DNS–SNI–IP 核验 + TLS 1.3 32B SessionID 熵值 + 伪造 Ed25519 证书帧长度分析（`180..820B`，兼容 ECH 与 PSK 复用免误报）+ 握手/数据 RTT 断层检测 |
| **Hysteria 2 / TUIC / Juicity / MASQUE** (`hysteria2`, `tuic`) | Hysteria 2（QUIC / 后量子分片 Initial / Salamander / 端口跳跃）、TUIC v4/v5、Juicity、MASQUE | 共享纯 Go RFC 9001/9369 QUIC Initial 解密（支持后量子多包 CRYPTO 重组与 RFC 9221 `max_datagram_frame_size` 传输参数）+ 滑动窗口 UDP 端口跳跃 + SRTP/uTP 状态豁免防误报 |
| **AnyTLS / ShadowTLS v3** (`anytls`) | AnyTLS、ShadowTLS v3 填充 TLS 隧道 | 共享 TLS 帧跟踪 + 同航班多记录填充突发（覆盖自有域名 443 端口）+ 共享 CDN 保护 |
| **XHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP、NaiveProxy CONNECT 隧道 | 请求/响应 `X-Padding` + UUID 分流通道关联 + `CONNECT` 填充特征识别 |
| **混淆代理 / 洋葱路由 / MTProto / DNS 隧道** (`obfs`, `tor`, `mtproto`, `dns`) | Shadowsocks/Snell `simple-obfs`（HTTP / TLS）、Tor（ORPort / Bridge TLS）、Telegram MTProto FakeTLS、DNS 隧道（iodine / dnstt） | `simple-obfs` 伪造 SessionTicket ClientHello 与无证书响应 + Tor 固定 AEAD 开销下 514B 单元周期性 + MTProto 64B Obfuscated2-in-TLS + 高熵长标签 DNS TXT/NULL/CNAME 突发检测 |
| **全加密代理流** (`fet`, `udp_fet`, `mieru`) | Shadowsocks、SS-2022、裸 VMess/VLESS、Mieru（TCP/UDP） | 比特汉明重 + 包长自适应 Shannon 熵 + P2P/PCDN 扇出抑制 + 有状态 SRTP 加密视频（SSRC+递增序列）与 BitTorrent uTP/DHT/游戏帧豁免 |
| **TLS-in-TLS 嵌套代理** (`trojan`) | Trojan、VMess+TLS、WS/gRPC+TLS | 零字节对齐 TLS 记录帧跟踪 + TLS 1.3 `NewSessionTicket` 抗错位过滤 + 12 轮滑窗双向突发包长序列识别 |
| **主流与企业 / 组网 VPN** (`wireguard`, `openvpn`, `ipsec`, `http`) | WireGuard、**AmneziaWG（`S1/S2/Jc`）**、**Cloudflare WARP**、**Tailscale（Disco / DERP）**、**ZeroTier（VL1）**、OpenVPN（Classic / **`tls-crypt-v2`**）、SoftEther、SSTP、Cisco AnyConnect、IPsec（IKEv1/v2 / NAT-T / **ESP** / **GRE**）、L2TP、PPTP、SOCKS4/4a/5、HTTP CONNECT、SSH | 完整双向握手、索引/地址交换关联状态机及 L3 隧道（ESP proto 50 / GRE proto 47）检测 |

---

## 核心特性

- **双数据面自动适配**：优先使用 Linux 内联 `NFQUEUE`（支持 `ct mark` 位掩码无损共存与快通卸载）；在缺少 `kmod-nft-queue` 的内核上自动回退为零 kmod **`AF_PACKET + nftables`** 模式（纯 Netlink 设备级 `(src . dst)` 隔离封禁 + 4 元组 TCP RST 重连）。
- **多发行版与多架构支持**：兼容 **OpenWrt（23.05 / 24.10 / 25.12+）、iStoreOS、ImmortalWrt、LEDE**；自动识别 `firewall4 (nftables)` / `firewall3 (iptables + ipset)` 与 `apk` / `opkg`；纯静态零 CGO 编译支持 `amd64 / arm64 / armv7 / mipsle / mips / riscv64`。
- **零闪存磨损与 Fail-Open 安全设计**：运行配置生成于 `/var/etc`（RAM tmpfs），审计事件存放在定长内存环形缓冲区；NFQUEUE 启用 `bypass` 与 fail-open 保护，每次重载前执行 `opengfwd validate` 校验，配置异常自动保留原有可用规则。
- **现代 LuCI WebUI 与多语言支持**：原生 JavaScript + `rpcd`/`ubus` 架构（零额外端口），提供 7 个分层管理页面（Overview、Layer 0 黑白名单、Layer 1 协议检测、Layer 2 分类与 GeoIP、Layer 3 路由与策略、精细规则与加固、实时审计），完整内置 **简体中文 / 繁體中文 / English / 日本語** 翻译、SVG 实时趋势图、规则干跑模拟器、Webhook/Syslog 告警与 Prometheus `/metrics`。
- **Stage-2.5 机器学习加密流量识别（可选，IPQ9570+ / 2GB RAM）**：解耦式 C++20 推理边车 `opengfw-ml`（LightGBM + ONNX Runtime XNNPACK，绑定核 2-3，Fail-Open 二进制 UDS/SHM 协议），严格分离协议识别（`classified` / `abstain` / 仅审计 `novel`）与业务策略处置，支持零转发延迟流式模式（`streaming`）、有界实时模式（`realtime`）、实验混合模式（`hybrid`）与独立正交影子开关（`ml.shadow`），配套零特征偏移离线提取器 `ogml-extract`、双跳 `tc netem` Docker 抓包实验台与 RTX 4070m（8GB BF16）渐进消融训练套件（详见 [docs/ML_DETECTION.md](docs/ML_DETECTION.md)）。

---

## 目录结构

```text
OpenGFW-for-OpenWrt/
├── cmd/
│   ├── opengfwd/             # 主守护进程、配置校验与内置 Unix-Socket CLI
│   ├── ogml-extract/         # 零偏移离线 PCAP / CESNET 特征提取 CLI
│   └── po2lmo/               # 纯 Go LuCI .po -> .lmo 翻译编译器
├── ml/
│   ├── sidecar/              # C++20 opengfw-ml 推理边车（LightGBM + ONNX Runtime XNNPACK）
│   ├── datasets/             # 公开学术加密流量数据集注册表与下载器
│   ├── capture/              # 4 容器双跳 tc-netem 现代代理抓包实验台
│   └── trainer/              # RTX 4070m (8GB BF16) M0→M4 渐进消融训练、Clopper-Pearson FPR 验收与 .ogml2 导出
├── configs/                  # 生产配置样例与规则集模板
├── docs/                     # 架构说明、使用指南、多 WAN PBR 与发行版兼容矩阵
├── pkg/                      # 公共领域契约（protocol/analyzer/policy/routing/intel/audit/modifier）
├── internal/
│   ├── analyzers/            # Layer 1 协议分析器（reality/hysteria2/tuic/anytls/mieru/gameaccel/quic/tls/fet/trojan/vpn/classic）
│   ├── api/                  # 本地 Unix Socket / HTTP JSON 控制面 API 与 Prometheus 指标
│   ├── audit/                # 零闪存磨损内存环形审计缓冲与时间序列采样
│   ├── classifier/           # Layer 2 可编程流量分类器
│   ├── config/               # 强类型 YAML 配置加载与安全校验
│   ├── dataplane/            # Linux NFQUEUE 与零 kmod AF_PACKET + nftables 数据面
│   ├── engine/               # 多核流固定 Worker、TCP 重组与 UDP LRU 引擎
│   ├── i18n/                 # CLI 多语言目录
│   ├── intel/                # Layer 0 黑白名单、DNS-SNI 缓存、GeoIP/GeoSite 引擎与 HTTPS 自动更新器
│   ├── modifiers/            # 数据包改写插件（DNS Sinkhole）
│   ├── notify/               # 异步有界 Webhook（HMAC-SHA256）与 Syslog 告警分发
│   ├── policy/               # Layer 3 expr-lang 字节码策略引擎与 Smart/Audit/Strict 模式
│   ├── routing/              # 多 WAN / 旁路由网关 IP 策略路由管理器（Netlink nft / ipset + ip rule）
│   └── sysinfo/              # 路由器环境自检（Doctor）与 LAN 在线客户端发现
└── openwrt/
    ├── opengfw/              # OpenWrt 主包 Makefile、UCI、procd、hotplug 与防火墙辅助脚本
    ├── luci-app-opengfw/     # LuCI 7 页管理面板、rpcd 脚本与 4 语言 i18n 目录
    └── scripts/              # 通用路由器安装脚本、免 SDK .ipk 打包脚本与全架构发布脚本
```

---

## 快速开始

### 1. 在路由器上安装（OpenWrt / iStoreOS / ImmortalWrt / LEDE）

**方式 A：直接安装 `.ipk` 软件包**

从发布目录获取对应架构的 `opengfw_<ver>-1_<arch>.ipk` 与 `luci-app-opengfw_<ver>-1_all.ipk`，在 LuCI「系统 → 软件包」上传安装，或在路由器 SSH 执行：

```sh
opkg install opengfw_*.ipk luci-app-opengfw_*.ipk
# 或在 OpenWrt 25.12+ (apk) 环境使用发布包内的通用安装脚本：
```

**方式 B：使用发布包通用安装脚本（自动识别 `apk`/`opkg` 与 `fw4`/`fw3`）**

```sh
tar -xzf opengfw-for-openwrt-0.8.0-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-0.8.0-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

安装完成后，进入路由器后台 **服务 → OpenGFW**，按 **Overview → Layer 0 → Layer 1 → Layer 2 → Layer 3** 顺序配置即可使用。建议首次上线先选择 **`Audit Only`（旁路观察）** 模式验证流量分类与命中情况，确认无误后再切换至 **`Smart`** 模式。

### 2. 本地从源码构建与验证

```bash
# 运行静态检查、单元测试与翻译覆盖检查
make vet
make test

# 交叉编译全架构静态二进制（amd64 / arm64 / armv7 / mipsle / mips / riscv64）
sh openwrt/scripts/build-packages.sh

# 离线校验配置与规则语法
./dist/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml
```

### 3. 常用 CLI 管理命令

```sh
opengfwd ctl status                       # 查看运行状态、模式、内存与 GeoIP 状态
opengfwd ctl mode audit                   # 运行时切换模式（smart | audit | strict）
opengfwd ctl -dst 1.1.1.1 geo-lookup      # 反查 IP 国家/地区/CDN/服务类别
opengfwd ctl geo-update                   # 立即在线更新并热加载 geoip.dat / geosite.dat
opengfwd ctl audit -limit 50              # 查看最近 50 条内存审计事件
opengfwd ctl autolist all                 # 查看 Layer 3 自动加入 Layer 0 的运行时名单
opengfwd ctl routes                       # 查看当前生效的动态策略路由表
opengfwd ctl doctor                       # 运行路由器环境只读健康自检
opengfwd ctl reload                       # 无断网热重载配置与规则
```

---

## 详细文档

- [系统架构与模块设计](docs/ARCHITECTURE.md)
- [安装配置与使用指南](docs/USAGE.md)
- [多 WAN 与旁路由策略路由（PBR）指南](docs/MULTI_WAN_PBR.md)
- [OpenWrt 与第三方发行版兼容矩阵](docs/DISTRO_SUPPORT.md)
- [版本变更记录](CHANGELOG.md)

---

## 许可协议

本项目采用 **GNU General Public License v3.0 或更高版本（[`GPL-3.0-or-later`](LICENSE)）** 开源许可。
