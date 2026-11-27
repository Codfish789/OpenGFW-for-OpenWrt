# OpenGFW-for-OpenWrt

**简体中文** | [English](README.en.md)

**企业级、高鲁棒、高度解耦的 OpenWrt / 第三方路由器发行版深度包检测（DPI）与多 WAN 策略路由防火墙。**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg)](go.mod)

> **协议与开源状态声明**：本项目遵循 **GNU General Public License v3.0 (`GPL-3.0-or-later`)** 协议。当前仓库处于私有研发与打磨阶段，成熟后将对外公开开源。

---

## 核心特性

### 1. 面向现代抗审查协议的增强检测体系
不同于仅依赖传统明文/静态特征的 DPI 工具，**OpenGFW-for-OpenWrt** 充分利用路由器作为局域网第一跳出口网关的跨层优势（DNS 响应旁路捕获 + 实时流分析 + 协议解密），大幅强化对主流代理与 VPN 协议的检测精度：

| 协议 / 类别 | 覆盖对象 | 增强检测机理 |
|---|---|---|
| **游戏加速器精准区分（防误杀）** (`game_accel`) | 网易 UU、雷神、奇游、迅游、Biubiu、腾讯网游加速器、GearUP、ExitLag、Mudfish 及原生 KCP / RakNet / Steam SDR / Discord 语音 | 跨层 DNS 厂商库 + 线级协议头魔数（KCP 长度不变量 / RakNet 16B 魔数 / Source）+ 小包对称游戏帧画像，**自动豁免于翻墙代理规则**，并支持将游戏加速器独立分流至低延迟游戏 WAN |
| **VLESS + REALITY** (`reality`) | VLESS+REALITY / 伪造大站 SNI 隧道 | **DNS–SNI–IP 三元组实时关联校验** + 受保护上游异步核验 + 共享 CDN/游戏加速器双重防误报 + TLS 1.3 32B 高熵 SessionID 评分 + 非标端口关联 |
| **Hysteria 2 / TUIC v5** (`hysteria2`, `tuic`) | Hysteria 2（原生 QUIC / Salamander / 端口跳跃）、TUIC v4/v5 | **纯标准库 RFC 9001/9369 QUIC Initial 解密**提取 SNI/ALPN（含 `tuic` / 无 ALPN / 非标端口 `h3`）+ DNS–SNI 校验 + **滑动窗口 UDP 端口跳跃** + **MTU 感知 Salamander UDP-FET**（屏蔽小包游戏帧误报） |
| **AnyTLS / ShadowTLS v3** (`anytls`) | AnyTLS / ShadowTLS v3 填充 TLS 隧道 | 外层 TLS 1.3 + 握手后多记录填充突发序列（Padded Record Burst）+ SNI–IP 异常关联 + 共享 CDN 误报封顶保护 |
| **XHTTP / SplitHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP、NaiveProxy CONNECT 隧道 | `x_padding` / UUID 流式通道识别 + `CONNECT` `Padding` 头识别 + 双向 HTTP 响应解析 |
| **全加密 TCP/UDP 代理** (`fet`, `udp_fet`) | Shadowsocks / SS-2022 / 裸 VMess / 裸 VLESS / Mieru / AmneziaWG | 比特汉明重（Popcount）+ **包长自适应 Shannon 熵** + 小包游戏帧降级（`game_like`）+ KCP/RakNet/Steam/WebRTC/DTLS/STUN/游戏加速器严格豁免 |
| **TLS-in-TLS 嵌套代理** (`trojan`) | Trojan / VMess+TLS / WS+TLS | 外层 TLS 握手后应用层双向突发包长序列（Turn Sequence）状态机识别 |
| **传统 VPN 与明文代理** (`wireguard`, `openvpn`, `ipsec`, `socks`, `ssh`) | WireGuard、OpenVPN（TCP/UDP）、IPsec（IKEv1/v2 & NAT-T）、L2TP、PPTP、SOCKS4/4a/5、SSH | 完整双向握手状态机（SOCKS 含目标/端口/用户名、SSH 含客户端/服务端 Banner）+ 游戏加速器豁免 + 纯 Go `geoip.dat`/`geosite.dat`（`@attr`/`@!attr`） |

### 2. 清晰三层架构（Layer 0/1/2/3）与灵活处置
全链路采用**四级解耦流水线**（Layer 0 全局黑白名单 → Layer 1 协议检测 → Layer 2 可编程分类器与 GeoIP 情报 → Layer 3 路由/阻断/自动加名单）：
* **Layer 0 — 全局白名单与黑名单（Access Lists）**：支持 IPv4/IPv6、CIDR、`src:`/`dst:` 方向限定、泛域名与 `full:` 精确域名，支持 UCI 表格、批量文本文件（`/etc/opengfw/whitelist.txt` & `/etc/opengfw/blacklist.txt`，校验失败自动回滚）以及 **Layer 3 运行时自动加入黑白名单**（内存零写闪存、可配置 TTL 并防路由器自身误拉黑）。白名单拥有最高优先级，始终优先于黑名单与所有检测层。
* **Layer 1 — 全协议深度检测**：仅按需启用被策略或 Layer 2 分类器实际引用的分析器（零冗余 CPU 开销），原生支持 **VLESS+REALITY、Hysteria 2、TUIC v5、AnyTLS、XHTTP/NaiveProxy、Mieru、Trojan、Shadowsocks/FET、WireGuard/AmneziaWG、OpenVPN、IPsec/L2TP/PPTP、SOCKS、SSH 及游戏加速器精准豁免**。
* **Layer 2 — 可编程流量分类器 + 自动更新 GeoIP/GeoSite**：内置 `翻墙 (circumvention)`（默认白名单国内 CN IP 且仅匹配主流翻墙协议）、`游戏加速器 (accelerator)` 与 `其他 (other)` 规则，用户可自由启停/增删规则并按协议、GeoIP 国家/地区/服务类别（Cloudflare/Google/Telegram/Public DNS 等）、GeoSite、域名与 CIDR 组合匹配；支持 HTTPS 自动更新（含 SSRF/路径穿越防护）与实时 IP 归属/类别反查（统一 O(log M) 扁平区间索引）。
* **Layer 3 — 阻断 / 多 WAN / 旁路由 IP 分流 + 可选自动加入黑白名单**：
  * **`block` / `drop`**：内核层阻断当前流（支持 TCP RST 快速断连）；在无 `kmod-nft-queue` 的内核上自动降级为**零 kmod `AF_PACKET + nftables` 复合键 `(src . dst)` 设备级封禁**（纯 Netlink 写入，绝不误伤白名单终端）。
  * **`route`（多 WAN / 旁路由网关 IP 策略路由 + Pre-Route DNS 预分流）**：支持按出口 WAN 接口（`wan`）或局域网旁路由/透明代理网关 IP（`gateway_ip`，内置防回环保护 + `suppress_prefixlength 0` 保护局域网直连）动态分流，支持零重连 Pre-Route DNS-to-PBR 与 TCP 4-tuple RST 快速重连。
  * **`auto_list`**：每条 Layer 3 规则均可独立配置命中后是否自动将源/目标 IP 加入运行时黑白名单（`none / blacklist_dst / blacklist_src / whitelist_dst / whitelist_src`）。
  * **`modify` & `audit` 模式**：支持 DNS Sinkhole 改写；`audit` 模式下严格零阻断、零改写、零修改防火墙拦截规则，确保安全灰度观察。
* **全项目国际化（i18n）**：完整覆盖 LuCI 全部 7 大页面（**Overview、Layer 1 Detection、Layer 2 Classifier & GeoIP、Layer 3 Routing & Policies、Fine Rules & Hardening、Whitelist & Blacklist、Live Audit**）与导航菜单，内置零依赖纯 Go `po2lmo` 编译器，支持 **English / 简体中文 `zh_Hans` / 繁體中文 `zh_Hant` / 日本語 `ja`**。

### 3. 主流路由器发行版全栈兼容
支持官方 **OpenWrt（23.05 / 24.10 / 25.12+）** 及主流第三方发行版（**iStoreOS、ImmortalWrt、LEDE**），纯静态零 CGO 编译（`CGO_ENABLED=0`），覆盖 `amd64 / arm64 / armv7 / mipsle / mips / riscv64`：
* **双防火墙后端自动识别**：原生适配 `firewall4 (nftables)` 与传统 `firewall3 (iptables + ipset)`，绝不篡改系统 `/usr/sbin/iptables`；启动自动安全加载 Netfilter 内核模块并提供只读 **运行环境自检（Doctor）**。
* **双包管理器与 iStoreOS 桌面集成**：同时适配新版 `apk` 与传统 `opkg`（`.ipk`），内置 `/usr/share/istore/apps/opengfw.json` 原生应用中心入口。
* **现代 LuCI WebUI 与企业级运维工具箱**：纯 JavaScript + `rpcd`/`ubus` 架构（零额外暴露端口、原生鉴权），提供 **纯原生零 CDN SVG 实时流量与拦截趋势图**、**GeoIP/GeoSite 情报库状态与热重载面板**、**配置备份导出 & 校验后导入自动回滚**、**LAN 在线客户端自动发现（DHCP/ARP）**、**策略规则 Dry-Run 在线模拟器**、**时段/星期调度（`time_between`/`weekday_in`）**、**1 键动态拉黑 IP**、**异步有界 Webhook（HMAC-SHA256）/ Syslog SIEM 告警推送**，以及零 `curl/jq` 依赖的 `opengfwd ctl`。
* **多 WAN 热插拔联动**：`/etc/hotplug.d/iface/99-opengfw` 在 WAN 拨号/DHCP 续租/切换时自动同步路由表。

### 4. 企业级高鲁棒设计
* **零闪存磨损**：运行时配置生成在 `/var/etc`（tmpfs），审计日志 100% 存储在定长内存环形缓冲区。
* **Fail-Open 永不断网**：NFQUEUE 强制启用 `bypass` + `NfQaCfgFlagFailOpen`，且每个工作协程内建 `recover()` 兜底；重启或重载前先执行 `opengfwd validate` 校验，任何配置错误均不会导致全屋断网。
* **严格内存边界**：全链路采用有界 LRU、TCP 重组页上限、分析器字节配额与定期空闲流回收，专为嵌入式路由器内存环境优化。
* **高转发吞吐与无损共存**：判定放行后立即通过**位掩码保留式 `ct mark`** 卸载回内核快通路径（自动保留 `mwan3` / `pbr` 低位标记，零冲突），并支持热路径 PBR 去重与开机 DNS 预热宽限期（`warmup_grace`）。
* **企业级可观测性**：原生提供 Prometheus `/metrics` 指标端点（`opengfwd ctl metrics`）、完整简体中文/英文 LuCI i18n（`po/zh_Hans`）以及 Go 原生 Fuzz 模糊测试与性能基准测试。

---

## 目录结构

```text
OpenGFW-for-OpenWrt/
├── cmd/opengfwd/             # 守护进程、配置校验与内置 Unix-Socket CLI 控制端
├── configs/                  # 生产级配置模板与增强规则集样例
├── docs/                     # 架构设计、多 WAN 策略路由与发行版兼容文档
├── pkg/                      # 零循环依赖的公共领域契约（protocol/analyzer/policy/routing/intel/audit/modifier）
├── internal/
│   ├── analyzers/            # 解耦协议分析器（reality/hysteria2/quic/tls/fet/trojan/vpn/classic）
│   ├── api/                  # 轻量级本地 Unix Socket / HTTP JSON 控制面 API
│   ├── audit/                # 无闪存磨损内存环形审计缓冲与原子计数器
│   ├── config/               # 强类型配置加载与 Mark/Table 冲突校验
│   ├── dataplane/            # Linux NFQUEUE + 双 fw4/fw3 防火墙钩子与 DNS 旁路监听
│   ├── engine/               # 多核分片流固定 Worker、TCP 重组与 UDP LRU 引擎
│   ├── intel/                # 跨层情报总线（DNS-SNI-IP 缓存、异步核验、UDP 端口跳跃）
│   ├── modifiers/            # 数据包改写插件（DNS Sinkhole）
│   ├── policy/               # expr-lang 字节码编译策略引擎与 Smart/Audit/Strict 模式
│   └── routing/              # 多 WAN 策略路由管理器（nft set / ipset + ip rule + rp_filter）
└── openwrt/
    ├── opengfw/              # OpenWrt 主包 Makefile、UCI、procd、hotplug 与防火墙辅助脚本
    ├── luci-app-opengfw/     # 现代 LuCI JS 面板（总览防护/多 WAN 路由/规则加固/实时审计）
    └── scripts/              # 通用多发行版安装脚本与多架构发布打包脚本
```

---

## 快速开始

### 本地构建与验证

```bash
# 运行静态检查、竞态检测与全套单测/集成测试
make vet
make test

# 交叉编译全部主流路由器架构静态二进制（amd64 / arm64 / armv7 / mipsle / mips）
make cross-all

# 校验配置与规则集语法及多 WAN 目标一致性
./dist/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml
```

### 在 OpenWrt / iStoreOS / ImmortalWrt / LEDE 上部署

1. 使用 `openwrt/scripts/build-packages.sh` 直接生成全部主流架构的 **`.ipk` 安装包**（免 OpenWrt Buildroot / SDK，可直接上传至 iStoreOS / OpenWrt / ImmortalWrt / LEDE 的 LuCI 软件包页面一键安装）及 `.tar.gz` 通用发布包；亦可将 `openwrt/opengfw` 与 `openwrt/luci-app-opengfw` 纳入 OpenWrt Buildroot 编译 `.apk` / `.ipk`。
2. 或直接上传对应架构的发布包至路由器 `/tmp` 并运行通用安装脚本（自动识别发行版、`apk`/`opkg`、`fw4`/`fw3`）：

```sh
tar -xzf opengfw-for-openwrt-0.8.0-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-0.8.0-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
```

3. 打开路由器后台 **服务 → OpenGFW**（或编辑 `/etc/config/opengfw`），配置协议处置策略（**关闭 / 仅审计 / 阻断 / 路由到备用 WAN**）并启用服务。

---

## 进阶文档

* [系统架构与模块解耦设计](docs/ARCHITECTURE.md)
* [多 WAN 策略路由（PBR）原理与排障指南](docs/MULTI_WAN_PBR.md)
* [OpenWrt 与第三方发行版兼容矩阵](docs/DISTRO_SUPPORT.md)
* [安全与架构审计报告](docs/SECURITY_AUDIT.md)

---

## 致谢

本项目为基于 **GNU GPLv3** 从零实现的独立洁净室架构，设计理念与协议研究参考了开源社区在 Linux NFQUEUE DPI 与 OpenWrt 可视化运维方向的优秀实践，包括 OpenGFW 社区（协议分析与规则引擎范式）、`luci-app-opengfw`（路由器无写闪存审计与可视化交互思路）以及 USENIX Security 公开学术研究成果（全加密流量与加密代理特征分析）。
