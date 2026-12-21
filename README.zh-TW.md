# OpenGFW-for-OpenWrt

[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [日本語](README.ja.md)

**專為 OpenWrt 及衍生路由器發行版設計的 L3–L7 深度封包檢測（DPI）、可程式化流量分類與多 WAN / 旁路由策略路由防火牆，採用四級解耦管線架構。**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)

---

## 工作原理

OpenGFW-for-OpenWrt 採用四層解耦管線（**`Layer 0 → Layer 1 → Layer 2 → Layer 3`**）處理路由器流量，將存取控制、協定識別、流量分類與策略路由清晰分層：

```mermaid
flowchart LR
    PKT["LAN / WAN 流量"] --> L0["Layer 0\n全域黑白名單\n(靜態 UCI/檔案 + 執行期自動名單)"]
    L0 -- "命中白名單" --> ALLOW["立即放行\n(快速路徑卸載)"]
    L0 -- "命中黑名單" --> BLOCK0["立即阻斷"]
    L0 -- "未命中" --> L1["Layer 1\n協定深度檢測\n(共用解析器 + 專用分析器\n+ 選用 Stage-2.5 ML)"]
    L1 --> L2["Layer 2\n可程式化分類器\n& GeoIP / GeoSite\n(代理 / 遊戲加速器 / VPN / 其他)"]
    L2 --> L3["Layer 3\n路由與策略處置\n(阻斷 / 多 WAN / 旁路由 IP / 放行 / 稽核)"]
    L3 -. "選用 auto_list" .-> L0
```

- **Layer 0 — 全域黑白名單**：在所有 DPI 階段之前以最高優先順序執行，支援 IPv4/IPv6、CIDR、方向前綴（`src:` / `dst:`）、萬用字元網域（`*.example.com`）與精確網域（`full:`）。支援 UCI 結構化表格、批次文字檔（`/etc/opengfw/whitelist.txt`、`/etc/opengfw/blacklist.txt`）及 Layer 3 執行期自動名單，並內建迴路與路由器本機介面 IP 防誤封保護。
- **Layer 1 — 協定深度檢測**：先由 **Stage-1 共用解析器**（`dns`、`tls`、`quic`、`http`）對每條連線僅解析一次並寫入 `SharedFlowState`，再交由 **Stage-2 專用分析器**（21 個模組，涵蓋 30+ 種協定）及選用的 **Stage-2.5 機器學習側車**（`opengfw-ml`）識別；結合路由器第一跳優勢（依用戶端隔離的 DNS 回應嗅探、非同步非阻塞查驗、雙向 TCP 重組與標準五元組 UDP 追蹤）。
- **Layer 2 — 可程式化分類器與 GeoIP/GeoSite**：內建 4 個有序分類——`circumvention`（主流代理協定，預設排除中國大陸 CN IP）、`accelerator`（商業遊戲加速器）、`vpn`（企業與網狀 VPN，預設稽核）與 `other`（一般隧道）——並可依協定、GeoIP、GeoSite 標籤、網域與 CIDR 自由新增自訂分類。
- **Layer 3 — 路由與策略處置**：透過 `expr-lang` 規則執行 `block`/`drop`（支援 TCP RST）、`route`（多 WAN 介面或區域網路旁路由閘道 IP，支援 DNS 預分流）、`modify`（DNS Sinkhole）、`allow` 與零干擾 `audit`；規則可選擇性透過 `auto_list` 將命中 IP 寫回 Layer 0 執行期名單。

---

## 支援的協定檢測能力

| 類別 / 分析器 | 涵蓋協定 | 核心檢測機制 |
|---|---|---|
| **遊戲加速器** (`game_accel`) | 網易 UU、雷神、奇游、迅游、Biubiu、騰訊網遊加速器、GearUP、ExitLag、Mudfish、遊戲 KCP、RakNet、Steam SDR、Discord 語音 | DNS 廠商資料庫 + 封包特徵與小型遊戲幀畫像，避免誤阻或分流至遊戲 WAN |
| **VLESS / XUDP / Vision / mKCP** (`vless`) | 原生 VLESS（TCP / UDP / XUDP `cmd=0x03`）、VLESS+TLS+XTLS-Vision、VLESS+TLS+XUDP、加密 XHTTP/SplitHTTP、VLESS/VMess mKCP | 確定性 VLESS/XUDP 幀解析、TLS 交握後填充躍遷、雙向分流通道關聯與代理 mKCP 識別 |
| **VLESS + REALITY / ShadowTLS** (`reality`) | VLESS+REALITY、ShadowTLS v3 | 依用戶端隔離的 DNS–SNI–IP 核對、TLS 1.3 SessionID 熵值、偽造 Ed25519 憑證幀長分析（相容 ECH 與 PSK）與 RTT 斷層檢測 |
| **Hysteria 2 / TUIC / Juicity / MASQUE** (`hysteria2`, `tuic`) | Hysteria 2（QUIC / 後量子分片 Initial / Salamander / 埠口跳躍）、TUIC v4/v5、Juicity、MASQUE | 純 Go RFC 9001/9369 QUIC Initial 解密、連續 CRYPTO 重組、RFC 9221 資料報參數、UDP 埠口跳躍追蹤與 SRTP/uTP 豁免 |
| **AnyTLS / ShadowTLS v3** (`anytls`) | AnyTLS、ShadowTLS v3 填充 TLS 隧道 | 共用 TLS 記錄幀追蹤、同批次多記錄填充突發與共用 CDN 保護 |
| **XHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP、NaiveProxy | 請求/回應 `X-Padding`、UUID 分流通道關聯與 `CONNECT` 填充特徵 |
| **混淆代理 / Tor / MTProto / DNS 隧道** (`obfs`, `tor`, `mtproto`, `dns`) | `simple-obfs`（HTTP/TLS）、Tor（ORPort/Bridge TLS）、Telegram MTProto FakeTLS、DNS 隧道（`iodine`、`dnstt`、`dnscat2`） | SessionTicket 偽造、514B Tor 單元週期性、64B Obfuscated2-in-TLS 與去重高熵子網域突發偵測（內建 CDN 排程網域豁免） |
| **全加密串流** (`fet`, `udp_fet`, `mieru`) | Shadowsocks、SS-2022、裸 VMess/VLESS、Mieru（TCP/UDP） | 位元漢明重、長度自適應香農熵、P2P 扇出抑制與有狀態 SRTP/uTP/遊戲幀豁免 |
| **TLS-in-TLS 巢狀代理** (`trojan`) | Trojan、VMess+TLS、WS/gRPC+TLS | 位元組對齊 TLS 記錄幀追蹤、TLS 1.3 `NewSessionTicket` 過濾與雙向滑動視窗突發序列 |
| **企業/網狀 VPN 與一般隧道** (`wireguard`, `openvpn`, `ipsec`, `http`, `socks`, `ssh`) | WireGuard、AmneziaWG、Cloudflare WARP、Tailscale（Disco/DERP）、ZeroTier、OpenVPN（Classic / `tls-crypt-v2`）、SoftEther、SSTP、AnyConnect、IPsec（IKEv1/v2 / NAT-T / ESP / GRE）、L2TP、PPTP、SOCKS4/4a/5、HTTP CONNECT、SSH | 雙向交握狀態機、索引/位址交換關聯與 L3 ESP（proto 50）/ GRE（proto 47）隧道檢測 |

---

## 核心特性

- **雙資料面自動切換**：優先啟用 Linux 內聯 `NFQUEUE`（支援 `ct mark` 位元遮罩無損共存與快速路徑卸載）；在缺少 `kmod-nft-queue` 的核心自動回退為零 kmod **`AF_PACKET + nftables`**（嚴格單流五元組 `blocked_flow_v4/v6` 封鎖 + 4 元組 TCP RST 重連）。
- **多發行版與全架構支援**：支援 **OpenWrt（23.05 / 24.10 / 25.12+）、iStoreOS、ImmortalWrt、LEDE**；相容 `firewall4 (nftables)`、`firewall3 (iptables + ipset)`、`apk` 與 `opkg`；靜態零 CGO 編譯涵蓋 `amd64`、`arm64`、`armv7`、`mipsle`、`mips`、`riscv64`。
- **零快閃記憶體磨損與 Fail-Open 安全**：執行期設定產生於 RAM（`/var/etc/opengfw/`），稽核事件存放於定長記憶體環狀緩衝區，NFQUEUE 啟用 fail-open 旁路，啟動與重載前均執行 `opengfwd validate` 驗證。
- **7 頁現代 LuCI 介面與 4 語言 i18n**：原生 JS + `rpcd`/`ubus` 架構，完整內建 **English / 简体中文 / 繁體中文 / 日本語**、即時 SVG 趨勢圖、規則模擬器、Webhook/Syslog 告警與 Prometheus `/metrics`。
- **選用 Stage-2.5 機器學習識別**：解耦式 C++20 側車 `opengfw-ml`（LightGBM + ONNX Runtime），透過二進位 Unix Socket 通訊，支援 Ed25519 簽章 `.ogml2` 模型包、獨立正交 `ml.shadow` 影子模式與嚴格識別/策略分離，詳見 [機器學習識別指南](docs/zh-TW/ML_DETECTION.md)。

---

## 快速開始

> 本專案不提供預先編譯的 GitHub Release，請依路由器 CPU 架構（`uname -m`：`aarch64` → `arm64`，`x86_64` → `amd64`，`armv7l` → `armv7`，`mipsel` → `mipsle`，`mips` → `mips`，`riscv64` → `riscv64`）從原始碼自行編譯。

### 1. 從原始碼編譯

需要 Go 1.26+（純靜態 `CGO_ENABLED=0`，無需 C 交叉編譯工具鏈）：

```sh
git clone https://github.com/Codfish789/OpenGFW-for-OpenWrt.git
cd OpenGFW-for-OpenWrt

# 一鍵交叉編譯全部 6 種架構的壓縮封存檔（.tar.gz）與 .ipk 套件至 dist/release/
sh openwrt/scripts/build-packages.sh

# 或僅編譯單一目標架構二進位檔（以 ARM64 為例）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/opengfwd ./cmd/opengfwd

# 離線驗證設定與規則語法
make build
./dist/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml
```

### 2. 在路由器上安裝

將本機編譯產生的 `dist/release/` 對應架構封存檔上傳至路由器（同時相容 `apk` / `opkg` 及 `fw4` / `fw3`）：

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

或在 `opkg` 環境直接安裝本機建置的 `.ipk` 套件：

```sh
opkg install opengfw_*.ipk luci-app-opengfw_*.ipk
/etc/init.d/opengfw start
```

安裝完成後進入 LuCI **服務 → OpenGFW**。建議先在 **`Audit Only`（僅稽核）** 模式下觀察流量分類結果，確認無誤後再切換至 **`Smart`** 模式。

### 3. 常用 CLI 指令

```sh
opengfwd ctl status                       # 檢視執行狀態、模式、資料面後端、記憶體與 GeoIP 狀態
opengfwd ctl mode audit                   # 執行期切換模式（smart | audit | strict）
opengfwd ctl -dst 1.1.1.1 geo-lookup      # 查詢 IP 國家/地區、CDN 與服務標籤
opengfwd ctl geo-update                   # 線上更新並熱重載 geoip.dat / geosite.dat
opengfwd ctl audit -limit 50              # 檢視最近 50 筆記憶體稽核事件
opengfwd ctl autolist all                 # 檢視 Layer 3 自動加入 Layer 0 的執行期名單
opengfwd ctl routes                       # 檢視作用中的動態策略路由表
opengfwd ctl doctor                       # 執行唯讀環境健康診斷
opengfwd ctl reload                       # 無中斷熱重載設定與規則
```

---

## 詳細文件

- [架構與工作原理](docs/zh-TW/ARCHITECTURE.md)
- [安裝、設定與使用指南](docs/zh-TW/USAGE.md)
- [多 WAN 與旁路由策略路由（PBR）指南](docs/zh-TW/MULTI_WAN_PBR.md)
- [機器學習加密流量識別（`opengfw-ml`）](docs/zh-TW/ML_DETECTION.md)

---

## 免責聲明

- **與 GFW 無任何關聯**：本專案為獨立的原始碼可用本機路由器流量檢測與策略路由軟體。本專案及作者與任何國家防火牆（GFW）、政府機構、電信營運商或審查組織**均無任何隸屬、合作或關聯關係**。
- **僅限合法合規用途**：本軟體僅供個人／區域網路維運、家庭與實驗室路由器流量觀測、多 WAN 策略分流以及網路協定學習研究使用。使用者須自行確保其部署與使用行為符合所在國家或地區之一切適用法律法規及網路管理規定。
- **無擔保與風險自負**：本軟體依**「現狀（AS IS）」**提供，不附帶任何明示或默示擔保（詳見 [MITNC-1.0](LICENSE) 第 3 條）。因安裝、設定、修改或使用本軟體所引起的任何直接或間接後果——包括但不限於網路中斷、誤判／漏判、流量阻斷、設備失聯、資料遺失及任何法律或合規爭議——**均由使用者自行承擔全部責任**，專案作者與貢獻者**概不負責**。

---

## 授權條款

本專案採用 **MIT + NO CLAUDE License（[`MITNC-1.0` / `LicenseRef-MITNC-1.0`](LICENSE)）** 授權條款（[上游條款](https://github.com/the-shop/mitnc)）。
