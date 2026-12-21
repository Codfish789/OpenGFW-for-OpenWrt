# 安裝、設定與使用指南

[English](../USAGE.md) | [简体中文](../zh-CN/USAGE.md) | **繁體中文** | [日本語](../ja/USAGE.md)

本文件說明 **OpenGFW-for-OpenWrt** 的路由器相容性、安裝步驟、LuCI 網頁介面設定、CLI 指令操作、自訂 YAML 規則與原始碼建置方式。

---

## 1. 相容性與系統需求

### 支援的路由器發行版

| 發行版 | 版本 | 套件管理員 | 防火牆後端 | LuCI 整合 |
|---|---|---|---|---|
| **OpenWrt（官方）** | 23.05 / 24.10 / 25.12+ | `opkg` / `apk` | `firewall4` (`nftables`) | 原生 JS + `rpcd` |
| **iStoreOS** | 22.03 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | 原生 JS + `rpcd` + 應用商店 |
| **ImmortalWrt** | 23.05 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | 原生 JS + `rpcd` |
| **LEDE** | 主流分支 | `opkg` | `firewall3` (`iptables`) / `fw4` | 原生 JS + `rpcd` |

### 支援的 CPU 架構（零 CGO 靜態二進位檔）

| `uname -m` | 發佈封存檔後綴 | Go 編譯目標 |
|---|---|---|
| `x86_64` | `linux-amd64` | `GOOS=linux GOARCH=amd64` |
| `aarch64` | `linux-arm64` | `GOOS=linux GOARCH=arm64` |
| `armv7l` | `linux-armv7` | `GOOS=linux GOARCH=arm GOARM=7` |
| `mipsel` | `linux-mipsle` | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` |
| `mips` | `linux-mips` | `GOOS=linux GOARCH=mips GOMIPS=softfloat` |
| `riscv64` | `linux-riscv64` | `GOOS=linux GOARCH=riscv64` |

### 核心模組與流卸載說明

- **多 WAN / 旁路由 PBR**：建議安裝 `ip-full` 以支援完整 `ip rule` 與多路由表。
- **內聯 `NFQUEUE` 模式（核心支援時建議使用）**：
  - `firewall4`（`nftables`）：`kmod-nft-queue`、`kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`
  - `firewall3`（`iptables`）：`iptables-mod-nfqueue`、`kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`、`ipset`
- **零 kmod 自動回退**：未安裝 NFQUEUE 核心模組時，`capture_mode: auto` 會自動採用 `br-lan` 上的 `AF_PACKET` 搭配系統內建 `nftables`（`fw4`）集合，無需額外核心模組。
- **流卸載（Flow Offloading）**：若於「網路 → 防火牆」啟用了軟體/硬體流卸載，已建立連線的後續封包可能會略過多輪 DPI 分析器（如 Trojan、AnyTLS、Mieru）。如需完整多輪檢測，建議關閉流卸載。

---

## 2. 編譯與安裝方式

部署前請先於本機從原始碼編譯（需要 Go 1.26+，無需 C 交叉編譯工具鏈）：

```sh
sh openwrt/scripts/build-packages.sh
# 編譯產物（各架構 .tar.gz 封存檔與 .ipk 套件）將輸出至 dist/release/
```

### 方式 A：本機編譯封存檔 + 通用安裝腳本（建議）

將 `dist/release/` 中對應路由器 `uname -m` 的封存檔上傳至路由器 `/tmp/`，腳本自動偵測 `apk` / `opkg` 及 `firewall4` / `firewall3`：

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

腳本會部署 `/usr/bin/opengfwd`、預設 UCI 設定（`/etc/config/opengfw`，權限 `0600`）、啟動與防火牆/介面 hotplug 腳本、LuCI 介面、`rpcd` 後端與多語系翻譯並更新快取。

### 方式 B：本機建置的 `.ipk` 套件（`opkg`）

```sh
opkg install opengfw_<ver>-1_<arch>.ipk luci-app-opengfw_<ver>-1_all.ipk
/etc/init.d/opengfw start
```

### 方式 C：OpenWrt Buildroot 原始碼整合

將 `openwrt/opengfw`、`openwrt/luci-app-opengfw` 及（選用）`openwrt/opengfw-ml` 複製到 OpenWrt `package/` 目錄，在 `make menuconfig` 的 `Network -> Firewall` 與 `LuCI -> Applications` 中勾選啟用。

---

## 3. LuCI 網頁介面導覽

進入路由器管理介面 **服務 → OpenGFW**，7 個分頁依四層管線順序排列：

1. **概覽（Overview）**
   - 顯示即時狀態（PID、Go 堆積記憶體、資料面後端、封包/連線/處置計數、分類與協定命中標籤、10 秒 SVG 即時趨勢圖）。
   - 頂部一鍵切換 **Smart / Audit Only / Strict**，會立即更新執行期模式、持久化寫入 UCI、重新產生 `/var/etc/opengfw/{config,rules}.yaml` 並同步更新下方表單選單。
   - 提供 **熱重載**、**重新啟動**、**停止**、**環境診斷（Doctor）**、ML 狀態面板與核心設定（`enabled`、`mode`、`hook_mode`、`firewall_backend`、`rst`、`enable_dns_snoop`）。
2. **Layer 0 · 存取控制清單**
   - 最高優先順序全域白名單與黑名單。
   - 提供快速新增列（`auto`、`src`、`dst`、`domain`、支援 IPv4 與輪換 SLAAC IPv6 雙堆疊放行的 `mac`）、結構化 UCI 表格、Layer 3 執行期自動名單管理（升格為永久規則或移除），以及 `/etc/opengfw/whitelist.txt`、`/etc/opengfw/blacklist.txt` 批次編輯器（語法驗證失敗自動回滾）。
3. **Layer 1 · 協定檢測**
   - 列出支援的代理、VPN 與遊戲加速器分析器。預設為**交由 Layer 2 統一分類**，亦可針對個別協定覆寫動作或啟用 Strict 疑似啟發式規則。
4. **Layer 2 · 分類器與 GeoIP**
   - 檢視 GeoIP/GeoSite 狀態、一鍵 HTTPS 更新資料庫與互動式 IP 歸屬查詢。
   - 內建 `circumvention`、`accelerator`、`vpn`、`other` 4 條有序分類規則，可自由調整順序、編輯條件或新增自訂分類。
5. **Layer 3 · 路由與策略**
   - 為各 Layer 2 分類設定處置動作（`阻斷`、`分流至 WAN/旁路由`、`放行`、`僅稽核`、`關閉`）與選用的 `auto_list` 回寫。
   - 設定多 WAN 介面（`wan`）或區域網路旁路由閘道 IP（`gateway_ip`）目標，並檢視或移除目前生效的核心動態 PBR 項目。
6. **進階規則與強化**
   - 閘道 DNS/QUIC 強化（`force_local_dns`、`block_dot_doq`、`block_quic_fallback`）、上游 DNS 核對、UDP 埠口跳躍門檻、全域連接埠白名單、自訂遊戲加速器網域/CIDR，以及 Webhook/Syslog 告警（Webhook URL 與 HMAC 金鑰僅儲存於 `/etc/opengfw/` 下 `0600` 權限檔案）。
   - 裝置/排程規則、網域/`geosite:` 規則（含 DNS Sinkhole）、策略模擬測試、自訂 YAML 規則編輯器（`/etc/opengfw/custom-rules.yaml`）與組態備份匯出。
7. **即時稽核**
   - 依協定、分類、動作或關鍵字即時篩選記憶體稽核串流，顯示 GeoIP 標籤與快速動作（對私有/區域網路目的位址自動隱藏目的 IP 封鎖/黑名單/路由按鈕，避免誤封路由器）。

---

## 4. CLI 常用指令（`opengfwd`）

```sh
# 離線驗證設定與規則
opengfwd validate -c /var/etc/opengfw/config.yaml -r /var/etc/opengfw/rules.yaml

# 服務狀態與指標
opengfwd ctl status
opengfwd ctl metrics
opengfwd ctl timeseries -limit 30

# 模式切換與熱重載
opengfwd ctl mode smart          # smart | audit | strict（僅執行期；持久化請使用 LuCI 或 uci + init.d reload）
opengfwd ctl reload
opengfwd ctl sync-wan

# GeoIP / GeoSite 與分類器
opengfwd ctl geo
opengfwd ctl geo-update
opengfwd ctl -dst 1.1.1.1 geo-lookup
opengfwd ctl classifier

# 自動名單、動態封鎖與策略路由
opengfwd ctl autolist all
opengfwd ctl autolist-del blacklist dst 198.51.100.77
opengfwd ctl blocklist
opengfwd ctl block-add 198.51.100.77 "manual-block"
opengfwd ctl block-del 198.51.100.77
opengfwd ctl targets
opengfwd ctl routes
opengfwd ctl route-add wan2 198.51.100.77
opengfwd ctl route-del wan2 198.51.100.77

# 稽核、診斷與策略模擬
opengfwd ctl -limit 50 -category circumvention audit
opengfwd ctl clear-audit
opengfwd ctl clients
opengfwd ctl doctor
opengfwd ctl -src 192.168.1.50 -dst 198.51.100.77 -port 443 -proto tcp -protocol reality test
```

可設定環境變數 `OPENGFW_LANG`（`en`、`zh-cn`、`zh-tw`、`ja`）切換 CLI 輸出語言。

---

## 5. 自訂 YAML 規則運算式（`expr-lang`）

`/etc/opengfw/custom-rules.yaml` 中的規則會依序比對：

```yaml
- name: route-overseas-circumvention-to-side-proxy
  protocol: classify
  action: route
  route_target: side_proxy
  auto_list: whitelist_dst
  auto_list_ttl: 6h
  log: true
  expr: 'classify.detected == true && classify.category == "circumvention" && !geoip(ip.dst, "cn")'

- name: curfew-block-device
  protocol: device
  action: block
  log: true
  expr: 'ip.src == "192.168.1.88" && time_between("22:00", "07:00") && weekday_in("sun-thu")'

- name: preroute-domain-wan2
  protocol: tls
  action: route
  route_target: wan2
  log: true
  expr: 'tls != nil && domain_match(tls.req.sni, "*.example.com")'
```

### 內建運算式函式

| 函式 | 範例 | 說明 |
|---|---|---|
| `cidr(ip, prefix)` | `cidr(ip.src, "192.168.1.0/24")` | 比對 IPv4/IPv6 CIDR 子網 |
| `domain_match(host, pat)` | `domain_match(tls.sni, "*.example.com")` | 精確或萬用字元網域比對 |
| `is_private(ip)` | `is_private(ip.dst)` | 判斷 RFC1918、迴路、CGNAT、鏈路本地或 ULA 位址 |
| `geoip(ip, code)` | `geoip(ip.dst, "cn")` | 比對 `geoip.dat` 中的國家或分類代碼 |
| `geosite(domain, tag)` | `geosite(tls.sni, "google@!cn")` | 比對 `geosite.dat` 標籤（支援 `@attr` / `@!attr`） |
| `ip_in_list(ip, name)` | `ip_in_list(ip.dst, "vps_hosts")` | 比對命名離線 IP/CIDR 清單 |
| `domain_in_list(dom, name)` | `domain_in_list(tls.sni, "route_wan2")` | 比對命名離線網域清單 |
| `port_in(port, spec)` | `port_in(port.dst, "80,443,20000-30000")` | 比對逗號分隔連接埠與區間範圍 |
| `time_between(start, end)` | `time_between("22:00", "07:00")` | 本機時間區間（支援跨午夜） |
| `weekday()` / `weekday_in(spec)` | `weekday_in("mon-fri")` | 星期篩選（`sun..sat` 或 `0..6`） |
| `is_game_accel(ip [, dom])` | `is_game_accel(ip.dst, tls.sni)` | 比對內建與自訂遊戲加速器資料庫 |
| `lookup(dom [, dns])` | `len(lookup("example.com")) > 0` | 受限 DNS 查詢 |

---

## 6. 從原始碼建置

需要 Go 1.26+：

```sh
# 編譯 LuCI .lmo 多語系翻譯檔
make i18n

# 建置本機靜態二進位檔（dist/opengfwd）
make build

# 交叉編譯全部 6 種路由器架構靜態二進位檔
make cross-all

# 產生完整發佈壓縮檔與免 Buildroot 的 .ipk 套件
sh openwrt/scripts/build-packages.sh
```
