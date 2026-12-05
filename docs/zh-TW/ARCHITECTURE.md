# 架構與工作原理

[English](../ARCHITECTURE.md) | [简体中文](../zh-CN/ARCHITECTURE.md) | **繁體中文** | [日本語](../ja/ARCHITECTURE.md)

**OpenGFW-for-OpenWrt** 將公開領域介面（`pkg/`）、執行期實作（`internal/`）與 OpenWrt 封裝整合（`openwrt/`）解耦分離，透過 **四層管線（`Layer 0 → Layer 1 → Layer 2 → Layer 3`）** 處理路由器流量。

---

## 1. 四層流量處理管線

```mermaid
flowchart TD
    IN["進入的 LAN / WAN 封包\n(NFQUEUE 或 AF_PACKET)"] --> W["流固定 Worker\n(標準五元組雜湊)"]
    W --> L0{"Layer 0: 存取控制清單\n靜態 UCI/檔案 + 執行期自動名單"}
    L0 -- "命中白名單 (IP/CIDR/網域)" --> ALLOW["放行並快速路徑卸載"]
    L0 -- "命中黑名單 / 動態封鎖" --> DROP0["阻斷 / TCP RST"]
    L0 -- "未命中" --> L1["Layer 1: 協定深度檢測\nStage-1 共用解析器 -> Stage-2 專用分析器\n-> 選用 Stage-2.5 ML 側車"]
    L1 --> INTEL["跨層情資中心\n(用戶端隔離 DNS 快取、埠口跳躍、\nO(log M) GeoIP、GeoSite LRU)"]
    L1 --> L2["Layer 2: 可程式化分類器\n(circumvention / accelerator / vpn / other / 自訂)"]
    INTEL --> L2
    L2 --> L3["Layer 3: 策略引擎 (expr-lang)\n(分類處置、裝置、網域、協定覆寫、自訂 YAML)"]
    L3 -- "allow" --> ALLOW
    L3 -- "block / drop" --> ENF_BLK["執行丟棄 / TCP RST\n(CT Mark 或 nftables 五元組集合)"]
    L3 -- "route" --> ENF_PBR["多 WAN / 旁路由 PBR\n(Netlink nftables / ipset + ip rule)"]
    L3 -- "modify" --> ENF_MOD["UDP 載荷改寫\n(DNS Sinkhole，僅 Smart/Strict)"]
    L3 -. "選用 auto_list\n(來源/目的 IP 寫入黑白名單)" .-> L0
    L3 --> AUDIT["記憶體環狀稽核緩衝與非同步通知\n(LuCI / Prometheus / Webhook / Syslog)"]
```

### 各層職責

1. **Layer 0 — 全域黑白名單（`internal/intel/access_lists.go`）**
   - 在所有 DPI 與分類前執行：IP/CIDR 於第一個封包即判定，網域在擷取到 SNI、HTTP Host 或 DNS 查詢名後立即判定。
   - **優先順序**：全域白名單（靜態 + Layer 3 執行期）→ 全域黑名單（靜態 + Layer 3 執行期）→ 執行期動態封鎖清單。
   - 內建防護：禁止將迴路位址、路由器本機介面 IP、私有目的 IP 或已在白名單中的主機寫入黑名單或動態封鎖表。

2. **Layer 1 — 兩階段協定深度檢測（`internal/analyzers/*`）**
   - **Stage-1 共用解析器（`dns`、`tls`、`quic`、`http`）**：每條連線僅解析一次，將中繼資料寫入無鎖 `SharedFlowState`（`SharedTLSState`：SNI、ALPN、JA3/JA4/JA4S、ECH、憑證航班大小、交握後記錄；`SharedQUICState`：解密後的 Initial 載荷、SNI、ALPN、JA4Q、RFC 9221 傳輸參數）。
   - **Stage-2 專用檢測器**（`vless`、`reality`、`hysteria2`、`tuic`、`anytls`、`mieru`、`obfs`、`tor`、`mtproto`、`trojan`、`fet`、`udp_fet`、`wireguard`、`openvpn`、`ipsec`、`game_accel`、`socks`、`ssh`）：直接讀取 `SharedFlowState`，避免重複解析 TLS/QUIC；L3 的 ESP（proto 50）與 GRE（proto 47）於 Worker 內直接檢測。
   - **Stage-2.5 機器學習識別（`internal/analyzers/mlscore`、`internal/ml`、`ml/sidecar`）**：選用模組，於 Stage-1/2 後執行，經 Unix Domain Socket 將多視窗特徵送至獨立 `opengfw-ml` 側車，只輸出協定族識別結果（`classified`、`abstain` 或僅稽核 `novel`），動作處置由 Layer 2/3 決定（詳見 [ML_DETECTION.md](ML_DETECTION.md)）。
   - **串流重組與非同步查驗**：支援雙向 TCP 重組（`gopacket/reassembly`）、IP 分片重組（`internal/engine/defrag.go`）、標準雙向五元組 UDP LRU 追蹤以及非同步非阻塞 DNS/PTR 查驗。
   - **按需啟用**：`policy.CompileWithClassifier` 只啟用現行策略規則、啟用的 Layer 2 分類規則及 Layer 0 網域名單實際需要的分析器。

3. **Layer 2 — 可程式化分類器與 GeoIP/GeoSite（`internal/classifier`、`internal/intel/geodat.go`、`geoupdater.go`）**
   - 依序評估規則，結合 Layer 1 檢出、GeoIP 包含/排除代碼、GeoSite `@attr`/`@!attr` 標籤、自訂網域、CIDR 及商業遊戲加速器特徵。
   - 預設 4 個分類：`circumvention`（代理協定，預設排除 `cn`）、`accelerator`（遊戲加速器）、`vpn`（企業與網狀 VPN）與 `other`（一般隧道）。
   - **統一 `O(log M)` GeoIP 索引**：以純 Go 解析 V2Ray `geoip.dat` 並合併所有 CIDR 為不重疊有序扁平區間索引，兼顧查詢效率與低記憶體佔用。
   - **有界 GeoSite LRU**：按需解碼查詢的 `geosite.dat` 標籤，快取上限 512 筆。
   - **HTTPS 自動更新器**：具備私有 IP 連線阻擋、目錄白名單限制、Protobuf 驗證與原子替換機制。

4. **Layer 3 — 策略引擎與路由（`internal/policy`、`internal/routing`）**
   - 將 YAML 規則編譯為 `expr-lang` 位元組碼，支援 `classify.*`、協定屬性與內建函式（`geoip()`、`geosite()`、`domain_match()`、`cidr()`、`port_in()`、`time_between()`、`weekday_in()`、`is_game_accel()` 等）。
   - 三種全域執行模式：
     - `smart`：執行已確認規則；
     - `audit`：嚴格旁路觀察——不丟棄封包、不變更路由、不改寫 DNS、不安裝阻斷防火牆規則，切入 `audit` 時同步清空既有核心封鎖與 PBR 集合；
     - `strict`：額外啟用 `strict_only` 高敏感啟發式規則。
   - 選用的 `auto_list`（`blacklist_dst`、`blacklist_src`、`whitelist_dst`、`whitelist_src`）支援附帶 TTL 將命中 IP 寫回 Layer 0 記憶體名單。

---

## 2. 模組架構

```mermaid
flowchart TD
    UI["LuCI JS WebUI (7 頁) / rpcd / CLI (opengfwd ctl)"] --> API["internal/api (Unix Socket 0600 / HTTP JSON API)"]
    API --> ENGINE["internal/engine (多核流固定 DPI 引擎)"]
    API --> POLICY["internal/policy (expr-lang 規則編譯器)"]
    API --> CLASSIFIER["internal/classifier (Layer-2 分類引擎)"]
    API --> ROUTER["internal/routing (多 WAN 與旁路由 PBR)"]
    API --> AUDIT["internal/audit (記憶體環狀緩衝)"]
    API --> NOTIFY["internal/notify (非同步 Webhook / Syslog)"]

    DP["internal/dataplane (NFQUEUE / AF_PACKET + nftables)"] --> ENGINE
    ENGINE --> CLASSIFIER
    ENGINE --> POLICY
    ENGINE --> ROUTER
    ENGINE --> AUDIT
    ENGINE --> NOTIFY
    ENGINE --> INTEL["internal/intel (Layer-0 名單、DNS-SNI、GeoIP/GeoSite)"]

    CLASSIFIER --> INTEL
    POLICY --> CLASSIFIER
    POLICY --> ANALYZERS["internal/analyzers (Layer-1 協定套件)"]
    POLICY --> MODIFIERS["internal/modifiers (dns_rewrite)"]
    ANALYZERS --> INTEL
```

- `cmd/opengfwd/`：主常駐程式、設定驗證工具、`ml-activate` 與 Unix Socket `ctl` CLI。
- `cmd/ogml-extract/`：離線 PCAP / CSV 特徵擷取工具（與線上擷取共用相同特徵 Schema）。
- `cmd/po2lmo/`：純 Go LuCI `.po` → `.lmo` 翻譯編譯器。
- `pkg/`：公開領域介面契約（`protocol`、`analyzer`、`intel`、`policy`、`routing`、`audit`、`modifier`、`ml`）。
- `internal/`：核心引擎、資料面後端、協定分析器、分類器、策略編譯器、PBR 管理器、API 與通知模組。
- `ml/`：C++20 `opengfw-ml` 推論側車與模型訓練/匯出腳本。
- `openwrt/`：OpenWrt 套件 Makefile、UCI 預設設定、`procd` 啟動腳本、防火牆/介面 hotplug、LuCI 7 頁介面、`rpcd` 後端與封裝腳本。

---

## 3. 資料面模式比較

| 能力項目 | 內聯 `NFQUEUE` 模式（建議） | 零 kmod `AF_PACKET + nftables` 回退模式 |
|---|---|---|
| 核心模組需求 | `kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`、`kmod-nft-queue`（`fw4`）或 `iptables-mod-nfqueue`（`fw3`） | 僅需系統內建 `AF_PACKET` + `nftables`（`fw4`），不需額外 kmod |
| 封包處理方式 | Netfilter 內聯裁決（`ACCEPT`、`DROP`、`MODIFY`、`ct mark`） | 於 LAN 橋接介面（`br-lan`）旁路擷取 + Netlink 寫入 `nftables` 集合 |
| 單流封鎖粒度 | 單連線 `ct mark` 丟棄 / TCP RST | 嚴格五元組 `blocked_flow_v4/v6`（`saddr . daddr . proto . sport . dport`），不擴大為整 IP 封鎖 |
| 明確 IP 黑名單 | 連線丟棄 + 黑名單 IP 攔截 | 獨立 `blocked_v4/v6` 集合 |
| 策略路由 TCP 重連 | 內聯傳送 TCP RST | 3 秒 4 元組 `reroute_rst_v4/v6` TCP RST |
| 快速路徑卸載 | 位元遮罩無損 `ct mark`（`MarkMask` 內設定 `AcceptMark`） | 已放行連線加入使用者空間快跳快取（不跳過 53 埠 DNS 與新 TCP SYN） |

---

## 4. DNS 來源驗證與防投毒

- 僅當 53 埠封包符合 `QR=1`、方向為伺服器→用戶端、來自**可信本機/設定解析器**或成功對應先前發出的 `(txid, qname)` 查詢，且回答記錄嚴格位於無環 CNAME 鏈上時，才會寫入 DNS 情資快取。
- 非可信外部解析器的觀測僅限於發出請求的用戶端 IP，不會污染全域 CDN 豁免或全域策略路由。
- DNS 隧道偵測內建主流國際與中國大陸 CDN 排程網域豁免，並要求 30 秒內出現多個**不同**的高熵長子網域才觸發，避免同一網域並發查詢或重試造成誤報。

---

## 5. 記憶體、快閃記憶體與 Fail-Open 安全

- **零快閃記憶體磨損**：執行期 `config.yaml` 與 `rules.yaml` 原子產生於 `/var/etc/opengfw/`（RAM tmpfs），稽核記錄與時序取樣均駐留於定長記憶體環狀緩衝區。
- **嚴格有界記憶體**：DNS 快取、埠口跳躍追蹤器、UDP 連線表、TCP 重組緩衝頁、動態 PBR 集合、自動名單與 GeoSite LRU 均設有容量上限並定期背景清理。
- **Fail-Open 容錯**：NFQUEUE 啟用 `--queue-bypass` / `NfQaCfgFlagFailOpen`，Worker 內建 panic 恢復，`/etc/init.d/opengfw` 在啟動/重載前執行 `opengfwd validate` 驗證，`/etc/hotplug.d/firewall/99-opengfw` 於防火牆重載後自動復原規則表。
