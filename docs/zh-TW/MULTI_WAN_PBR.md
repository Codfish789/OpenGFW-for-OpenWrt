# 多 WAN 與旁路由策略路由（PBR）指南

[English](../MULTI_WAN_PBR.md) | [简体中文](../zh-CN/MULTI_WAN_PBR.md) | **繁體中文** | [日本語](../ja/MULTI_WAN_PBR.md)

OpenGFW-for-OpenWrt 可將命中的 Layer 2 分類、協定、網域或指定區域網路裝置分流至**任意備援 WAN / 隧道介面**（如 `wan2`、`wwan0`、`wg0`、`pppoe-wan2`），或**任意區域網路下一跳閘道 IP**（例如旁路由或透明代理主機 `192.168.1.2`）。

---

## 1. 策略路由封包導向原理

```mermaid
flowchart LR
    LAN["LAN 用戶端"] --> PBR["PREROUTING (mangle - 10)\n查詢 nft set / ipset\n防迴路: saddr != gateway\n標記 fwmark + ct mark"]
    PBR --> DPI["PREROUTING (mangle)\nOpenGFW DPI 引擎"]
    DPI --> SUP["ip rule prio 900\nlookup main suppress_prefixlength 0\n(保護直連 LAN 子網)"]
    SUP --> ROUTE{"Linux 策略路由查表\nip rule fwmark -> table N"}
    ROUTE -- "預設（無 PBR 標記）" --> WAN1["主 WAN（main 路由表）"]
    ROUTE -- "命中標記 0x30000" --> WAN2["備援 WAN 或旁路由\n(table 201)"]
```

### DNS 預分流、UDP 與 TCP 連線處理

- **DNS 預分流（Pre-Route，零重連 TCP 導向）**：針對網域、`geosite()` 或 `geoip()` 分流規則，`opengfwd` 監聽經核驗的 DNS `A`/`AAAA` 回應，在用戶端送出 TCP `SYN #1` **之前**透過 Netlink 將解析出的公網 IP 寫入目標核心集合，使首次 TCP 連線直接經目標出口建立。
- **UDP 與首封包命中**：命中的 UDP 連線（WireGuard、OpenVPN-UDP、Hysteria 2、QUIC 等）立即標記並分流。
- **已建立的 TCP 連線（交握後識別協定）**：
  1. DPI 於 TCP 交握後識別協定，`internal/routing` 透過 Netlink 將流鍵（`dst_ip`、`dst_endpoint` 或 `src_dst_ip`）寫入目標核心集合（`pbr4_<name>` / `pbr6_<name>` 或 `ogfw_pbr4_<name>`）。
  2. 啟用 `reset_tcp_on_reroute: true` 時，重置主 WAN 上的舊 TCP 連線（`NFQUEUE` 模式內聯送出 RST，`AF_PACKET` 回退模式透過 3 秒 4 元組 `reroute_rst_v4/v6` 送出 RST）。
  3. 用戶端隨即重連，新的 TCP `SYN` 命中 `PREROUTING` 集合並取得目標 `fwmark`，順利透過備援 WAN 或旁路由建立連線。

---

## 2. 分流至區域網路旁路由閘道 IP（`gateway_ip`）

將匹配流量導向區域網路下一跳閘道（例如 `br-lan` 上的 `192.168.1.2`）：

```yaml
routing:
  enabled: true
  loose_rp_filter: true
  targets:
    - name: side_proxy
      target_type: gateway_ip
      gateway: "192.168.1.2"
      gateway6: ""
      table_id: 202
      mark: 0x00040000
      ttl: 30m
      reset_tcp_on_reroute: true
      granularity: dst_ip
```

自動套用的保護機制：

1. **出口介面自動偵測**：省略 `interface` 時，自動透過 `ip route get <gateway>` 解析出口介面（例如 `br-lan`）。
2. **防路由迴路**：`nftables`（`ip saddr != <gateway>`）與 `iptables`（`! -s <gateway>`）皆會豁免來源位址為旁路由本身的封包，防止旁路由轉發回來的流量形成迴路。
3. **停用 ICMP Redirect**：於出口介面設定 `send_redirects=0`，避免 Linux 發出 ICMP 重新導向而繞過策略路由。
4. **LAN 子網保護**：於 PBR 規則（`1000 + table_id`）之前安裝 `ip -4/-6 rule priority 900 lookup main suppress_prefixlength 0`，確保直連區域網路路由永遠優先於 PBR 預設路由。

---

## 3. 與 `mwan3` / `pbr` 共存

所有封包標記與連線追蹤標記均隔離在獨立位元遮罩（預設 `mark_mask: 0x00FF0000`）內：

| 用途 | 預設標記 | 遮罩 |
|---|---|---|
| 快速路徑放行 / 常駐程式保護通訊端 | `0x00010000` | `0x00FF0000` |
| 核心丟棄 / TCP RST | `0x00020000` | `0x00FF0000` |
| 路由目標 #1（`wan2`） | `0x00030000` | `0x00FF0000` |
| 路由目標 #2（`side_proxy`） | `0x00040000` | `0x00FF0000` |

OpenWrt 的 `mwan3` 通常使用低位元遮罩（`0x00003F00`），兩者可按位元無損共存。

---

## 4. WAN 閘道變更自動同步

當 WAN 介面更新 DHCP、重新撥接 PPPoE 或變更閘道時，`/etc/hotplug.d/iface/99-opengfw` 會自動執行：

```sh
opengfwd ctl sync-wan
```

不需重啟 `opengfwd` 即可更新各策略路由表的預設閘道，不中斷現有連線。

---

## 5. 排錯檢查清單

1. 檢視策略路由規則（確認 priority `900` 保護規則與 `1000+` 標記規則）：
   `ip -4 rule show`
2. 檢視目標路由表：
   `ip -4 route show table 201`
3. 檢視核心動態集合（`fw4` / `fw3`）：
   `nft list table inet opengfw_pbr` 或 `ipset list`
4. 確認寬鬆反向路徑過濾：
   `cat /proc/sys/net/ipv4/conf/all/rp_filter`（應為 `2` 或 `0`）
5. 確認於「網路 → 防火牆」已為備援 WAN 區域啟用 NAT / IP 動態偽裝（MASQUERADE）。
