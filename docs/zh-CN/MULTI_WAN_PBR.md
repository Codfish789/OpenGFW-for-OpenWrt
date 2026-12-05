# 多 WAN 与旁路由策略路由（PBR）指南

[English](../MULTI_WAN_PBR.md) | **简体中文** | [繁體中文](../zh-TW/MULTI_WAN_PBR.md) | [日本語](../ja/MULTI_WAN_PBR.md)

OpenGFW-for-OpenWrt 可以将命中的 Layer 2 分类、协议、域名或指定局域网设备分流至**任意备用 WAN / 隧道接口**（如 `wan2`、`wwan0`、`wg0`、`pppoe-wan2`），或**任意局域网下一跳网关 IP**（如旁路由或透明代理主机 `192.168.1.2`）。

---

## 1. 策略路由数据包流转原理

```mermaid
flowchart LR
    LAN["LAN 客户端"] --> PBR["PREROUTING (mangle - 10)\n查 nft set / ipset\n防环回: saddr != gateway\n打 fwmark + ct mark"]
    PBR --> DPI["PREROUTING (mangle)\nOpenGFW DPI 引擎"]
    DPI --> SUP["ip rule prio 900\nlookup main suppress_prefixlength 0\n(保护直连 LAN 网段)"]
    SUP --> ROUTE{"Linux 策略路由查表\nip rule fwmark -> table N"}
    ROUTE -- "默认（无 PBR 标记）" --> WAN1["主 WAN（main 路由表）"]
    ROUTE -- "命中标记 0x30000" --> WAN2["备用 WAN 或旁路由\n(table 201)"]
```

### DNS 预分流、UDP 与 TCP 连接处理

- **DNS 预分流（Pre-Route，零重连 TCP 分流）**：对按域名、`geosite()` 或 `geoip()` 配置的分流规则，`opengfwd` 监听经校验的 DNS `A`/`AAAA` 响应，在客户端发出 TCP `SYN #1` **之前**通过 Netlink 将解析得到的公网 IP 写入目标内核集合，使首条 TCP 连接直接经目标出口建立。
- **UDP 与首包命中**：命中的 UDP 流（WireGuard、OpenVPN-UDP、Hysteria 2、QUIC 等）立即打标并分流。
- **已建立的 TCP 连接（握手后识别协议）**：
  1. DPI 在 TCP 握手后识别协议，`internal/routing` 通过 Netlink 将流键（`dst_ip`、`dst_endpoint` 或 `src_dst_ip`）写入目标内核集合（`pbr4_<name>` / `pbr6_<name>` 或 `ogfw_pbr4_<name>`）。
  2. 开启 `reset_tcp_on_reroute: true` 时，重置主 WAN 上的旧 TCP 连接（`NFQUEUE` 模式下内联发 RST，`AF_PACKET` 回退模式下通过 3 秒 4 元组 `reroute_rst_v4/v6` 发 RST）。
  3. 客户端随即重连，新的 TCP `SYN` 命中 `PREROUTING` 集合并获得目标 `fwmark`，经目标 WAN 或旁路由正常建立连接。

---

## 2. 分流至局域网旁路由网关 IP（`gateway_ip`）

将匹配流量导向局域网下一跳网关（例如 `br-lan` 上的 `192.168.1.2`）：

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

内置自动防护机制：

1. **出接口自动发现**：未填写 `interface` 时，自动通过 `ip route get <gateway>` 解析出接口（如 `br-lan`）。
2. **防路由环路**：`nftables`（`ip saddr != <gateway>`）与 `iptables`（`! -s <gateway>`）均豁免源地址为旁路由自身的流量，防止旁路由转发回来的包再次被重定向。
3. **关闭 ICMP Redirect**：在出接口设置 `send_redirects=0`，避免 Linux 下发 ICMP 重定向绕过策略路由。
4. **LAN 网段保护**：在 PBR 规则（`1000 + table_id`）之前安装 `ip -4/-6 rule priority 900 lookup main suppress_prefixlength 0`，确保直连局域网路由始终优先于 PBR 默认路由。

---

## 3. 与 `mwan3` / `pbr` 共存

所有包标记与连接跟踪标记均隔离在独立位掩码（默认 `mark_mask: 0x00FF0000`）内：

| 用途 | 默认标记 | 掩码 |
|---|---|---|
| 快通放行 / 守护进程保护套接字 | `0x00010000` | `0x00FF0000` |
| 内核丢弃 / TCP RST | `0x00020000` | `0x00FF0000` |
| 路由目标 #1（`wan2`） | `0x00030000` | `0x00FF0000` |
| 路由目标 #2（`side_proxy`） | `0x00040000` | `0x00FF0000` |

OpenWrt 的 `mwan3` 通常占用低位掩码（`0x00003F00`），两者按位互不冲突。

---

## 4. WAN 网关变更自动同步

当 WAN 接口发生 DHCP 续约、PPPoE 重拨或网关变更时，`/etc/hotplug.d/iface/99-opengfw` 会自动调用：

```sh
opengfwd ctl sync-wan
```

无需重启 `opengfwd` 即可刷新各策略路由表的默认网关，不中断现有连接。

---

## 5. 排查清单

1. 检查策略路由规则（确认 priority `900` 保护规则与 `1000+` 标记规则）：
   `ip -4 rule show`
2. 检查目标路由表：
   `ip -4 route show table 201`
3. 检查内核动态集合（`fw4` / `fw3`）：
   `nft list table inet opengfw_pbr` 或 `ipset list`
4. 检查宽松反向路径过滤：
   `cat /proc/sys/net/ipv4/conf/all/rp_filter`（应为 `2` 或 `0`）
5. 确认在「网络 → 防火墙」中为备用 WAN 区域启用了 NAT / IP 动态伪装（MASQUERADE）。
