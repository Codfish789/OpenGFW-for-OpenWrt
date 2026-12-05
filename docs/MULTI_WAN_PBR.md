# Multi-WAN & Side-Router Policy-Based Routing (PBR) Guide

**English** | [简体中文](zh-CN/MULTI_WAN_PBR.md) | [繁體中文](zh-TW/MULTI_WAN_PBR.md) | [日本語](ja/MULTI_WAN_PBR.md)

OpenGFW-for-OpenWrt can steer matched Layer-2 categories, protocols, domains, or LAN devices to **any alternate WAN / tunnel interface** (`wan2`, `wwan0`, `wg0`, `pppoe-wan2`) **or any LAN next-hop gateway IP** (such as a side-router or transparent proxy host like `192.168.1.2`).

---

## 1. How PBR Packet Steering Works

```mermaid
flowchart LR
    LAN["LAN Client"] --> PBR["PREROUTING (mangle - 10)\nCheck nft set / ipset\nGuard: saddr != gateway\nSet fwmark + ct mark"]
    PBR --> DPI["PREROUTING (mangle)\nOpenGFW DPI Engine"]
    DPI --> SUP["ip rule prio 900\nlookup main suppress_prefixlength 0\n(Protects direct LAN subnets)"]
    SUP --> ROUTE{"Linux Routing Lookup\nip rule fwmark -> table N"}
    ROUTE -- "Default (no PBR mark)" --> WAN1["Primary WAN (main table)"]
    ROUTE -- "Matched mark 0x30000" --> WAN2["Alternate WAN or Side-Router\n(table 201)"]
```

### Handling DNS Pre-Route, UDP & TCP Flows

- **Pre-Route DNS-to-PBR (Zero-Reconnect TCP Steering)**: For domain, `geosite()`, or `geoip()` route rules, `opengfwd` inspects validated DNS `A`/`AAAA` replies and inserts resolved public IPs into the target's kernel set via Netlink **before** the client sends TCP `SYN #1`. The initial TCP connection immediately exits through the target WAN or side-router.
- **UDP & First-Packet Matches**: Matched UDP flows (WireGuard, OpenVPN-UDP, Hysteria 2, QUIC) are marked and routed immediately.
- **Established TCP Flows (Detected After Handshake)**:
  1. When DPI identifies a protocol after TCP handshake, `internal/routing` inserts the flow key (`dst_ip`, `dst_endpoint`, or `src_dst_ip`) into the target's kernel set (`pbr4_<name>` / `pbr6_<name>` or `ogfw_pbr4_<name>`) via Netlink.
  2. With `reset_tcp_on_reroute: true`, OpenGFW resets the existing primary-WAN TCP connection (inline RST in `NFQUEUE` mode, or a 3-second 4-tuple `reroute_rst_v4/v6` RST in `AF_PACKET` fallback mode).
  3. The client reconnects immediately; the new TCP `SYN` hits the `PREROUTING` set, receives the target `fwmark`, and establishes cleanly over the target WAN or side-router.

---

## 2. Routing to a LAN Side-Router (`gateway_ip`)

To steer matched traffic to a LAN next-hop gateway (for example `192.168.1.2` on `br-lan`):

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

Automatic safeguards applied by OpenGFW:

1. **Egress Device Discovery**: Resolves the egress interface (e.g., `br-lan`) via `ip route get <gateway>` when `interface` is omitted.
2. **Anti-Loop Guard**: Both `nftables` (`ip saddr != <gateway>`) and `iptables` (`! -s <gateway>`) exempt packets originating from the side-router IP so traffic forwarded by the side-router never loops back.
3. **ICMP Redirect Suppression**: Sets `send_redirects=0` on the egress interface so Linux does not bypass policy routing with ICMP redirects.
4. **LAN Subnet Protection**: Installs `ip -4/-6 rule priority 900 lookup main suppress_prefixlength 0` ahead of PBR rules (`1000 + table_id`) so directly connected LAN routes always take precedence over PBR default routes.

---

## 3. Coexistence with `mwan3` / `pbr`

All packet and conntrack marks are masked inside a dedicated bitmask (`mark_mask: 0x00FF0000` by default):

| Purpose | Default Mark | Mask |
|---|---|---|
| Fast-path Accept / Protected Daemon Socket | `0x00010000` | `0x00FF0000` |
| Kernel Drop / TCP RST | `0x00020000` | `0x00FF0000` |
| Route Target #1 (`wan2`) | `0x00030000` | `0x00FF0000` |
| Route Target #2 (`side_proxy`) | `0x00040000` | `0x00FF0000` |

OpenWrt's `mwan3` typically uses lower bits (`0x00003F00`), enabling lossless bitwise coexistence.

---

## 4. Automatic WAN Gateway Sync

When a WAN interface renews DHCP, redials PPPoE, or changes its gateway, `/etc/hotplug.d/iface/99-opengfw` runs:

```sh
opengfwd ctl sync-wan
```

This refreshes each routing table's default gateway without restarting `opengfwd` or disrupting active sessions.

---

## 5. Troubleshooting Checklist

1. Inspect policy routing rules (verify priority `900` suppress rule and `1000+` fwmark rules):
   `ip -4 rule show`
2. Inspect target routing table:
   `ip -4 route show table 201`
3. Inspect dynamic kernel sets (`fw4` / `fw3`):
   `nft list table inet opengfw_pbr` or `ipset list`
4. Verify loose reverse path filtering:
   `cat /proc/sys/net/ipv4/conf/all/rp_filter` (expected `2` or `0`)
5. Ensure NAT / MASQUERADE is enabled on the alternate WAN zone in **Network → Firewall**.
