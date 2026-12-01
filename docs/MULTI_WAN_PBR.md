# Multi-WAN & Side-Router Policy-Based Routing (PBR) Guide

OpenGFW-for-OpenWrt can steer matched Layer-2 categories, protocols, domains, or LAN devices to **any alternate WAN / tunnel interface** (`wan2`, `wwan0`, `wg0`, `pppoe-wan2`) **or any LAN next-hop gateway IP** (such as a side-router or transparent proxy host like `192.168.1.2`).

---

## 1. Netfilter Packet Flow

```mermaid
flowchart LR
    LAN["LAN Client"] --> PBR["PREROUTING (mangle - 10)\nCheck nft set / ipset\nGuard: saddr != gateway\nSet fwmark + ct mark"]
    PBR --> DPI["PREROUTING (mangle)\nOpenGFW DPI Engine"]
    DPI --> SUP["ip rule prio 900\nlookup main suppress_prefixlength 0\n(Protects direct LAN subnets)"]
    SUP --> ROUTE{"Linux Routing Lookup\nip rule fwmark -> table N"}
    ROUTE -- "Default (no PBR mark)" --> WAN1["Primary WAN (main table)"]
    ROUTE -- "Matched mark 0x30000" --> WAN2["Alternate WAN or Side-Router\n(table 201)"]
```

### Handling TCP, UDP & Pre-Route DNS-to-PBR

- **Pre-Route DNS-to-PBR (Zero-Reconnect TCP Steering)**: For domain, `geosite()`, or `geoip()` route rules, `opengfwd` inspects live DNS `A`/`AAAA` replies and inserts resolved public IPs into the target's kernel set via pure Netlink **before** the client sends TCP `SYN #1`. The initial TCP connection immediately exits via the target WAN/gateway with zero reconnect latency.
- **UDP & First-Packet Matches**: UDP flows (WireGuard, OpenVPN-UDP, Hysteria 2, QUIC) are marked and routed onto the target immediately.
- **Established TCP Flows (Protocol-Detected on ClientHello)**:
  1. When DPI identifies the protocol after TCP 3-way handshake, `internal/routing` inserts the key (`dst_ip`, `dst_endpoint`, or `src_dst_ip`) into the target's kernel set (`pbr4_<name>` / `pbr6_<name>` or `ogfw_pbr4_<name>`) via Netlink (`<50 µs`).
  2. With `reset_tcp_on_reroute: true`, the engine resets the old primary-WAN TCP socket (inline RST in NFQUEUE mode, or a 3-second 4-tuple `reroute_rst_v4/v6` RST in `AF_PACKET` fallback mode).
  3. The client reconnects immediately; the new TCP `SYN` hits the `PREROUTING` set, receives the target `fwmark`, and establishes cleanly over the target WAN or side-router.

---

## 2. Routing to a LAN Side-Router / Gateway IP (`gateway_ip`)

When steering traffic to a LAN next-hop IP (e.g., `192.168.1.2` on `br-lan`):

```yaml
routing:
  enabled: true
  loose_rp_filter: true
  targets:
    - name: side_proxy
      target_type: gateway_ip
      gateway: "192.168.1.2"
      table_id: 202
      mark: 0x00040000
      ttl: 30m
      reset_tcp_on_reroute: true
      granularity: dst_ip
```

Built-in protections applied automatically:
1. **Egress Device Auto-Discovery**: Resolves the egress interface (e.g., `br-lan`) via `ip route get <gateway>` when `interface` is omitted.
2. **Anti-Loop Guard**: Both `nftables` (`ip saddr != <gateway>`) and `iptables` (`! -s <gateway>`) exempt packets originating from the side-router IP itself so outbound traffic forwarded by the side-router never loops back.
3. **ICMP Redirect Suppression**: Sets `send_redirects=0` on the egress interface so Linux does not bypass policy routing with ICMP redirects.
4. **LAN Subnet Protection**: Installs `ip -4/-6 rule priority 900 lookup main suppress_prefixlength 0` ahead of PBR rules (`1000 + table_id`) so direct connected LAN routes always take precedence over PBR default routes.

---

## 3. Avoiding Mark Collisions with `mwan3` / `pbr`

All packet and conntrack marks are isolated inside a configurable bitmask (`mark_mask: 0x00FF0000` by default):

| Purpose | Default Mark | Mask |
|---|---|---|
| Fast-path Accept / Protected Daemon Socket | `0x00010000` | `0x00FF0000` |
| Kernel Drop / TCP RST | `0x00020000` | `0x00FF0000` |
| Route Target #1 (`wan2`) | `0x00030000` | `0x00FF0000` |
| Route Target #2 (`side_proxy`) | `0x00040000` | `0x00FF0000` |

OpenWrt's `mwan3` typically occupies lower bits (`0x00003F00`), allowing lossless coexistence.

---

## 4. Automatic WAN Lifecycle Sync

When a WAN interface renews DHCP, redials PPPoE, or changes gateway, `/etc/hotplug.d/iface/99-opengfw` runs:

```sh
opengfwd ctl sync-wan
```

This refreshes each configured routing table's default gateway without restarting `opengfwd` or interrupting active sessions.

---

## 5. Troubleshooting Checklist

1. Check policy rules (verify priority `900` suppress rule and `1000+` fwmark rules):
   `ip -4 rule show`
2. Check target routing table:
   `ip -4 route show table 201`
3. Check dynamic kernel sets (`fw4` / `fw3`):
   `nft list table inet opengfw_pbr` or `ipset list`
4. Check loose reverse path filtering:
   `cat /proc/sys/net/ipv4/conf/all/rp_filter` (expected `2` or `0`)
5. Verify NAT / MASQUERADE is enabled on the alternate WAN firewall zone (`Network -> Firewall`).
