# Multi-WAN Policy-Based Routing (PBR) Guide

OpenGFW-for-OpenWrt supports steering detected proxy, VPN, domain, or device flows to **any alternate WAN or tunnel interface** (`wan2`, cellular `wwan0`, WireGuard `wg0`, PPPoE `pppoe-wan2`, etc.) instead of blocking them.

## How It Works in Linux Netfilter

```mermaid
flowchart LR
    LAN["LAN Client"] --> PBR["PREROUTING (mangle - 10)\nCheck nft set / ipset\nSet fwmark + ct mark"]
    PBR --> DPI["PREROUTING (mangle)\nOpenGFW NFQUEUE DPI"]
    DPI --> ROUTE{"Linux Routing Lookup\nip rule fwmark -> table N"}
    ROUTE -- "Default (no PBR mark)" --> WAN1["Primary WAN (main table)"]
    ROUTE -- "Matched mark 0x30000" --> WAN2["Alternate WAN (table 201)"]
```

### Handling TCP vs. UDP Connections (and Zero-Reconnect DNS Pre-Routing)

* **Pre-Route DNS-to-PBR (Zero-Reconnect TCP Steering)**: For domain, `geosite()`, or `geoip()` multi-WAN `route` rules, `opengfwd` inspects live DNS `A`/`AAAA` answers and immediately inserts matching resolved public IPs into the target WAN's kernel set via pure Netlink **before** the client sends TCP `SYN #1`. The very first TCP connection therefore exits directly over **WAN2** with **0 ms reconnect latency** and zero TCP RST.
* **UDP & First-Packet Matches**: Because inspection runs in `PREROUTING` (before routing), UDP tunnels (WireGuard, OpenVPN-UDP, Hysteria 2, QUIC) can be marked and steered onto the alternate WAN immediately.
* **Already-Established Protocol-Detected TCP Flows (e.g., VLESS+REALITY / Trojan)**:
  1. The TCP 3-way handshake (`SYN`/`SYN-ACK`) completes before the TLS `ClientHello` arrives, so the initial handshake used the primary WAN's NAT IP.
  2. When DPI detects the protocol on `ClientHello`, `internal/routing` inserts the destination (`dst_ip`, `dst_endpoint`, or `src_dst_ip`) into the target WAN's kernel dynamic set (`pbr4_<target>` / `pbr6_<target>`) with a configurable TTL (default `30m`).
  3. With `reset_tcp_on_reroute: true`, the engine issues a single TCP RST for the old primary-WAN socket. The client automatically reconnects within milliseconds—and the **new TCP SYN matches the PREROUTING set**, receives the target WAN `fwmark`, and establishes cleanly over **WAN2**!

## Avoiding Mark Collisions with `mwan3` / `pbr`

OpenGFW-for-OpenWrt isolates all conntrack and packet marks inside a configurable bitmask (`mark_mask: 0x00FF0000` by default):

| Purpose | Default Mark | Mask |
|---|---|---|
| Fast-path Accept / Protected Daemon Socket | `0x00010000` | `0x00FF0000` |
| Kernel Drop / TCP RST | `0x00020000` | `0x00FF0000` |
| Alternate WAN Target #1 (`wan2`) | `0x00030000` | `0x00FF0000` |
| Alternate WAN Target #2 (`wan3`) | `0x00040000` | `0x00FF0000` |

OpenWrt's `mwan3` typically uses lower bits (`0x00003F00`), so the two systems coexist without conflict.

## Automatic WAN Lifecycle Sync

When a secondary WAN interface renews DHCP, redials PPPoE, or switches cellular gateway, `/etc/hotplug.d/iface/99-opengfw` automatically invokes:

```sh
opengfwd ctl sync-wan
```

This refreshes each configured `table_id` default gateway route without restarting `opengfwd` or interrupting active sessions.

## Troubleshooting Checklist

1. Verify policy rules: `ip -4 rule show | grep lookup`
2. Verify target routing table: `ip -4 route show table 201`
3. Verify dynamic nftables set entries: `nft list table inet opengfw_pbr`
4. Verify loose reverse path filtering is active: `cat /proc/sys/net/ipv4/conf/all/rp_filter` (should be `2` or `0`)
5. Ensure NAT/MASQUERADE is enabled on the alternate WAN firewall zone in OpenWrt (`Network -> Firewall`).
