# OpenGFW-for-OpenWrt

[简体中文](README.md) | **English**

**Enterprise-grade, zero-flash-wear Deep Packet Inspection (DPI) & Multi-WAN Policy-Based Routing firewall for OpenWrt, iStoreOS, ImmortalWrt, and LEDE.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg)](go.mod)

> **License**: Clean-room implementation licensed under **GNU General Public License v3.0 (`GPL-3.0-or-later`)**.

---

## Key Features

### 1. Enhanced Detection for Modern Encrypted Proxy & VPN Protocols
Leveraging the router's unique first-hop vantage point (passive DNS response snooping + bidirectional stream inspection + RFC 9001 QUIC Initial decryption):

| Category / Analyzer | Target Protocols | Detection Mechanism |
|---|---|---|
| **Game Accelerators (Anti-FP)** (`game_accel`) | NetEase UU, Leigod, Qiyou, XunYou, Biubiu, GearUP, ExitLag, Raw KCP, RakNet, Steam SDR, Discord Voice | DNS-verified vendor classifier (anti-SNI-spoofing) + wire-level magic headers + small symmetric game tick exemption (**0% FPR**) |
| **VLESS + REALITY** (`reality`) | VLESS+REALITY, ShadowTLS v3, SNI-spoofing TLS 1.3 | Live DNS–SNI–IP correlation + protected upstream same-provider Cloud/CDN verification + TLS 1.3 32B SessionID entropy + bidirectional `ServerHello` / `JA4S` |
| **Hysteria 2 & TUIC v5** (`hysteria2`, `tuic`) | Hysteria 2 (QUIC / Salamander / Port-Hopping), TUIC v4/v5 | Pure-stdlib RFC 9001/9369 QUIC Initial decryption (SNI/ALPN) + sliding-window UDP port-hopping + MTU-aware Salamander UDP-FET |
| **AnyTLS / ShadowTLS v3** (`anytls`) | Padded TLS 1.3 proxy tunnels | Multi-record padded ApplicationData burst + SNI–IP anomaly (shared-CDN safe) |
| **XHTTP / SplitHTTP / NaiveProxy** (`http`) | Xray XHTTP (incl. Xray 26 `Referer` & response `X-Padding`), NaiveProxy | Request/response `X-Padding` + UUID split-stream correlation + `CONNECT` padding |
| **Fully Encrypted Streams** (`fet`, `udp_fet`, `mieru`) | Shadowsocks, SS-2022, raw VMess/VLESS, Mieru (TCP/UDP) | Bit popcount + length-adaptive Shannon entropy + P2P `/16` fan-out suppression + game-tick exemption |
| **Trojan / TLS-in-TLS** (`trojan`) | Trojan, VMess+TLS, WS+TLS | Framed TLS record tracker + post-handshake turn-length & dual-record browser C2 detection |
| **VPN & Classic Proxies** (`wireguard`, `openvpn`, `ipsec`, `socks`, `ssh`) | WireGuard, **AmneziaWG**, OpenVPN (TCP/UDP), IPsec (IKEv1/v2 & NAT-T), L2TP, PPTP, SOCKS4/4a/5, HTTP CONNECT, SSH | Full bidirectional handshake & index-correlation state machines |

### 2. Global Whitelist & Blacklist + Flexible Dispositions
- **Global Whitelist & Blacklist (`Access Lists`)**: Supports IPv4/IPv6, CIDR, directional `src:` / `dst:` prefixes, wildcard domains (`*.example.com`), and exact domains (`full:api.example.com`) via both structured UCI tables and bulk files (`/etc/opengfw/whitelist.txt`, `/etc/opengfw/blacklist.txt` with automatic rollback on invalid syntax). **Whitelist always takes highest priority**, overriding Blacklist, dynamic blocklist, and all DPI shields.
- **Zero-Kmod `AF_PACKET + nftables` Fallback**: Automatically falls back when custom kernels omit `kmod-nfnetlink-queue` / `kmod-nft-queue`, enforcing **per-device composite `(src . dst)` `nftables` blocking** (so whitelisted LAN clients are never collateral-blocked) with real-time LuCI blocklist/unblock sync.
- **Multi-WAN PBR & Pre-Route DNS-to-PBR**: Pure Netlink (`<50µs`) dynamic policy routing with `rp_filter=2` and zero-reconnect DNS pre-routing.
- **Modes**: `Smart` (enforce confirmed rules), `Audit` (zero-disruption observation), `Strict` (also enforce suspect heuristics).

### 3. Full Project Internationalization (i18n)
- **4-Locale LuCI WebUI**: Built-in zero-dependency Go `po2lmo` compiler (`cmd/po2lmo`) with **100% unit-test-enforced translation coverage** across **English (`en`)**, **Simplified Chinese (`zh_Hans`)**, **Traditional Chinese (`zh_Hant`)**, and **Japanese (`ja`)** for all 5 LuCI views (Overview & Shields, Multi-WAN Routing, Whitelist & Blacklist, Rules & Hardening, Live Audit).
- **Localized CLI**: `opengfwd` honors `OPENGFW_LANG` / `LANG` / `LC_ALL` (`en`, `zh-cn`, `zh-tw`, `ja`).

---

## Quick Start

```bash
# Vet, test (including 1,430-flow corpus FPR<0.1% gate & 100% i18n coverage gate), compile .lmo catalogs, and build
make all

# Cross-compile static zero-CGO binaries for amd64 / arm64 / armv7 / mipsle / mips
make cross-all

# Install on OpenWrt / iStoreOS / ImmortalWrt / LEDE (auto-detects apk/opkg & fw4/fw3)
sh openwrt/scripts/install.sh ./opengfwd
```

## Documentation
- [Architecture & Decoupled Design](docs/ARCHITECTURE.md)
- [Multi-WAN Policy-Based Routing Guide](docs/MULTI_WAN_PBR.md)
- [OpenWrt & Distro Compatibility Matrix](docs/DISTRO_SUPPORT.md)
- [Security & Architecture Audit](docs/SECURITY_AUDIT.md)
