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

### 2. Three-Layer Decoupled Pipeline (Layer 0 / 1 / 2 / 3)
- **Layer 0 — Global Whitelist & Blacklist (`Access Lists`)**: Supports IPv4/IPv6, CIDR, directional `src:` / `dst:` prefixes, wildcard (`*.example.com`) and exact (`full:`) domains via UCI tables, bulk files (`/etc/opengfw/whitelist.txt`, `/etc/opengfw/blacklist.txt` with rollback), plus **Layer-3 runtime auto-list** entries in RAM (zero flash wear, router-self protection). **Whitelist always takes highest priority**, overriding Blacklist and all inspection layers.
- **Layer 1 — Selective Protocol Detection**: Dynamically compiles and activates only the analyzers referenced by active policy and Layer-2 classifier rules.
- **Layer 2 — Programmable Classifier & Auto-Updating GeoIP/GeoSite**: Ships with `circumvention` (mainstream proxy protocols only, domestic CN whitelisted by default), `accelerator`, and `other`, with full user customization by protocol, GeoIP country/category, GeoSite, domain, and CIDR. Includes SSRF-hardened HTTPS auto-updates and an `O(log M)` unified interval index for reverse IP lookup.
- **Layer 3 — Routing / Enforcement & Optional Auto-List**: Supports `block`/`drop`, Multi-WAN or LAN side-router `gateway_ip` PBR (pure Netlink `<50µs`, anti-loop guards, `suppress_prefixlength 0`, Pre-Route DNS-to-PBR), zero-kmod `AF_PACKET + nftables` per-device `(src . dst)` blocking & TCP 4-tuple reroute resets, optional per-rule `auto_list` (`none|blacklist_dst|blacklist_src|whitelist_dst|whitelist_src`), and strictly non-disruptive `audit` mode.

### 3. Full Project Internationalization (i18n) & Multi-Arch Packaging
- **4-Locale LuCI WebUI**: Built-in zero-dependency Go `po2lmo` compiler (`cmd/po2lmo`) with **100% unit-test-enforced translation coverage** across **English (`en`)**, **Simplified Chinese (`zh_Hans`)**, **Traditional Chinese (`zh_Hant`)**, and **Japanese (`ja`)** for all 7 LuCI views (`Overview`, `Layer 1 Detection`, `Layer 2 Classifier & GeoIP`, `Layer 3 Routing & Policies`, `Fine Rules & Hardening`, `Whitelist & Blacklist`, `Live Audit`).
- **Static Zero-CGO Cross-Compilation**: Covers `amd64`, `arm64`, `armv7`, `mipsle`, `mips`, and `riscv64`.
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
