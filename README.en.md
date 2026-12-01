# OpenGFW-for-OpenWrt

[简体中文](README.md) | **English**

**4-Layer Deep Packet Inspection (DPI), Programmable Traffic Classification, and Multi-WAN / Side-Router Policy-Based Routing firewall for OpenWrt and OpenWrt-derived router distributions.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg)](go.mod)

---

## Architecture (Layer 0 → Layer 1 → Layer 2 → Layer 3)

OpenGFW-for-OpenWrt organizes packet processing into four decoupled stages so access control, protocol detection, traffic classification, and routing/enforcement can be configured independently:

```mermaid
flowchart LR
    PKT["LAN / WAN Traffic"] --> L0["Layer 0\nGlobal Access Lists\n(Static UCI/Files + Runtime Auto-List)"]
    L0 -- "Whitelisted" --> ALLOW["Immediate Allow (Fast-Path)"]
    L0 -- "Blacklisted" --> BLOCK0["Immediate Block"]
    L0 -- "Unmatched" --> L1["Layer 1\nProtocol Detection\n(On-Demand 16 Protocol Analyzers)"]
    L1 --> L2["Layer 2\nProgrammable Classifier & GeoIP/GeoSite\n(Circumvention / Accelerator / Other / Custom)"]
    L2 --> L3["Layer 3\nRouting & Policies\n(Block / Multi-WAN / Gateway IP / Allow / Audit)"]
    L3 -. "Optional auto_list feedback" .-> L0
```

- **Layer 0 — Global Access Lists**: Executes first before all DPI layers. Supports IPv4/IPv6, CIDR, directional `src:` / `dst:` prefixes, wildcard (`*.example.com`) and exact (`full:`) domains via UCI tables, bulk files (`/etc/opengfw/whitelist.txt`, `/etc/opengfw/blacklist.txt`), and Layer-3 runtime auto-added entries (with built-in protection against blacklisting loopback or router-local IPs).
- **Layer 1 — Selective Protocol Detection**: Leverages first-hop DNS snooping, bidirectional stream state machines, and RFC 9001/9369 QUIC Initial decryption. Only analyzers referenced by active policy and enabled Layer-2 classifier rules are instantiated.
- **Layer 2 — Programmable Classifier & Auto-Updating GeoIP/GeoSite**: Ships with `circumvention` (mainstream proxy protocols only, domestic CN IPs whitelisted by default), `accelerator`, and `other`, with full customization by protocol, GeoIP country/category, GeoSite tag, domain, and CIDR. Features a unified `O(log M)` disjoint flat interval GeoIP index, scheduled HTTPS updates, and interactive IP lookup.
- **Layer 3 — Routing, Enforcement & Optional Auto-List**: Supports `block`/`drop` (with TCP RST), `route` (Multi-WAN interface or LAN side-router `gateway_ip` PBR + zero-reconnect Pre-Route DNS-to-PBR), `modify` (DNS sinkhole), `allow`, and non-disruptive `audit` mode. Rules can optionally feed matched source or destination IPs back into Layer 0 (`auto_list`).

---

## Supported Protocol Analyzers

| Category / Analyzer | Target Protocols | Detection Mechanism |
|---|---|---|
| **Game Accelerators (Anti-FP)** (`game_accel`) | NetEase UU, Leigod, Qiyou, XunYou, Biubiu, Tencent, GearUP, ExitLag, Mudfish, Raw KCP, RakNet, Steam SDR, Discord Voice | DNS-verified vendor classifier + wire-level magic headers + small symmetric game tick exemption |
| **VLESS + REALITY** (`reality`) | VLESS+REALITY, SNI-spoofing TLS 1.3 | Live DNS–SNI–IP correlation + protected upstream verification + shared-CDN/accelerator protection + TLS 1.3 32B SessionID entropy + `ServerHello` / `JA4S` |
| **Hysteria 2 & TUIC** (`hysteria2`, `tuic`) | Hysteria 2 (QUIC / Salamander / Port-Hopping), TUIC v4/v5 | Pure-Go RFC 9001/9369 QUIC Initial decryption (SNI/ALPN) + sliding-window UDP port-hopping + MTU-aware Salamander UDP-FET |
| **AnyTLS / ShadowTLS v3** (`anytls`) | Padded TLS 1.3 proxy tunnels | Cross-segment TLS 1.3 ApplicationData padded burst tracker + SNI–IP anomaly (CDN-safe) |
| **XHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP, NaiveProxy | Request/response `X-Padding` + UUID split-stream correlation + `CONNECT` padding |
| **Fully Encrypted Streams** (`fet`, `udp_fet`, `mieru`) | Shadowsocks, SS-2022, raw VMess/VLESS, Mieru (TCP/UDP), AmneziaWG | Bit popcount + length-adaptive Shannon entropy + P2P/PCDN fan-out suppression + game/WebRTC/DTLS/STUN exemption |
| **Trojan / TLS-in-TLS** (`trojan`) | Trojan, VMess+TLS, WS+TLS | Split-segment-safe TLS record tracker + post-handshake bidirectional turn-length state machine |
| **VPN & Classic Proxies** (`wireguard`, `openvpn`, `ipsec`, `socks`, `ssh`) | WireGuard, AmneziaWG, OpenVPN (TCP/UDP), IPsec (IKEv1/v2 & NAT-T), L2TP, PPTP, SOCKS4/4a/5, HTTP CONNECT, SSH | Full bidirectional handshake and index-correlation state machines |

---

## Key Features

- **Dual Dataplane Support**: Uses inline Linux `NFQUEUE` (with bitwise-preserving `ct mark` coexistence and kernel fast-path offload) when available, and automatically falls back to zero-kmod **`AF_PACKET + nftables`** (pure Netlink per-device `(src . dst)` blocking + 4-tuple TCP RST on reroute) on kernels without `kmod-nft-queue`.
- **Broad Router Compatibility**: Works on **OpenWrt (23.05 / 24.10 / 25.12+), iStoreOS, ImmortalWrt, and LEDE**; auto-detects `firewall4 (nftables)` / `firewall3 (iptables + ipset)` and `apk` / `opkg`; static zero-CGO builds for `amd64`, `arm64`, `armv7`, `mipsle`, `mips`, and `riscv64`.
- **Zero Flash Wear & Fail-Open Safety**: Runtime configs render to `/var/etc` (RAM tmpfs) and audit events reside strictly in a bounded in-memory ring buffer. Configuration changes are validated via `opengfwd validate` before reload.
- **Modern 7-Tab LuCI WebUI & Full i18n**: Native JS + `rpcd`/`ubus` UI (`Overview`, `Layer 0 Access Lists`, `Layer 1 Detection`, `Layer 2 Classifier & GeoIP`, `Layer 3 Routing & Policies`, `Fine Rules & Hardening`, `Live Audit`) with **English, Simplified Chinese, Traditional Chinese, and Japanese** translations, inline SVG trend charts, dry-run rule simulator, Webhook/Syslog alerting, and Prometheus `/metrics`.

---

## Quick Start

### Install on Router

```sh
# Extract the release archive for your architecture and run the universal installer
tar -xzf opengfw-for-openwrt-0.8.0-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-0.8.0-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

Open **Services → OpenGFW** in LuCI. Start in **`Audit Only`** mode to observe classifications safely before switching to **`Smart`** enforcement.

### Build & Test from Source

```bash
# Run static checks, tests, and translation coverage verification
make vet
make test

# Cross-compile static zero-CGO release tarballs and .ipk packages (all 6 architectures)
sh openwrt/scripts/build-packages.sh

# Validate example configuration and ruleset
./dist/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml
```

### Common CLI Commands

```sh
opengfwd ctl status
opengfwd ctl mode audit
opengfwd ctl -dst 1.1.1.1 geo-lookup
opengfwd ctl geo-update
opengfwd ctl audit -limit 50
opengfwd ctl autolist all
opengfwd ctl routes
opengfwd ctl doctor
opengfwd ctl reload
```

---

## Documentation

- [Architecture & Module Design](docs/ARCHITECTURE.md)
- [Installation, Configuration & Usage Guide](docs/USAGE.md)
- [Multi-WAN & Side-Router PBR Guide](docs/MULTI_WAN_PBR.md)
- [Distribution & Kernel Support Matrix](docs/DISTRO_SUPPORT.md)
- [Changelog](CHANGELOG.md)

---

## License

Licensed under the **GNU General Public License v3.0 or later ([`GPL-3.0-or-later`](LICENSE))**.
