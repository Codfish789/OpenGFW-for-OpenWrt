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
    L0 -- "Unmatched" --> L1["Layer 1\n2-Stage Protocol Detection\n(Shared TLS/QUIC Parser + 21 Modules / 30+ Protocols)"]
    L1 --> L2["Layer 2\nProgrammable Classifier & GeoIP/GeoSite\n(Circumvention / Accelerator / Other / Custom)"]
    L2 --> L3["Layer 3\nRouting & Policies\n(Block / Multi-WAN / Gateway IP / Allow / Audit)"]
    L3 -. "Optional auto_list feedback" .-> L0
```

- **Layer 0 — Global Access Lists**: Executes first before all DPI layers. Supports IPv4/IPv6, CIDR, directional `src:` / `dst:` prefixes, wildcard (`*.example.com`) and exact (`full:`) domains via UCI tables, bulk files (`/etc/opengfw/whitelist.txt`, `/etc/opengfw/blacklist.txt`), and Layer-3 runtime auto-added entries (with built-in protection against blacklisting loopback or router-local IPs).
- **Layer 1 — Two-Stage Protocol Detection**: Uses a **Stage-1 Shared Parser (`dns`, `tls`, `quic`, `http`, parsing/decrypting once per flow into `SharedFlowState`) → Stage-2 Specialized Detectors** pipeline to eliminate redundant parsing overhead. Combines first-hop DNS snooping, async non-blocking upstream verification, cross-flow endpoint risk fusion, and 21 detector modules covering 30+ proxy, VPN, and accelerator protocols.
- **Layer 2 — Programmable Classifier & Auto-Updating GeoIP/GeoSite**: Ships with `circumvention` (mainstream proxy protocols only, domestic CN IPs whitelisted by default), `accelerator`, and `other`, with full customization by protocol, GeoIP country/category, GeoSite tag, domain, and CIDR. Features a unified `O(log M)` disjoint flat interval GeoIP index, scheduled HTTPS updates, and interactive IP lookup.
- **Layer 3 — Routing, Enforcement & Optional Auto-List**: Supports `block`/`drop` (with TCP RST), `route` (Multi-WAN interface or LAN side-router `gateway_ip` PBR + zero-reconnect Pre-Route DNS-to-PBR), `modify` (DNS sinkhole), `allow`, and non-disruptive `audit` mode. Rules can optionally feed matched source or destination IPs back into Layer 0 (`auto_list`).

---

## Supported Protocol Analyzers

| Category / Analyzer | Target Protocols | Detection Mechanism |
|---|---|---|
| **Game Accelerators (Anti-FP)** (`game_accel`) | NetEase UU, Leigod, Qiyou, XunYou, Biubiu, Tencent, GearUP, ExitLag, Mudfish, Gaming KCP, RakNet, Steam SDR, Discord Voice | DNS-verified vendor classifier + wire-level magic headers + compact game tick exemption (strictly separated from high-entropy proxy mKCP) |
| **VLESS / XUDP / Vision / mKCP** (`vless`) | Raw VLESS (TCP / UDP / **XUDP `cmd=0x03`**), VLESS+TLS+XTLS-Vision, VLESS+TLS+XUDP, encrypted XHTTP/SplitHTTP, VLESS/VMess+mKCP (raw / wechat-video / dtls) | Deterministic 0-FP VLESS+XUDP wire parser (with protobuf Addons) + shared TLS Vision padding transition & multiplexed UDP-in-TLS clusters + paired TLS XHTTP correlation + proxy mKCP detection |
| **VLESS + REALITY / ShadowTLS** (`reality`) | VLESS+REALITY (including port 443 & same-cloud VPS), ShadowTLS v3 | Async non-blocking DNS–SNI–IP correlation + TLS 1.3 32B SessionID entropy + forged Ed25519 cert flight sizing (`180..820B`, ECH & PSK-safe) + handshake/data RTT discontinuity |
| **Hysteria 2 / TUIC / Juicity / MASQUE** (`hysteria2`, `tuic`) | Hysteria 2 (QUIC / Post-Quantum fragmented Initial / Salamander / Port-Hopping), TUIC v4/v5, Juicity, MASQUE | Shared pure-Go RFC 9001/9369 QUIC Initial decryption (contiguous CRYPTO reassembly + RFC 9221 `max_datagram_frame_size`) + delayed UDP port-hopping + stateful SRTP/uTP anti-FP exemption |
| **AnyTLS / ShadowTLS v3** (`anytls`) | Padded TLS 1.3 proxy tunnels | Shared TLS record framing + same-flight padded bursts (covers own-domain port 443) + CDN protection |
| **XHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP, NaiveProxy | Request/response `X-Padding` + UUID split-stream correlation + `CONNECT` padding |
| **Obfs / Tor / MTProto / DNS Tunnel** (`obfs`, `tor`, `mtproto`, `dns`) | Shadowsocks/Snell `simple-obfs` (HTTP/TLS), Tor (ORPort/Bridge TLS), Telegram MTProto FakeTLS, DNS Tunneling (iodine / dnstt) | Forged SessionTicket ClientHello + certless server reply, 514B Tor cell periodicity under constant AEAD overhead, 64B Obfuscated2-in-TLS FakeTLS, and high-entropy long-label DNS TXT/NULL/CNAME burst tracking |
| **Fully Encrypted Streams** (`fet`, `udp_fet`, `mieru`) | Shadowsocks, SS-2022, raw VMess/VLESS, Mieru (TCP/UDP) | Bit popcount + length-adaptive Shannon entropy + P2P/PCDN fan-out suppression + stateful SRTP encrypted video (SSRC + monotonic seq) & BitTorrent uTP/DHT/game exemptions |
| **Trojan / TLS-in-TLS** (`trojan`) | Trojan, VMess+TLS, WS/gRPC+TLS | Byte-0 aligned TLS framing + TLS 1.3 `NewSessionTicket` resilience + 12-turn sliding-window bidirectional burst sequence detector |
| **Mainstream & Enterprise / Mesh VPNs** (`wireguard`, `openvpn`, `ipsec`, `http`) | WireGuard, **AmneziaWG (`S1/S2/Jc`)**, **Cloudflare WARP**, **Tailscale (Disco/DERP)**, **ZeroTier (VL1)**, OpenVPN (Classic / **`tls-crypt-v2`**), SoftEther, SSTP, Cisco AnyConnect, IPsec (IKEv1/v2 / NAT-T / **ESP** / **GRE**), L2TP, PPTP, SOCKS4/4a/5, HTTP CONNECT, SSH | Full bidirectional handshake, index/address-swap correlation state machines, and L3 IP tunnel (ESP proto 50 / GRE proto 47) inspection |

---

## Key Features

- **Dual Dataplane Support**: Uses inline Linux `NFQUEUE` (with bitwise-preserving `ct mark` coexistence and kernel fast-path offload) when available, and automatically falls back to zero-kmod **`AF_PACKET + nftables`** (pure Netlink per-device `(src . dst)` blocking + 4-tuple TCP RST on reroute) on kernels without `kmod-nft-queue`.
- **Broad Router Compatibility**: Works on **OpenWrt (23.05 / 24.10 / 25.12+), iStoreOS, ImmortalWrt, and LEDE**; auto-detects `firewall4 (nftables)` / `firewall3 (iptables + ipset)` and `apk` / `opkg`; static zero-CGO builds for `amd64`, `arm64`, `armv7`, `mipsle`, `mips`, and `riscv64`.
- **Zero Flash Wear & Fail-Open Safety**: Runtime configs render to `/var/etc` (RAM tmpfs) and audit events reside strictly in a bounded in-memory ring buffer. Configuration changes are validated via `opengfwd validate` before reload.
- **Modern 7-Tab LuCI WebUI & Full i18n**: Native JS + `rpcd`/`ubus` UI (`Overview`, `Layer 0 Access Lists`, `Layer 1 Detection`, `Layer 2 Classifier & GeoIP`, `Layer 3 Routing & Policies`, `Fine Rules & Hardening`, `Live Audit`) with **English, Simplified Chinese, Traditional Chinese, and Japanese** translations, inline SVG trend charts, dry-run rule simulator, Webhook/Syslog alerting, and Prometheus `/metrics`.
- **Stage-2.5 ML Encrypted Traffic Recognition (Optional, IPQ9570+ / 2 GB RAM)**: Decoupled C++20 `opengfw-ml` sidecar (LightGBM + ONNX Runtime XNNPACK pinned to cores 2-3 over Fail-Open binary IPC) separating pure protocol recognition (`classified` / `abstain` / audit-only `novel`) from Layer-2/3 business policy, supporting zero-latency `streaming`, `realtime`, experimental `hybrid`, and an orthogonal `ml.shadow` switch, alongside zero-skew `ogml-extract` CLI, dual-hop `tc netem` Docker capture lab, and RTX 4070m (8 GB BF16) M0→M4 progressive ablation trainer (see [docs/ML_DETECTION.md](docs/ML_DETECTION.md)).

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
