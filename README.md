# OpenGFW-for-OpenWrt

**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

**An L3–L7 Deep Packet Inspection (DPI), programmable traffic classification, and Multi-WAN / side-router Policy-Based Routing firewall for OpenWrt and OpenWrt-derived router distributions — built on a decoupled 4-stage pipeline.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)

---

## How It Works

OpenGFW-for-OpenWrt processes network traffic through a decoupled **4-layer pipeline (`Layer 0 → Layer 1 → Layer 2 → Layer 3`)**, separating access control, protocol recognition, traffic classification, and routing/enforcement:

```mermaid
flowchart LR
    PKT["LAN / WAN Traffic"] --> L0["Layer 0\nGlobal Access Lists\n(Static UCI/Files + Runtime Auto-List)"]
    L0 -- "Whitelisted" --> ALLOW["Immediate Allow\n(Fast-Path)"]
    L0 -- "Blacklisted" --> BLOCK0["Immediate Block"]
    L0 -- "Unmatched" --> L1["Layer 1\nProtocol Detection\n(Shared Parsers + Specialized Analyzers\n+ Optional Stage-2.5 ML)"]
    L1 --> L2["Layer 2\nProgrammable Classifier\n& GeoIP / GeoSite\n(Circumvention / Accelerator / VPN / Other)"]
    L2 --> L3["Layer 3\nRouting & Enforcement\n(Block / Multi-WAN / Side-Router IP / Allow / Audit)"]
    L3 -. "Optional auto_list" .-> L0
```

- **Layer 0 — Global Access Lists**: Executes first before all DPI stages. Supports IPv4/IPv6, CIDR, directional prefixes (`src:`, `dst:`), wildcard domains (`*.example.com`), and exact domains (`full:`) via UCI tables, bulk files (`/etc/opengfw/whitelist.txt`, `/etc/opengfw/blacklist.txt`), and Layer-3 runtime auto-lists. Built-in safeguards prevent blocking or blacklisting loopback and router-local interface IPs.
- **Layer 1 — Protocol Detection**: Runs **Stage-1 shared parsers** (`dns`, `tls`, `quic`, `http`) once per flow into `SharedFlowState`, followed by **Stage-2 specialized analyzers** (21 modules covering 30+ protocols) and an optional **Stage-2.5 ML sidecar** (`opengfw-ml`). Leverages first-hop router visibility (client-scoped DNS snooping, non-blocking upstream verification, bidirectional TCP reassembly, and canonical 5-tuple UDP tracking).
- **Layer 2 — Programmable Classifier & GeoIP/GeoSite**: Ships with four ordered categories — `circumvention` (mainstream proxy protocols, domestic CN IPs excluded by default), `accelerator` (commercial game boosters), `vpn` (enterprise & mesh VPNs, audit by default), and `other` (utility tunnels) — plus custom user categories combining protocols, GeoIP codes, GeoSite tags, domains, and CIDRs.
- **Layer 3 — Policy Routing & Enforcement**: Evaluates `expr-lang` rules to apply `block`/`drop` (with optional TCP RST), `route` (alternate WAN interface or LAN side-router gateway IP, with DNS Pre-Route steering), `modify` (DNS sinkhole), `allow`, or non-disruptive `audit`. Rules can optionally feed matched IPs back into Layer 0 (`auto_list`).

---

## Supported Protocol Detection

| Category / Analyzer | Covered Protocols | Detection Approach |
|---|---|---|
| **Game Accelerators** (`game_accel`) | NetEase UU, Leigod, Qiyou, XunYou, Biubiu, Tencent, GearUP, ExitLag, Mudfish, Gaming KCP, RakNet, Steam SDR, Discord Voice | DNS-verified vendor signatures, wire headers, and compact game-tick profiling to prevent false blocking or steer to a gaming WAN |
| **VLESS / XUDP / Vision / mKCP** (`vless`) | Raw VLESS (TCP / UDP / XUDP `cmd=0x03`), VLESS+TLS+XTLS-Vision, VLESS+TLS+XUDP, encrypted XHTTP/SplitHTTP, VLESS/VMess mKCP | Deterministic VLESS/XUDP wire parsing, TLS post-handshake padding transitions, paired split-stream correlation, and proxy mKCP detection |
| **VLESS + REALITY / ShadowTLS** (`reality`) | VLESS+REALITY, ShadowTLS v3 | Client-scoped DNS–SNI–IP verification, TLS 1.3 SessionID entropy, forged Ed25519 certificate flight sizing (ECH/PSK-safe), and RTT discontinuity |
| **Hysteria 2 / TUIC / Juicity / MASQUE** (`hysteria2`, `tuic`) | Hysteria 2 (QUIC / fragmented PQ Initial / Salamander / port-hopping), TUIC v4/v5, Juicity, MASQUE | Pure-Go RFC 9001/9369 QUIC Initial decryption, contiguous CRYPTO reassembly, RFC 9221 datagram parameters, UDP port-hopping tracking, and SRTP/uTP exemptions |
| **AnyTLS / ShadowTLS v3** (`anytls`) | AnyTLS, ShadowTLS v3 padded TLS tunnels | Shared TLS record framing, same-flight padded burst signatures, and shared CDN protection |
| **XHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP, NaiveProxy | Request/response `X-Padding`, UUID split-stream correlation, and `CONNECT` padding |
| **Obfs / Tor / MTProto / DNS Tunnel** (`obfs`, `tor`, `mtproto`, `dns`) | `simple-obfs` (HTTP/TLS), Tor (ORPort/Bridge TLS), Telegram MTProto FakeTLS, DNS Tunneling (`iodine`, `dnstt`, `dnscat2`) | SessionTicket spoofing, 514-byte Tor cell periodicity, 64-byte Obfuscated2-in-TLS, and distinct high-entropy subdomain burst tracking with CDN scheduling exemptions |
| **Fully Encrypted Streams** (`fet`, `udp_fet`, `mieru`) | Shadowsocks, SS-2022, raw VMess/VLESS, Mieru (TCP/UDP) | Bit popcount, length-adaptive Shannon entropy, P2P fan-out suppression, and stateful SRTP/uTP/game-frame exemptions |
| **TLS-in-TLS Proxies** (`trojan`) | Trojan, VMess+TLS, WS/gRPC+TLS | Byte-aligned TLS framing, TLS 1.3 `NewSessionTicket` filtering, and bidirectional sliding-window burst sequences |
| **Enterprise & Mesh VPNs / Utility Tunnels** (`wireguard`, `openvpn`, `ipsec`, `http`, `socks`, `ssh`) | WireGuard, AmneziaWG, Cloudflare WARP, Tailscale (Disco/DERP), ZeroTier, OpenVPN (Classic / `tls-crypt-v2`), SoftEther, SSTP, AnyConnect, IPsec (IKEv1/v2 / NAT-T / ESP / GRE), L2TP, PPTP, SOCKS4/4a/5, HTTP CONNECT, SSH | Bidirectional handshake state machines, index/address-swap correlation, and L3 ESP (proto 50) / GRE (proto 47) inspection |

---

## Key Features

- **Automatic Dual Dataplane**: Uses inline Linux `NFQUEUE` (with bitwise `ct mark` coexistence and fast-path offload) when available, and automatically falls back to zero-kmod **`AF_PACKET + nftables`** (strict 5-tuple `blocked_flow_v4/v6` single-flow enforcement and 4-tuple TCP RST on reroute) on kernels without `kmod-nft-queue`.
- **Broad Router Support**: Works on **OpenWrt (23.05 / 24.10 / 25.12+), iStoreOS, ImmortalWrt, and LEDE**; supports `firewall4 (nftables)`, `firewall3 (iptables + ipset)`, `apk`, and `opkg`; static zero-CGO binaries for `amd64`, `arm64`, `armv7`, `mipsle`, `mips`, and `riscv64`.
- **Zero Flash Wear & Fail-Open Safety**: Runtime YAML configs render in RAM (`/var/etc/opengfw/`), audit events reside in a bounded in-memory ring buffer, NFQUEUE enables fail-open bypass, and configurations are validated via `opengfwd validate` before start or reload.
- **7-Tab LuCI WebUI & 4-Locale i18n**: Native JS + `rpcd`/`ubus` interface with **English, Simplified Chinese, Traditional Chinese, and Japanese** translations, live SVG trend charts, dry-run rule simulator, Webhook/Syslog alerts, and Prometheus `/metrics`.
- **Optional Stage-2.5 ML Recognition**: Decoupled C++20 `opengfw-ml` sidecar (LightGBM + ONNX Runtime) over binary Unix-socket IPC with signed `.ogml2` bundles, orthogonal `ml.shadow` audit mode, and strict recognition/policy separation. See [ML Recognition Guide](docs/ML_DETECTION.md).

---

## Quick Start

> Pre-built binaries are not published on GitHub Releases — build locally from source for your router architecture (`uname -m`: `aarch64` → `arm64`, `x86_64` → `amd64`, `armv7l` → `armv7`, `mipsel` → `mipsle`, `mips` → `mips`, `riscv64` → `riscv64`).

### 1. Build from Source

Requires Go 1.26+ (`CGO_ENABLED=0`, no cross-C toolchain needed):

```sh
git clone https://github.com/Codfish789/OpenGFW-for-OpenWrt.git
cd OpenGFW-for-OpenWrt

# Build static archives (.tar.gz) and .ipk packages for all 6 router architectures into dist/release/
sh openwrt/scripts/build-packages.sh

# Or build only a single target binary (example: ARM64)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/opengfwd ./cmd/opengfwd

# Validate configuration and ruleset syntax locally
make build
./dist/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml
```

### 2. Install on Router

Copy your built archive from `dist/release/` to the router (works on both `apk` and `opkg`, `fw4` and `fw3`):

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

Or install the generated standalone `.ipk` packages on `opkg` systems:

```sh
opkg install opengfw_*.ipk luci-app-opengfw_*.ipk
/etc/init.d/opengfw start
```

Open **Services → OpenGFW** in LuCI. Start in **`Audit Only`** mode to observe traffic classifications safely, then switch to **`Smart`** when ready.

### 3. Common CLI Commands

```sh
opengfwd ctl status                       # Daemon status, mode, backend, memory & GeoIP state
opengfwd ctl mode audit                   # Switch runtime mode (smart | audit | strict)
opengfwd ctl -dst 1.1.1.1 geo-lookup      # Look up IP country, region, CDN & category tags
opengfwd ctl geo-update                   # Download and hot-reload geoip.dat / geosite.dat
opengfwd ctl audit -limit 50              # View latest 50 in-memory audit events
opengfwd ctl autolist all                 # List Layer-3 runtime auto-added IPs
opengfwd ctl routes                       # Show active dynamic PBR entries
opengfwd ctl doctor                       # Run read-only router environment diagnostics
opengfwd ctl reload                       # Hot-reload configuration and rules without interrupting LAN
```

---

## Documentation

- [Architecture & How It Works](docs/ARCHITECTURE.md)
- [Installation, Configuration & Usage Guide](docs/USAGE.md)
- [Multi-WAN & Side-Router PBR Guide](docs/MULTI_WAN_PBR.md)
- [ML Encrypted Traffic Recognition (`opengfw-ml`)](docs/ML_DETECTION.md)

---

## Disclaimer

- **No Affiliation with GFW**: This project is an independent source-available software project for local router traffic inspection and policy-based routing. Despite the name, this project and its authors have **no affiliation, association, or relationship whatsoever** with the Great Firewall (GFW) or any government agency, telecommunications operator, or censorship authority.
- **Lawful Use Only**: This software is provided solely for legitimate local network administration, home/lab router observability, multi-WAN routing, and educational or research study of network protocols. Users are solely responsible for ensuring that their deployment and use comply with all applicable laws, regulations, and network policies in their jurisdiction.
- **No Warranty & Assumption of Risk**: This software is provided **"AS IS"**, without warranty of any kind, express or implied (see [MITNC-1.0](LICENSE), Section 3). Any consequences arising from installing, configuring, modifying, or running this software—including but not limited to network disruptions, false positives/negatives, blocked traffic, configuration lockouts, data loss, or legal/compliance disputes—are **solely the user's responsibility**. The authors and contributors assume **zero liability** for any direct, indirect, incidental, or consequential damages.

---

## License

Licensed under the **MIT + NO CLAUDE License ([`MITNC-1.0` / `LicenseRef-MITNC-1.0`](LICENSE))** ([upstream](https://github.com/the-shop/mitnc)).
