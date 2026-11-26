# Changelog

All notable changes to **OpenGFW-for-OpenWrt** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-26

### Added
- Clean-room, strictly decoupled Go DPI core engine (`opengfwd`) under GNU GPLv3.
- Dual Linux firewall dataplane supporting both `firewall4 (nftables)` and `firewall3 (iptables)` with fail-open `NFQUEUE` bypass, `ct mark` fast-path offloading, and dedicated DNS response snooping.
- Multi-WAN Policy-Based Routing (`ActionRoute`) with dynamic kernel sets (`nft` set / `ipset`), isolated `fwmark` ranges, automatic `ip rule` / `ip -6 rule` management, optional TCP RST on reroute, and OpenWrt `hotplug.d` WAN lifecycle synchronization.
- Enhanced protocol analyzer suite:
  - `reality`: Cross-layer VLESS+REALITY detection via live DNS–SNI–IP correlation, protected async DNS/CDN consistency verification, TLS 1.3 SessionID entropy analysis, and bare-IP TLS detection.
  - `hysteria2`: RFC 9001 QUIC Initial decryption (SNI/ALPN extraction), UDP-FET Salamander obfuscation detection, and sliding-window UDP port-hopping detection.
  - `fet`: TCP & UDP Fully Encrypted Traffic heuristics (Shadowsocks, SS-2022, raw VMess/VLESS, AmneziaWG).
  - `trojan`: TLS-in-TLS burst-length sequence & handshake anomaly analyzer.
  - `tls`, `quic`, `http`, `dns`, `ssh`, `socks`, `wireguard`, `openvpn`, `ipsec`.
- Zero-flash-wear in-memory audit ring buffer, atomic metrics, and localhost/Unix-socket control API.
- Generic OpenWrt / iStoreOS / ImmortalWrt / LEDE packages (`opengfw` + `luci-app-opengfw`) supporting both `apk` and `opkg`, modern LuCI JS views, and `rpcd`/`ubus` integration.
