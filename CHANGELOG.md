# Changelog

All notable changes to **OpenGFW-for-OpenWrt** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added & Improved
- **Four-Layer Pipeline Architecture (Layer 0 → Layer 1 → Layer 2 → Layer 3)**:
  - **Layer 0 Access Lists**: Dedicated LuCI tab (`Layer 0 Access Lists`) placed ahead of Layer 1 with static UCI tables, bulk file editors (`/etc/opengfw/whitelist.txt`, `/etc/opengfw/blacklist.txt`), and Layer-3 runtime auto-added IP management.
  - **Layer 1 Selective Protocol Pruning**: `policy.CompileWithClassifier` activates only the analyzers referenced by active policy and enabled Layer-2 classifier rules.
  - **Layer 2 Programmable Classifier & Auto-Updating GeoIP/GeoSite**: Ordered user-configurable rules (`circumvention`, `accelerator`, `other`, plus custom categories), HTTPS auto-updates with integrity/SSRF/path validation, interactive IP region/category lookup, unified `O(log M)` disjoint flat interval GeoIP index, and bounded 512-entry GeoSite LRU cache.
  - **Layer 3 Routing, Side-Router Gateway IP & Optional Auto-List**: Added `target_type: gateway_ip` side-router routing with anti-loop guards (`nftables` + `iptables`) and `suppress_prefixlength 0` LAN route protection, plus per-rule `auto_list` (`none`, `blacklist_dst`, `blacklist_src`, `whitelist_dst`, `whitelist_src`) feeding matched IPs back to Layer 0 in RAM.
- **Zero-Kmod `AF_PACKET + nftables` Fallback Enhancements**: Pure-Go Netlink set updates, strictly isolated per-device `(src . dst)` blocking, and 3-second 4-tuple `reroute_rst_v4/v6` TCP RST support on reroute.
- **Security & Protocol Hardening**:
  - Strict non-disruptive `audit` mode across UDP DNS modifiers and gateway firewall helper (`opengfw-fw.sh`).
  - Constant-time API bearer token verification, required `>=16`-char token for non-loopback TCP API binds, `0600` Unix socket permissions, and 512 KB upload caps in `rpcd/opengfw`.
  - Split-segment TCP anti-evasion for Trojan and AnyTLS, bounded WireGuard `ByteLimit`, live `Notifier.Reload()`, periodic `Hub.StartCleanup()`, and `riscv64` release packaging.
- **4-Locale LuCI i18n**: Full translation coverage across English (`en`), Simplified Chinese (`zh_Hans`), Traditional Chinese (`zh_Hant`), and Japanese (`ja`) with pure-Go `po2lmo` compiler and automatic LuCI cache-buster refresh on install/upgrade.

## [0.8.0] - 2026-11-27

### Added
- Native inline SVG traffic & enforcement trend chart (`/api/v1/timeseries`) in LuCI Overview.
- GeoIP/GeoSite & offline intelligence status summary with 1-click hot-reload.
- Configuration backup export, validate-before-import custom YAML rules, and automatic RAM snapshot rollback.
- Asynchronous bounded Webhook (HMAC-SHA256) and RFC 3164 UDP Syslog alerting.

## [0.7.0] - 2026-11-27

### Added
- Bidirectional `ServerHello` & `JA4S` correlation for VLESS+REALITY / ShadowTLS v3.
- Dedicated Mieru (TCP/UDP) analyzer and cross-flow XHTTP / SplitHTTP GET+POST pair correlation.
- Custom game accelerator domains & CIDRs configuration in LuCI/UCI.

## [0.6.0] - 2026-11-27

### Added
- Commercial game accelerator classifier (`game_accel`) covering NetEase UU, Leigod, Qiyou, XunYou, Biubiu, Tencent, GearUP, ExitLag, Mudfish, Raw KCP, RakNet, Steam SDR, and Discord Voice.
- Dedicated `tuic`, `anytls`, and `xhttp` / NaiveProxy detection plus length-adaptive UDP-FET and game-tick suppression.

## [0.5.0] - 2026-11-27

### Added
- iStoreOS App Center integration, read-only Router Environment Doctor, LAN online client discovery (DHCP/ARP), Policy Dry-Run Simulator, and `time_between()` / `weekday_in()` scheduling.

## [0.4.0] - 2026-11-27

### Added
- Pure-Go V2Ray `geoip.dat` & `geosite.dat` decoders (`geoip()`, `geosite()`, `lookup()`, `port_in()`), Pre-Route DNS-to-PBR zero-reconnect steering, deepened SOCKS/SSH/HTTP analyzers, dynamic runtime blocklist, and buildroot-free `.ipk` package builder.

## [0.3.0] - 2026-11-27

### Added
- Pure-Netlink `nftables` hot-path PBR mutations, `fw3` UDP endpoint `ipset` support, `/api/v1/healthz`, and automated CI vulnerability & benchmark checks.

## [0.2.0] - 2026-11-26

### Added
- Bitwise-preserving conntrack marks for lossless `mwan3` coexistence, TLS `JA4`/`JA4S` fingerprinting, offline IP/domain lists, DNS warmup grace, Prometheus `/metrics`, and LuCI Simplified Chinese i18n.

## [0.1.0] - 2026-11-26

### Added
- Initial release of `opengfwd` DPI engine, `fw4`/`fw3` Linux NFQUEUE dataplane, Multi-WAN Policy-Based Routing, enhanced proxy/VPN protocol analyzers, in-memory audit ring buffer, and `luci-app-opengfw`.
