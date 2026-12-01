# Changelog

All notable changes to **OpenGFW-for-OpenWrt** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added & Improved
- **Stage-2.5 Machine Learning Encrypted Traffic Recognition (`opengfw-ml`, IPQ9570+ / 2 GB RAM)**:
  - **Pure-Recognition Contract & Separation from Policy (`pkg/ml`, `internal/ml`, `internal/analyzers/mlscore`)**: Strict separation between protocol recognition (`classified`, `abstain`, and strictly audit-only `novel`) and Layer-2/3 business disposition, isolating circumvention proxies (`proxy_*`) from enterprise/mesh VPNs (`vpn_*`) and benign applications (`benign_*`).
  - **Formal Multi-Window Extraction & Shadow Early-Release Holdout**: Bidirectional application-payload packet windowing (`W1=6`, `W2=20`, `W_STREAM` every 32 pkts/5s up to 60s, short-flow `W_FINAL`), capture-point monotonic RTT deltas (`A_RTT - T_RTT`), 12 cheap 5-minute endpoint aggregate statistics (`internal/intel/endpoint_stats.go`), 32B dormant watch stub wake-up on 64 KB/5s bursts, and deterministic `early_release_holdout_rate=0.05` Shadow probe telemetry.
  - **Dual Detection Modes + Orthogonal `ml.shadow` Switch**: Supports `off`, zero-forwarding-latency `streaming`, bounded-timeout Fail-Open `realtime`, and benchmark-gated `hybrid` (experimental) with an independent orthogonal `shadow` switch, plus live HTTP API (`/api/v1/ml/status`, `/api/v1/ml/config`, `/api/v1/ml/prototype/add`), CLI (`opengfwd ctl ml-status|ml-config|ml-proto-add`), LuCI Overview ML Telemetry Panel, 1-click "Mark Benign" Local Prototype adaptation in Audit, and 4-locale i18n updates.
  - **Decoupled C++20 Sidecar & OpenWrt Package (`ml/sidecar/`, `openwrt/opengfw-ml/`)**: Exact 4096B/256B C-ABI Unix Domain Socket server pinned to Cortex-A73 cores `2-3`, supporting M1 LightGBM fast-path + ONNX Runtime XNNPACK M2/M3/M4 cascade, bounded LRU streaming hidden-state pool, 5-minute endpoint graph store, and persistent local benign prototype list.
  - **Zero-Skew Offline Extraction, Datasets, Capture Lab & RTX 4070m Trainer (`cmd/ogml-extract/`, `ml/datasets/`, `ml/capture/`, `ml/trainer/`)**: Pure-Go `.pcap`/`.pcapng` & CESNET CSV extractor (`schema_hash = 0xb27a31e5365eac27`), public dataset downloader, 4-container dual-hop `tc netem` modern proxy lab, RTX 4070m (8 GB BF16) `M0 -> M4` progressive ablation suite, connection-level stratified Clopper-Pearson 95% FPR verifier (`N >= 15,000` power gate for `< 0.02%`), and signed `.ogml2` INT8 ONNX exporter.
- **Two-Stage Shared Parser Architecture (`SharedFlowState`) & Non-Blocking Intel Pipeline**:
  - Stage-1 shared parsers (`dns`, `tls`, `quic`, `http`) populate per-flow `SharedTLSState` (SNI/ALPN/JA3/JA4/JA4S/ECH/ServerCertFlightBytes/PostHSRecords) and `SharedQUICState` (contiguous CRYPTO reassembly, JA4Q, RFC 9221 `max_datagram_frame_size`) once per flow for Stage-2 detectors, cutting multi-analyzer parsing overhead.
  - Converted upstream DNS/PTR SNI consistency verification in `intel.Hub` to async non-blocking singleflight so DPI workers never stall on network I/O; tightened dynamic CDN learning from `/16` to `/24` and added cross-flow endpoint risk fusion (`RecordEndpointSignal`), paired encrypted XHTTP-over-TLS correlation, and DNS tunnel tracking.
  - Replaced `runtime.ReadMemStats` with zero-STW `runtime/metrics` in API status/metrics endpoints, added batched `/api/v1/dashboard` endpoint & rpcd method, attached Classic BPF filtering + accepted-flow fast-skip in `AF_PACKET`, and added bidirectional reverse-direction nftables block drops.
- **VLESS / XUDP & Full Mainstream VPN / Circumvention Coverage (21 Modules / 30+ Protocols)**:
  - **Dedicated `vless` Analyzer**: Deterministic wire parser for raw VLESS (`security=none`) + **XUDP (`cmd=0x03`)** / TCP / UDP + protobuf `Addons` (`xtls-rprx-vision`), encrypted VLESS+TLS Vision padding transition & XUDP multiplexed UDP-in-TLS clusters, encrypted XHTTP/SplitHTTP paired streams, and VLESS/VMess mKCP (raw large-MTU encrypted KCP, `wechat-video`, no-handshake `dtls`).
  - **Enhanced Tunnel & Anti-FP Detectors**: REALITY TLS 1.3 forged Ed25519 cert flight detector (catches port-443 & same-cloud VPS REALITY while exempting ECH & PSK resumption); fixed Post-Quantum 2-packet fragmented QUIC Initial Hysteria 2 fallback; added Juicity & MASQUE in `tuic`; upgraded Trojan to byte-0 aligned 12-turn sliding window with TLS 1.3 `NewSessionTicket` immunity; added same-flight port-443 AnyTLS detection; shared stateful 3-packet **SRTP encrypted video** (SSRC + monotonic seq) & **BitTorrent uTP** (BEP-29) exemptions across UDP-FET, Hysteria 2, and Mieru (eliminating high-entropy video/P2P false positives and port-hop poisoning).
  - **Expanded VPN & Anti-Censorship Suite**: AmneziaWG `S1/S2/Jc` padding, Cloudflare WARP, Tailscale (Disco `TS💬` + DERP), ZeroTier VL1 (80-bit bidirectional swap), OpenVPN `tls-crypt-v2` WKC, SoftEther, SSTP, Cisco AnyConnect/OpenConnect, IPsec ESP (proto 50) & GRE (proto 47), Shadowsocks/Snell `simple-obfs` (HTTP + TLS), Tor 514B cell periodicity, Telegram MTProto Proxy FakeTLS, and DNS Tunneling (`iodine`/`dnstt`).
- **Dataplane, Engine & OpenWrt Correctness Fixes**:
  - Fixed Layer-0 domain whitelist/blacklist activation under default Layer-2 configs, fixed `preRouteFromDNS` client IP extraction on outbound `SrcPort == 53` DNS replies, switched UDP stream map keys to zero-alloc canonical bidirectional 5-tuples (eliminating `StreamID == 0` collisions), wired runtime `OnModeChange` to synchronize `opengfw-fw.sh`, exported `capture_mode` / bypass lists in `opengfw.init`, and prevented `wan_target` table ID / fwmark auto-assignment collisions.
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
