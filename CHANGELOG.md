# Changelog

All notable changes to **OpenGFW-for-OpenWrt** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.0] - 2026-11-27

### Added & Improved — Enterprise Control UI, Observability & Alerting
- **Zero-CDN Native SVG Traffic & Enforcement Trend Charts** (`pkg/audit`, `internal/audit/ringbuffer.go`, `/api/v1/timeseries`, LuCI `overview.js`): Added a 60-slot 10-second in-memory delta sampler (zero hot-path lock contention, zero flash wear) rendered as a native inline SVG polyline + enforcement bar chart directly inside LuCI Overview.
- **GeoIP / GeoSite & Intelligence Status Manager** (`pkg/intel`, `internal/intel/hub.go`, `/api/v1/geo`, LuCI `rules.js`): Exposes loaded GeoIP codes, GeoSite tags, offline list counts, and built-in/custom game accelerator counts with 1-click database hot-reload.
- **Config Backup / Export / Validate-Before-Import / Automatic Rollback** (`rpcd/opengfw`, `acl.d`, LuCI `rules.js`): Export full UCI + custom YAML backup JSON bundles, validate custom YAML before activating with automatic RAM-snapshot rollback on syntax/rule errors, plus 1-click manual rollback.
- **Asynchronous Bounded Webhook & Syslog SIEM Alerting** (`internal/notify/notifier.go`, `internal/config/config.go`, `internal/engine/worker.go`, UCI & LuCI `rules.js`): Non-blocking 64-event bounded queue, per-flow cooldown deduplication, NFQUEUE-bypassed `ProtectedDialContext`, HMAC-SHA256 `X-OpenGFW-Signature` webhook JSON delivery, and RFC 3164 UDP Syslog output.

## [0.7.0] - 2026-11-27

### Added & Improved — Precision/FPR Corpus Harness & Deep Protocol Correlation
- **Automated Corpus Precision & False-Positive Evaluation Gate** (`internal/analyzers/corpus_eval_test.go`): End-to-end evaluation harness running **1,250+ multi-packet flows** across benign HTTPS/CDN/HTTP3/WebRTC/commercial game accelerators (UU/Leigod/Qiyou/XunYou/Biubiu/Tencent/GearUP/ExitLag)/KCP/RakNet/small game ticks/legacy TLS 1.2 vs. modern circumvention proxies (VLESS+REALITY, Hysteria 2, TUIC v5, AnyTLS, Trojan, SS/VMess/Mieru, XHTTP, NaiveProxy, WireGuard, OpenVPN, SOCKS5), enforcing **`FPR < 0.1%`** and **`TPR >= 95%`** in CI.
- **Bidirectional VLESS+REALITY / ShadowTLS v3 ServerHello & JA4S Correlation** (`internal/analyzers/reality/reality.go`): Inspects `ServerHello` on borderline TLS 1.3 candidates to verify TLS 1.3 negotiation + 32B SessionID echo (`server_session_echo`, `ja4s`, `shadowtls_suspect`), boosting bare-IP REALITY recall while eliminating TLS 1.2 legacy server false positives.
- **Dedicated Mieru Analyzer** (`internal/analyzers/mieru/mieru.go`): Detects bidirectional XChaCha20-Poly1305 encrypted TCP handshakes and UDP port-hopping/large-MTU encrypted flows while exempting game accelerators and native gaming protocols.
- **Cross-Flow XHTTP / SplitHTTP Pair Correlation** (`internal/intel/hub.go`, `internal/analyzers/classic/classic.go`): Tracks paired chunked/octet-stream/gRPC `GET`+`POST` split streams within 5s per `(src, dst, host)`.
- **Game Accelerator Custom Whitelist UI** (`opengfw.config`, `opengfw.init`, LuCI `rules.js`, `zh_Hans`): Allows operators to add custom `accelerator_domains` and `accelerator_cidrs` directly in LuCI.

## [0.6.0] - 2026-11-27

### Added & Improved — Precision DPI & Zero-FP Game Accelerator Classification
- **Game Accelerator vs. Circumvention Proxy Separation (`game_accel`, `internal/intel/gameaccel.go`)**:
  - Built-in curated classifier for mainstream commercial game accelerators (**NetEase UU, Leigod, Qiyou, XunYou, Biubiu, Tencent, GearUP, ExitLag, Mudfish**) and major game networks (**Steam/Valve, Riot, Blizzard, Epic, HoYoverse**) plus custom `accelerator_domains` / `accelerator_cidrs` config.
  - Wire-level game protocol dissectors (**Raw KCP** 24B length-invariant header, **RakNet** 16B offline magic, **Steam/Source**, **Discord Voice IP Discovery**).
  - Automatic cross-layer exemption across `fet`, `udp_fet`, `hysteria2`, `tuic`, `reality`, `anytls`, `trojan`, `wireguard`, and `openvpn` — while exposing `game_accel` as a top-level LuCI/UCI shield (default `allow` anti-FP, or `route` onto a dedicated low-latency Gaming WAN).
- **Expanded Mainstream Circumvention Proxy Coverage**:
  - **`tuic`** (`internal/analyzers/tuic/tuic.go`): Dedicated TUIC v4/v5 QUIC Initial ALPN + DNS-SNI-IP consistency + non-443 correlation.
  - **`anytls`** (`internal/analyzers/anytls/anytls.go`): AnyTLS / ShadowTLS v3 padded TLS 1.3 multi-record burst + SNI-IP anomaly detector with strict shared-CDN false-positive capping.
  - **`xhttp` / `naive_proxy`** (`internal/analyzers/classic/classic.go`): Detects Xray XHTTP/SplitHTTP (`x_padding`, UUID streaming POST/GET) and NaiveProxy `CONNECT` padding tunnels.
- **Zero-FP Hardening for UDP-FET & Hysteria 2 Salamander**:
  - Size-scaled Shannon entropy thresholds (`5.2 / 5.8 / 6.6`) + small-MTU symmetric game-tick suppression (`game_like: true` downgraded to `suspect` instead of hard-blocking in Smart mode) + MTU-aware Salamander confirmation (`largePkts >= 2`).
- **LuCI Control UI Upgrade**: Added `Game Accelerators (Anti-FP)`, `TUIC v4/v5`, `AnyTLS / ShadowTLS v3`, and `XHTTP / NaiveProxy` shields in `overview.js`, `audit.js`, `rules.js` Dry-Run Simulator, UCI, and `zh_Hans` translations.

## [0.5.0] - 2026-11-27

### Added & Improved
- **iStoreOS Native App Center Integration** (`openwrt/luci-app-opengfw/root/usr/share/istore/apps/opengfw.json`): Native desktop card entry pointing directly to authenticated LuCI (`/cgi-bin/luci/admin/services/opengfw`) without exposing any unauthenticated HTTP port.
- **Read-Only Router Environment Doctor & Boot Module Loader** (`internal/sysinfo/doctor.go`, `/api/v1/doctor`, `opengfwd ctl doctor`, LuCI `overview.js`): Automatically `modprobe`s required Netfilter modules on start/install (without ever tampering with `/usr/sbin/iptables`) and offers a 1-click read-only health check covering kmods, firewall CLIs, `iproute2`, and `rp_filter`.
- **LAN Online Client Discovery** (`internal/sysinfo/clients.go`, `/api/v1/clients`, `opengfwd ctl clients`, LuCI `rules.js`): Parses `/tmp/dhcp.leases` and `/proc/net/arp` to populate a 1-click device picker (IP + hostname + online status) in LuCI device policies.
- **Zero-Side-Effect Policy Dry-Run Simulator** (`/api/v1/test`, `opengfwd ctl test`, LuCI `rules.js`): Simulates arbitrary `(src_ip, dst_ip, dst_port, proto, domain, protocol_hint)` flows against the live compiled ruleset, dynamic blocklist, and Pre-Route DNS-to-PBR engine without touching kernel sets or audit counters.
- **Time-Window & Weekday Scheduling** (`internal/policy/expr_engine.go`, `opengfw.init`, LuCI `rules.js`): Added `time_between("22:00", "07:00")` (supports overnight wrap-around), `weekday()`, and `weekday_in("mon-fri")` built-ins plus UCI/LuCI schedule fields.

## [0.4.0] - 2026-11-27

### Added & Improved
- **Pure-Go V2Ray `geoip.dat` & `geosite.dat` Engine + `O(log N)` IPSet** (`internal/intel/geodat.go`, `lists.go`): Zero-dependency clean-room protobuf wire parser with lazy per-country/tag materialization (saves router RAM), `@attr` and `@!attr` attribute filtering, sorted binary-search IPv4/IPv6 CIDR matching, and `FuzzGeoDatParsers` fuzz target.
- **New `expr-lang` Built-ins**: Added `geoip(ip, code)`, `geosite(domain, tag)`, `lookup(domain [, dnsServer])` (NFQUEUE-bypassed, bounded concurrency & 500ms timeout, negative-cached), and `port_in(port, "80,443,20000-30000")` with cached range parsing.
- **Pre-Route DNS-to-PBR (Zero-Reconnect First-SYN Multi-WAN Steering)** (`internal/policy/expr_engine.go`, `internal/engine/worker.go`): AST-verified domain/geo `route` rules automatically pre-populate the target WAN's kernel PBR set as soon as a DNS A/AAAA reply arrives, allowing TCP SYN #1 to exit directly over the target WAN with 0ms reconnect latency.
- **Deepened Classic Protocol Analyzers** (`internal/analyzers/classic/classic.go`):
  - `socks`: Full bounded bidirectional SOCKS4/4a/5 state machine extracting `req.{cmd,addr,port,username}` (never exposing plaintext passwords) and `resp.rep`.
  - `ssh`: Bidirectional RFC 4253 client & server banner parsing (`client`/`server` `{banner,protocol,software,comments}`).
  - `http`: Bidirectional request + server response header parsing (`resp.{version,status,content_type,server,headers}`).
- **Instant Runtime Dynamic Blocklist (`- Block`) & Telemetry**: Added bounded runtime IP blocklist checked at TCP SYN #1 & UDP packet #1 (`POST /api/v1/blocklist/add|remove`, `opengfwd ctl blocklist|block-add|block-del`, LuCI `audit.js` 1-click `- Block` + active blocklist manager) and process telemetry (`pid`, `heap_alloc_bytes`, `sys_bytes`, `goroutines` in `/api/v1/status`, `/metrics`, and LuCI `overview.js`).
- **Multi-Port / Port-Range Policies & GeoSite in LuCI/UCI**: Added global `bypass_ports`, `geoip_file`/`geosite_file`, per-device `proto` + `ports` range rules, and `geosite:` domain rule syntax in UCI, `opengfw.init`, `rules.js`, and `zh_Hans` i18n.
- **Buildroot-Free `.ipk` Package Builder** (`openwrt/scripts/build-ipk.sh`): Generates opkg-compliant `opengfw_<ver>-1_<arch>.ipk` and `luci-app-opengfw_<ver>-1_all.ipk` archives without requiring the OpenWrt SDK, integrated into `build-packages.sh` and `.github/workflows/release.yml`.

## [0.3.0] - 2026-11-27

### Added & Improved
- **Pure-Netlink `nftables` Hot-Path PBR** (`internal/routing/nft_codec.go`, `router_linux.go`): Uses `github.com/google/nftables` binary Netlink syscalls (`SetAddElements`/`SetDeleteElements` + `Flush`) for dynamic multi-WAN set mutations (<50µs, zero `fork`/`exec` overhead, immune to syntax injection) with safe CLI fallback and full register-alignment unit tests (`nft_codec_test.go`).
- **`fw3` `ipset` UDP Endpoint Fix**: Registers both `udp:<port>` and `tcp:<port>` elements when `granularity == dst_endpoint`, ensuring Hysteria 2 / QUIC UDP flows match `hash:ip,port` identically to TCP.
- **API Liveness & Security Headers**: Added `/api/v1/healthz` and `X-Content-Type-Options: nosniff` / `Cache-Control: no-store` headers on all responses.
- **Expanded Fuzz & CLI Coverage**: Added `FuzzDNSAndVPNAnalyzers` (DNS + WireGuard + OpenVPN + IPsec + Trojan) and `cmd/opengfwd/main_test.go`.
- **Automated Supply-Chain Security Gate**: Added `govulncheck ./...`, weekly cron scan, and benchmark sanity check to `.github/workflows/ci.yml`.

## [0.2.1] - 2026-11-27

### Security & Compatibility Hardening (Round-2 Audit)
- **R2-01 (`fw3` iptables)**: Eliminated DNS snoop rule leak on restart/stop, fixed illegal `-i lo` in `OUTPUT`, added `mangle PREROUTING` masked `CONNMARK --restore-mark`, and added `filter FORWARD` TCP RST chain.
- **R2-02 & R2-03 (Minimal BusyBox OpenWrt)**: Replaced `pgrep`-only check in `rpcd/opengfw` with BusyBox-native `pidof opengfwd`; replaced GNU `install` in `openwrt/scripts/install.sh` with pure BusyBox POSIX `mkdir`/`cp`/`chmod`.
- **R2-04 (Anti-OOM)**: Capped dynamic PBR entries at 8,192 in Go memory, `nftables` (`size 8192`), and `ipset` (`maxelem 8192`).
- **R2-05 & R2-06**: Added fail-fast offline list validation in `opengfwd validate`/`run`, synced `warmup_grace` in `opengfw.init`, and wired inline 1-click mode switcher buttons in LuCI `overview.js`.
- **Fuzz Verified**: 4.57M mutated packets executed across `FuzzTLSClientHello`, `FuzzTLSServerHello`, `FuzzQUICDecryptInitial`, and `FuzzFETAnalyze` with 0 panics.

## [0.2.0] - 2026-11-26

### Added
- **Bitwise-Preserving Conntrack Marks** (`internal/dataplane/conntrack.go`): Reads both `CTA_ID` and `CTA_MARK` from NFQUEUE attributes and merges marks within `mark_mask`, achieving lossless coexistence with OpenWrt `mwan3`, `pbr`, and QoS marks.
- **TLS 1.3 `ServerHello` + FoxIO JA4 & JA4S Fingerprinting**: Full client (`ja4`) and server (`ja4s`) fingerprinting plus `server_session_echo` correlation in `internal/analyzers/tls`.
- **Offline IP/CIDR & Suffix-Trie Domain Lists**: Zero-dependency `IPSet` and `DomainTrie` loaders (`ip_in_list()` and `domain_in_list()` built-ins in `expr` rules) with hot-reload support.
- **Startup DNS Warmup Grace (`warmup_grace`)**: Eliminates false positives on pre-existing client OS DNS caches immediately after router boot/restart.
- **Multi-WAN Hot-Path Deduplication**: Skips redundant kernel set insertions when an active PBR entry has >50% TTL remaining.
- **Prometheus Observability**: Native `/metrics` and `/api/v1/metrics` exposition format plus `opengfwd ctl metrics`.
- **LuCI Full Bilingual i18n (`zh_Hans` + English)** & Enhanced UI: Native Simplified Chinese translation (`po/zh_Hans/opengfw.po`), live Protocol Hit Breakdown chips, DNS cache metric, and 1-click `+ Allow` + `Route -> WAN` buttons in the Live Audit table.
- **Native Go Fuzz Targets & Benchmarks**: Added `FuzzTLSClientHello`, `FuzzTLSServerHello`, `FuzzQUICDecryptInitial`, `FuzzFETAnalyze`, and performance benchmarks.

## [0.1.1] - 2026-11-26

### Security & Hardening (Audit Remediation)
- **SEC-01/02/03**: Enforced strict Linux interface name validation (`ValidInterfaceName`) preventing `/proc/sys/net` path traversal, strict IP/endpoint validation on `nft`/`ipset` dynamic set operations, 64 KiB JSON body limits (`MaxBytesReader`), `url.Values` query escaping in `opengfwd ctl`, UCI YAML/expr sanitization in `opengfw.init`, and argument validation in `rpcd/opengfw`.
- **NET-01/02**: Fixed illegal `reject with tcp reset` and `oifname` in `nftables` `prerouting` hook; added `prerouting_post` (`priority mangle + 5`) so first-packet UDP multi-WAN policy routing propagates `ct mark` onto `meta mark` before Linux routing lookup.
- **NET-03/04**: Added atomic `SyncTargetChain` preventing duplicate PBR rules on hotplug/reload, true `nftables`/`ipset` concatenation sets for `dst_endpoint` and `src_dst_ip` granularities, OpenWrt `ubus` logical interface/gateway auto-resolution, and port-53 exemption in private-IP allow rules.
- **FUNC-01**: Fixed log-only (`audit`) protocol shields so detections emit deduplicated audit events and counters.
- **DOS-01 / EVAS-01 / EVAS-02 / MEM-01**: Added non-blocking concurrency cap & negative caching for upstream DNS verification, anti-split-chunk buffering for TCP FET, full RFC 9000 multi-frame QUIC Initial parsing, and bounded 8-slot WireGuard index ring buffer.
- **CI & Governance**: Added automated multi-arch `release.yml` workflow, PR/Issue templates, `docs/SECURITY_AUDIT.md`, and regression tests across dataplane, audit, modifiers, config, policy, and analyzers.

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
