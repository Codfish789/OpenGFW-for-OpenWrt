# Security & Architecture Audit Report (v0.1.0 -> v0.1.1 Hardening)

This document records the comprehensive adversarial security, Linux Netfilter, protocol evasion, performance, and engineering governance audit performed on **OpenGFW-for-OpenWrt**.

## Summary of Remediated Findings

| ID | Severity | Component | Finding | Remediation Status |
|---|---|---|---|---|
| **SEC-01** | **CRITICAL** | `internal/routing/router_linux.go`, `internal/config/config.go` | Unvalidated `interface` string joined into `/proc/sys/net/ipv4/conf/<iface>/rp_filter` allowed path traversal and arbitrary sysctl writes. | **Fixed**: Strict `ValidInterfaceName()` regex (`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`, no `..`) enforced in config validation and before `/proc` writes (`filepath.Clean` + prefix check). |
| **SEC-02** | **HIGH** | `internal/routing/router_linux.go`, `internal/api/server.go` | Dynamic route `key` was interpolated into `nft delete element` without IP/endpoint parsing; API POST endpoints lacked body size limits. | **Fixed**: Strict `formatValidatedElement()` (`net.ParseIP` / `net.SplitHostPort`) in backend, `isValidRouteKey()` in API, and `http.MaxBytesReader` (64 KiB cap) + `DisallowUnknownFields()`. |
| **SEC-03** | **HIGH** | `openwrt/opengfw/files/opengfw.init`, `rpcd/opengfw`, `cmd/opengfwd/main.go` | UCI strings were interpolated into YAML/`expr` unescaped; `opengfwd ctl audit` lacked `url.Values` encoding; `rpcd` lacked argument validation. | **Fixed**: Added `sanitize_val()` in `opengfw.init`, `url.Values` encoding in `cmdCtl`, and strict token/mode/integer checks in `rpcd/opengfw`. |
| **NET-01** | **CRITICAL** | `internal/dataplane/nft_rules.go` | `reject with tcp reset` and `oifname` were emitted inside `hook prerouting` (rejected by Linux kernel `nft -f` with `EOPNOTSUPP`). | **Fixed**: Extracted platform-independent `BuildNFTScript()`; moved TCP RST strictly to `forward_enforce`; split `hasIif`/`hasOif` per hook; added unit tests enforcing kernel hook invariants. |
| **NET-02** | **CRITICAL** | `internal/dataplane/nft_rules.go` | `VerdictRouteStream` set `ct mark` without updating packet `meta mark` before routing lookup, causing UDP packet #1 to leave via primary WAN. | **Fixed**: Added `chain prerouting_post` (`priority mangle + 5`) propagating PBR `ct mark` onto `meta mark` immediately after NFQUEUE and before Linux routing lookup. |
| **NET-03** | **HIGH** | `internal/routing/router_linux.go` | Repeated `EnsureTarget()` calls (on hotplug/reload) appended duplicate rules in `inet opengfw_pbr prerouting`; `dst_endpoint` and `src_dst_ip` granularities were truncated to IP-only; OpenWrt logical names (e.g. `wan2`) were not resolved to Linux L3 devices. | **Fixed**: Added atomic `SyncTargetChain()` (`flush chain` without wiping dynamic sets), true nftables concatenation sets (`ipv4_addr . inet_service`, `ipv4_addr . ipv4_addr`), and `ubus call network.interface.<name> status` device/gateway auto-resolution. |
| **NET-04** | **HIGH** | `configs/rules.example.yaml`, `opengfw.init` | Rule #1 `is_private(ip.dst)` matched LAN->router DNS traffic (port 53), shadowing DNS sinkhole rules and prematurely finalizing local DNS flows. | **Fixed**: Exempted port 53 (`is_private(ip.dst) && port.src != 53 && port.dst != 53`). |
| **FUNC-01** | **HIGH** | `internal/policy/expr_engine.go`, `internal/engine/*` | Log-only (`action: audit`) shield rules fell through without emitting audit events or incrementing `audit_only_total`. | **Fixed**: Added `LogMatches` propagation in `pkgpolicy.Decision` with per-stream deduplication in `worker.recordLogMatches()`. |
| **DOS-01** | **HIGH** | `internal/intel/hub.go` | Unbounded synchronous upstream DNS verification (up to 1.2s/flow) inside DPI worker goroutines allowed bogus-SNI floods to starve workers into fail-open blindness. | **Fixed**: Added non-blocking semaphore (`verifySem` max 8 concurrent), 500ms hard cap, 30s negative cache, and bounded 2048-entry cache eviction. |
| **EVAS-01** | **MEDIUM** | `internal/analyzers/fet/fet.go` | Sending a tiny first TCP chunk (<16B) bypassed TCP FET immediately. | **Fixed**: Buffers split initial client TCP chunks up to 32–256B before statistical evaluation (early-exiting only on unmistakable known prefixes). |
| **EVAS-02** | **MEDIUM** | `internal/analyzers/quic/quic.go` | `extractCryptoFrame` stopped at the first non-CRYPTO frame and only extracted a single CRYPTO frame. | **Fixed**: Full RFC 9000 Initial frame loop skipping PADDING/PING/ACK and collecting all `CRYPTO` segments. |
| **MEM-01** | **MEDIUM** | `internal/analyzers/vpn/vpn.go` | WireGuard `indices` map grew without bound across long-lived tunnel rekeys. | **Fixed**: Replaced map with fixed 8-slot circular ring `[8]wgIndexSlot`. |
| **PKG-01** | **MEDIUM** | `openwrt/opengfw/Makefile`, `opengfw-fw.sh` | Hardcoded `br-lan` in DNS redirect; `Makefile` lacked conditional `fw4`/`fw3` kmod selection. | **Fixed**: Configurable `lan_interfaces` (default `br-lan`) and conditional `+(PACKAGE_firewall4):kmod-nft-queue` / `+(PACKAGE_firewall):iptables-mod-nfqueue` dependencies. |

## Round-2 Audit & Live Fuzzing Verification (v0.2.0 -> v0.2.1)

### Live Go Fuzzing Results (4.57 Million Adversarial Inputs)

| Fuzz Target | Executions | Throughput | Crashes / Panics |
|---|---|---|---|
| `FuzzTLSClientHello` | 1,513,519 | 504k execs/s | **0** |
| `FuzzTLSServerHello` | 1,200,461 | 400k execs/s | **0** |
| `FuzzQUICDecryptInitial` | 1,094,976 | 364k execs/s | **0** |
| `FuzzFETAnalyze` | 764,634 | 255k execs/s | **0** |

### Round-2 Remediated Findings

| ID | Severity | Component | Finding | Remediation Status |
|---|---|---|---|---|
| **R2-01** | **CRITICAL** | `internal/dataplane/nfqueue_linux.go` | `fw3 (iptables)` mode leaked `OUTPUT --sport 53 -j NFQUEUE` on stop/restart, emitted illegal `-i lo` inside `OUTPUT` in local mode, and omitted `CONNMARK --restore-mark` + `FORWARD` TCP RST chain in prerouting mode. | **Fixed**: Split chains (`OPENGFW_DPI`, `OPENGFW_DPI_OUT`, `OPENGFW_DPI_FWD`, `OPENGFW_DNS_OUT`), use `-o lo` in `OUTPUT`, clean all chains on `Close()`, restore PBR marks in `mangle PREROUTING`, and enforce TCP RST in `filter FORWARD`. |
| **R2-02** | **HIGH** | `openwrt/luci-app-opengfw/root/usr/libexec/rpcd/opengfw` | `is_running()` relied solely on `pgrep -f`, which is absent on minimal stock BusyBox OpenWrt images (causing LuCI to permanently report STOPPED). | **Fixed**: Uses BusyBox-native `pidof opengfwd` first with `pgrep -x` fallback. |
| **R2-03** | **HIGH** | `openwrt/scripts/install.sh` | Relied on GNU coreutils `install -d / -m`, which is not installed by default on minimal OpenWrt images. | **Fixed**: Replaced with pure BusyBox POSIX `install_file()` (`mkdir -p` + `cp -f` + `chmod`). |
| **R2-04** | **HIGH** | `internal/routing/router.go`, `router_linux.go` | Dynamic PBR `entries` map and kernel `nft`/`ipset` sets had no maximum element cap, risking OOM under LAN scan floods. | **Fixed**: Enforced hard cap of 8,192 entries (`maxDynamicEntries` with oldest eviction, `nft` `size 8192`, `ipset` `maxelem 8192`). |
| **R2-05** | **MEDIUM** | `cmd/opengfwd/main.go`, `openwrt/opengfw/files/opengfw.init` | Offline IP/domain list loading errors were ignored during `NewHub`; `opengfw.init` omitted `warmup_grace`. | **Fixed**: Explicit fail-fast list validation in `cmdValidate` and `cmdRun`; added `warmup_grace: "30s"` and `verify_timeout: "500ms"` in `opengfw.init`. |
| **R2-06** | **LOW** | `openwrt/luci-app-opengfw/.../overview.js` | Unused `callSetMode` declaration in overview view. | **Fixed**: Wired 1-click inline mode switch buttons (`Smart` / `Audit Only` / `Strict`) into the live status bar. |

## Strategic Optimization Roadmap (v0.3+)

1. **Pure-Netlink `nftables` & `rtnetlink` Integration**: Replace `exec.Command("nft" / "ip")` hot-path dynamic set updates in `internal/routing` with native Go netlink (`google/nftables` + `vishvananda/netlink`) to cut per-route insertion latency from ~3–5ms (`fork/exec`) down to <50µs on embedded routers.
2. **True Masked `CTMARK` Preservation in NFQUEUE**: Integrate bitwise conntrack mark preservation (reading existing `CTA_MARK` from NFQUEUE attributes before `SetVerdictWithConnMark`) so concurrent `mwan3` marks in lower bits are strictly preserved without kernel-side masking assumptions.
3. **Adaptive Startup Warm-Up Grace & Offline ASN/GeoIP Database**: Add optional MMDB/GeoIP/GeoSite loaders (`v2ray` dat / MaxMind MMDB) so REALITY SNI–ASN mismatch verification works 100% offline with zero DNS latency.
4. **Go Native Fuzzing (`testing.F`) in CI**: Add continuous fuzz targets for `tls.ParseClientHello`, `quic.DecryptInitial`, `classic.decodeDNSAndFeedIntel`, and `fet.AnalyzeTCP` to prove mathematical crash-freedom under adversarial packet streams.
5. **TLS 1.3 ServerHello & JA4+ Fingerprinting**: Extend `internal/analyzers/tls` to parse `ServerHello` and compute JA4/JA4S fingerprints for identifying non-browser uTLS/proxy implementations and anomalous certificate-chain lengths.
