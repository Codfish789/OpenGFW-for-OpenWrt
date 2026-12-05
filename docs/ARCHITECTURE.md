# Architecture & How It Works

**English** | [简体中文](zh-CN/ARCHITECTURE.md) | [繁體中文](zh-TW/ARCHITECTURE.md) | [日本語](ja/ARCHITECTURE.md)

**OpenGFW-for-OpenWrt** separates public domain contracts (`pkg/`) from runtime implementations (`internal/`) and OpenWrt packaging (`openwrt/`), processing router traffic through a decoupled **4-layer pipeline (`Layer 0 → Layer 1 → Layer 2 → Layer 3`)**.

---

## 1. Four-Layer Traffic Processing Pipeline

```mermaid
flowchart TD
    IN["Incoming LAN / WAN Packet\n(NFQUEUE or AF_PACKET)"] --> W["Flow-Pinned Worker\n(Canonical 5-Tuple Hash)"]
    W --> L0{"Layer 0: Access Lists\nStatic UCI/Files + Runtime Auto-List"}
    L0 -- "Whitelisted (IP/CIDR/Domain)" --> ALLOW["Accept & Fast-Path Offload"]
    L0 -- "Blacklisted / Dynamic Block" --> DROP0["Block / TCP RST"]
    L0 -- "Not Matched" --> L1["Layer 1: Protocol Detection\nStage-1 Shared Parsers -> Stage-2 Analyzers\n-> Optional Stage-2.5 ML Sidecar"]
    L1 --> INTEL["Cross-Layer Intel Hub\n(Client-Scoped DNS Cache, Port-Hop,\nO(log M) GeoIP, GeoSite LRU)"]
    L1 --> L2["Layer 2: Programmable Classifier\n(circumvention / accelerator / vpn / other / custom)"]
    INTEL --> L2
    L2 --> L3["Layer 3: Policy Engine (expr-lang)\n(Category, Device, Domain, Protocol Override, Custom YAML)"]
    L3 -- "allow" --> ALLOW
    L3 -- "block / drop" --> ENF_BLK["Enforce Drop / TCP RST\n(CT Mark or nftables 5-Tuple Set)"]
    L3 -- "route" --> ENF_PBR["Multi-WAN / Side-Router PBR\n(Netlink nftables / ipset + ip rule)"]
    L3 -- "modify" --> ENF_MOD["UDP Payload Rewrite\n(DNS Sinkhole, Smart/Strict Only)"]
    L3 -. "Optional auto_list\n(whitelist/blacklist src/dst)" .-> L0
    L3 --> AUDIT["In-Memory Ring Buffer & Async Notifier\n(LuCI / Prometheus / Webhook / Syslog)"]
```

### Layer Responsibilities

1. **Layer 0 — Global Access Lists (`internal/intel/access_lists.go`)**
   - Evaluated before any DPI or classification: on packet #1 for IPs/CIDRs, and immediately after SNI, HTTP Host, or DNS extraction for domains.
   - **Priority order**: Global Whitelist (static + Layer-3 runtime) → Global Blacklist (static + Layer-3 runtime) → Runtime Dynamic Blocklist.
   - Built-in safeguards block accidental blacklisting or dynamic blocking of loopback addresses, router interface IPs, private destination IPs, or whitelisted hosts.

2. **Layer 1 — Two-Stage Protocol Detection (`internal/analyzers/*`)**
   - **Stage-1 Shared Parsers (`dns`, `tls`, `quic`, `http`)** run once per flow and write parsed metadata into lock-free `SharedFlowState` (`SharedTLSState`: SNI, ALPN, JA3, JA4, JA4S, ECH, certificate flight size, post-handshake records; `SharedQUICState`: decrypted Initial payload, SNI, ALPN, JA4Q, RFC 9221 transport parameters).
   - **Stage-2 Specialized Detectors** (`vless`, `reality`, `hysteria2`, `tuic`, `anytls`, `mieru`, `obfs`, `tor`, `mtproto`, `trojan`, `fet`, `udp_fet`, `wireguard`, `openvpn`, `ipsec`, `game_accel`, `socks`, `ssh`) read `SharedFlowState` directly without re-parsing TLS or QUIC. L3 ESP (proto 50) and GRE (proto 47) are inspected directly in the worker.
   - **Stage-2.5 ML Recognition (`internal/analyzers/mlscore`, `internal/ml`, `ml/sidecar`)** is optional and runs after Stage-1/2 detectors, sending multi-window feature snapshots to the isolated `opengfw-ml` sidecar over Unix Domain Socket. It outputs protocol-family recognition (`classified`, `abstain`, or audit-only `novel`) while leaving actions to Layers 2 and 3. See [ML_DETECTION.md](ML_DETECTION.md).
   - **Stream Processing**: Bidirectional TCP reassembly (`gopacket/reassembly`), IP fragment reassembly (`internal/engine/defrag.go`), canonical bidirectional 5-tuple UDP LRU stream tracking, and async non-blocking DNS/PTR verification (`intel.Hub`).
   - **On-Demand Activation**: `policy.CompileWithClassifier` activates only the analyzers required by active policy rules, enabled Layer-2 classifier rules, and Layer-0 domain lists.

3. **Layer 2 — Programmable Classifier & GeoIP/GeoSite (`internal/classifier`, `internal/intel/geodat.go`, `geoupdater.go`)**
   - Evaluates ordered rules combining Layer-1 detections, GeoIP include/exclude codes, GeoSite `@attr`/`@!attr` tags, custom domains, CIDRs, and commercial game accelerator signatures.
   - Default categories: `circumvention` (proxy protocols, excluding domestic `cn`), `accelerator` (commercial game boosters), `vpn` (enterprise & mesh VPNs), and `other` (utility tunnels).
   - **Unified `O(log M)` GeoIP Index**: Parses V2Ray `geoip.dat` in pure Go and merges all CIDR sets into a disjoint sorted flat interval index for fast lookups with low memory usage.
   - **Bounded GeoSite LRU**: Decodes queried `geosite.dat` tags on demand into a capped 512-entry LRU cache.
   - **HTTPS Geo Updater**: Downloads `geoip.dat` / `geosite.dat` over HTTPS with private-IP dial protection, path confinement, protobuf validation, and atomic swap.

4. **Layer 3 — Policy Engine & Routing (`internal/policy`, `internal/routing`)**
   - Compiles YAML rules into `expr-lang` bytecode supporting `classify.*`, protocol properties, `geoip()`, `geosite()`, `domain_match()`, `cidr()`, `port_in()`, `time_between()`, `weekday_in()`, and `is_game_accel()`.
   - Three global enforcement modes:
     - `smart`: Enforces confirmed rules.
     - `audit`: Strict observation mode — never drops, reroutes, modifies DNS, or installs blocking guard rules; switching into `audit` flushes active kernel block/PBR sets.
     - `strict`: Enables additional `strict_only` heuristic rules.
   - Optional `auto_list` (`blacklist_dst`, `blacklist_src`, `whitelist_dst`, `whitelist_src`) writes matched IPs into Layer-0 RAM tables with a configurable TTL.

---

## 2. Module Layout

```mermaid
flowchart TD
    UI["LuCI JS WebUI (7 Tabs) / rpcd / CLI (opengfwd ctl)"] --> API["internal/api (Unix Socket 0600 / HTTP JSON API)"]
    API --> ENGINE["internal/engine (Sharded Multi-Worker DPI)"]
    API --> POLICY["internal/policy (expr-lang Rule Compiler)"]
    API --> CLASSIFIER["internal/classifier (Layer-2 Engine)"]
    API --> ROUTER["internal/routing (Multi-WAN & Side-Router PBR)"]
    API --> AUDIT["internal/audit (In-Memory Ring Buffer)"]
    API --> NOTIFY["internal/notify (Async Webhook / Syslog)"]

    DP["internal/dataplane (NFQUEUE / AF_PACKET + nftables)"] --> ENGINE
    ENGINE --> CLASSIFIER
    ENGINE --> POLICY
    ENGINE --> ROUTER
    ENGINE --> AUDIT
    ENGINE --> NOTIFY
    ENGINE --> INTEL["internal/intel (Layer-0 Lists, DNS-SNI, GeoIP/GeoSite)"]

    CLASSIFIER --> INTEL
    POLICY --> CLASSIFIER
    POLICY --> ANALYZERS["internal/analyzers (Layer-1 Protocol Suite)"]
    POLICY --> MODIFIERS["internal/modifiers (dns_rewrite)"]
    ANALYZERS --> INTEL
```

- `cmd/opengfwd/`: Main daemon, offline config/rule validator, `ml-activate`, and Unix-socket `ctl` CLI.
- `cmd/ogml-extract/`: Offline PCAP / CSV feature extractor sharing the exact online feature schema.
- `cmd/po2lmo/`: Pure-Go compiler for LuCI `.po` → `.lmo` translation binaries.
- `pkg/`: Public domain interfaces (`protocol`, `analyzer`, `intel`, `policy`, `routing`, `audit`, `modifier`, `ml`).
- `internal/`: Core engine, dataplane backends, analyzers, classifier, policy compiler, PBR manager, API, and notification sinks.
- `ml/`: C++20 `opengfw-ml` inference sidecar and model training/export tooling.
- `openwrt/`: OpenWrt package Makefiles, UCI defaults, `procd` init scripts, firewall/interface hotplugs, LuCI 7-tab WebUI, `rpcd` backend, and packaging scripts.

---

## 3. Dataplane Modes

| Capability | Inline `NFQUEUE` Mode (Preferred) | Zero-Kmod `AF_PACKET + nftables` Fallback |
|---|---|---|
| Kernel requirements | `kmod-nfnetlink-queue`, `kmod-nf-conntrack-netlink`, `kmod-nft-queue` (`fw4`) or `iptables-mod-nfqueue` (`fw3`) | Stock Linux `AF_PACKET` + `nftables` (`fw4`), no extra kmods |
| Packet delivery | Inline Netfilter verdict (`ACCEPT`, `DROP`, `MODIFY`, `ct mark`) | Passive capture on LAN bridge (`br-lan`) + Netlink `nftables` set enforcement |
| Single-flow block granularity | Per-connection `ct mark` drop / TCP RST | Strict 5-tuple `blocked_flow_v4/v6` set (`saddr . daddr . proto . sport . dport`), never widened to whole-IP fallback |
| Explicit IP blocklist | Per-connection drop + `blocked` IP check | Dedicated `blocked_v4/v6` set |
| TCP reroute reset | Inline TCP RST | 3-second 4-tuple `reroute_rst_v4/v6` TCP RST |
| Fast-path offload | Bitwise-preserved `ct mark` (`AcceptMark` within `MarkMask`) | Accepted flows added to userspace fast-skip cache (excluding DNS port 53 and new TCP SYN) |

---

## 4. DNS Provenance & Anti-Spoofing

- DNS answers are accepted into the intelligence hub only when `QR=1` on port 53 in the valid server-to-client direction, from a **trusted local/configured resolver** or matched against a prior outbound `(txid, qname)` query, and strictly along a cycle-checked CNAME owner chain.
- Unmatched/external DNS observations are scoped to the requesting client IP and cannot poison global CDN exemptions or global PBR routes.
- DNS tunnel detection exempts major global/domestic CDN scheduling domains and requires multiple **distinct** high-entropy encoded subdomains within a 30-second window so repeated lookups or retries for the same hostname do not trigger false alerts.

---

## 5. Memory, Flash & Fail-Open Safety

- **Zero Flash Wear**: Runtime `config.yaml` and `rules.yaml` are generated atomically in `/var/etc/opengfw/` (tmpfs RAM); audit events and time-series samples reside in fixed-size memory ring buffers.
- **Bounded Memory**: DNS caches, port-hopping trackers, UDP streams, TCP reassembly pages, dynamic PBR sets, auto-lists, and GeoSite LRU all enforce strict entry caps with periodic background sweeping.
- **Fail-Open Resilience**: NFQUEUE enables `--queue-bypass` / `NfQaCfgFlagFailOpen`, DPI workers recover from unexpected panics, `/etc/init.d/opengfw` validates generated configs before starting or reloading, and `/etc/hotplug.d/firewall/99-opengfw` automatically restores OpenGFW tables after firewall reloads.
