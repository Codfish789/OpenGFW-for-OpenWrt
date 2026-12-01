# Architecture & Module Design

**OpenGFW-for-OpenWrt** separates public domain contracts (`pkg/`) from runtime implementations (`internal/`) and router packaging (`openwrt/`), processing network traffic through a decoupled **4-layer pipeline (`Layer 0 → Layer 1 → Layer 2 → Layer 3`)**.

---

## 1. Four-Layer Traffic Processing Pipeline

```mermaid
flowchart TD
    IN["Incoming LAN / WAN Packet\n(NFQUEUE or AF_PACKET)"] --> W["Flow-Pinned Worker\n(Conntrack / Canonical 5-Tuple Hash)"]
    W --> L0{"Layer 0: Access Lists\nStatic UCI/Files + Runtime Auto-List"}
    L0 -- "Whitelisted (IP/CIDR/Domain)" --> ALLOW["Accept & Offload to Kernel Fast-Path"]
    L0 -- "Blacklisted / Dynamic Block" --> DROP0["Block / TCP RST"]
    L0 -- "Not Matched" --> L1["Layer 1: 2-Stage Protocol Analyzers\n(Stage-1 Shared DNS/TLS/QUIC/HTTP -> Stage-2 21 Modules / 30+ Protocols)"]
    L1 --> INTEL["Cross-Layer Intel Hub\n(DNS-SNI-IP Cache, Port-Hop, O(log M) GeoIP, LRU GeoSite)"]
    L1 --> L2["Layer 2: Programmable Classifier\n(Ordered Rules: circumvention / accelerator / other / custom)"]
    INTEL --> L2
    L2 --> L3["Layer 3: Policy Engine (expr-lang)\n(Category, Device, Domain, Protocol Override, Custom YAML)"]
    L3 -- "allow" --> ALLOW
    L3 -- "block / drop" --> ENF_BLK["Enforce Drop / TCP RST\n(CT Mark or nftables Pair Set)"]
    L3 -- "route" --> ENF_PBR["Multi-WAN / Gateway IP PBR\n(Netlink nftables / ipset + ip rule)"]
    L3 -- "modify" --> ENF_MOD["UDP Payload Rewrite\n(DNS Sinkhole, Smart/Strict Only)"]
    L3 -. "Optional auto_list\n(whitelist/blacklist src/dst)" .-> L0
    L3 --> AUDIT["In-Memory Ring Buffer & Async Notifier\n(LuCI / Prometheus / Webhook / Syslog)"]
```

### Layer Responsibilities

1. **Layer 0 — Access Lists (`internal/intel/access_lists.go`)**
   - Always evaluated first (at packet #1 for IPs/CIDRs and immediately upon SNI/Host/DNS extraction for domains).
   - **Priority order**: Global Whitelist (static + Layer-3 runtime) → Global Blacklist (static + Layer-3 runtime) → Runtime Dynamic Blocklist.
   - Built-in safety guards prevent auto-blacklisting loopback addresses, router interface IPs, private destination IPs, or any IP already whitelisted.
2. **Layer 1 — Two-Stage Protocol Detection (`internal/analyzers/*`)**
   - **Stage-1 Shared Parsers (`dns`, `tls`, `quic`, `http`)** execute strictly first and populate per-flow lock-free `SharedFlowState` (`SharedTLSState`: SNI/ALPN/JA3/JA4/JA4S/ECH/ServerCertFlightBytes/PostHSRecords; `SharedQUICState`: InitialDecrypted/SNI/ALPN/JA4Q/RFC 9221 Transport Params) ONCE per flow, eliminating redundant multi-analyzer TLS/QUIC decryption and parsing.
   - **Stage-2 Specialized Detectors** (`vless`, `reality`, `hysteria2`, `tuic`, `anytls`, `mieru`, `obfs`, `tor`, `mtproto`, `trojan`, `fet`, `udp_fet`, `wireguard`, `openvpn`, `ipsec`, `game_accel`, `socks`, `ssh`) consume `ctx.Shared` directly, alongside L3 ESP (proto 50) & GRE (proto 47) inspection in `worker.go`.
   - **Stage-2.5 ML Encrypted Traffic Recognition (`internal/analyzers/mlscore`, `internal/ml`, `ml/sidecar`)**: Runs strictly after Stage-1/2 detectors, feeding multi-window bidirectional payload-packet snapshots (`W1=6`, `W2=20`, `W_STREAM`, short-flow `W_FINAL`) plus 12 cheap 5-minute endpoint aggregates to the decoupled C++20 `opengfw-ml` sidecar over Fail-Open binary C-ABI IPC (`4096B / 256B`). Outputs pure recognition (`classified`, `abstain`, audit-only `novel`) while leaving allow/route/block dispositions to Layer 2 and Layer 3 (see [docs/ML_DETECTION.md](ML_DETECTION.md)).
   - Runs bidirectional TCP reassembly (`gopacket/reassembly`) and zero-alloc canonical bidirectional 5-tuple UDP LRU stream tracking (`udpFlowKey`), plus async non-blocking singleflight DNS/PTR verification (`intel.Hub`) so DPI workers never stall on network I/O.
   - `policy.CompileWithClassifier` activates Stage-1 parsers whenever Layer-0 domain lists or Stage-2 detectors are active and compiles only the analyzers referenced by active policy rules and enabled Layer-2 classifier rules.
3. **Layer 2 — Programmable Classifier & GeoIP/GeoSite (`internal/classifier`, `internal/intel/geodat.go`, `geoupdater.go`)**
   - Evaluates ordered classification rules combining Layer-1 detections, GeoIP include/exclude country & service categories, GeoSite `@attr`/`@!attr` tags, custom domains, CIDRs, and commercial game accelerator signatures.
   - **Unified `O(log M)` GeoIP Index**: Lazily parses V2Ray `geoip.dat` using a pure-Go protobuf wire decoder; upon reverse lookup (`LookupCodes`), merges all country/category CIDR sets via sweep-line into a single disjoint sorted IPv4/IPv6 flat interval index and releases raw protobuf payloads and per-code sets.
   - **Bounded GeoSite LRU**: Decodes queried `geosite.dat` tags on demand into a 512-entry LRU cache.
   - **HTTPS Geo Updater**: Periodically or manually fetches updated `geoip.dat`/`geosite.dat` over HTTPS with SSRF/private-IP dial guards, path confinement (`/etc/opengfw`, `/var/etc/opengfw`, `/tmp`), protobuf validation, and atomic swap.
4. **Layer 3 — Policy & Routing (`internal/policy`, `internal/routing`)**
   - Compiles YAML rules into `expr-lang` bytecode supporting `classify.*`, protocol properties, `geoip()`, `geosite()`, `domain_match()`, `cidr()`, `port_in()`, `time_between()`, `weekday_in()`, and `is_game_accel()`.
   - Supports three global enforcement modes: `smart` (enforce confirmed rules), `audit` (strictly zero-disruption observation: never drops, reroutes, modifies DNS, or adds blocking firewall guard rules), and `strict` (also activates `strict_only` heuristic rules).
   - Optional `auto_list` (`blacklist_dst`, `blacklist_src`, `whitelist_dst`, `whitelist_src`) with configurable TTL dynamically feeds matched IPs back into Layer 0 in RAM.

---

## 2. Package Dependency Graph

```mermaid
flowchart TD
    UI["LuCI JS WebUI (7 Tabs) / rpcd / CLI (opengfwd ctl)"] --> API["internal/api (Unix Socket 0600 / HTTP JSON API)"]
    API --> ENGINE["internal/engine (Sharded Multi-Worker DPI)"]
    API --> POLICY["internal/policy (expr-lang Rule Compiler)"]
    API --> CLASSIFIER["internal/classifier (Layer-2 Engine)"]
    API --> ROUTER["internal/routing (Multi-WAN & Gateway IP PBR)"]
    API --> AUDIT["internal/audit (In-Memory Ring Buffer)"]
    API --> NOTIFY["internal/notify (Async Webhook / Syslog)"]

    DP["internal/dataplane (NFQUEUE / Zero-Kmod AF_PACKET + nftables)"] --> ENGINE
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

    subgraph Contracts ["Public Domain Contracts (pkg/)"]
        P1["pkg/protocol"]
        P2["pkg/analyzer"]
        P3["pkg/intel"]
        P4["pkg/policy"]
        P5["pkg/routing"]
        P6["pkg/audit"]
        P7["pkg/modifier"]
    end

    ENGINE -.-> Contracts
    ANALYZERS -.-> Contracts
    POLICY -.-> Contracts
    ROUTER -.-> Contracts
    INTEL -.-> Contracts
```

---

## 3. Dataplane Modes

| Capability | Inline NFQUEUE Mode (Preferred) | Zero-Kmod AF_PACKET + nftables Fallback |
|---|---|---|
| Kernel requirements | `kmod-nfnetlink-queue`, `kmod-nf-conntrack-netlink`, `kmod-nft-queue` (fw4) or `iptables-mod-nfqueue` (fw3) | Stock Linux `AF_PACKET` + `nftables` (fw4), zero extra kmods |
| Packet delivery | Inline Netfilter verdict (`ACCEPT`, `DROP`, `MODIFY`, `ct mark`) | Passive capture on LAN bridge (`br-lan`) + pure Netlink `nftables` set enforcement |
| Block granularity | Per-connection `ct mark` drop / TCP RST | Per-device composite `(src . dst)` `blocked_pair_v4/v6` + global `blocked_v4/v6` |
| TCP reroute reset | Inline TCP RST injection | 3-second 4-tuple `(src . dst . sport . dport)` `reroute_rst_v4/v6` TCP RST |
| Fast-path offload | Bitwise-preserved `ct mark` (`AcceptMark` within `MarkMask`) | Kernel forwarding remains unmodified until matched |

---

## 4. Router Memory & Flash Safety

- **Zero Flash Wear**: Runtime `config.yaml` and `rules.yaml` are generated in `/var/etc/opengfw/` (tmpfs), and audit logs + time-series metrics live strictly in fixed-size RAM ring buffers.
- **Bounded Caches & Periodic Sweeping**: All maps (DNS cache, port-hopping tracker, UDP streams, TCP reassembly pages, dynamic PBR sets, auto-lists, GeoSite LRU) enforce strict element caps and are swept periodically in the background (`Hub.StartCleanup` and per-worker idle TCP flush).
- **Fail-Open Resilience**: NFQUEUE enables `--queue-bypass` / `NfQaCfgFlagFailOpen`, every DPI worker catches panics via `recover()`, and `/etc/init.d/opengfw` runs `opengfwd validate` before applying any start or hot-reload.
