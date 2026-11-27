# Architecture & Decoupling Design

**OpenGFW-for-OpenWrt** follows a strict **hexagonal / clean-layer architecture** separating immutable public domain contracts (`pkg/`) from runtime implementations (`internal/`) and distribution packaging (`openwrt/`).

## Layered Dependency Graph

```mermaid
flowchart TD
    UI["LuCI JS WebUI / rpcd / CLI (opengfwd ctl)"] --> API["internal/api (Unix Socket JSON API)"]
    API --> ENGINE["internal/engine (Sharded Multi-Worker DPI)"]
    API --> POLICY["internal/policy (expr-lang Rule Compiler)"]
    API --> ROUTER["internal/routing (Multi-WAN PBR Manager)"]
    API --> AUDIT["internal/audit (In-Memory Ring Buffer)"]

    DP["internal/dataplane (NFQUEUE / Zero-Kmod AF_PACKET + nftables)"] --> ENGINE
    ENGINE --> CLASSIFIER["internal/classifier (Layer-2 Programmable Classifier)"]
    ENGINE --> POLICY
    ENGINE --> ROUTER
    ENGINE --> AUDIT
    ENGINE --> INTEL["internal/intel (Layer-0 Access Lists, DNS-SNI, O(log M) GeoIP, Auto-Updater)"]

    CLASSIFIER --> INTEL
    POLICY --> CLASSIFIER
    POLICY --> ANALYZERS["internal/analyzers (Layer-1: reality, hysteria2, tuic, anytls, game_accel, quic, tls, fet, trojan, vpn, classic)"]
    POLICY --> MODIFIERS["internal/modifiers (dns_rewrite)"]
    ANALYZERS --> INTEL

    subgraph Contracts ["Zero-Cycle Public Domain Contracts (pkg/)"]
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

## Key Engineering Invariants

1. **Zero Circular Dependencies**: `pkg/protocol` and `pkg/intel` depend solely on the Go standard library. Every analyzer, modifier, policy engine, dataplane, and routing backend is independently mockable and testable on non-Linux hosts.
2. **Flow-Pinned Sharded Workers**: Incoming NFQUEUE packets are hashed by Linux conntrack ID (`CTA_ID % numWorkers`) into dedicated per-worker channels. TCP reassembly (`gopacket/reassembly`) and UDP LRU stream maps require zero cross-worker mutexes.
3. **Cross-Layer DNS Intelligence Bus**:
   - The dataplane hooks `OUTPUT` sport 53 (capturing router-local `dnsmasq` / `AdGuardHome` answers) alongside `PREROUTING`/`FORWARD`.
   - `classic.DNSAnalyzer` parses A/AAAA answers (including CNAME chains) and populates `intel.Hub`.
   - `reality.Analyzer` and `hysteria2.Analyzer` query `intel.Hub.VerifySNIConsistency(sni, dstIP)` to catch SNI spoofing / REALITY / QUIC proxy endpoints with high precision while exempting known shared CDNs and running protected upstream DNS verification (`SO_MARK = AcceptMark`).
4. **Fast-Path Kernel Offload**:
   - Once a stream is allowed, `VerdictAcceptStream` sets `ct mark` (`AcceptMark` within `MarkMask`). Subsequent packets bypass NFQUEUE completely at kernel speed.
   - Blocked flows receive `DropMark` (`ct mark`) for immediate kernel `DROP` or `reject with tcp reset`.
   - Routed flows populate kernel dynamic sets (`nft` set / `ipset`) and mark packets in `PREROUTING` before Linux routing lookup.
5. **Router Memory & Flash Safety**:
   - All caches are strictly bounded (`DNSCacheMaxEntries`, `PortHopMaxTracked`, `UDPMaxStreams`, `TCPMaxBufferedPagesTotal`, `RingSize`).
   - Periodic idle TCP sweep flushes stale half-open connections every 30 seconds.
   - Runtime configs render into `/var/etc` (RAM tmpfs); audit logs never touch flash storage.
