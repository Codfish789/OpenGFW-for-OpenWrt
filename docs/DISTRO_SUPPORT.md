# OpenWrt & Distribution Support Matrix

**OpenGFW-for-OpenWrt** supports official OpenWrt and mainstream OpenWrt-derived router distributions across both `firewall4 (nftables)` and `firewall3 (iptables)`.

---

## Supported Distributions

| Distribution | Versions | Package Manager | Firewall Backend | LuCI Integration | Status |
|---|---|---|---|---|---|
| **OpenWrt (Official)** | 24.10+, 25.12+ | `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` | First-class |
| **OpenWrt (Official)** | 23.05 | `opkg` (`.ipk`) | `firewall4` (`nftables`) | Modern JS + `rpcd` | First-class |
| **iStoreOS** | 22.03 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` + App Center | First-class |
| **ImmortalWrt** | 23.05 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` | First-class |
| **LEDE** | Modern branches | `opkg` (`.ipk`) | `firewall3` (`iptables`) / `fw4` | Modern JS + `rpcd` | Supported |

---

## Supported CPU Architectures (Static Zero-CGO Binaries)

| Architecture | Go Build Flags | Typical Targets |
|---|---|---|
| `x86_64` | `GOOS=linux GOARCH=amd64` | Soft routers, mini-PCs, VMs |
| `aarch64` | `GOOS=linux GOARCH=arm64` | 64-bit ARM routers & SBCs |
| `armv7` | `GOOS=linux GOARCH=arm GOARM=7` | 32-bit ARMv7 routers |
| `mipsel` | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` | Little-endian MIPS routers |
| `mips` | `GOOS=linux GOARCH=mips GOMIPS=softfloat` | Big-endian MIPS routers |
| `riscv64` | `GOOS=linux GOARCH=riscv64` | 64-bit RISC-V routers & boards |

---

## Dataplane & Kernel Module Requirements

### 1. Required Base Dependency (All Modes)
- `ip-full` (for multi-WAN / side-router `ip rule` and policy routing tables)

### 2. Inline NFQUEUE Mode (Recommended When Available)
- **`firewall4` (`nftables`)**: `kmod-nft-queue`, `kmod-nfnetlink-queue`, `kmod-nf-conntrack-netlink`
- **`firewall3` (`iptables`)**: `iptables-mod-nfqueue`, `kmod-nfnetlink-queue`, `kmod-nf-conntrack-netlink`, `ipset`

> When building a custom OpenWrt firmware image, select `kmod-nft-queue` and `kmod-nf-conntrack-netlink` in `make menuconfig` if you want inline NFQUEUE inspection.

### 3. Zero-Kmod `AF_PACKET + nftables` Automatic Fallback
If `kmod-nft-queue` / `kmod-nfnetlink-queue` are unavailable on your kernel, `opengfwd` (with default `io.capture_mode: auto`) automatically falls back to `AF_PACKET` capture on the LAN bridge (`br-lan`) combined with pure Netlink `nftables` sets (`blocked_pair_v4/v6`, `blocked_v4/v6`, and `reroute_rst_v4/v6`) — requiring **no additional kernel modules** beyond stock `firewall4`.

---

## Coexistence with Flow Offloading

On `firewall4` systems, OpenGFW registers its `nftables` chains ahead of `firewall4`'s `forward` flow-offload hook (`priority mangle` / `filter - 5`). New connections are inspected before software/hardware flow offloading takes over, while allowed connections continue benefiting from kernel fast-path acceleration.
