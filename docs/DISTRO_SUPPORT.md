# OpenWrt & Third-Party Distribution Support Matrix

**OpenGFW-for-OpenWrt** is strictly hardware-agnostic and supports official OpenWrt along with mainstream third-party OpenWrt-derived router distributions.

## Supported Distributions

| Distribution | Versions | Package Manager | Firewall Backend | LuCI Integration | Status |
|---|---|---|---|---|---|
| **OpenWrt (Official)** | 24.10+, 25.12+ | `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` | First-class |
| **OpenWrt (Official)** | 23.05 | `opkg` (`.ipk`) | `firewall4` (`nftables`) | Modern JS + `rpcd` | First-class |
| **iStoreOS** | 22.03 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` | First-class |
| **ImmortalWrt** | 23.05 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` | First-class |
| **LEDE (Lean)** | Modern branches | `opkg` (`.ipk`) | `firewall3` (`iptables`) / `fw4` | Modern JS + `rpcd` | Supported |

## Supported CPU Architectures (Static Zero-CGO Binaries)

| Architecture | Go Build Flags | Typical Targets |
|---|---|---|
| `x86_64` | `GOOS=linux GOARCH=amd64` | Soft routers, mini-PCs, VMs |
| `aarch64` | `GOOS=linux GOARCH=arm64` | 64-bit ARM routers & SBCs |
| `armv7` | `GOOS=linux GOARCH=arm GOARM=7` | 32-bit ARMv7 routers |
| `mipsel` | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` | Little-endian MIPS routers |
| `mips` | `GOOS=linux GOARCH=mips GOMIPS=softfloat` | Big-endian MIPS routers |

## Required Kernel Modules

* **On `firewall4` (`nftables`) systems**:
  * `kmod-nft-queue`
  * `kmod-nfnetlink-queue`
  * `kmod-nf-conntrack-netlink`
  * `ip-full` (for multi-WAN `ip rule` / routing tables)
* **On `firewall3` (`iptables`) systems**:
  * `iptables-mod-nfqueue`
  * `kmod-nfnetlink-queue`
  * `kmod-nf-conntrack-netlink`
  * `ipset` + `ip-full`

> **Note for custom-compiled OpenWrt images**: Because OpenWrt enforces strict kernel `vermagic` matching for `kmod-*` packages, select `kmod-nft-queue` and `kmod-nf-conntrack-netlink` inside `make menuconfig` when compiling your own image.

## Coexistence with Flow Offloading

On `firewall4` systems, OpenGFW registers its `nftables` DPI chains at priority `mangle` (`-150`) or `filter - 5`, which executes **before** `firewall4`'s `forward` chain invokes `flow offload`. New streams are therefore inspected before hardware/software flow offloading takes over, while accepted streams (`ct mark == ACCEPT`) continue benefiting from full kernel fast-path acceleration.
