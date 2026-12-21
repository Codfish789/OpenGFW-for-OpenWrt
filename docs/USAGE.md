# Installation, Configuration & Usage Guide

**English** | [简体中文](zh-CN/USAGE.md) | [繁體中文](zh-TW/USAGE.md) | [日本語](ja/USAGE.md)

This guide covers router compatibility, installation, LuCI WebUI configuration, CLI administration, custom YAML rules, and building from source.

---

## 1. Compatibility & Requirements

### Supported Router Distributions

| Distribution | Versions | Package Manager | Firewall Backend | LuCI Integration |
|---|---|---|---|---|
| **OpenWrt (Official)** | 23.05 / 24.10 / 25.12+ | `opkg` / `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` |
| **iStoreOS** | 22.03 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` + App Center |
| **ImmortalWrt** | 23.05 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | Modern JS + `rpcd` |
| **LEDE** | Current branches | `opkg` | `firewall3` (`iptables`) / `fw4` | Modern JS + `rpcd` |

### Supported CPU Architectures (Static Zero-CGO Binaries)

| `uname -m` | Release Archive Suffix | Go Build Target |
|---|---|---|
| `x86_64` | `linux-amd64` | `GOOS=linux GOARCH=amd64` |
| `aarch64` | `linux-arm64` | `GOOS=linux GOARCH=arm64` |
| `armv7l` | `linux-armv7` | `GOOS=linux GOARCH=arm GOARM=7` |
| `mipsel` | `linux-mipsle` | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` |
| `mips` | `linux-mips` | `GOOS=linux GOARCH=mips GOMIPS=softfloat` |
| `riscv64` | `linux-riscv64` | `GOOS=linux GOARCH=riscv64` |

### Kernel Modules & Flow Offloading

- **Multi-WAN / Side-Router PBR**: Install `ip-full` for full `ip rule` / routing-table support.
- **Inline `NFQUEUE` Mode (Recommended when available)**:
  - `firewall4` (`nftables`): `kmod-nft-queue`, `kmod-nfnetlink-queue`, `kmod-nf-conntrack-netlink`
  - `firewall3` (`iptables`): `iptables-mod-nfqueue`, `kmod-nfnetlink-queue`, `kmod-nf-conntrack-netlink`, `ipset`
- **Zero-Kmod Fallback**: When NFQUEUE kernel modules are not installed, `capture_mode: auto` automatically uses `AF_PACKET` on the LAN bridge (`br-lan`) plus stock `nftables` (`fw4`) sets with no extra kernel modules.
- **Flow Offloading**: If OpenWrt software/hardware flow offloading is enabled in **Network → Firewall**, established packets after initial handshake may bypass multi-turn DPI analyzers (such as Trojan, AnyTLS, or Mieru). Disable flow offloading if full multi-turn inspection is needed.

---

## 2. Building & Installation

Build locally from source (Go 1.26+, no C cross-compiler required) before deploying to your router:

```sh
sh openwrt/scripts/build-packages.sh
# Generated archives (.tar.gz) and .ipk packages are placed in dist/release/
```

### Option A: Built Archive & Universal Installer (Recommended)

Copy the archive matching your router's `uname -m` from `dist/release/` to `/tmp/` on the router. Works across both `apk` and `opkg`, as well as `firewall4` and `firewall3`:

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

The installer deploys `/usr/bin/opengfwd`, UCI defaults (`/etc/config/opengfw`, mode `0600`), init and firewall/interface hotplug scripts, LuCI views, `rpcd` handler, and translations, then refreshes LuCI caches.

### Option B: Built `.ipk` Packages (`opkg`)

```sh
opkg install opengfw_<ver>-1_<arch>.ipk luci-app-opengfw_<ver>-1_all.ipk
/etc/init.d/opengfw start
```

### Option C: OpenWrt Buildroot

Copy `openwrt/opengfw`, `openwrt/luci-app-opengfw`, and (optionally) `openwrt/opengfw-ml` into your OpenWrt `package/` tree, then enable them in `make menuconfig` under `Network -> Firewall` and `LuCI -> Applications`.

---

## 3. LuCI WebUI Walkthrough

Navigate to **Services → OpenGFW** in LuCI. Pages follow the four-layer pipeline order:

1. **Overview**
   - Live status (`PID`, Go heap usage, active dataplane backend, packets/streams/verdicts, Category & Protocol hit badges, and 10-second SVG traffic trend chart).
   - 1-click mode switches (**Smart** / **Audit Only** / **Strict**) that immediately update runtime enforcement, persist to UCI, regenerate `/var/etc/opengfw/{config,rules}.yaml`, and synchronize the form dropdown.
   - **Hot Reload**, **Restart**, **Stop**, **Environment Doctor**, ML status panel, and core settings (`enabled`, `mode`, `hook_mode`, `firewall_backend`, `rst`, `enable_dns_snoop`).
2. **Layer 0 · Access Lists**
   - Global Whitelist and Blacklist evaluated before all DPI layers.
   - Quick-add bar (`auto`, `src`, `dst`, `domain`, `mac` for dual-stack IPv4 + rotating SLAAC IPv6 devices), structured UCI tables, Layer-3 runtime auto-added IP manager (promote to permanent or remove), and bulk editors for `/etc/opengfw/whitelist.txt` and `/etc/opengfw/blacklist.txt` with automatic rollback on invalid syntax.
3. **Layer 1 · Protocol Detection**
   - Lists protocol analyzers. Each defaults to **Delegate to Layer 2**; individual protocols can be overridden (`Audit Only`, `Allow`, `Block`, `Route`) or configured with Strict-mode suspect heuristics.
4. **Layer 2 · Classifier & GeoIP**
   - View GeoIP/GeoSite status, trigger 1-click HTTPS database updates, and run interactive IP lookups.
   - Ordered classification rules shipping with `circumvention`, `accelerator`, `vpn`, and `other`, customizable by protocol, GeoIP include/exclude, GeoSite include/exclude, domains, and CIDRs.
5. **Layer 3 · Routing & Policies**
   - Configure dispositions (`Block`, `Route`, `Allow`, `Audit`, `Off`) and optional `auto_list` feedback per Layer-2 category.
   - Define Multi-WAN (`wan`) or LAN side-router (`gateway_ip`) routing targets and manage active kernel PBR entries.
6. **Fine Rules & Hardening**
   - Gateway DNS/QUIC hardening (`force_local_dns`, `block_dot_doq`, `block_quic_fallback`), upstream DNS verification, UDP port-hopping threshold, bypass ports, custom accelerator domains/CIDRs, and Webhook/Syslog alerting (Webhook URL and HMAC secret are stored strictly in root-only `0600` files under `/etc/opengfw/`).
   - Per-device / scheduled rules, per-domain / `geosite:` rules (including DNS Sinkhole), Policy Dry-Run Simulator, custom YAML rules editor (`/etc/opengfw/custom-rules.yaml`), and configuration backup export.
7. **Live Audit**
   - Real-time in-memory audit stream filterable by protocol, category, action, or query text, with GeoIP badges and per-row quick actions (destination block/blacklist/route controls are automatically hidden for private/LAN destinations to prevent self-lockout).

---

## 4. CLI Reference (`opengfwd`)

```sh
# Validate configuration and ruleset without starting
opengfwd validate -c /var/etc/opengfw/config.yaml -r /var/etc/opengfw/rules.yaml

# Service & metrics
opengfwd ctl status
opengfwd ctl metrics
opengfwd ctl timeseries -limit 30

# Mode & reload
opengfwd ctl mode smart          # smart | audit | strict (runtime only; use LuCI or uci + init.d reload to persist)
opengfwd ctl reload
opengfwd ctl sync-wan

# GeoIP / GeoSite & classifier
opengfwd ctl geo
opengfwd ctl geo-update
opengfwd ctl -dst 1.1.1.1 geo-lookup
opengfwd ctl classifier

# Access lists, blocklist & dynamic PBR routes
opengfwd ctl autolist all
opengfwd ctl autolist-del blacklist dst 198.51.100.77
opengfwd ctl blocklist
opengfwd ctl block-add 198.51.100.77 "manual-block"
opengfwd ctl block-del 198.51.100.77
opengfwd ctl targets
opengfwd ctl routes
opengfwd ctl route-add wan2 198.51.100.77
opengfwd ctl route-del wan2 198.51.100.77

# Audit, diagnostics & policy dry-run
opengfwd ctl -limit 50 -category circumvention audit
opengfwd ctl clear-audit
opengfwd ctl clients
opengfwd ctl doctor
opengfwd ctl -src 192.168.1.50 -dst 198.51.100.77 -port 443 -proto tcp -protocol reality test
```

Set `OPENGFW_LANG` (`en`, `zh-cn`, `zh-tw`, `ja`) to select the CLI output language.

---

## 5. Custom YAML Rule Expressions (`expr-lang`)

Custom rules in `/etc/opengfw/custom-rules.yaml` are evaluated in order:

```yaml
- name: route-overseas-circumvention-to-side-proxy
  protocol: classify
  action: route
  route_target: side_proxy
  auto_list: whitelist_dst
  auto_list_ttl: 6h
  log: true
  expr: 'classify.detected == true && classify.category == "circumvention" && !geoip(ip.dst, "cn")'

- name: curfew-block-device
  protocol: device
  action: block
  log: true
  expr: 'ip.src == "192.168.1.88" && time_between("22:00", "07:00") && weekday_in("sun-thu")'

- name: preroute-domain-wan2
  protocol: tls
  action: route
  route_target: wan2
  log: true
  expr: 'tls != nil && domain_match(tls.req.sni, "*.example.com")'
```

### Built-in Expression Functions

| Function | Example | Description |
|---|---|---|
| `cidr(ip, prefix)` | `cidr(ip.src, "192.168.1.0/24")` | Matches IPv4/IPv6 CIDR subnet |
| `domain_match(host, pat)` | `domain_match(tls.sni, "*.example.com")` | Exact or wildcard domain match |
| `is_private(ip)` | `is_private(ip.dst)` | True for RFC1918, loopback, CGNAT, link-local, ULA |
| `geoip(ip, code)` | `geoip(ip.dst, "cn")` | Matches country or category code in `geoip.dat` |
| `geosite(domain, tag)` | `geosite(tls.sni, "google@!cn")` | Matches `geosite.dat` tag with optional `@attr` / `@!attr` |
| `ip_in_list(ip, name)` | `ip_in_list(ip.dst, "vps_hosts")` | Matches named offline IP/CIDR list |
| `domain_in_list(dom, name)` | `domain_in_list(tls.sni, "route_wan2")` | Matches named offline domain list |
| `port_in(port, spec)` | `port_in(port.dst, "80,443,20000-30000")` | Matches comma-separated ports and ranges |
| `time_between(start, end)` | `time_between("22:00", "07:00")` | Local wall-clock window (supports overnight wrap) |
| `weekday()` / `weekday_in(spec)` | `weekday_in("mon-fri")` | Day-of-week filter (`sun..sat` or `0..6`) |
| `is_game_accel(ip [, dom])` | `is_game_accel(ip.dst, tls.sni)` | Matches built-in + custom game accelerator DB |
| `lookup(dom [, dns])` | `len(lookup("example.com")) > 0` | Bounded DNS lookup |

---

## 6. Building from Source

Requires Go 1.26+:

```sh
# Compile LuCI .lmo translations
make i18n

# Build native static binary (dist/opengfwd)
make build

# Cross-compile static binaries for all 6 router architectures
make cross-all

# Build complete release tarballs and buildroot-free .ipk packages
sh openwrt/scripts/build-packages.sh
```
