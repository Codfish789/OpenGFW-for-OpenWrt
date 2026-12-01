# Installation, Configuration & Usage Guide

This guide covers installing **OpenGFW-for-OpenWrt**, configuring all four pipeline layers in LuCI, operating via `opengfwd ctl`, and authoring custom YAML rules.

---

## 1. Installation

### Option A: Release Archive & Universal Installer (Recommended for OpenWrt 23.05 / 24.10 / 25.12+ / iStoreOS / ImmortalWrt / LEDE)

Download the archive matching your router CPU architecture (`uname -m`):

| `uname -m` | Release Archive |
|---|---|
| `aarch64` | `opengfw-for-openwrt-<ver>-linux-arm64.tar.gz` |
| `x86_64` | `opengfw-for-openwrt-<ver>-linux-amd64.tar.gz` |
| `armv7l` | `opengfw-for-openwrt-<ver>-linux-armv7.tar.gz` |
| `mipsel` | `opengfw-for-openwrt-<ver>-linux-mipsle.tar.gz` |
| `mips` | `opengfw-for-openwrt-<ver>-linux-mips.tar.gz` |
| `riscv64` | `opengfw-for-openwrt-<ver>-linux-riscv64.tar.gz` |

Extract and run the installer on the router:

```sh
tar -xzf opengfw-for-openwrt-0.8.0-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-0.8.0-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

The installer automatically detects `apk` vs `opkg` and `firewall4 (nftables)` vs `firewall3 (iptables)`, installs LuCI views and translations, refreshes LuCI caches, and enables the service.

### Option B: Standalone `.ipk` Packages (`opkg`)

```sh
opkg install opengfw_<ver>-1_<arch>.ipk luci-app-opengfw_<ver>-1_all.ipk
/etc/init.d/opengfw start
```

### Option C: OpenWrt Buildroot

Copy `openwrt/opengfw` and `openwrt/luci-app-opengfw` into your OpenWrt `package/` tree, then enable `Network -> Firewall -> opengfw` and `LuCI -> Applications -> luci-app-opengfw` in `make menuconfig`.

---

## 2. LuCI WebUI Walkthrough

Navigate to **Services → OpenGFW** in LuCI. The interface follows the exact packet processing order:

1. **Overview**
   - Displays live daemon status (`PID`, Go heap usage, active dataplane backend, packets/streams/verdicts, Category & Protocol hit chips, and 10-second SVG traffic trend chart).
   - Provides 1-click mode switches (**Smart** / **Audit Only** / **Strict**), **Hot Reload**, **Restart**, **Stop**, and read-only **Environment Doctor**.
   - Shows a clickable **4-Layer Pipeline** summary strip jumping directly to Layers 0–3, plus core global settings (`enabled`, `mode`, `hook_mode`, `firewall_backend`, `rst`, `enable_dns_snoop`).
2. **Layer 0 Access Lists**
   - Highest-priority global Whitelist and Blacklist executed before all DPI/classification/routing.
   - **Quick Add bar**: Add any IP, CIDR, or domain (`auto`, `src`, `dst`, `domain`) in one click.
   - **Structured UCI Grids**: Manage Whitelist (with LAN online client dropdown) and Blacklist rules individually.
   - **Layer 3 Runtime Auto-Added Lists**: View IPs dynamically added by Layer-3 `auto_list` rules, remove them, or promote them to permanent UCI rules.
   - **Bulk File Editors**: Edit `/etc/opengfw/whitelist.txt` and `/etc/opengfw/blacklist.txt` with syntax validation and automatic rollback.
3. **Layer 1 Detection**
   - Lists all 16 supported proxy, VPN, and game accelerator analyzers.
   - By default each protocol is set to **Delegate to Layer 2 (Recommended)** for clean layered operation. You can override individual protocols directly (`Audit Only`, `Allow`, `Block`, `Route to WAN / Gateway IP`) or toggle Strict-mode suspect heuristics.
4. **Layer 2 Classifier & GeoIP**
   - **GeoIP / GeoSite Status & 1-Click Update**: Displays loaded country/category codes, tags, file size, last update time, and triggers immediate HTTPS download + protobuf validation + hot-reload.
   - **IP Region & Category Lookup**: Query any IPv4/IPv6 address to inspect its country, domestic/overseas region group, GeoIP service tags (e.g., `CLOUDFLARE`, `TELEGRAM`, `PUBLIC_DNS`), Cloud/CDN, and game accelerator classification.
   - **Programmable Classification Rules**: Ordered grid shipping with `circumvention` (mainstream circumvention protocols only, `geoip_exclude=cn`), `accelerator`, and `other`. Enable/disable, reorder, edit, or add custom categories using any combination of Layer-1 protocols, GeoIP include/exclude, GeoSite include/exclude, custom domains, and CIDRs.
5. **Layer 3 Routing & Policies**
   - **Category Dispositions**: Assign actions (`Block`, `Route to WAN / Gateway IP`, `Allow`, `Audit & Allow`, `Off`) for each Layer-2 category, plus optional **Auto Add to List** (`none`, `blacklist_dst`, `blacklist_src`, `whitelist_dst`, `whitelist_src`) and TTL.
   - **Route Targets**: Define secondary WAN / tunnel interfaces (`target_type: wan`) or LAN side-router / bypass-proxy gateways (`target_type: gateway_ip`), each with isolated routing table ID (`1–252`), `fwmark`, TTL, granularity (`dst_ip`, `dst_endpoint`, `src_dst_ip`), and TCP RST on reroute.
   - **Active Dynamic Policy Routes**: Monitor live kernel PBR entries and manually remove entries or trigger **Sync WAN Gateways**.
6. **Fine Rules & Hardening**
   - Gateway DNS/QUIC hardening (`force_local_dns`, `block_dot_doq`, `block_quic_fallback`), upstream DNS verification, UDP port-hopping threshold, global port whitelist, custom game accelerator domains/CIDRs, and asynchronous Webhook/Syslog SIEM alerting.
   - Per-device / scheduled policy rules (`time_between`, `weekday_in`, optional `auto_list`) and per-domain / `geosite:` rules (including DNS Sinkhole rewrite).
   - **Policy Dry-Run Simulator**: Evaluate any synthetic flow against active rules without modifying kernel state.
   - **Custom YAML Rules**: Edit `/etc/opengfw/custom-rules.yaml` with pre-activation validation and automatic RAM rollback, plus full configuration backup export.
7. **Live Audit**
   - Real-time in-memory audit stream filterable by protocol, Layer-2 category, action, or search query, showing GeoIP country/category badges.
   - Per-row quick actions: **Block** (dynamic blocklist), **Blacklist** (permanent Layer 0), **Route -> WAN**, and **Whitelist** (permanent Layer 0 source IP).

---

## 3. CLI Reference (`opengfwd`)

```sh
# Validate configuration and rules without starting
opengfwd validate -c /var/etc/opengfw/config.yaml -r /var/etc/opengfw/rules.yaml

# Daemon runtime status & Prometheus metrics
opengfwd ctl status
opengfwd ctl metrics
opengfwd ctl timeseries -limit 30

# Switch mode & reload
opengfwd ctl mode smart     # smart | audit | strict
opengfwd ctl reload
opengfwd ctl sync-wan

# GeoIP / GeoSite operations
opengfwd ctl geo
opengfwd ctl geo-update
opengfwd ctl -dst 149.154.167.99 geo-lookup
opengfwd ctl classifier

# Access lists, dynamic blocklist & policy routes
opengfwd ctl autolist all
opengfwd ctl autolist-del blacklist dst 198.51.100.77
opengfwd ctl blocklist
opengfwd ctl block-add 198.51.100.77 "manual-block"
opengfwd ctl block-del 198.51.100.77
opengfwd ctl targets
opengfwd ctl routes
opengfwd ctl route-add wan2 198.51.100.77
opengfwd ctl route-del wan2 198.51.100.77

# Audit, diagnostics & dry-run policy testing
opengfwd ctl -limit 50 -category circumvention audit
opengfwd ctl clear-audit
opengfwd ctl clients
opengfwd ctl doctor
opengfwd ctl -src 192.168.1.50 -dst 198.51.100.77 -port 443 -proto tcp -protocol reality test
```

Set `OPENGFW_LANG=zh-cn` (or `en`, `zh-tw`, `ja`) to customize CLI message language.

---

## 4. Custom YAML Rule Expressions (`expr-lang`)

Custom rules in `/etc/opengfw/custom-rules.yaml` (or standalone `rules.yaml`) are evaluated in order:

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

- name: preroute-openai-wan2
  protocol: tls
  action: route
  route_target: wan2
  log: true
  expr: 'tls != nil && geosite(tls.req.sni, "openai")'
```

### Available Built-in Functions

| Function | Example | Description |
|---|---|---|
| `cidr(ip, prefix)` | `cidr(ip.src, "192.168.1.0/24")` | Matches IPv4/IPv6 CIDR subnet |
| `domain_match(host, pat)` | `domain_match(tls.sni, "*.example.com")` | Exact or wildcard domain match |
| `is_private(ip)` | `is_private(ip.dst)` | True for RFC1918, loopback, CGNAT, link-local, ULA |
| `geoip(ip, code)` | `geoip(ip.dst, "cn")` | Matches country or service category in `geoip.dat` |
| `geosite(domain, tag)` | `geosite(tls.sni, "google@!cn")` | Matches `geosite.dat` tag with optional `@attr` / `@!attr` |
| `ip_in_list(ip, name)` | `ip_in_list(ip.dst, "vps_hosts")` | Matches named offline IP/CIDR list |
| `domain_in_list(dom, name)` | `domain_in_list(tls.sni, "route_wan2")` | Matches named offline domain list |
| `port_in(port, spec)` | `port_in(port.dst, "80,443,20000-30000")` | Matches comma-separated ports and inclusive ranges |
| `time_between(start, end)` | `time_between("22:00", "07:00")` | Local wall-clock window (supports overnight wrap) |
| `weekday()` / `weekday_in(spec)` | `weekday_in("mon-fri")` | Day-of-week filter (`sun..sat` or `0..6`) |
| `is_game_accel(ip [, dom])` | `is_game_accel(ip.dst, tls.sni)` | Checks built-in + custom commercial game accelerator DB |
| `lookup(dom [, dns])` | `len(lookup("example.com")) > 0` | Protected bounded DNS lookup |
