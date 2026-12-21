# 安装、配置与使用指南

[English](../USAGE.md) | **简体中文** | [繁體中文](../zh-TW/USAGE.md) | [日本語](../ja/USAGE.md)

本文档介绍 **OpenGFW-for-OpenWrt** 的路由器兼容性、安装步骤、LuCI Web 界面配置、CLI 运维命令、自定义 YAML 规则与源码构建方法。

---

## 1. 兼容性与依赖

### 支持的路由器发行版

| 发行版 | 版本 | 包管理器 | 防火墙后端 | LuCI 集成 |
|---|---|---|---|---|
| **OpenWrt（官方）** | 23.05 / 24.10 / 25.12+ | `opkg` / `apk` | `firewall4` (`nftables`) | 原生 JS + `rpcd` |
| **iStoreOS** | 22.03 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | 原生 JS + `rpcd` + 应用商店 |
| **ImmortalWrt** | 23.05 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | 原生 JS + `rpcd` |
| **LEDE** | 主流分支 | `opkg` | `firewall3` (`iptables`) / `fw4` | 原生 JS + `rpcd` |

### 支持的 CPU 架构（零 CGO 静态二进制）

| `uname -m` | 发布包后缀 | Go 编译参数 |
|---|---|---|
| `x86_64` | `linux-amd64` | `GOOS=linux GOARCH=amd64` |
| `aarch64` | `linux-arm64` | `GOOS=linux GOARCH=arm64` |
| `armv7l` | `linux-armv7` | `GOOS=linux GOARCH=arm GOARM=7` |
| `mipsel` | `linux-mipsle` | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` |
| `mips` | `linux-mips` | `GOOS=linux GOARCH=mips GOMIPS=softfloat` |
| `riscv64` | `linux-riscv64` | `GOOS=linux GOARCH=riscv64` |

### 内核模块与流卸载说明

- **多 WAN / 旁路由 PBR**：建议安装 `ip-full` 以支持完整 `ip rule` 与多路由表。
- **内联 `NFQUEUE` 模式（内核支持时推荐）**：
  - `firewall4`（`nftables`）：`kmod-nft-queue`、`kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`
  - `firewall3`（`iptables`）：`iptables-mod-nfqueue`、`kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`、`ipset`
- **零 kmod 自动回退**：当路由器未安装 NFQUEUE 内核模块时，`capture_mode: auto` 会自动回退为 `br-lan` 上的 `AF_PACKET` + 系统自带 `nftables`（`fw4`）集合，无需额外内核模块。
- **软件/硬件流卸载（Flow Offloading）**：如果在「网络 → 防火墙」中开启了流卸载，已建立连接的后续数据包可能绕过多轮 DPI 分析器（如 Trojan、AnyTLS、Mieru）。如需完整多轮检测，建议关闭流卸载。

---

## 2. 编译与安装方法

部署前请先在本地从源码编译（需要 Go 1.26+，无需 C 交叉编译工具链）：

```sh
sh openwrt/scripts/build-packages.sh
# 编译产物（各架构 .tar.gz 压缩包与 .ipk 软件包）会输出到 dist/release/
```

### 方式 A：本地编译压缩包 + 通用安装脚本（推荐）

将 `dist/release/` 中对应路由器 `uname -m` 的压缩包上传到路由器 `/tmp/`，脚本自动识别 `apk` / `opkg` 与 `firewall4` / `firewall3`：

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

脚本会自动部署 `/usr/bin/opengfwd`、默认 UCI 配置（`/etc/config/opengfw`，权限 `0600`）、启动与防火墙/接口 hotplug 脚本、LuCI 页面、`rpcd` 后端与多语言包，并刷新 LuCI 缓存。

### 方式 B：本地构建的 `.ipk` 软件包（`opkg`）

```sh
opkg install opengfw_<ver>-1_<arch>.ipk luci-app-opengfw_<ver>-1_all.ipk
/etc/init.d/opengfw start
```

### 方式 C：OpenWrt Buildroot 源码集成

将 `openwrt/opengfw`、`openwrt/luci-app-opengfw` 及（可选）`openwrt/opengfw-ml` 复制到 OpenWrt `package/` 目录，在 `make menuconfig` 的 `Network -> Firewall` 与 `LuCI -> Applications` 中勾选即可。

---

## 3. LuCI Web 界面说明

打开路由器后台 **服务 → OpenGFW**，7 个页面按数据包四层处理顺序排列：

1. **概览（Overview）**
   - 展示实时状态（PID、Go 堆内存、当前数据面后端、包/流/处置统计、分类与协议命中标签、10 秒粒度 SVG 实时趋势图）。
   - 顶部一键切换 **Smart / Audit Only / Strict**，立即切换运行模式、持久化写入 UCI、重新生成 `/var/etc/opengfw/{config,rules}.yaml` 并同步更新下方表单控件。
   - 提供 **热重载**、**重启**、**停止**、**环境自检（Doctor）**、ML 状态面板及基础全局设置（`enabled`、`mode`、`hook_mode`、`firewall_backend`、`rst`、`enable_dns_snoop`）。
2. **Layer 0 · 访问控制列表**
   - 最高优先级全局白名单与黑名单。
   - 包含快捷添加栏（`auto`、`src`、`dst`、`domain`、支持 IPv4 与轮换 SLAAC IPv6 双栈放行的 `mac`）、结构化 UCI 表格、Layer 3 运行时自动名单管理（提升为永久规则或移除），以及 `/etc/opengfw/whitelist.txt`、`/etc/opengfw/blacklist.txt` 批量编辑器（语法校验失败自动回滚）。
3. **Layer 1 · 协议检测**
   - 列出全部支持的代理、VPN 与游戏加速器分析器。默认均为**交由 Layer 2 统一分类**，也可针对单个协议设置直接覆盖动作或开启 Strict 疑似启发式。
4. **Layer 2 · 分类器与 GeoIP**
   - 查看 GeoIP/GeoSite 状态、一键 HTTPS 更新数据库以及交互式 IP 归属反查。
   - 内置 `circumvention`、`accelerator`、`vpn`、`other` 4 条有序规则，可自由调整顺序、编辑条件或新建自定义分类。
5. **Layer 3 · 路由与策略**
   - 为各 Layer 2 分类配置处置动作（`阻断`、`分流至 WAN/旁路由`、`放行`、`仅审计`、`关闭`）及可选 `auto_list` 自动回写。
   - 配置多 WAN 接口（`wan`）或局域网旁路由网关 IP（`gateway_ip`）目标，并查看或清理当前内核动态 PBR 条目。
6. **精细规则与加固**
   - 网关 DNS/QUIC 加固（`force_local_dns`、`block_dot_doq`、`block_quic_fallback`）、上游 DNS 核验、UDP 端口跳跃阈值、全局端口白名单、自定义游戏加速器域名/CIDR，以及 Webhook/Syslog 告警（Webhook URL 与 HMAC 密钥仅存放在 `/etc/opengfw/` 下 `0600` 权限文件中）。
   - 按设备/时段规则、按域名/`geosite:` 规则（含 DNS Sinkhole）、策略干跑模拟器、自定义 YAML 规则编辑器（`/etc/opengfw/custom-rules.yaml`）与配置备份导出。
7. **实时审计**
   - 按协议、分类、动作或关键词实时过滤内存审计流，展示 GeoIP 标签与快捷操作（针对私网/局域网目的地址自动隐藏目的 IP 封禁/黑名单/路由按钮，防止误封路由器）。

---

## 4. CLI 常用命令（`opengfwd`）

```sh
# 离线校验配置与规则
opengfwd validate -c /var/etc/opengfw/config.yaml -r /var/etc/opengfw/rules.yaml

# 运行状态与指标
opengfwd ctl status
opengfwd ctl metrics
opengfwd ctl timeseries -limit 30

# 模式切换与热重载
opengfwd ctl mode smart          # smart | audit | strict（仅内存切换；持久化请用 LuCI 或 uci + init.d reload）
opengfwd ctl reload
opengfwd ctl sync-wan

# GeoIP / GeoSite 与分类器
opengfwd ctl geo
opengfwd ctl geo-update
opengfwd ctl -dst 1.1.1.1 geo-lookup
opengfwd ctl classifier

# 自动名单、动态封禁与策略路由
opengfwd ctl autolist all
opengfwd ctl autolist-del blacklist dst 198.51.100.77
opengfwd ctl blocklist
opengfwd ctl block-add 198.51.100.77 "manual-block"
opengfwd ctl block-del 198.51.100.77
opengfwd ctl targets
opengfwd ctl routes
opengfwd ctl route-add wan2 198.51.100.77
opengfwd ctl route-del wan2 198.51.100.77

# 审计、诊断与干跑模拟
opengfwd ctl -limit 50 -category circumvention audit
opengfwd ctl clear-audit
opengfwd ctl clients
opengfwd ctl doctor
opengfwd ctl -src 192.168.1.50 -dst 198.51.100.77 -port 443 -proto tcp -protocol reality test
```

可通过环境变量 `OPENGFW_LANG`（`en`、`zh-cn`、`zh-tw`、`ja`）切换 CLI 输出语言。

---

## 5. 自定义 YAML 规则（`expr-lang`）

`/etc/opengfw/custom-rules.yaml` 中的规则按书写顺序匹配：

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

### 内置表达式函数

| 函数 | 示例 | 说明 |
|---|---|---|
| `cidr(ip, prefix)` | `cidr(ip.src, "192.168.1.0/24")` | 匹配 IPv4/IPv6 CIDR 网段 |
| `domain_match(host, pat)` | `domain_match(tls.sni, "*.example.com")` | 精确或通配符域名匹配 |
| `is_private(ip)` | `is_private(ip.dst)` | 判断 RFC1918、回环、CGNAT、链路本地或 ULA 地址 |
| `geoip(ip, code)` | `geoip(ip.dst, "cn")` | 匹配 `geoip.dat` 中的国家或分类代码 |
| `geosite(domain, tag)` | `geosite(tls.sni, "google@!cn")` | 匹配 `geosite.dat` 标签（支持 `@attr` / `@!attr`） |
| `ip_in_list(ip, name)` | `ip_in_list(ip.dst, "vps_hosts")` | 匹配命名离线 IP/CIDR 列表 |
| `domain_in_list(dom, name)` | `domain_in_list(tls.sni, "route_wan2")` | 匹配命名离线域名列表 |
| `port_in(port, spec)` | `port_in(port.dst, "80,443,20000-30000")` | 匹配逗号分隔端口与闭区间范围 |
| `time_between(start, end)` | `time_between("22:00", "07:00")` | 本地时间窗口（支持跨午夜） |
| `weekday()` / `weekday_in(spec)` | `weekday_in("mon-fri")` | 星期过滤（`sun..sat` 或 `0..6`） |
| `is_game_accel(ip [, dom])` | `is_game_accel(ip.dst, tls.sni)` | 匹配内置及自定义游戏加速器库 |
| `lookup(dom [, dns])` | `len(lookup("example.com")) > 0` | 受限 DNS 查询 |

---

## 6. 从源码构建

需要 Go 1.26+：

```sh
# 编译 LuCI .lmo 多语言文件
make i18n

# 构建本机静态二进制（dist/opengfwd）
make build

# 交叉编译全部 6 种路由器架构静态二进制
make cross-all

# 生成完整发布包与免 Buildroot 的 .ipk 安装包
sh openwrt/scripts/build-packages.sh
```
