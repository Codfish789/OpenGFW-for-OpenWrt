# 架构与工作原理

[English](../ARCHITECTURE.md) | **简体中文** | [繁體中文](../zh-TW/ARCHITECTURE.md) | [日本語](../ja/ARCHITECTURE.md)

**OpenGFW-for-OpenWrt** 将公共领域契约（`pkg/`）、运行时实现（`internal/`）与 OpenWrt 打包集成（`openwrt/`）解耦分离，通过 **四层流水线（`Layer 0 → Layer 1 → Layer 2 → Layer 3`）** 处理路由器流量。

---

## 1. 四层流量处理流水线

```mermaid
flowchart TD
    IN["进入的 LAN / WAN 数据包\n(NFQUEUE 或 AF_PACKET)"] --> W["流固定 Worker\n(标准五元组哈希)"]
    W --> L0{"Layer 0: 访问控制列表\n静态 UCI/文件 + 运行时自动名单"}
    L0 -- "命中白名单 (IP/CIDR/域名)" --> ALLOW["放行并快通卸载"]
    L0 -- "命中黑名单 / 动态封禁" --> DROP0["阻断 / TCP RST"]
    L0 -- "未命中" --> L1["Layer 1: 协议深度检测\nStage-1 共享解析器 -> Stage-2 专用分析器\n-> 可选 Stage-2.5 ML 边车"]
    L1 --> INTEL["跨层情报中心\n(客户端隔离 DNS 缓存、端口跳跃、\nO(log M) GeoIP、GeoSite LRU)"]
    L1 --> L2["Layer 2: 可编程分类器\n(circumvention / accelerator / vpn / other / 自定义)"]
    INTEL --> L2
    L2 --> L3["Layer 3: 策略引擎 (expr-lang)\n(分类处置、设备、域名、协议覆盖、自定义 YAML)"]
    L3 -- "allow" --> ALLOW
    L3 -- "block / drop" --> ENF_BLK["执行丢弃 / TCP RST\n(CT Mark 或 nftables 五元组集合)"]
    L3 -- "route" --> ENF_PBR["多 WAN / 旁路由 PBR\n(Netlink nftables / ipset + ip rule)"]
    L3 -- "modify" --> ENF_MOD["UDP 载荷改写\n(DNS Sinkhole，仅 Smart/Strict)"]
    L3 -. "可选 auto_list\n(源/目的 IP 写入黑白名单)" .-> L0
    L3 --> AUDIT["内存环形审计缓冲与异步通知\n(LuCI / Prometheus / Webhook / Syslog)"]
```

### 各层职责

1. **Layer 0 — 全局黑白名单（`internal/intel/access_lists.go`）**
   - 在所有 DPI 和分类之前执行：IP/CIDR 在首包即判定，域名在提取到 SNI、HTTP Host 或 DNS 查询名后立即判定。
   - **优先级顺序**：全局白名单（静态 + Layer 3 运行时）→ 全局黑名单（静态 + Layer 3 运行时）→ 运行时动态封禁列表。
   - 内置安全保护：拒绝将回环地址、路由器自身接口 IP、私网目的 IP 或已白名单 IP 误写入黑名单/动态封禁表。

2. **Layer 1 — 两阶段协议深度检测（`internal/analyzers/*`）**
   - **Stage-1 共享解析器（`dns`、`tls`、`quic`、`http`）**：每条流仅解析一次，将元数据写入无锁 `SharedFlowState`（`SharedTLSState`：SNI、ALPN、JA3/JA4/JA4S、ECH、证书航班大小、握手后记录；`SharedQUICState`：解密后的 Initial 载荷、SNI、ALPN、JA4Q、RFC 9221 传输参数）。
   - **Stage-2 专用检测器**（`vless`、`reality`、`hysteria2`、`tuic`、`anytls`、`mieru`、`obfs`、`tor`、`mtproto`、`trojan`、`fet`、`udp_fet`、`wireguard`、`openvpn`、`ipsec`、`game_accel`、`socks`、`ssh`）：直接消费 `SharedFlowState`，避免重复解析 TLS/QUIC；L3 的 ESP（proto 50）与 GRE（proto 47）由 Worker 直接识别。
   - **Stage-2.5 机器学习识别（`internal/analyzers/mlscore`、`internal/ml`、`ml/sidecar`）**：可选模块，在 Stage-1/2 之后运行，通过 Unix Domain Socket 将多窗口特征发往独立 `opengfw-ml` 边车，只输出协议族识别结果（`classified`、`abstain` 或仅审计 `novel`），业务动作交由 Layer 2/3 决策（详见 [ML_DETECTION.md](ML_DETECTION.md)）。
   - **流重组与异步核验**：支持双向 TCP 重组（`gopacket/reassembly`）、IP 分片重组（`internal/engine/defrag.go`）、标准双向五元组 UDP LRU 跟踪以及异步非阻塞 DNS/PTR 核验。
   - **按需激活**：`policy.CompileWithClassifier` 仅激活当前策略规则、已启用 Layer 2 分类规则及 Layer 0 域名名单所需的分析器。

3. **Layer 2 — 可编程分类器与 GeoIP/GeoSite（`internal/classifier`、`internal/intel/geodat.go`、`geoupdater.go`）**
   - 按顺序匹配 Layer 1 协议检出、GeoIP 包含/排除代码、GeoSite `@attr`/`@!attr` 标签、自定义域名、CIDR 以及商业游戏加速器特征。
   - 内置 4 个默认分类：`circumvention`（代理协议，默认排除国内 `cn`）、`accelerator`（游戏加速器）、`vpn`（企业与组网 VPN）与 `other`（常规隧道）。
   - **统一 `O(log M)` GeoIP 索引**：纯 Go 解析 V2Ray `geoip.dat`，将全部 CIDR 合并为不重叠有序扁平区间索引，兼顾查询速度与低内存占用。
   - **有界 GeoSite LRU**：按需解码查询到的 `geosite.dat` 标签，缓存上限 512 条。
   - **HTTPS 自动更新器**：带私网 IP 拨号拦截、目录白名单限制、Protobuf 校验与原子替换机制。

4. **Layer 3 — 策略引擎与路由（`internal/policy`、`internal/routing`）**
   - 将 YAML 规则编译为 `expr-lang` 字节码，支持 `classify.*`、协议属性及内置函数（`geoip()`、`geosite()`、`domain_match()`、`cidr()`、`port_in()`、`time_between()`、`weekday_in()`、`is_game_accel()` 等）。
   - 三种全局执行模式：
     - `smart`：执行已确认规则；
     - `audit`：严格旁路观察——不丢包、不改路由、不改写 DNS、不安装阻断型防火墙规则，切入 `audit` 时同步清空已有内核封禁与 PBR 集合；
     - `strict`：额外启用 `strict_only` 高敏启发式规则。
   - 可选 `auto_list`（`blacklist_dst`、`blacklist_src`、`whitelist_dst`、`whitelist_src`）支持带 TTL 将命中 IP 动态写入 Layer 0 内存名单。

---

## 2. 模块依赖关系

```mermaid
flowchart TD
    UI["LuCI JS WebUI (7 页) / rpcd / CLI (opengfwd ctl)"] --> API["internal/api (Unix Socket 0600 / HTTP JSON API)"]
    API --> ENGINE["internal/engine (多核流固定 DPI 引擎)"]
    API --> POLICY["internal/policy (expr-lang 规则编译器)"]
    API --> CLASSIFIER["internal/classifier (Layer-2 分类引擎)"]
    API --> ROUTER["internal/routing (多 WAN 与旁路由 PBR)"]
    API --> AUDIT["internal/audit (内存环形缓冲)"]
    API --> NOTIFY["internal/notify (异步 Webhook / Syslog)"]

    DP["internal/dataplane (NFQUEUE / AF_PACKET + nftables)"] --> ENGINE
    ENGINE --> CLASSIFIER
    ENGINE --> POLICY
    ENGINE --> ROUTER
    ENGINE --> AUDIT
    ENGINE --> NOTIFY
    ENGINE --> INTEL["internal/intel (Layer-0 名单、DNS-SNI、GeoIP/GeoSite)"]

    CLASSIFIER --> INTEL
    POLICY --> CLASSIFIER
    POLICY --> ANALYZERS["internal/analyzers (Layer-1 协议套件)"]
    POLICY --> MODIFIERS["internal/modifiers (dns_rewrite)"]
    ANALYZERS --> INTEL
```

- `cmd/opengfwd/`：主守护进程、配置校验器、`ml-activate` 与 Unix Socket `ctl` CLI。
- `cmd/ogml-extract/`：离线 PCAP / CSV 特征提取工具（与在线提取共用同一特征 Schema）。
- `cmd/po2lmo/`：纯 Go LuCI `.po` → `.lmo` 翻译编译器。
- `pkg/`：公共领域接口契约（`protocol`、`analyzer`、`intel`、`policy`、`routing`、`audit`、`modifier`、`ml`）。
- `internal/`：核心引擎、数据面后端、协议分析器、分类器、策略编译器、PBR 管理器、API 与通知模块。
- `ml/`：C++20 `opengfw-ml` 推理边车与模型训练/导出脚本。
- `openwrt/`：OpenWrt 包 Makefile、UCI 默认配置、`procd` 启动脚本、防火墙/接口 hotplug、LuCI 7 页界面、`rpcd` 后端与打包脚本。

---

## 3. 数据面模式对比

| 能力项 | 内联 `NFQUEUE` 模式（推荐） | 零 kmod `AF_PACKET + nftables` 回退模式 |
|---|---|---|
| 内核模块依赖 | `kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`、`kmod-nft-queue`（`fw4`）或 `iptables-mod-nfqueue`（`fw3`） | 仅需系统自带 `AF_PACKET` + `nftables`（`fw4`），零额外 kmod |
| 数据包处理方式 | Netfilter 内联裁决（`ACCEPT`、`DROP`、`MODIFY`、`ct mark`） | 在 LAN 网桥（`br-lan`）旁路抓包 + Netlink 写入 `nftables` 集合执行 |
| 单流阻断粒度 | 单连接 `ct mark` 丢弃 / TCP RST | 严格五元组 `blocked_flow_v4/v6`（`saddr . daddr . proto . sport . dport`），不扩大至整 IP |
| 显式 IP 黑名单 | 连接丢弃 + 黑名单 IP 拦截 | 独立 `blocked_v4/v6` 集合 |
| 策略路由 TCP 重连 | 内联发送 TCP RST | 3 秒 4 元组 `reroute_rst_v4/v6` TCP RST |
| 快通卸载 | 位掩码无损 `ct mark`（`MarkMask` 内置位 `AcceptMark`） | 已放行流写入用户态快跳缓存（不跳过 53 端口 DNS 与新 TCP SYN） |

---

## 4. DNS 溯源与防投毒机制

- 仅当 53 端口数据包满足 `QR=1`、方向为服务端→客户端、来自**可信本地/配置解析器**或成功匹配先前的出向 `(txid, qname)` 查询，且回答记录严格位于无环 CNAME 链上时，才会写入 DNS 情报缓存。
- 非可信外部解析器的观测结果严格限定在对应客户端 IP 范围内，无法污染全局 CDN 豁免或全局策略路由。
- DNS 隧道检测内置主流国内外 CDN 调度域名豁免，并要求 30 秒内出现多个**不同**的高熵长子域名才触发告警，避免同一域名的并发查询或重试造成误报。

---

## 5. 内存、闪存与 Fail-Open 安全

- **零闪存磨损**：运行时 `config.yaml` 与 `rules.yaml` 原子生成于 `/var/etc/opengfw/`（RAM tmpfs），审计日志与时序采样全部保存在定长内存环形缓冲区中。
- **严格有界内存**：DNS 缓存、端口跳跃跟踪器、UDP 流表、TCP 重组缓冲页、动态 PBR 集合、自动名单与 GeoSite LRU 均有上限保护并定期后台清理。
- **Fail-Open 容错**：NFQUEUE 启用 `--queue-bypass` / `NfQaCfgFlagFailOpen`，Worker 内置 panic 恢复，`/etc/init.d/opengfw` 在启动/重载前执行 `opengfwd validate` 校验，`/etc/hotplug.d/firewall/99-opengfw` 在防火墙重载后自动恢复规则表。
