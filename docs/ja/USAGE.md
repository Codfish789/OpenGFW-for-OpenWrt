# インストール・設定・使用方法

[English](../USAGE.md) | [简体中文](../zh-CN/USAGE.md) | [繁體中文](../zh-TW/USAGE.md) | **日本語**

本ドキュメントでは **OpenGFW-for-OpenWrt** の対応環境、インストール手順、LuCI WebUI の操作、CLI コマンド、カスタム YAML ルール、ソースビルド手順を説明します。

---

## 1. 対応環境と要件

### 対応ルーターディストリビューション

| ディストリビューション | バージョン | パッケージ管理 | ファイアウォール | LuCI 統合 |
|---|---|---|---|---|
| **OpenWrt（公式）** | 23.05 / 24.10 / 25.12+ | `opkg` / `apk` | `firewall4` (`nftables`) | モダン JS + `rpcd` |
| **iStoreOS** | 22.03 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | モダン JS + `rpcd` + アプリセンター |
| **ImmortalWrt** | 23.05 / 24.10+ | `opkg` / `apk` | `firewall4` (`nftables`) | モダン JS + `rpcd` |
| **LEDE** | 主要ブランチ | `opkg` | `firewall3` (`iptables`) / `fw4` | モダン JS + `rpcd` |

### 対応 CPU アーキテクチャ（ゼロ CGO 静的バイナリ）

| `uname -m` | アーカイブ接尾辞 | Go ビルドターゲット |
|---|---|---|
| `x86_64` | `linux-amd64` | `GOOS=linux GOARCH=amd64` |
| `aarch64` | `linux-arm64` | `GOOS=linux GOARCH=arm64` |
| `armv7l` | `linux-armv7` | `GOOS=linux GOARCH=arm GOARM=7` |
| `mipsel` | `linux-mipsle` | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` |
| `mips` | `linux-mips` | `GOOS=linux GOARCH=mips GOMIPS=softfloat` |
| `riscv64` | `linux-riscv64` | `GOOS=linux GOARCH=riscv64` |

### カーネルモジュールとフローオフロード

- **マルチ WAN / サイドルーター PBR**：完全な `ip rule` / ルーティングテーブル対応のため `ip-full` の導入を推奨します。
- **インライン `NFQUEUE` モード（利用可能な場合に推奨）**：
  - `firewall4`（`nftables`）：`kmod-nft-queue`、`kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`
  - `firewall3`（`iptables`）：`iptables-mod-nfqueue`、`kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`、`ipset`
- **ゼロ kmod 自動フォールバック**：NFQUEUE モジュールがない場合、`capture_mode: auto` が自動的に `br-lan` 上の `AF_PACKET` と標準 `nftables`（`fw4`）集合を使用します。
- **フローオフロード（Flow Offloading）**：「ネットワーク → ファイアウォール」でソフトウェア／ハードウェアフローオフロードが有効な場合、確立済みパケットが多段 DPI（Trojan、AnyTLS、Mieru 等）をバイパスすることがあります。完全な多段検査が必要な場合はオフロードを無効にしてください。

---

## 2. ビルドとインストール

ルーターへ配備する前に、ローカル環境でソースからビルドします（Go 1.26+、C クロスコンパイラ不要）：

```sh
sh openwrt/scripts/build-packages.sh
# 各アーキテクチャの .tar.gz アーカイブと .ipk パッケージが dist/release/ に生成されます
```

### 方法 A：ビルド済みアーカイブ & 汎用インストーラー（推奨）

ルーターの `uname -m` に一致するアーカイブを `dist/release/` からルーターの `/tmp/` へ転送してください。`apk` / `opkg` および `firewall4` / `firewall3` を自動検出します：

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

インストーラーは `/usr/bin/opengfwd`、既定 UCI 設定（`/etc/config/opengfw`、`0600`）、init およびファイアウォール／インターフェース hotplug、LuCI ビュー、`rpcd`、翻訳ファイルを配置して LuCI キャッシュを更新します。

### 方法 B：ビルド済み `.ipk` パッケージ（`opkg`）

```sh
opkg install opengfw_<ver>-1_<arch>.ipk luci-app-opengfw_<ver>-1_all.ipk
/etc/init.d/opengfw start
```

### 方法 C：OpenWrt Buildroot

`openwrt/opengfw`、`openwrt/luci-app-opengfw`、および（任意で）`openwrt/opengfw-ml` を OpenWrt の `package/` ディレクトリに配置し、`make menuconfig` の `Network -> Firewall` と `LuCI -> Applications` で有効化します。

---

## 3. LuCI WebUI ガイド

LuCI の **サービス → OpenGFW** を開くと、4 層パイプライン順の 7 タブが表示されます：

1. **概要（Overview）**
   - 稼働状況（PID、Go ヒープ使用量、データプレーン、パケット／ストリーム／判定統計、カテゴリ／プロトコルヒット、10 秒間隔 SVG トレンドグラフ）。
   - 上部の **Smart / Audit Only / Strict** ボタンは、実行時モード切替・UCI 永続化・`/var/etc/opengfw/{config,rules}.yaml` 再生成・下部フォーム選択状態の同期を一括実行します。
   - **ホットリロード**、**再起動**、**停止**、**環境診断（Doctor）**、ML パネル、基本グローバル設定（`enabled`、`mode`、`hook_mode`、`firewall_backend`、`rst`、`enable_dns_snoop`）。
2. **Layer 0 · アクセスリスト**
   - すべての DPI より先に評価されるグローバル許可／拒否リスト。
   - クイック追加バー（`auto`、`src`、`dst`、`domain`、IPv4＋ローテーション SLAAC IPv6 のデュアルスタック対応 `mac`）、構造化 UCI テーブル、Layer 3 自動追加 IP 管理、`/etc/opengfw/whitelist.txt` および `/etc/opengfw/blacklist.txt` の一括エディタ（構文エラー時は自動ロールバック）。
3. **Layer 1 · プロトコル検出**
   - 各プロトコルアナライザーの一覧。既定では **Layer 2 へ委譲** され、必要に応じてプロトコル個別の強制アクションや Strict 疑似検出を設定できます。
4. **Layer 2 · 分類器 & GeoIP**
   - GeoIP/GeoSite 状態確認、ワンクリック HTTPS データベース更新、対話型 IP ルックアップ。
   - 既定の 4 ルール（`circumvention`、`accelerator`、`vpn`、`other`）の並び替え・編集、およびカスタムカテゴリの追加。
5. **Layer 3 · ルーティング & ポリシー**
   - Layer 2 カテゴリごとの処置（`ブロック`、`WAN/サイドルーターへ経路変更`、`許可`、`監査のみ`、`オフ`）と任意の `auto_list` 設定。
   - マルチ WAN（`wan`）または LAN サイドルーター（`gateway_ip`）ターゲット定義と有効 PBR エントリ管理。
6. **詳細ルール & 強化設定**
   - ゲートウェイ DNS/QUIC 強化（`force_local_dns`、`block_dot_doq`、`block_quic_fallback`）、上流 DNS 検証、UDP ポートホッピング閾値、バイパスポート、カスタムアクセラレータ設定、Webhook/Syslog 通知（Webhook URL と HMAC 秘密鍵は `/etc/opengfw/` 配下の root 専用 `0600` ファイルにのみ保存）。
   - デバイス／時間帯ルール、ドメイン／`geosite:` ルール（DNS Sinkhole 含む）、ポリシーシミュレーター、カスタム YAML ルール編集（`/etc/opengfw/custom-rules.yaml`）、設定バックアップエクスポート。
7. **リアルタイム監査**
   - プロトコル・カテゴリ・アクション・検索語でフィルタ可能なメモリ監査ストリーム。プライベート／LAN 宛先 IP に対しては誤ブロック防止のため宛先ブロック／拒否リスト／経路変更ボタンを自動非表示にします。

---

## 4. CLI リファレンス（`opengfwd`）

```sh
# 起動せずに設定とルールを検証
opengfwd validate -c /var/etc/opengfw/config.yaml -r /var/etc/opengfw/rules.yaml

# サービス状態・メトリクス
opengfwd ctl status
opengfwd ctl metrics
opengfwd ctl timeseries -limit 30

# モード切替・リロード
opengfwd ctl mode smart          # smart | audit | strict（実行時のみ。永続化は LuCI または uci + init.d reload を使用）
opengfwd ctl reload
opengfwd ctl sync-wan

# GeoIP / GeoSite・分類器
opengfwd ctl geo
opengfwd ctl geo-update
opengfwd ctl -dst 1.1.1.1 geo-lookup
opengfwd ctl classifier

# アクセスリスト・動的ブロック・PBR ルート
opengfwd ctl autolist all
opengfwd ctl autolist-del blacklist dst 198.51.100.77
opengfwd ctl blocklist
opengfwd ctl block-add 198.51.100.77 "manual-block"
opengfwd ctl block-del 198.51.100.77
opengfwd ctl targets
opengfwd ctl routes
opengfwd ctl route-add wan2 198.51.100.77
opengfwd ctl route-del wan2 198.51.100.77

# 監査・診断・ドライラン検証
opengfwd ctl -limit 50 -category circumvention audit
opengfwd ctl clear-audit
opengfwd ctl clients
opengfwd ctl doctor
opengfwd ctl -src 192.168.1.50 -dst 198.51.100.77 -port 443 -proto tcp -protocol reality test
```

環境変数 `OPENGFW_LANG`（`en`、`zh-cn`、`zh-tw`、`ja`）で CLI の表示言語を切り替えられます。

---

## 5. カスタム YAML ルール式（`expr-lang`）

`/etc/opengfw/custom-rules.yaml` のルールは上から順に評価されます：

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

### 組み込み式関数

| 関数 | 例 | 説明 |
|---|---|---|
| `cidr(ip, prefix)` | `cidr(ip.src, "192.168.1.0/24")` | IPv4/IPv6 CIDR サブネット一致 |
| `domain_match(host, pat)` | `domain_match(tls.sni, "*.example.com")` | 完全一致またはワイルドカードドメイン一致 |
| `is_private(ip)` | `is_private(ip.dst)` | RFC1918、ループバック、CGNAT、リンクローカル、ULA 判定 |
| `geoip(ip, code)` | `geoip(ip.dst, "cn")` | `geoip.dat` の国／カテゴリコード一致 |
| `geosite(domain, tag)` | `geosite(tls.sni, "google@!cn")` | `geosite.dat` タグ一致（`@attr` / `@!attr` 対応） |
| `ip_in_list(ip, name)` | `ip_in_list(ip.dst, "vps_hosts")` | 名前付きオフライン IP/CIDR リスト一致 |
| `domain_in_list(dom, name)` | `domain_in_list(tls.sni, "route_wan2")` | 名前付きオフラインドメインリスト一致 |
| `port_in(port, spec)` | `port_in(port.dst, "80,443,20000-30000")` | カンマ区切りポート・範囲一致 |
| `time_between(start, end)` | `time_between("22:00", "07:00")` | ローカル時刻範囲（日跨ぎ対応） |
| `weekday()` / `weekday_in(spec)` | `weekday_in("mon-fri")` | 曜日フィルタ（`sun..sat` または `0..6`） |
| `is_game_accel(ip [, dom])` | `is_game_accel(ip.dst, tls.sni)` | 内蔵＋カスタムゲームアクセラレータ DB 一致 |
| `lookup(dom [, dns])` | `len(lookup("example.com")) > 0` | 制限付き DNS ルックアップ |

---

## 6. ソースからのビルド

Go 1.26 以上が必要です：

```sh
# LuCI .lmo 翻訳バイナリをコンパイル
make i18n

# ローカル環境向け静的バイナリ（dist/opengfwd）をビルド
make build

# 全 6 ルーターアーキテクチャ向け静的バイナリをクロスビルド
make cross-all

# リリースアーカイブと Buildroot 不要の .ipk パッケージを生成
sh openwrt/scripts/build-packages.sh
```
