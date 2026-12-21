# OpenGFW-for-OpenWrt

[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **日本語**

**OpenWrt および派生ルーターディストリビューション向けの L3–L7 ディープパケットインスペクション（DPI）、プログラマブルなトラフィック分類、マルチ WAN / サイドルーター・ポリシーベースルーティング（PBR）ファイアウォール（疎結合な 4 段階パイプライン構成）。**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg)](go.mod)

---

## 動作原理

OpenGFW-for-OpenWrt は、アクセス制御・プロトコル識別・トラフィック分類・ルーティング／強制を疎結合な **4 層パイプライン（`Layer 0 → Layer 1 → Layer 2 → Layer 3`）** で処理します：

```mermaid
flowchart LR
    PKT["LAN / WAN トラフィック"] --> L0["Layer 0\nグローバル許可/拒否リスト\n(静的 UCI/ファイル + 実行時自動リスト)"]
    L0 -- "許可リスト一致" --> ALLOW["即時許可\n(高速パスオフロード)"]
    L0 -- "拒否リスト一致" --> BLOCK0["即時ブロック"]
    L0 -- "未一致" --> L1["Layer 1\nプロトコル検出\n(共有パーサー + 専用アナライザー\n+ オプション Stage-2.5 ML)"]
    L1 --> L2["Layer 2\nプログラマブル分類器\n& GeoIP / GeoSite\n(プロキシ / ゲームアクセラレータ / VPN / その他)"]
    L2 --> L3["Layer 3\nルーティング & ポリシー強制\n(ブロック / マルチ WAN / サイドルーター IP / 許可 / 監査)"]
    L3 -. "オプション auto_list" .-> L0
```

- **Layer 0 — グローバルアクセスリスト**：すべての DPI 処理より先に最優先で評価されます。IPv4/IPv6、CIDR、方向プレフィックス（`src:` / `dst:`）、ワイルドカードドメイン（`*.example.com`）、完全一致ドメイン（`full:`）に対応し、UCI テーブル、一括テキストファイル（`/etc/opengfw/whitelist.txt`、`/etc/opengfw/blacklist.txt`）、Layer 3 の実行時自動リストを統合管理します。ループバックおよびルーター自身のインターフェース IP に対する誤ブロック防止ガードを内蔵しています。
- **Layer 1 — プロトコル検出**：まず **Stage-1 共有パーサー**（`dns`、`tls`、`quic`、`http`）がフローごとに 1 回だけ解析して `SharedFlowState` に格納し、続いて **Stage-2 専用アナライザー**（21 モジュール・30 以上のプロトコル）とオプションの **Stage-2.5 ML サイドカー**（`opengfw-ml`）が識別します。ルーターのファーストホップ優位性（クライアント単位で分離された DNS スヌーピング、非同期 DNS 検証、双方向 TCP 再構築、標準 5 タプル UDP 追跡）を活用します。
- **Layer 2 — プログラマブル分類器 & GeoIP/GeoSite**：既定で 4 つの順序付きカテゴリ——`circumvention`（主要プロキシ、国内 CN IP は既定除外）、`accelerator`（商用ゲームアクセラレータ）、`vpn`（企業・メッシュ VPN、既定は監査のみ）、`other`（汎用トンネル）——を備え、プロトコル・GeoIP・GeoSite タグ・ドメイン・CIDR を組み合わせた独自カテゴリも作成できます。
- **Layer 3 — ポリシー・ルーティング & 強制**：`expr-lang` 式で `block`/`drop`（TCP RST 対応）、`route`（別 WAN または LAN サイドルーター IP への PBR + DNS プレルート）、`modify`（DNS Sinkhole）、`allow`、非干渉の `audit` を適用します。オプションの `auto_list` により一致 IP を Layer 0 の実行時リストへフィードバックできます。

---

## 対応プロトコル検出

| カテゴリ / アナライザー | 対象プロトコル | 主な検出手法 |
|---|---|---|
| **ゲームアクセラレータ** (`game_accel`) | NetEase UU、Leigod、Qiyou、XunYou、Biubiu、Tencent、GearUP、ExitLag、Mudfish、ゲーム KCP、RakNet、Steam SDR、Discord 音声 | DNS 検証済みベンダー署名、ワイヤヘッダー、小型ゲームフレーム特徴による誤遮断防止およびゲーム用 WAN 振り分け |
| **VLESS / XUDP / Vision / mKCP** (`vless`) | 生 VLESS（TCP / UDP / XUDP `cmd=0x03`）、VLESS+TLS+XTLS-Vision、VLESS+TLS+XUDP、暗号化 XHTTP/SplitHTTP、VLESS/VMess mKCP | 確定的 VLESS/XUDP フレーム解析、TLS ハンドシェイク後パディング遷移、分割ストリーム相関、プロキシ mKCP 検出 |
| **VLESS + REALITY / ShadowTLS** (`reality`) | VLESS+REALITY、ShadowTLS v3 | クライアント分離 DNS–SNI–IP 整合性検証、TLS 1.3 SessionID エントロピー、偽装 Ed25519 証明書サイズ分析（ECH/PSK 対応）、RTT 不連続性検出 |
| **Hysteria 2 / TUIC / Juicity / MASQUE** (`hysteria2`, `tuic`) | Hysteria 2（QUIC / 分割 PQ Initial / Salamander / ポートホッピング）、TUIC v4/v5、Juicity、MASQUE | Pure-Go RFC 9001/9369 QUIC Initial 復号、連続 CRYPTO 再構築、RFC 9221 パラメータ、UDP ポートホッピング追跡、SRTP/uTP 除外 |
| **AnyTLS / ShadowTLS v3** (`anytls`) | AnyTLS、ShadowTLS v3 パディング TLS トンネル | 共有 TLS レコード追跡、同一フライト内パディングバースト検出、共有 CDN 保護 |
| **XHTTP / NaiveProxy** (`http`) | Xray XHTTP / SplitHTTP、NaiveProxy | リクエスト/レスポンス `X-Padding`、UUID 分割ストリーム相関、`CONNECT` パディング |
| **難読化 / Tor / MTProto / DNS トンネル** (`obfs`, `tor`, `mtproto`, `dns`) | `simple-obfs`（HTTP/TLS）、Tor（ORPort/Bridge TLS）、Telegram MTProto FakeTLS、DNS トンネル（`iodine`、`dnstt`、`dnscat2`） | 偽装 SessionTicket、514B Tor セル周期性、64B Obfuscated2-in-TLS、重複除外済み高エントロピー長サブドメインのバースト検出（主要 CDN 除外付き） |
| **完全暗号化ストリーム** (`fet`, `udp_fet`, `mieru`) | Shadowsocks、SS-2022、生 VMess/VLESS、Mieru（TCP/UDP） | ビットポピュレーションカウント、長さ適応シャノンエントロピー、P2P ファンアウト抑制、ステートフル SRTP/uTP/ゲーム除外 |
| **TLS-in-TLS プロキシ** (`trojan`) | Trojan、VMess+TLS、WS/gRPC+TLS | バイト整列 TLS フレーム追跡、TLS 1.3 `NewSessionTicket` フィルタリング、双方向スライディングウィンドウ長系列 |
| **企業/メッシュ VPN & 汎用トンネル** (`wireguard`, `openvpn`, `ipsec`, `http`, `socks`, `ssh`) | WireGuard、AmneziaWG、Cloudflare WARP、Tailscale（Disco/DERP）、ZeroTier、OpenVPN（Classic / `tls-crypt-v2`）、SoftEther、SSTP、AnyConnect、IPsec（IKEv1/v2 / NAT-T / ESP / GRE）、L2TP、PPTP、SOCKS4/4a/5、HTTP CONNECT、SSH | 双方向ハンドシェイク状態遷移、インデックス/アドレス交換相関、L3 ESP（proto 50）/ GRE（proto 47）検査 |

---

## 主な機能

- **デュアルデータプレーン自動選択**：利用可能な環境では Linux インライン `NFQUEUE`（`ct mark` ビットマスク共存・高速パスオフロード対応）を使用し、`kmod-nft-queue` がないカーネルでは追加 kmod 不要の **`AF_PACKET + nftables`**（厳格な単一フロー 5 タプル `blocked_flow_v4/v6` ブロック + 再接続用 4 タプル TCP RST）へ自動フォールバックします。
- **幅広いルーター対応**：**OpenWrt（23.05 / 24.10 / 25.12+）、iStoreOS、ImmortalWrt、LEDE** に対応し、`firewall4 (nftables)`、`firewall3 (iptables + ipset)`、`apk`、`opkg` を自動判別。`amd64`、`arm64`、`armv7`、`mipsle`、`mips`、`riscv64` 向けゼロ CGO 静的バイナリを提供します。
- **フラッシュ摩耗ゼロ & Fail-Open 設計**：実行時 YAML は RAM（`/var/etc/opengfw/`）上に生成され、監査ログは固定長メモリリングバッファに格納されます。NFQUEUE の fail-open バイパスおよび起動/リロード前の `opengfwd validate` 検証を備えています。
- **7 タブ LuCI WebUI & 4 言語対応**：ネイティブ JS + `rpcd`/`ubus` 構成で **English / 简体中文 / 繁體中文 / 日本語**、リアルタイム SVG トレンドグラフ、ルールシミュレーター、Webhook/Syslog 通知、Prometheus `/metrics` を内蔵。
- **オプション Stage-2.5 ML 識別**：C++20 サイドカー `opengfw-ml`（LightGBM + ONNX Runtime）によるバイナリ Unix ソケット推論、Ed25519 署名済み `.ogml2` モデルパッケージ、独立 `ml.shadow` モード、識別とポリシーの厳格分離に対応。詳細は [ML 識別ガイド](docs/ja/ML_DETECTION.md) を参照してください。

---

## クイックスタート

> ビルド済みバイナリは GitHub Releases では配布していません。ルーターの CPU アーキテクチャ（`uname -m`：`aarch64` → `arm64`、`x86_64` → `amd64`、`armv7l` → `armv7`、`mipsel` → `mipsle`、`mips` → `mips`、`riscv64` → `riscv64`）に合わせてソースからビルドしてください。

### 1. ソースからビルド

Go 1.26+ が必要です（`CGO_ENABLED=0` の純静的ビルドのため C クロスコンパイラ不要）：

```sh
git clone https://github.com/Codfish789/OpenGFW-for-OpenWrt.git
cd OpenGFW-for-OpenWrt

# 全 6 アーキテクチャ向けアーカイブ（.tar.gz）と .ipk パッケージを dist/release/ にビルド
sh openwrt/scripts/build-packages.sh

# または単一アーキテクチャのみビルド（例：ARM64）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/opengfwd ./cmd/opengfwd

# 設定ファイルとルールの構文検証
make build
./dist/opengfwd validate -c configs/config.example.yaml -r configs/rules.example.yaml
```

### 2. ルーターへのインストール

`dist/release/` に生成された対象アーキテクチャのアーカイブをルーターへ転送して実行します（`apk` / `opkg`、`fw4` / `fw3` 両対応）：

```sh
tar -xzf opengfw-for-openwrt-*-linux-arm64.tar.gz -C /tmp
cd /tmp/opengfw-for-openwrt-*-linux-arm64
sh openwrt/scripts/install.sh ./opengfwd
/etc/init.d/opengfw start
```

`opkg` 環境では生成された `.ipk` パッケージからもインストールできます：

```sh
opkg install opengfw_*.ipk luci-app-opengfw_*.ipk
/etc/init.d/opengfw start
```

インストール後、LuCI の **サービス → OpenGFW** を開きます。最初は **`Audit Only`（監査のみ）** で分類結果を確認し、問題なければ **`Smart`** に切り替えることを推奨します。

### 3. 主な CLI コマンド

```sh
opengfwd ctl status                       # 稼働状態、モード、バックエンド、メモリ、GeoIP 状態を確認
opengfwd ctl mode audit                   # 実行時モード切替（smart | audit | strict）
opengfwd ctl -dst 1.1.1.1 geo-lookup      # IP の国・地域・CDN・カテゴリを検索
opengfwd ctl geo-update                   # geoip.dat / geosite.dat を更新してホットリロード
opengfwd ctl audit -limit 50              # 直近 50 件のメモリ監査イベントを表示
opengfwd ctl autolist all                 # Layer 3 自動追加リストを確認
opengfwd ctl routes                       # 有効な動的 PBR ルートを表示
opengfwd ctl doctor                       # 読み取り専用の環境診断を実行
opengfwd ctl reload                       # LAN を切断せずに設定とルールをホットリロード
```

---

## ドキュメント

- [アーキテクチャと動作原理](docs/ja/ARCHITECTURE.md)
- [インストール・設定・使用方法](docs/ja/USAGE.md)
- [マルチ WAN & サイドルーター PBR ガイド](docs/ja/MULTI_WAN_PBR.md)
- [機械学習暗号化トラフィック識別（`opengfw-ml`）](docs/ja/ML_DETECTION.md)

---

## 免責事項

- **GFW とは無関係です**：本プロジェクトは、ローカルルーター向けの独立したソースアベイラブルのトラフィック検査・ポリシーベースルーティングソフトウェアです。名称にかかわらず、本プロジェクトおよび開発者は Great Firewall（GFW）やいかなる政府機関・通信事業者・検閲組織とも**一切の提携・関連・関係を有しません**。
- **合法的な用途に限定**：本ソフトウェアは、正当なローカルネットワーク運用、家庭・検証環境のルーター可視化、マルチ WAN 経路制御、およびネットワークプロトコルの学習・研究目的のみを対象としています。導入および利用にあたっては、適用されるすべての法令・規則・ネットワークポリシーを順守する責任は利用者本人にあります。
- **無保証・自己責任**：本ソフトウェアは**「現状のまま（AS IS）」**提供され、明示・黙示を問わずいかなる保証も行いません（[MITNC-1.0](LICENSE) 第 3 条参照）。本ソフトウェアのインストール・設定・改変・利用に起因する通信障害、誤検出・未検出、トラフィック遮断、機器へのアクセス不能、データ損失、または法的・コンプライアンス上の問題を含む一切の直接的・間接的損害について、**すべてのリスクと責任は利用者本人が負うものとし、作者および貢献者は一切の責任を負いません**。

---

## ライセンス

**MIT + NO CLAUDE License（[`MITNC-1.0` / `LicenseRef-MITNC-1.0`](LICENSE)）** の下で公開されています（[ライセンス原文](https://github.com/the-shop/mitnc)）。
