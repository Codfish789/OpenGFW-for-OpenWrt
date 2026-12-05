# アーキテクチャと動作原理

[English](../ARCHITECTURE.md) | [简体中文](../zh-CN/ARCHITECTURE.md) | [繁體中文](../zh-TW/ARCHITECTURE.md) | **日本語**

**OpenGFW-for-OpenWrt** は、公開ドメイン契約（`pkg/`）、ランタイム実装（`internal/`）、OpenWrt パッケージ統合（`openwrt/`）を分離し、ルーターを通過するトラフィックを疎結合な **4 層パイプライン（`Layer 0 → Layer 1 → Layer 2 → Layer 3`）** で処理します。

---

## 1. 4 層トラフィック処理パイプライン

```mermaid
flowchart TD
    IN["受信 LAN / WAN パケット\n(NFQUEUE または AF_PACKET)"] --> W["フロー固定ワーカー\n(標準 5 タプルハッシュ)"]
    W --> L0{"Layer 0: アクセスリスト\n静的 UCI/ファイル + 実行時自動リスト"}
    L0 -- "許可リスト一致 (IP/CIDR/ドメイン)" --> ALLOW["許可 & 高速パスオフロード"]
    L0 -- "拒否リスト / 動的ブロック一致" --> DROP0["ブロック / TCP RST"]
    L0 -- "未一致" --> L1["Layer 1: プロトコル検出\nStage-1 共有パーサー -> Stage-2 専用アナライザー\n-> オプション Stage-2.5 ML サイドカー"]
    L1 --> INTEL["クロスレイヤー情報ハブ\n(クライアント分離 DNS キャッシュ、ポートホッピング、\nO(log M) GeoIP、GeoSite LRU)"]
    L1 --> L2["Layer 2: プログラマブル分類器\n(circumvention / accelerator / vpn / other / カスタム)"]
    INTEL --> L2
    L2 --> L3["Layer 3: ポリシーエンジン (expr-lang)\n(カテゴリ、デバイス、ドメイン、プロトコル上書き、YAML)"]
    L3 -- "allow" --> ALLOW
    L3 -- "block / drop" --> ENF_BLK["ドロップ / TCP RST 強制\n(CT Mark または nftables 5 タプル集合)"]
    L3 -- "route" --> ENF_PBR["マルチ WAN / サイドルーター PBR\n(Netlink nftables / ipset + ip rule)"]
    L3 -- "modify" --> ENF_MOD["UDP ペイロード書換え\n(DNS Sinkhole、Smart/Strict のみ)"]
    L3 -. "オプション auto_list\n(src/dst IP を自動登録)" .-> L0
    L3 --> AUDIT["メモリリングバッファ & 非同期通知\n(LuCI / Prometheus / Webhook / Syslog)"]
```

### 各層の役割

1. **Layer 0 — グローバルアクセスリスト（`internal/intel/access_lists.go`）**
   - すべての DPI・分類処理より先に評価されます（IP/CIDR は先頭パケット、ドメインは SNI・HTTP Host・DNS 抽出直後）。
   - **優先順位**：グローバル許可リスト（静的 + Layer 3 実行時）→ グローバル拒否リスト（静的 + Layer 3 実行時）→ 実行時動的ブロックリスト。
   - ループバックアドレス、ルーター自身のインターフェース IP、プライベート宛先 IP、許可リスト登録済みホストに対する誤ブロックを自動で防止します。

2. **Layer 1 — 2 段階プロトコル検出（`internal/analyzers/*`）**
   - **Stage-1 共有パーサー（`dns`、`tls`、`quic`、`http`）**：フローあたり 1 回だけ解析を行い、ロックフリーの `SharedFlowState` に結果を格納します（`SharedTLSState`：SNI、ALPN、JA3/JA4/JA4S、ECH、証明書フライト長、ハンドシェイク後レコード；`SharedQUICState`：復号済み Initial、SNI、ALPN、JA4Q、RFC 9221 パラメータ）。
   - **Stage-2 専用検出器**（`vless`、`reality`、`hysteria2`、`tuic`、`anytls`、`mieru`、`obfs`、`tor`、`mtproto`、`trojan`、`fet`、`udp_fet`、`wireguard`、`openvpn`、`ipsec`、`game_accel`、`socks`、`ssh`）：TLS/QUIC を再解析せず `SharedFlowState` を直接参照します。L3 の ESP（proto 50）と GRE（proto 47）はワーカー内で直接検査します。
   - **Stage-2.5 ML 識別（`internal/analyzers/mlscore`、`internal/ml`、`ml/sidecar`）**：オプション機能として Stage-1/2 の後に動作し、マルチウィンドウ特徴量を Unix Domain Socket 経由で独立サイドカー `opengfw-ml` に送信します。純粋なプロトコル族識別（`classified`、`abstain`、監査専用 `novel`）のみを返し、処置は Layer 2/3 が決定します（[ML_DETECTION.md](ML_DETECTION.md)）。
   - **ストリーム処理**：双方向 TCP 再構築（`gopacket/reassembly`）、IP フラグメント再構築（`internal/engine/defrag.go`）、標準双方向 5 タプル UDP LRU 追跡、非同期非ブロッキング DNS/PTR 検証を備えます。
   - **オンデマンド有効化**：`policy.CompileWithClassifier` は有効なポリシールール、Layer 2 分類ルール、Layer 0 ドメインリストが必要とするアナライザーのみを起動します。

3. **Layer 2 — プログラマブル分類器 & GeoIP/GeoSite（`internal/classifier`、`internal/intel/geodat.go`、`geoupdater.go`）**
   - Layer 1 検出結果、GeoIP 含む/除外コード、GeoSite `@attr`/`@!attr` タグ、カスタムドメイン、CIDR、商用ゲームアクセラレータ署名を順序付きルールで評価します。
   - 既定の 4 カテゴリ：`circumvention`（プロキシ、国内 `cn` 除外）、`accelerator`（ゲームアクセラレータ）、`vpn`（企業・メッシュ VPN）、`other`（汎用トンネル）。
   - **統合 `O(log M)` GeoIP インデックス**：Pure-Go で V2Ray `geoip.dat` を解析し、全 CIDR を重複のないソート済みフラット区間インデックスに統合して高速・省メモリ検索を実現します。
   - **上限付き GeoSite LRU**：参照された `geosite.dat` タグをオンデマンドで復号し、最大 512 件の LRU キャッシュに保持します。
   - **HTTPS 自動アップデータ**：プライベート IP 接続拒否、保存先パス制限、Protobuf 検証、アトミック置換を備えます。

4. **Layer 3 — ポリシーエンジン & ルーティング（`internal/policy`、`internal/routing`）**
   - YAML ルールを `expr-lang` バイトコードにコンパイルし、`classify.*`、プロトコル属性、組み込み関数（`geoip()`、`geosite()`、`domain_match()`、`cidr()`、`port_in()`、`time_between()`、`weekday_in()`、`is_game_accel()` 等）を評価します。
   - 3 つのグローバル強制モード：
     - `smart`：確定ルールを強制；
     - `audit`：厳格な観測専用モード——パケット破棄・経路変更・DNS 書換え・ブロック用ファイアウォールルール追加を一切行わず、`audit` 切替時に既存のカーネルブロック/PBR 集合を即座にフラッシュします；
     - `strict`：`strict_only` の高感度ヒューリスティックルールも有効化。
   - オプションの `auto_list`（`blacklist_dst`、`blacklist_src`、`whitelist_dst`、`whitelist_src`）で一致 IP を TTL 付きで Layer 0 メモリリストへ反映できます。

---

## 2. モジュール構成

```mermaid
flowchart TD
    UI["LuCI JS WebUI (7 タブ) / rpcd / CLI (opengfwd ctl)"] --> API["internal/api (Unix Socket 0600 / HTTP JSON API)"]
    API --> ENGINE["internal/engine (マルチワーカー DPI エンジン)"]
    API --> POLICY["internal/policy (expr-lang ルールコンパイラ)"]
    API --> CLASSIFIER["internal/classifier (Layer-2 分類エンジン)"]
    API --> ROUTER["internal/routing (マルチ WAN & サイドルーター PBR)"]
    API --> AUDIT["internal/audit (メモリリングバッファ)"]
    API --> NOTIFY["internal/notify (非同期 Webhook / Syslog)"]

    DP["internal/dataplane (NFQUEUE / AF_PACKET + nftables)"] --> ENGINE
    ENGINE --> CLASSIFIER
    ENGINE --> POLICY
    ENGINE --> ROUTER
    ENGINE --> AUDIT
    ENGINE --> NOTIFY
    ENGINE --> INTEL["internal/intel (Layer-0 リスト、DNS-SNI、GeoIP/GeoSite)"]

    CLASSIFIER --> INTEL
    POLICY --> CLASSIFIER
    POLICY --> ANALYZERS["internal/analyzers (Layer-1 プロトコル群)"]
    POLICY --> MODIFIERS["internal/modifiers (dns_rewrite)"]
    ANALYZERS --> INTEL
```

- `cmd/opengfwd/`：メインデーモン、設定検証、`ml-activate`、Unix ソケット `ctl` CLI。
- `cmd/ogml-extract/`：オンラインと同一スキーマを共有するオフライン PCAP / CSV 特徴抽出ツール。
- `cmd/po2lmo/`：Pure-Go の LuCI `.po` → `.lmo` 翻訳コンパイラ。
- `pkg/`：公開ドメインインターフェース（`protocol`、`analyzer`、`intel`、`policy`、`routing`、`audit`、`modifier`、`ml`）。
- `internal/`：コアエンジン、データプレーン、アナライザー、分類器、ポリシーコンパイラ、PBR、API、通知機能。
- `ml/`：C++20 `opengfw-ml` 推論サイドカーおよびモデル学習・エクスポートツール。
- `openwrt/`：OpenWrt パッケージ Makefile、UCI 既定設定、`procd` init、hotplug、7 タブ LuCI UI、`rpcd`、パッケージングスクリプト。

---

## 3. データプレーンモード比較

| 機能 | インライン `NFQUEUE` モード（推奨） | ゼロ kmod `AF_PACKET + nftables` フォールバック |
|---|---|---|
| 必要なカーネルモジュール | `kmod-nfnetlink-queue`、`kmod-nf-conntrack-netlink`、`kmod-nft-queue`（`fw4`）または `iptables-mod-nfqueue`（`fw3`） | 標準 Linux `AF_PACKET` + `nftables`（`fw4`）のみ（追加 kmod 不要） |
| パケット処理方式 | Netfilter インライン判定（`ACCEPT`、`DROP`、`MODIFY`、`ct mark`） | LAN ブリッジ（`br-lan`）でのパッシブキャプチャ + Netlink による `nftables` 集合操作 |
| 単一フローブロック粒度 | 単一接続 `ct mark` ドロップ / TCP RST | 厳格な 5 タプル `blocked_flow_v4/v6`（`saddr . daddr . proto . sport . dport`）。IP 全体へ拡大しません |
| 明示的 IP 拒否リスト | 接続ドロップ + 拒否 IP ブロック | 専用 `blocked_v4/v6` 集合 |
| PBR 再接続 TCP RST | インライン TCP RST | 3 秒間の 4 タプル `reroute_rst_v4/v6` TCP RST |
| 高速パスオフロード | ビットマスク保護 `ct mark`（`MarkMask` 内に `AcceptMark`） | 許可済みフローをユーザー空間ファストスキップキャッシュに登録（DNS 53 番と新規 TCP SYN を除く） |

---

## 4. DNS 信頼性検証とポイズニング対策

- DNS 応答は、53 番ポートで `QR=1` かつサーバー→クライアント方向であり、**信頼済みローカル/設定済みリゾルバー**からの応答または事前の送信 `(txid, qname)` クエリと一致し、さらにループのない CNAME チェーン上の回答レコードである場合のみ情報ハブに記録されます。
- 非信頼外部リゾルバーからの観測結果は要求元クライアント IP スコープに隔離され、グローバル CDN 除外やグローバル PBR に影響を与えません。
- DNS トンネル検出は主要な国内外 CDN スケジューリングドメインを除外し、30 秒間に複数の**異なる**高エントロピー長サブドメインが観測された場合のみ検出するため、同一ホスト名の並列クエリやリトライによる誤検出を防ぎます。

---

## 5. メモリ・フラッシュ保護と Fail-Open 安全性

- **フラッシュ摩耗ゼロ**：実行時 `config.yaml` と `rules.yaml` は `/var/etc/opengfw/`（RAM tmpfs）にアトミック生成され、監査ログと時系列データも固定長メモリリングバッファ内に限定されます。
- **有界メモリ管理**：DNS キャッシュ、ポートホッピング追跡、UDP ストリーム、TCP 再構築ページ、動的 PBR 集合、自動リスト、GeoSite LRU のすべてに上限と定期クリーンアップを設けています。
- **Fail-Open 耐障害性**：NFQUEUE は `--queue-bypass` / `NfQaCfgFlagFailOpen` を有効化し、ワーカーはパニックを回復、`/etc/init.d/opengfw` は起動/リロード前に `opengfwd validate` を実行し、`/etc/hotplug.d/firewall/99-opengfw` はファイアウォール再読み込み後に OpenGFW テーブルを自動復元します。
