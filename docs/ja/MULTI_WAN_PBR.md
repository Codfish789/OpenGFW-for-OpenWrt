# マルチ WAN & サイドルーター・ポリシーベースルーティング（PBR）ガイド

[English](../MULTI_WAN_PBR.md) | [简体中文](../zh-CN/MULTI_WAN_PBR.md) | [繁體中文](../zh-TW/MULTI_WAN_PBR.md) | **日本語**

OpenGFW-for-OpenWrt は、一致した Layer 2 カテゴリ、プロトコル、ドメイン、または指定 LAN デバイスのトラフィックを、**任意の予備 WAN / トンネルインターフェース**（`wan2`、`wwan0`、`wg0`、`pppoe-wan2` 等）または **任意の LAN ネクストホップゲートウェイ IP**（サイドルーターや透過プロキシ `192.168.1.2` 等）へ動的に振り分けます。

---

## 1. PBR パケット誘導の仕組み

```mermaid
flowchart LR
    LAN["LAN クライアント"] --> PBR["PREROUTING (mangle - 10)\nnft set / ipset 照合\nループ防止: saddr != gateway\nfwmark + ct mark 設定"]
    PBR --> DPI["PREROUTING (mangle)\nOpenGFW DPI エンジン"]
    DPI --> SUP["ip rule prio 900\nlookup main suppress_prefixlength 0\n(直結 LAN サブネット保護)"]
    SUP --> ROUTE{"Linux ルーティング検索\nip rule fwmark -> table N"}
    ROUTE -- "既定（PBR マークなし）" --> WAN1["メイン WAN（main テーブル）"]
    ROUTE -- "一致マーク 0x30000" --> WAN2["予備 WAN またはサイドルーター\n(table 201)"]
```

### DNS プレルート・UDP・TCP フローの処理

- **DNS プレルート（再接続不要の TCP 誘導）**：ドメイン、`geosite()`、または `geoip()` ルート規則に対し、`opengfwd` は検証済み DNS `A`/`AAAA` 応答を監視し、クライアントが TCP `SYN #1` を送信する**前**に Netlink 経由で解決済みパブリック IP をカーネル集合に登録します。初回 TCP 接続から即座に目的の出口へルーティングされます。
- **UDP / 先頭パケット一致**：一致した UDP フロー（WireGuard、OpenVPN-UDP、Hysteria 2、QUIC 等）は即座にマーキング・誘導されます。
- **確立済み TCP フロー（ハンドシェイク後に検出）**：
  1. TCP ハンドシェイク後に DPI がプロトコルを識別すると、`internal/routing` が Netlink 経由でキー（`dst_ip`、`dst_endpoint`、または `src_dst_ip`）をカーネル集合（`pbr4_<name>` / `pbr6_<name>` または `ogfw_pbr4_<name>`）に追加します。
  2. `reset_tcp_on_reroute: true` の場合、メイン WAN 上の既存 TCP ソケットをリセットします（`NFQUEUE` モードではインライン RST、`AF_PACKET` フォールバックでは 3 秒間の 4 タプル `reroute_rst_v4/v6` RST）。
  3. クライアントが即座に再接続すると、新しい TCP `SYN` が `PREROUTING` 集合に一致して `fwmark` が付与され、目的の WAN またはサイドルーター経由で接続が確立されます。

---

## 2. LAN サイドルーター（`gateway_ip`）への誘導

一致トラフィックを LAN 内のネクストホップ（例：`br-lan` 上の `192.168.1.2`）へ送る設定例：

```yaml
routing:
  enabled: true
  loose_rp_filter: true
  targets:
    - name: side_proxy
      target_type: gateway_ip
      gateway: "192.168.1.2"
      gateway6: ""
      table_id: 202
      mark: 0x00040000
      ttl: 30m
      reset_tcp_on_reroute: true
      granularity: dst_ip
```

自動的に適用される保護機能：

1. **出力デバイス自動解決**：`interface` を省略した場合、`ip route get <gateway>` から出力インターフェース（例：`br-lan`）を自動取得します。
2. **ループ防止ガード**：`nftables`（`ip saddr != <gateway>`）と `iptables`（`! -s <gateway>`）の両方でサイドルーター自身からの送信パケットを除外し、転送戻りパケットのループを防ぎます。
3. **ICMP Redirect 抑止**：出力インターフェースで `send_redirects=0` を設定し、ICMP リダイレクトによる PBR 回避を防ぎます。
4. **LAN サブネット保護**：PBR ルール（`1000 + table_id`）より前に `ip -4/-6 rule priority 900 lookup main suppress_prefixlength 0` を配置し、直結 LAN 経路を常に優先させます。

---

## 3. `mwan3` / `pbr` との共存

すべてのパケット／conntrack マークは専用ビットマスク（既定 `mark_mask: 0x00FF0000`）内に隔離されます：

| 用途 | 既定マーク | マスク |
|---|---|---|
| 高速パス許可 / デーモン保護ソケット | `0x00010000` | `0x00FF0000` |
| カーネルドロップ / TCP RST | `0x00020000` | `0x00FF0000` |
| ルートターゲット #1（`wan2`） | `0x00030000` | `0x00FF0000` |
| ルートターゲット #2（`side_proxy`） | `0x00040000` | `0x00FF0000` |

OpenWrt の `mwan3` は通常下位ビット（`0x00003F00`）を使用するため、ビット単位で衝突せず共存できます。

---

## 4. WAN ゲートウェイ変更の自動同期

WAN インターフェースの DHCP 更新、PPPoE 再接続、ゲートウェイ変更時には、`/etc/hotplug.d/iface/99-opengfw` が以下を自動実行します：

```sh
opengfwd ctl sync-wan
```

`opengfwd` を再起動せず、既存セッションを切断することなく各ルーティングテーブルのデフォルトゲートウェイを更新します。

---

## 5. トラブルシューティング

1. ポリシールール確認（優先度 `900` 保護ルールと `1000+` マークルールの存在を確認）：
   `ip -4 rule show`
2. ターゲットのルーティングテーブル確認：
   `ip -4 route show table 201`
3. 動的カーネル集合の確認（`fw4` / `fw3`）：
   `nft list table inet opengfw_pbr` または `ipset list`
4. Loose Reverse Path Filtering の確認：
   `cat /proc/sys/net/ipv4/conf/all/rp_filter`（`2` または `0`）
5. 「ネットワーク → ファイアウォール」で予備 WAN ゾーンの NAT / MASQUERADE が有効であることを確認してください。
