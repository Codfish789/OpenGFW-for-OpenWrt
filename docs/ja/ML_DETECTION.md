# 機械学習暗号化トラフィック識別（`opengfw-ml`）

[English](../ML_DETECTION.md) | [简体中文](../zh-CN/ML_DETECTION.md) | [繁體中文](../zh-TW/ML_DETECTION.md) | **日本語**

OpenGFW-for-OpenWrt は、大容量メモリを搭載した ARM64 ルーター向けに、疎結合・Fail-Open 設計のオプション **Stage-2.5 機械学習暗号化トラフィック識別** サブシステム（`opengfw-ml`）を提供します。

---

## 1. 動作原理

### プロセス分離とバイナリ IPC

```mermaid
flowchart LR
    GO["opengfwd (Go)\nコア 0-1\nパケット取得、Stage-1/2 DPI、\nマルチウィンドウ特徴抽出"] -- "4096B バイナリ要求\n(Unix Domain Socket)" --> ML["opengfw-ml (C++20)\nコア 2-3 (taskset)\nM1 LightGBM 高速パス\n+ M2 ONNX Runtime カスケード"]
    ML -- "256B バイナリ応答\n(classified / abstain / novel)" --> GO
    GO --> L23["Layer 2 分類器 & Layer 3 ポリシー\n(許可 / 監査 / 経路変更 / 単一フロー 5 タプルブロック)"]
```

- **`opengfwd`（Go）** はパケット取得、Stage-1 共有解析（`dns`、`tls`、`quic`、`http`）、キャプチャ時刻計測、マルチウィンドウ特徴抽出を担当します。
- **`opengfw-ml`（C++20、`ml/sidecar/`）** は独立デーモンとして動作し（`taskset` によるコア固定可能）、2 段階カスケードで推論します：
  - **M1 高速パス**：テーブル特徴量と 5 分間のエンドポイント統計を用いる LightGBM GBDT 分類器。
  - **M2 グレーゾーン昇格**：M1 の判定がグレーゾーンに入った場合のみ INT8 ONNX Runtime シーケンスニューラルモデルを呼び出し（既定 `escalate_policy: gray_only`）、ルーター CPU 負荷を抑えます。
- **Fail-Open バイナリ C-ABI**：`/var/run/opengfw-ml.sock` 上で固定長バイナリフレーム（`4096B` 要求 / `256B` 応答）を交換し、`schema_hash`・`extractor_version`・`extractor_fingerprint` を検証します。サイドカーが停止・過負荷・縮退した場合は自動的に Fail-Open し、通常通信を妨げません。

### 識別とポリシーの厳格な分離

- `opengfw-ml` はファイアウォール判定（`allow`/`block`/`route`）を一切出力せず、純粋な識別メタデータのみを `PropertyBag["ml"]` に書き込みます：
  - `ml.status`：`classified` | `abstain`（確率または Top1–Top2 マージン不足） | `novel`（オープンセット未知異常）
  - `ml.family`、`ml.is_proxy_family`、`ml.is_vpn_family`、`ml.is_benign_family`
  - `ml.prob`、`ml.margin`、`ml.osr_distance`、`ml.top_features`、`ml.shadow`
- **プロキシと企業 VPN の分離**：プロキシ族（`proxy_*`）と企業／メッシュ VPN 族（`vpn_*`）を明確に分けて出力するため、Layer 2/3 で業務 VPN の許可・経路変更とプロキシ制御を個別に設定できます。
- **オープンセット未知検出（`novel`）**：常に**監査専用**として記録され、自動ブロックは行いません。誤検出エンドポイントは永続的な **ローカル良性プロトタイプ**（`/etc/opengfw/ml_local_benign.list`）として登録できます。
- **縮退モード保護**：`degraded=true` の推論結果は強制的に監査専用となり、`block` や `route` を発火させません。

### 観測ウィンドウと影響範囲の制御

- **ペイロードパケットウィンドウ**：双方向アプリケーションペイロード（`len(payload) > 0`）を基準に、`W1`（6 パケット）、`W2`（20 パケット）、`W_STREAM`（最大 60 秒までの定期ウィンドウ）、短フロー用 `W_FINAL` で特徴スナップショットを生成します。
- **早期解放休眠スタブ**：連続ウィンドウで良性と判定されたフローはバッファを解放し、通信量急増時のみ再起動する軽量スタブを保持します。
- **単一フロー強制**：非同期 ML ブロックは既定で `ml.block_scope: flow`（厳格な 5 タプル単一フロー遮断）となり、同一宛先 IP を共有する他接続や他デバイスへ波及しません。明示的に `block_scope: ip` を有効化しても既知の共有 CDN IP は IP 全体ブロックの対象外です。

### 署名済みモデルバンドル（`.ogml2`）の有効化

`.ogml2` パッケージには LightGBM モデル、INT8 ONNX モデル、OSR 重心、および Ed25519 署名付きマニフェストが含まれます：

- `opengfwd ml-activate` は独立したバージョンディレクトリ内で Ed25519 署名、`schema_hash`、`extractor_version`、`extractor_fingerprint`、各ファイルの SHA-256 を検証したうえで、`current` シンボリックリンクと `activated.json` をアトミックに切り替えます。
- `verify_signature=1` で有効な署名バンドルが存在しない、または検証に失敗した場合、`opengfw-ml` は `--abstain-only` セーフモードで起動し、未検証の単独モデルファイルは読み込みません。

---

## 2. ハードウェア要件

- **推奨ルーター**：**4 コア以上 CPU**・**2 GB 以上 RAM** を備えた 64 ビット ARM（`aarch64`）ルーター（Qualcomm IPQ9570 など）または x86_64 ソフトルーター。
- 低メモリルーター（512 MB 未満）では `ml.mode: off` のまま、Layer 0–3 の確定的 DPI パイプラインをご利用ください。

---

## 3. 設定と使用方法

### 1. `opengfw-ml` のビルドとインストール

`openwrt/opengfw-ml/` から OpenWrt パッケージ（`liblightgbm` と `libonnxruntime` 有効）をビルドするか、CMake（`ml/sidecar/CMakeLists.txt`）で直接コンパイルします。

### 2. 署名済みモデルバンドルの有効化と起動

署名済み `.ogml2` バンドルと公開鍵を `/etc/opengfw/models/` に配置し、有効化してサービスを起動します：

```sh
opengfwd ml-activate \
  --bundle /etc/opengfw/models/opengfw_model.ogml2 \
  --pubkey /etc/opengfw/models/opengfw_ml_pub.pem \
  --active-dir /var/run/opengfw-ml/active

/etc/init.d/opengfw-ml enable
/etc/init.d/opengfw-ml start
```

### 3. LuCI・UCI・CLI での有効化

推奨導入手順：まず `streaming` モード＋`shadow = 1`（監査のみ）で運用し、監査ストリームを確認したうえで必要に応じて `shadow` を無効化してください。

**検出モード（`ml.mode`）**：
- `off`：無効（既定）。
- `streaming`：転送遅延ゼロの非同期推論（推奨）。
- `realtime`：有限タイムアウト付きインライン推論（Fail-Open 対応）。
- `hybrid`：初期ウィンドウのリアルタイム推論と非同期ストリームの併用（実験的）。

**独立シャドウスイッチ（`ml.shadow`）**：
- `1`（`true`）：ML 識別結果を監査ログに記録するのみで、ブロックや経路変更は行いません。
- `0`（`false`）：Layer 2/3 ポリシーが `ml.*` 結果に基づいて処置を実行できるようにします。

**CLI コマンド**：

```sh
# サイドカー接続、有効ティア、バンドル SHA-256、遅延・統計を確認
opengfwd ctl ml-status

# Streaming モード + Shadow 監査オン（m2 ティア）へ切替
opengfwd ctl ml-config streaming true m2

# 良性エンドポイントを永続ローカル良性プロトタイプとして登録
opengfwd ctl ml-proto-add 192.168.1.50 203.0.113.10 corp-video-app
```

LuCI では **サービス → OpenGFW → 概要** の ML パネルからモード／シャドウを切り替え、**リアルタイム監査** の **Mark Benign** ボタンで良性エンドポイントを登録できます。

---

## 4. カスタムモデルの学習とエクスポート

独自 `.ogml2` バンドルを作成するためのオフライン抽出・学習ツールも同梱されています：

1. **特徴抽出（`cmd/ogml-extract`）**：
   ```sh
   go run ./cmd/ogml-extract -pcap capture.pcap -out features.jsonl -label benign_web_tls
   ```
2. **モデル学習（`ml/trainer/`）**：
   `ml/trainer/requirements.txt` の依存パッケージを導入し、`ml/trainer/train_ablation.py` で LightGBM およびシーケンスモデルを学習します。
3. **署名済み `.ogml2` エクスポート（`ml/trainer/export_ogml2.py`）**：
   ニューラルモデルを INT8 ONNX に量子化し、マニフェストハッシュ生成および Ed25519 署名を行ってルーター配備用 `.ogml2` パッケージを出力します。
