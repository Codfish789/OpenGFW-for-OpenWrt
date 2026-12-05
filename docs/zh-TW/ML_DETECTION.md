# 機器學習加密流量識別（`opengfw-ml`）

[English](../ML_DETECTION.md) | [简体中文](../zh-CN/ML_DETECTION.md) | **繁體中文** | [日本語](../ja/ML_DETECTION.md)

OpenGFW-for-OpenWrt 提供選用的、解耦且 Fail-Open 的 **Stage-2.5 機器學習加密流量識別** 子系統（`opengfw-ml`），於大記憶體 ARM64 路由器上補強確定性 L3–L7 DPI 管線。

---

## 1. 工作原理

### 行程隔離與二進位 IPC

```mermaid
flowchart LR
    GO["opengfwd (Go)\n核心 0-1\n封包擷取、Stage-1/2 DPI、\n多視窗特徵擷取"] -- "4096B 二進位請求\n(Unix Domain Socket)" --> ML["opengfw-ml (C++20)\n核心 2-3 (taskset)\nM1 LightGBM 快速路徑\n+ M2 ONNX Runtime 級聯"]
    ML -- "256B 二進位回應\n(classified / abstain / novel)" --> GO
    GO --> L23["Layer 2 分類器與 Layer 3 策略\n(放行 / 稽核 / 分流 / 單流五元組阻斷)"]
```

- **`opengfwd`（Go）** 負責封包擷取、Stage-1 共用解析（`dns`、`tls`、`quic`、`http`）、擷取點時間統計與多視窗特徵擷取。
- **`opengfw-ml`（C++20，`ml/sidecar/`）** 以獨立常駐程式執行（可透過 `taskset` 綁定專屬 CPU 核心），採用兩階段級聯推論：
  - **M1 快速路徑**：基於表格流特徵與 5 分鐘端點聚合統計的 LightGBM GBDT 分類器。
  - **M2 灰區升級**：僅當 M1 落入灰區時才呼叫 INT8 ONNX Runtime 序列神經網路模型（預設 `escalate_policy: gray_only`），將路由器 CPU 負載降至最低。
- **Fail-Open 二進位 C-ABI**：雙方透過 `/var/run/opengfw-ml.sock` 交換固定長度二進位訊框（`4096B` 請求 / `256B` 回應），並核對 `schema_hash`、`extractor_version` 與 `extractor_fingerprint`。側車不可用、逾時或降級時自動 Fail-Open，不影響正常轉發。

### 識別與策略嚴格分離

- `opengfw-ml` **絕不輸出防火牆動作**，僅將識別中繼資料寫入 `PropertyBag["ml"]`：
  - `ml.status`：`classified` | `abstain`（機率或 Top1–Top2 差距未達門檻） | `novel`（開放集未知異常）
  - `ml.family`、`ml.is_proxy_family`、`ml.is_vpn_family`、`ml.is_benign_family`
  - `ml.prob`、`ml.margin`、`ml.osr_distance`、`ml.top_features`、`ml.shadow`
- **代理與企業 VPN 區隔**：代理協定族（`proxy_*`）與企業/網狀 VPN 協定族（`vpn_*`）各自獨立輸出，方便 Layer 2/3 分別套用放行、分流或阻斷策略。
- **開放集未知類（`novel`）**：一律進入**僅稽核**，永不自動阻斷；管理員可將誤報端點登記為持久化**本機良性原型**（`/etc/opengfw/ml_local_benign.list`）。
- **降級防護**：任何標記 `degraded=true` 的結果會強制僅供稽核，不可觸發 `block` 或 `route`。

### 觀測視窗與影響範圍控制

- **有效載荷封包視窗**：於雙向應用層有效載荷封包（`len(payload) > 0`）上產生特徵快照，涵蓋 `W1`（6 封包）、`W2`（20 封包）、`W_STREAM`（週期取樣至 60 秒）與短流 `W_FINAL`。
- **早期釋放休眠存根**：連續視窗判為良性的連線會釋放活躍特徵緩衝，僅保留輕量存根以便流量突增時喚醒。
- **單流精細處置**：非同步 ML 阻斷預設採用 `ml.block_scope: flow`（嚴格單流五元組丟棄），不影響共享同一目的 IP 的其他連線或區域網路裝置；即使顯式啟用 `block_scope: ip`，已知共用 CDN IP 亦不會被整 IP 封鎖。

### 簽章模型包（`.ogml2`）啟用機制

模型包（`.ogml2`）封裝 LightGBM 模型、INT8 ONNX 模型、開放集質心與 Ed25519 簽章清單：

- `opengfwd ml-activate` 於獨立版本目錄中驗證 Ed25519 簽章、`schema_hash`、`extractor_version`、`extractor_fingerprint` 及每個檔案的 SHA-256 雜湊，全數通過後原子切換 `current` 符號連結並寫入 `activated.json`。
- 當 `verify_signature=1` 且缺少有效簽章包或驗證失敗時，`opengfw-ml` 以 `--abstain-only` 安全模式啟動，拒絕載入未簽章的散裝模型檔案。

---

## 2. 硬體需求

- **建議硬體**：64 位元 ARM（`aarch64`）路由器，具備 **≥ 4 核心 CPU** 與 **≥ 2 GB 記憶體**（例如 Qualcomm IPQ9570 或 x86_64 軟路由）。
- 低記憶體路由器（< 512 MB）請維持 `ml.mode: off`，使用 Layer 0–3 確定性 DPI 管線即可。

---

## 3. 設定與使用方式

### 1. 編譯與安裝 `opengfw-ml`

可透過 `openwrt/opengfw-ml/` 建置 OpenWrt 套件（啟用 `liblightgbm` 與 `libonnxruntime`），或以 CMake（`ml/sidecar/CMakeLists.txt`）編譯側車程式。

### 2. 啟用簽章模型包並啟動側車

將簽章 `.ogml2` 模型包與公鑰放置於 `/etc/opengfw/models/`，執行啟用並啟動服務：

```sh
opengfwd ml-activate \
  --bundle /etc/opengfw/models/opengfw_model.ogml2 \
  --pubkey /etc/opengfw/models/opengfw_ml_pub.pem \
  --active-dir /var/run/opengfw-ml/active

/etc/init.d/opengfw-ml enable
/etc/init.d/opengfw-ml start
```

### 3. 於 LuCI、UCI 或 CLI 啟用

建議上線流程：先以 `streaming` 搭配 `shadow = 1`（僅稽核觀察）執行，檢視稽核串流確認無誤後再依需求關閉 `shadow`。

**檢測模式（`ml.mode`）**：
- `off`：停用（預設）。
- `streaming`：非同步串流推論，零轉發延遲（建議）。
- `realtime`：有限逾時內聯推論，逾時自動 Fail-Open。
- `hybrid`：首視窗即時推論結合非同步串流（實驗性）。

**正交影子開關（`ml.shadow`）**：
- `1`（`true`）：僅記錄 ML 識別結果，不執行阻斷或分流。
- `0`（`false`）：允許 Layer 2/3 策略依 `ml.*` 結果執行動作。

**CLI 控制指令**：

```sh
# 檢視側車連線狀態、目前檔位、模型包 SHA-256、推論延遲與統計
opengfwd ctl ml-status

# 切換為串流模式並開啟影子稽核（m2 檔位）
opengfwd ctl ml-config streaming true m2

# 將本機良性端點登記為持久化良性原型
opengfwd ctl ml-proto-add 192.168.1.50 203.0.113.10 corp-video-app
```

於 LuCI 中，可在 **服務 → OpenGFW → 概覽** 的機器學習面板切換模式與影子狀態，並於 **即時稽核** 頁面點擊 **Mark Benign** 登記良性端點。

---

## 4. 自訂訓練與模型匯出

儲存庫包含離線特徵擷取與模型匯出工具鏈，可用於建立自訂 `.ogml2` 模型包：

1. **擷取特徵（`cmd/ogml-extract`）**：
   ```sh
   go run ./cmd/ogml-extract -pcap capture.pcap -out features.jsonl -label benign_web_tls
   ```
2. **訓練模型（`ml/trainer/`）**：
   依 `ml/trainer/requirements.txt` 安裝相依套件，透過 `ml/trainer/train_ablation.py` 訓練 LightGBM 與序列神經網路模型。
3. **匯出簽章 `.ogml2` 包（`ml/trainer/export_ogml2.py`）**：
   將神經網路模型量化為 INT8 ONNX、計算清單雜湊並以 Ed25519 私鑰簽章，打包為可部署至路由器的 `.ogml2` 檔案。
