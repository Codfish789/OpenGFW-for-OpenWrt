# ML Encrypted Traffic Recognition (`opengfw-ml`)

**English** | [简体中文](zh-CN/ML_DETECTION.md) | [繁體中文](zh-TW/ML_DETECTION.md) | [日本語](ja/ML_DETECTION.md)

OpenGFW-for-OpenWrt includes an optional, decoupled, fail-open **Stage-2.5 Machine Learning Encrypted Traffic Recognition** subsystem (`opengfw-ml`) that complements the deterministic L3–L7 DPI pipeline on high-memory ARM64 routers.

---

## 1. How It Works

### Process Isolation & IPC

```mermaid
flowchart LR
    GO["opengfwd (Go)\nCores 0-1\nPacket Capture, Stage-1/2 DPI,\nMulti-Window Feature Extraction"] -- "4096B Binary Request\n(Unix Domain Socket)" --> ML["opengfw-ml (C++20)\nCores 2-3 (taskset)\nM1 LightGBM Fast-Path\n+ M2 ONNX Runtime Cascade"]
    ML -- "256B Binary Response\n(classified / abstain / novel)" --> GO
    GO --> L23["Layer 2 Classifier & Layer 3 Policy\n(Allow / Audit / Route / 5-Tuple Block)"]
```

- **`opengfwd` (Go)** handles packet capture, Stage-1 shared parsing (`dns`, `tls`, `quic`, `http`), capture-point timing, and multi-window feature extraction.
- **`opengfw-ml` (C++20, `ml/sidecar/`)** runs as a separate companion daemon (optionally pinned to dedicated cores via `taskset`), running a two-stage cascade:
  - **M1 Fast-Path**: LightGBM GBDT classifier operating on tabular flow features and 5-minute endpoint statistics.
  - **M2 Gray-Zone Escalation**: INT8 ONNX Runtime neural sequence model invoked only when M1 lands in the gray zone (`escalate_policy: gray_only`, default), keeping CPU overhead minimal.
- **Fail-Open Binary C-ABI**: Both processes exchange fixed-size binary frames (`4096B` request / `256B` response) over `/var/run/opengfw-ml.sock`, guarded by `schema_hash`, `extractor_version`, and `extractor_fingerprint`. If the sidecar is unavailable, overloaded, or degraded, `opengfwd` fails open without delaying or dropping packets.

### Strict Separation of Recognition and Policy

- `opengfw-ml` **never** emits firewall verdicts. It populates `PropertyBag["ml"]` with pure recognition metadata:
  - `ml.status`: `classified` | `abstain` (probability or Top1–Top2 margin below threshold) | `novel` (open-set centroid anomaly)
  - `ml.family`, `ml.is_proxy_family`, `ml.is_vpn_family`, `ml.is_benign_family`
  - `ml.prob`, `ml.margin`, `ml.osr_distance`, `ml.top_features`, `ml.shadow`
- **Circumvention Proxies vs. Enterprise VPNs**: Proxy families (`proxy_*`) and enterprise/mesh VPN families (`vpn_*`) are classified into distinct families so Layer 2 and Layer 3 policies can handle them independently (for example, auditing or routing corporate VPNs while enforcing policies on proxies).
- **Open-Set Novelty (`novel`)**: Always enters **Audit-Only** and never auto-blocks. False-positive endpoints can be registered as persistent **Local Benign Prototypes** (`/etc/opengfw/ml_local_benign.list`).
- **Degraded-Mode Safety**: Any prediction flagged `degraded=true` is forced to **Audit-Only** and cannot trigger `block` or `route`.

### Observation Windows & Blast-Radius Control

- **Payload-Packet Windows**: Feature snapshots are emitted on bidirectional application-payload packets (`len(payload) > 0`) at `W1` (6 packets), `W2` (20 packets), `W_STREAM` (periodic intervals up to 60s), and short-flow `W_FINAL`.
- **Early-Release Dormant Stub**: Flows that score cleanly benign across consecutive windows release their active feature buffers while retaining a compact wake-up stub if traffic volume surges later.
- **Single-Flow Enforcement**: Asynchronous ML block actions default to `ml.block_scope: flow` (strict single-flow 5-tuple drop) so sibling connections and other LAN devices sharing a destination IP are unaffected. Known shared CDN IPs are never whole-IP banned even if `block_scope: ip` is explicitly enabled.

### Signed Model Bundle Activation (`.ogml2`)

Model packages (`.ogml2`) bundle the LightGBM models, INT8 ONNX model, OSR centroids, and manifest signed with Ed25519:

- `opengfwd ml-activate` verifies the Ed25519 signature, `schema_hash`, `extractor_version`, `extractor_fingerprint`, and per-file SHA-256 digests inside an isolated versioned directory, then atomically switches the `current` symlink and writes `activated.json`.
- When `verify_signature` is enabled (`1`) and a valid signed bundle is missing or fails verification, `opengfw-ml` starts in `--abstain-only` fail-safe mode and refuses to load unverified loose model files.

---

## 2. Hardware Requirements

- **Recommended Router Target**: 64-bit ARM (`aarch64`) router with **≥ 4 CPU cores** and **≥ 2 GB RAM** (such as Qualcomm IPQ9570 or x86_64 soft routers).
- On low-RAM routers (< 512 MB), keep `ml.mode` set to `off` and use the deterministic Layer 0–3 DPI pipeline.

---

## 3. Configuration & Usage

### 1. Build & Install `opengfw-ml`

Build the OpenWrt package under `openwrt/opengfw-ml/` (with `liblightgbm` and `libonnxruntime` enabled) or compile the sidecar natively via CMake (`ml/sidecar/CMakeLists.txt`).

### 2. Activate a Signed Model Bundle

Place your signed bundle and public key under `/etc/opengfw/models/`, then activate and start the sidecar:

```sh
opengfwd ml-activate \
  --bundle /etc/opengfw/models/opengfw_model.ogml2 \
  --pubkey /etc/opengfw/models/opengfw_ml_pub.pem \
  --active-dir /var/run/opengfw-ml/active

/etc/init.d/opengfw-ml enable
/etc/init.d/opengfw-ml start
```

### 3. Enable in LuCI, UCI, or CLI

Recommended rollout order: start with `streaming` mode and `shadow = 1` (observe-only), review audit events, and disable `shadow` only after confirming expected behavior on your network.

**Detection Modes (`ml.mode`)**:
- `off`: Disabled (default).
- `streaming`: Asynchronous inference with zero forwarding latency (recommended).
- `realtime`: Bounded-timeout inline inference with fail-open fallback.
- `hybrid`: Combines early-window realtime checks with asynchronous streaming (experimental).

**Orthogonal Shadow Switch (`ml.shadow`)**:
- `1` (`true`): Observe and audit ML recognitions without enforcing `block` or `route`.
- `0` (`false`): Allow Layer-2/3 policies to act on `ml.*` classifications.

**CLI Control**:

```sh
# Inspect sidecar connection, active tier, bundle SHA-256, latency & drop stats
opengfwd ctl ml-status

# Enable Streaming mode with Shadow audit ON (tier m2)
opengfwd ctl ml-config streaming true m2

# Mark a benign endpoint as a persistent Local Benign Prototype
opengfwd ctl ml-proto-add 192.168.1.50 203.0.113.10 corp-video-app
```

In LuCI, use the **ML Encrypted Traffic Recognition** panel on **Services → OpenGFW → Overview** to switch modes/shadow state, and use **Mark Benign** in **Live Audit** to register local benign endpoints.

---

## 4. Training & Exporting Custom Model Bundles

The repository includes the offline feature extractor and training scripts for building custom `.ogml2` bundles:

1. **Extract Features (`cmd/ogml-extract`)**:
   ```sh
   go run ./cmd/ogml-extract -pcap capture.pcap -out features.jsonl -label benign_web_tls
   ```
2. **Train Models (`ml/trainer/`)**:
   Install dependencies from `ml/trainer/requirements.txt` and train LightGBM + neural sequence models via `ml/trainer/train_ablation.py`.
3. **Export Signed `.ogml2` Bundle (`ml/trainer/export_ogml2.py`)**:
   Quantizes the neural model to INT8 ONNX, generates manifest hashes, signs with an Ed25519 private key, and packages the `.ogml2` bundle for router deployment.
