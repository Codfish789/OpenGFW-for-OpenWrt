# Machine Learning Encrypted Traffic Recognition (`opengfw-ml`)

OpenGFW-for-OpenWrt integrates a decoupled, Fail-Open **Stage-2.5 Machine Learning Encrypted Traffic Recognition** subsystem alongside its deterministic 4-layer DPI pipeline (`Layer 0` Access Lists -> `Layer 1` Protocol Parsers & Detectors -> `Layer 2` Programmable Classifier & GeoIP -> `Layer 3` Policy Routing & Enforcement).

---

## 1. Minimum Hardware Target & Process Isolation

- **Router Minimum Target**: **Qualcomm IPQ9570** (Quad ARM Cortex-A73 @ 2.2 GHz, ARMv8.0-A NEON, **2 GB RAM**, **8 GB ROM**) or equivalent/higher `aarch64` router.
- **Process Architecture**:
  - `opengfwd` (Go) owns NFQUEUE packet inspection, Stage-1 shared parsers (`dns`, `tls`, `quic`, `http`), capture-point monotonic timing, and multi-modal feature extraction on **CPU cores 0-1**.
  - `opengfw-ml` (C++20, `ml/sidecar/`) runs as an isolated companion daemon pinned to **CPU cores 2-3** (`taskset -c 2,3`), using **LightGBM C API** (M1 fast-path) and **ONNX Runtime XNNPACK / CPU EP** (M2/M3/M4 tiers).
  - Communication uses a fixed binary C-ABI (**4096B request / 256B response**, verified via FNV-64a `schema_hash`) over Unix Domain Socket (`/var/run/opengfw-ml.sock`). If `opengfw-ml` is absent, busy, or restarts, `opengfwd` fails open cleanly without stalling LAN forwarding.
- **Local Training Target**: Single **NVIDIA RTX 4070 Laptop GPU (8 GB GDDR6 VRAM, BF16)** — peak training VRAM stays strictly below `6.8 GB` via BF16 mixed precision and gradient accumulation (`ml/trainer/`).

---

## 2. Core Engineering Principles

### 2.1 Strict Separation of Recognition vs. Business Disposition
- `opengfw-ml` **NEVER** outputs firewall actions (`allow`/`block`/`route`). It emits only pure recognition metadata into `PropertyBag["ml"]`:
  - `ml.status`: `classified` | `abstain` (insufficient probability or Top1-Top2 margin) | `novel` (open-set anomaly)
  - `ml.family` / `ml.is_proxy_family` / `ml.is_vpn_family` / `ml.is_benign_family`
  - `ml.prob`, `ml.margin`, `ml.osr_distance`, `ml.top_features`, `ml.shadow`
- **Enterprise VPNs** (`vpn_wireguard`, `vpn_openvpn`, `vpn_ipsec`, `vpn_mesh`, `vpn_ssl`) are separated cleanly from circumvention proxies (`proxy_*`), so enterprise policy rules can explicitly `allow` or `route` corporate VPN traffic.
- **Open-Set Novelty (`ml.status == "novel"`)** ALWAYS enters **Audit-Only** first and is never auto-blocked. Administrators can mark false-positive endpoints as **Local Benign Prototypes** directly from LuCI (`Audit -> Mark Benign`) without retraining.

### 2.2 Dual Detection Modes + Orthogonal `ml.shadow` Switch
- `ml.mode`:
  - `off`: Disabled (default).
  - `streaming` (**Recommended**): Non-blocking asynchronous multi-window inference; **zero forwarding latency** on the NFQUEUE path.
  - `realtime`: Bounded-timeout synchronous inference (`realtime_timeout`, Fail-Open `abstain("timeout")`).
  - `hybrid` (**Experimental**): Synchronous `W1` + async `W2..Wn`; enable only after passing IPQ9570 hardware benchmarks (forwarding p99, window drop rate, peak RAM, and bytes-before-verdict P95/P99).
- `ml.shadow` (`true | false`): **Orthogonal independent switch** allowing BOTH `streaming` and `hybrid` to observe and log detections before policy enforcement is enabled.

### 2.3 Formal Observation Windows & Shadow Early-Release Holdout
- Windows **`W1` (6 packets)**, **`W2` (20 packets)**, and **`W_STREAM` (every 32 packets / 5s up to 60s)** are counted strictly on **bidirectional application-payload packets** (`len(payload) > 0`, excluding pure TCP SYN/ACK/FIN/RST and 1-byte NAT-T keepalives), using capture-point monotonic timestamps.
- Short flows closing before `W1` emit **`W_FINAL`** on close.
- Flows with two consecutive low-score windows (`< 0.03`) drop active feature buffers to a 32-byte dormant watch stub (waking automatically on a `>= 64 KB / 5s` burst). During Shadow observation, a deterministic **`early_release_holdout_rate = 0.05` (5%)** probe keeps flows in full observation to directly measure RAM saved vs. late-activation recall lost (`Holdout / Late Flips` in LuCI).

---

## 3. Progressive Ablation Ladder (`M0 -> M4`)

Evaluate every modality increment on the exact same held-out **Flow-Atomic Group+Temporal** split (`ml/trainer/train_ablation.py`):

| Tier | Modalities | Router Role |
| :--- | :--- | :--- |
| `M0` | Deterministic Stage-1/2 DPI rules | Baseline |
| `M1` | Rules + **LightGBM** + **12 cheap 5-min endpoint aggregate stats** | Fast-path (~0.25 ms, ~4,000 req/s) & control baseline vs GNN |
| `M2` | `M1` + **64-step length / IAT / RTT sequence encoder** | Escalated gray-zone & streaming flows |
| `M3` | `M2` + **6x256B raw-byte NetMamba-S encoder** | Early encrypted handshake byte patterns |
| `M4` | `M3` + **Endpoint Flow-GAT graph** | Promoted only if it significantly beats `M1/M3` cheap 5-min endpoint stats |

---

## 4. Datasets, Zero-Skew Feature Extraction & Statistical FPR Gate

### 4.1 Zero-Skew Offline Extraction (`cmd/ogml-extract`)
Both PCAP captures and CESNET PPI CSV streams are extracted through the exact Go Stage-1 parsers and `ml.FlowFeatureExtractor`:

```bash
# Print canonical feature schema & FNV-64a hash (0xb27a31e5365eac27)
go run ./cmd/ogml-extract --print-schema

# Extract labeled PCAPs captured from the dual-hop Docker tc-netem lab
go run ./cmd/ogml-extract \
  --pcap ml/capture/pcaps/vless_xudp \
  --out ml/datasets/extracted/vless_xudp.jsonl.gz \
  --label proxy_vless_xudp \
  --stratum proxy \
  --session 2026_w01

# Convert CESNET-TLS22 / CESNET-QUIC22 CSVs for high-volume benign calibration
go run ./cmd/ogml-extract \
  --cesnet-csv ml/datasets/raw/cesnet-tls22/sample.csv.gz \
  --out ml/datasets/extracted/cesnet_tls22.jsonl.gz \
  --label benign_web_tls \
  --stratum cdn_web \
  --session cesnet_2022
```

### 4.2 Public Datasets & Local Proxy Capture Lab
- **Public dataset registry**: `python3 ml/datasets/download_public.py --list` (CESNET-TLS22, CESNET-QUIC22, CESNET-TLS-Year22, CSTNET-TLS 1.3, MIT-LL VNAT, Zenodo VPNBench, UNB ISCX-VPN/Tor, nPrint Snowflake).
- **4-container dual-hop `tc netem` modern proxy lab**: `docker compose -f ml/capture/docker-compose.yml up -d` + `python3 ml/capture/run_capture.py`.

### 4.3 Training, Connection-Level Stratified FPR Gate & `.ogml2` Export
```bash
# 1. Run M0 -> M4 progressive ablation on RTX 4070m (8 GB VRAM, BF16)
python3 ml/trainer/train_ablation.py --data ml/datasets/extracted/*.jsonl.gz --epochs 12 --batch-size 64 --grad-accum 4

# 2. Verify connection-level stratified FPR & Clopper-Pearson 95% upper bound (N >= 15,000 benign flows -> < 0.02% at k=0)
python3 ml/trainer/eval_fpr.py --self-test

# 3. Export INT8 ONNX + LightGBM signed .ogml2 bundle
python3 ml/trainer/export_ogml2.py \
  --lgb ml/trainer/artifacts/m1_all.lgb \
  --ckpt ml/trainer/artifacts/m2.pt \
  --quantize-int8 \
  --out ml/trainer/artifacts/opengfw_model.ogml2
```

---

## 5. Runtime Control (CLI, API & LuCI)

```bash
# Inspect ML status & IPQ9570 telemetry (drop rate, P50/P99 latency, holdout flips)
opengfwd ctl ml-status

# Switch to Streaming mode with orthogonal Shadow audit ON
opengfwd ctl ml-config streaming true m1

# Register a local false-positive endpoint as a Local Benign Prototype
opengfwd ctl ml-proto-add 192.168.1.50 203.0.113.10 corp-video-app
```
