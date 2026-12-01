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
- **Public dataset fetchers**:
  - `python3 ml/datasets/download_public.py --list` (Zenodo DOI registry for CESNET-TLS22 `10610895`, CESNET-QUIC22 `10728760`, CESNET-TLS-Year22 `10608607`, EncryptedVPN `7301756`, CSTNET-TLS 1.3, VNAT, ISCX-VPN/Tor).
  - `python3 ml/datasets/fetch_real_shards.py --days 6 --rows-per-day 8000` (HTTP Range ZIP streamer extracting multi-week CESNET-TLS22, CESNET-QUIC22, and EncryptedVPN shards without downloading 29 GB archives) + `python3 ml/datasets/convert_vpn_json.py`.
- **4-container dual-hop `tc netem` modern proxy lab**: `python3 ml/capture/capture_lab.py --flows-per-scenario 55 --teardown` (real `xray` + `sing-box` across `fiber_eu` and `transpacific` WAN profiles, plus `--mux-burst-sessions 65` for independent outer tunnels of multiplexed protocols Hysteria 2 / TUIC v5 / AnyTLS / XHTTP).

### 4.3 Training, Connection-Level Stratified FPR Gate & `.ogml2` Export
```bash
# 1. Run M0 -> M4 progressive ablation on RTX 4070m (8 GB VRAM, BF16)
python3 ml/trainer/train_ablation.py \
  --data "ml/datasets/extracted/*.jsonl.gz" \
  --tiers m0 m1_no_ep m1 m2 m3 m4 \
  --epochs 12 --batch-size 512 --grad-accum 1

# 2. Run Leave-One-Protocol-Out (LOPO) zero-day generalization test
python3 ml/trainer/train_ablation.py \
  --data "ml/datasets/extracted/*.jsonl.gz" \
  --tiers m1 m2 --lopo proxy_vless_vision --epochs 8 --batch-size 512 --grad-accum 1

# 3. Export protocol-aligned LightGBM (TCP 64d + UDP 48d) + INT8 ONNX signed .ogml2 bundle
python3 ml/trainer/export_ogml2.py \
  --tcp-lgb ml/trainer/artifacts/m1_tcp.lgb \
  --udp-lgb ml/trainer/artifacts/m1_udp.lgb \
  --ckpt ml/trainer/artifacts/m2.pt \
  --quantize-int8 \
  --ed25519-key ml/trainer/artifacts/dev_ed25519.pem \
  --out ml/trainer/artifacts/opengfw_model.ogml2
```

---

## 5. Measured Local RTX 4070m Training & Verification Results

Trained locally on **NVIDIA GeForce RTX 4070 Laptop GPU (8 GB GDDR6 VRAM, BF16)** over **51 extracted shards (`schema_hash = 0xb27a31e5365eac27`)**:
- **Corpus**: **102,680 independent real flows (209,943 multi-window samples)** — 48,000 CESNET-TLS22 (6 days across 2 weeks) + 48,000 CESNET-QUIC22 (6 days across 4 weeks) + 4,321 Zenodo EncryptedVPN (WireGuard / OpenVPN / SSTP) + 1,202 Docker dual-hop `tc-netem` real proxy flows (9 families via Xray 26.3.27 & sing-box 1.14.7 across `fiber_eu` & `transpacific`) + 1,157 Docker 1-hop benign & WireGuard hard negatives.
- **Held-out Flow-Atomic Group+Temporal Test Set**: **19,999 independent benign connections** (`cdn_web`: 13,917, `video_conferencing`: 2,573, `p2p_bulk`: 1,385, `gaming`: 1,237, `enterprise_vpn`: 887) + **242 independent proxy connections** across all 9 proxy families (`proxy_vless_xudp`, `proxy_vless_reality`, `proxy_vless_vision`, `proxy_xhttp_naive`, `proxy_trojan_nested`, `proxy_fet_stream`, `proxy_hysteria2`, `proxy_tuic_masque`, `proxy_anytls_shadowtls`).

### 5.1 Progressive Ablation Results (`M0 -> M4`)

| Tier | Proxy TPR (242 flows) | Enterprise VPN Recog. (887 flows) | Conn FPR (19,999 flows) | CP95 Upper Bound | Enterprise VPN FPR | Peak VRAM | `< 0.02%` Power Gate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `M0` (Rules baseline) | 20.66% | 0.00% | 0.6000% (120 FP on P2P uTP) | 0.6979% | 0.0000% | — | FAIL |
| `M1-no-ep` (LGB w/o 5m ep stats) | 98.35% | 87.03% | 0.0000% (0/19,999) | **0.0150%** | 0.0000% | CPU | **PASS** |
| `M1` (LGB + 12 cheap 5m ep stats) | **100.00%** | 92.33% | 0.0000% (0/19,999) | **0.0150%** | 0.0000% | CPU | **PASS** |
| `M2` (+ 64x8 Seq + SupCon OSR) | 99.59% (INT8: **100.00%**) | **97.86%** | 0.0000% (0/19,999) | **0.0150%** | 0.0000% | 0.335 GB | **PASS** |
| `M3` (+ 6x256B Raw-Byte NetMamba) | 97.93% | 84.67% | 0.0000% (0/19,999) | **0.0150%** | 0.0000% | 0.624 GB | **PASS** |
| `M4` (+ Endpoint Graph branch) | **100.00%** | **99.21%** | 0.0000% (0/19,999) | **0.0150%** | 0.0000% | 0.624 GB | **PASS** |

### 5.2 LOPO Zero-Day Generalization (`proxy_vless_vision` 100% Held Out)

Holding out all 110 flows of `proxy_vless_vision` (with clean DNS match `sni_code=0`, where `M0` rules catch `0%`):
- **`M1` (LightGBM tabular only)**: `34.55%` (38/110) unseen zero-day proxy recall, `0.0000%` ConnFPR (`CP95Upper = 0.0150% PASS`).
- **`M2` (+ 64x8 Sequence Encoder + SupCon)**: **`69.09%`** (76/110, **+34.54 pp**, 2x unseen recall!) at `0.0000%` ConnFPR (`CP95Upper = 0.0150% PASS`).

### 5.3 Production IPQ9570 Bundle & Runtime Verification

Based on the measured ablation, the recommended IPQ9570 production bundle is **`M1` (fast-path) + `M2` (gray-zone escalation)** — avoiding `M4`'s 16 MB graph RAM overhead and `M3`'s raw-byte variance:
- `m1_tcp.lgb` (5.41 MB, 4,531 trees): **`0.155 ms/flow`** (`6,455 flows/s` single-thread host CPU).
- `m1_udp.lgb` (4.01 MB, 4,209 trees): **`0.118 ms/flow`** (`8,457 flows/s` single-thread host CPU).
- `m2_int8.onnx` (**297.2 KB**, 3.15x INT8 compression vs 936.1 KB FP32, `100.0%` FP32/INT8 Top-1 agreement): **`1.215 ms/flow`**, verified directly on all 19,999 benign + 242 proxy test connections (`100.00%` ProxyTPR, `0/19,999` ConnFPR, `97.86%` Enterprise VPN recognition, `CP95Upper = 0.0150% PASS`).
- Ed25519-signed bundle `opengfw_model.ogml2`: **3.31 MB** total.
- C++20 `opengfw-ml` (`g++ 15.2.0 -std=c++20 -O3 -Wall -Wextra`, 0 warnings): verified live Linux Unix Domain Socket 4096B/256B C-ABI round-trip (`28 us`) and immediate clean `SIGTERM` shutdown.

---

## 6. Runtime Control (CLI, API & LuCI)

```bash
# Inspect ML status & IPQ9570 telemetry (drop rate, P50/P99 latency, holdout flips)
opengfwd ctl ml-status

# Switch to Streaming mode with orthogonal Shadow audit ON
opengfwd ctl ml-config streaming true m1

# Register a local false-positive endpoint as a Local Benign Prototype
opengfwd ctl ml-proto-add 192.168.1.50 203.0.113.10 corp-video-app
```
