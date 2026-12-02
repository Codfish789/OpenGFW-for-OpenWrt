# Machine Learning Encrypted Traffic Recognition (`opengfw-ml`)

OpenGFW-for-OpenWrt integrates a decoupled, Fail-Open **Stage-2.5 Machine Learning Encrypted Traffic Recognition** subsystem alongside its deterministic 4-layer DPI pipeline (`Layer 0` Access Lists -> `Layer 1` Protocol Parsers & Detectors -> `Layer 2` Programmable Classifier & GeoIP -> `Layer 3` Policy Routing & Enforcement).

---

## 1. Minimum Hardware Target & Process Isolation

- **Router Minimum Target**: **Qualcomm IPQ9570** (Quad ARM Cortex-A73 @ 2.2 GHz, ARMv8.0-A NEON, **2 GB RAM**, **8 GB ROM**) or equivalent/higher `aarch64` router.
- **Process Architecture**:
  - `opengfwd` (Go) owns NFQUEUE packet inspection, Stage-1 shared parsers (`dns`, `tls`, `quic`, `http`), capture-point monotonic timing (`SharedTimingState.LastPacketTime`), and multi-modal feature extraction on **CPU cores 0-1**.
  - `opengfw-ml` (C++20, `ml/sidecar/`) runs as an isolated companion daemon pinned to **CPU cores 2-3** (`taskset -c 2,3`), using **LightGBM C API** (M1 fast-path) and **ONNX Runtime XNNPACK / CPU EP** (M2 INT8 gray-zone escalation).
  - OpenWrt packaging (`openwrt/opengfw-ml/Makefile`) exposes `CONFIG_OPENGFW_ML_LIGHTGBM` and `CONFIG_OPENGFW_ML_ONNXRUNTIME` (default `y`), and `opengfw-ml.init` cryptographically verifies & activates `/etc/opengfw/models/opengfw_model.ogml2` via `opengfwd ml-activate` (Ed25519 + per-file SHA-256 + `schema_hash`) before launching the sidecar.
  - Communication uses a fixed binary C-ABI (**4096B request / 256B response**, verified via FNV-64a `schema_hash = 0xb27a31e5365eac27`) over Unix Domain Socket (`/var/run/opengfw-ml.sock`). Backend capability & degraded-mode flags (`lgb`, `onnx`, `osr_centroids`, `degraded`) are reported live in `/api/v1/ml/status`.
- **Local Training Target**: Single **NVIDIA RTX 4070 Laptop GPU (8 GB GDDR6 VRAM, BF16)** — peak training VRAM stays strictly below `0.65 GB` (`< 6.8 GB` budget).

---

## 2. Core Engineering Principles

### 2.1 Strict Separation of Recognition vs. Business Disposition & Blast-Radius Safety
- `opengfw-ml` **NEVER** outputs firewall actions (`allow`/`block`/`route`). It emits pure recognition metadata into `PropertyBag["ml"]`:
  - `ml.status`: `classified` | `abstain` (insufficient probability or Top1-Top2 margin) | `novel` (open-set SupCon centroid anomaly)
  - `ml.family` / `ml.is_proxy_family` / `ml.is_vpn_family` / `ml.is_benign_family`
  - `ml.prob`, `ml.margin`, `ml.osr_distance`, `ml.top_features`, `ml.shadow`
- **Enterprise VPNs** (`vpn_wireguard`, `vpn_openvpn`, `vpn_ipsec`, `vpn_mesh`, `vpn_ssl`) are separated cleanly from circumvention proxies (`proxy_*`) using identical strict sidecar gates (`min_prob=0.90, min_margin=0.25`), so enterprise policy rules can explicitly `allow` or `route` corporate VPN traffic.
- **Open-Set Novelty (`ml.status == "novel"`)** ALWAYS enters **Audit-Only** first and is never auto-blocked. Administrators can persist false-positive endpoints as **Local Benign Prototypes** (`/etc/opengfw/ml_local_benign.list`) via LuCI or `opengfwd ctl ml-proto-add`.
- **Collateral Blast-Radius Protection**:
  - Async ML block dispositions default to `ml.block_scope: "flow"` (never blindly imposing a 10-minute whole-IP ban!). Even under opt-in `ml.block_scope: "ip"`, known shared CDN IPs (`intel.IsKnownCDN`) are never whole-IP banned.
  - During `ml.shadow: true`, `opengfwd` counts how many OTHER distinct active/recent flows shared each flagged `DstIP` within 10 minutes (`shadow_blast_radius_events`, `shadow_blast_radius_max_flows`, `shadow_blast_radius_total_flows` in `/api/v1/ml/status` and `blast_radius_flows=N` in audit logs).

### 2.2 Dual Detection Modes + Orthogonal `ml.shadow` Switch
- `ml.mode`: `off` (default) | `streaming` (**Recommended**, zero forwarding latency) | `realtime` (bounded-timeout fail-open) | `hybrid` (**Experimental**, enable only after on-board IPQ9570 full-load verification).
- `ml.shadow` (`true | false`): Orthogonal independent switch allowing BOTH `streaming` and `hybrid` to observe before enforcing.

### 2.3 Formal Observation Windows, Label Invariance & Online/Offline Parity
- Windows **`W1` (6 packets)**, **`W2` (20 packets)**, and **`W_STREAM` (every 32 packets / 5s up to 60s)** are counted strictly on **bidirectional application-payload packets** (`len(payload) > 0`), using exact **capture-point timestamps** on both online `engine` (`mlscore`) and offline `ogml-extract`.
- Automated Go acceptance tests enforce zero training-serving skew:
  - `TestPCAPExtractionLabelInvariance` & `TestCSVExtractionLabelInvariance` (`cmd/ogml-extract/main_test.go`): changing `--label` on the same PCAP or CSV keeps all model inputs (`tab_feats`, `tab_missing_mask`, `seq_feats`, `raw_bytes_b64`, `window_id`) **byte-for-byte identical**, with zero synthetic byte/TLS/DNS fabrication on payload-less CSVs.
  - `TestOnlineOfflineFeatureParity` (`internal/engine/ml_parity_test.go`): replaying identical timestamped TCP and UDP packet streams through live `engine.Engine` (`mlscore` -> UDS) vs offline `FlowFeatureExtractor` produces matching windows, capture-point IATs, sequence tensors, and tabular features.

---

## 3. Leak-Free Corpus, Raw-Flow Splitting & Blind Port-443 Verification (`v2.1`)

All models were retrained from scratch on **NVIDIA GeForce RTX 4070 Laptop GPU (8 GB VRAM, BF16)** over **87 label-blind extracted shards (`schema_hash = 0xb27a31e5365eac27`)**:
- **Zero raw-flow overlap**: Zenodo EncryptedVPN preserves exact original JSON flow IDs (`ORIG_FLOW_ID`, 41 raw flows -> 4,321 slices) and assigns whole raw flows atomically to one split (`26` train / `6` val / `9` test; **0 shared raw flows**).
- **Zero day/session/SNI overlap**: CESNET-TLS22 (6 chronological days) and CESNET-QUIC22 (6 chronological days) are split strictly by capture date (Days 1–4 train, Day 5 val, Day 6 blind future-day test: `2021-10-17` TLS + `2022-11-27` QUIC). Docker dual-hop captures are split strictly by session (`fiber_eu` + `fiber_eu_p443` train, `transpacific` val, and a **100% blind port-443 session `blind_wan_p443`** with unseen WAN profile `28ms+55ms / 0.25% loss`, unseen SNIs `gw-blind.test.net` / `site-blind-*.test.net`, authentic in-PCAP port-53 DNS, and ALL 9 proxies on **port 443** as test).

| Split | Raw Flows (`orig_flow_uid`) | Sessions | Connections (`flow_uid`) | Windows | Breakdown (`raw_flows / connections / windows`) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Train** | 66,144 | 13 | 68,620 | 140,829 | CESNET: `64,000 / 64,000 / 129,423`; Docker: `2,118 / 2,118 / 6,379`; Zenodo: `26 / 2,502 / 5,027` |
| **Val** | 17,188 | 6 | 17,735 | 36,968 | CESNET: `16,000 / 16,000 / 32,272`; Docker: `1,182 / 1,182 / 3,590`; Zenodo: `6 / 553 / 1,106` |
| **Blind Test** | **16,955** | **6** | **18,212** | **37,789** | CESNET future-day: `16,000 / 16,000 / 32,427`; Docker blind port-443 PCAP: `946 / 946 / 2,826` (`451` proxies + `495` benign/WG); Zenodo held-out raw flows: `9 / 1,266 / 2,536` |

---

## 4. Measured Results (Real Go M0, Progressive Ablation, Cascade Cost-Benefit & Group LOPO)

### 4.1 Real Go Layer-1/Layer-2 `M0` vs. Progressive ML Tiers (`min_prob=0.90, min_margin=0.25`)

All ML metrics use identical strict sidecar thresholds (`min_prob=0.90, min_margin=0.25`) for BOTH proxies AND enterprise VPNs, with post-hoc L-BFGS temperature scaling on unweighted validation logits:

| Tier | Blind Port-443 Proxy TPR (451 conns) | Enterprise VPN Strict Recog. (1,306 conns) | Conn FPR (17,761 benign conns) | CP95 Upper Bound | Test ECE | Peak VRAM | `< 0.02%` Power Gate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Real Go `M0`** (PCAP subset only: 946 conns) | 49.45% (`223/451`) | 100.00% (`40/40` WG) | 26.26% (`130/495`, mid-stream uTP) | 29.72% | — | CPU | FAIL |
| `M1-no-ep` (LGB w/o 5m ep stats) | 99.33% (`448/451`) | 99.85% (`1,304/1,306`) | 0.0000% (`0/17,761`) | **0.0169%** | 0.0118 | CPU | **PASS** |
| `M1` (LGB + 12 cheap 5m ep stats) | 99.78% (`450/451`) | 99.85% (`1,304/1,306`) | 0.0000% (`0/17,761`) | **0.0169%** | 0.0118 | CPU | **PASS** |
| `M2` (Proto-Aware Tab + 64x8 Seq + SupCon) | 98.89% (`446/451`) | 99.85% (`1,304/1,306`) | 0.0000% (`0/17,761`) | **0.0169%** | **0.0113** | 0.336 GB | **PASS** |
| `M3` (`M2` + 6x256B Raw-Byte NetMamba) | 98.89% (`446/451`) | 99.92% (`1,305/1,306`) | 0.0000% (`0/17,761`) | **0.0169%** | 0.0117 | 0.625 GB | **PASS** |
| `M4` (`M3` + Endpoint Graph branch) | 100.00% (`451/451`) | 100.00% (`1,306/1,306`) | 0.0056% (`1/17,761`) | 0.0267% | 0.0116 | 0.625 GB | **FAIL** (1 FP) |

- **Real Go `M0` incremental gain on the exact same 946 blind port-443 PCAP connections**: Real Go Layer-1/Layer-2 rules caught `223/451` proxies (strong on SS-2022 `39/39`, Vision `40/40`, REALITY `40/40`, Hysteria2 `45/51`, AnyTLS `40/55`, XHTTP `19/55`, while missing **100%** of port-443 `proxy_vless_xudp` `0/80`, `proxy_tuic_masque` `0/51`, `proxy_trojan_nested` `0/40`, and raising `130/495` FPs on mid-stream `benign_p2p_utp` via `mieru`/`udp_fet`). On those identical 946 flows, `M1 + M2 (gray_only)` delivers **`+228` incremental proxy detections (`451/451`)** and **`-130` fewer FPs (`0/495`)**.

### 4.2 Actual Sidecar Cascade Cost-Benefit Evaluation (`18,212` connections / `37,789` windows)

Evaluated side-by-side on the identical blind test set under exact sidecar gates (`min_prob=0.90, min_margin=0.25`, `m2_int8.onnx` 329.5 KB):

| Strategy | Proxy TPR (451) | VPN Strict (1,306) | Benign FPR (17,761) | Abstain / 1k | Novel / 1k | M2 Calls (`% wins`) | M2 Calls / 1k | Host CPU ms / 1k |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `M1 only` | 99.78% (`450`) | 99.85% (`1,304`) | 0.0000% (`0`) | 0.11 | 0.00 | 0 (`0.00%`) | 0.0 | 77.19 ms |
| **`M1 + M2 (gray_only)`** (**Default**) | **100.00%** (`451`, `+0.05/1k`) | **99.92%** (`1,305`, `+0.05/1k`) | **0.0000%** (`0`) | **0.00** | 0.16 | **25 (`0.07%`)** | **1.4** | **78.84 ms** |
| `M1 + M2 (mid_plus_gray)` (Legacy) | 100.00% (`451`, `+0.05/1k`) | 99.92% (`1,305`, `+0.05/1k`) | 0.0000% (`0`) | 0.00 | 0.33 | 19,959 (`52.82%`) | 1,095.9 | 1,666.05 ms |
| `M2 standalone` | 98.89% (`446`) | 99.85% (`1,304`) | 0.0000% (`0`) | 0.05 | 0.71 | 37,789 (`100.00%`) | 2,075.0 | 3,138.94 ms |

**Decision**: `M1 + M2 (gray_only)` captures **100% of M2's accuracy gain (`451/451` proxy, `99.92%` VPN, `0/17,761` FP)** with **`798x` fewer M2 calls (`0.07%` vs `52.82%`)** and **`21.1x` lower CPU (`78.84` vs `1,666.05 ms / 1k conns`)** than the legacy `mid_plus_gray` escalation condition.

### 4.3 Whole-Family Group LOPO Zero-Day Tests (Shared-Implementation Variants Held Out Together)

| Held-Out Variant Group (0 samples in train/val) | Model | Proxy Transfer (`proxy_*`) | OSR Novel (`StatusNovel`, Audit-Only) | Total Surfaced | Benign FPR (`17,761`) | Benign Novel Rate |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`proxy_vless_vision` + `proxy_vless_reality`** (80 blind port-443 flows; zero `xtls-rprx-vision` in train) | `M1` | 33.75% (`27/80`) | 0.00% (`0/80`) | 33.75% (`27/80`) | 0.0000% (`0`) | 0.000% (`0`) |
| **`proxy_vless_vision` + `proxy_vless_reality`** | **`M2` + SupCon OSR** | **71.25%** (`57/80`) | **28.75%** (`23/80`) | **100.00%** (`80/80`) | **0.0000%** (`0`) | 0.017% (`3`) |
| **`proxy_hysteria2` + `proxy_tuic_masque`** (102 blind port-443 flows; zero UDP/QUIC proxy in train) | `M1` | 0.00% (`0/102`) | 0.00% (`0/102`) | 0.00% (`0/102`) | 0.0000% (`0`) | 0.000% (`0`) |
| **`proxy_hysteria2` + `proxy_tuic_masque`** | **`M2` + SupCon OSR** | 3.92% (`4/102`) | **32.35%** (`33/102`: TUIC `45.1%`, Hy2 `19.6%`) | **36.27%** (`37/102`) | **0.0000%** (`0`) | 0.011% (`2`) |

### 4.4 Anti-Shortcut & Modality-Collapse Stress Tests (946 Blind Port-443 PCAP Flows)

| Stress Test | Proxy TPR (`451`) | Benign FPR (`495`) | VPN Strict (`40` WG) | PCAP ECE |
| :--- | :---: | :---: | :---: | :---: |
| `M1` — Port 443 Forced | **99.78%** (`450/451`) | 0.00% (`0/495`) | 100.0% | 0.0030 |
| `M1` — Port 443 + Cold-Start Zero Endpoint Stats | **99.33%** (`448/451`) | 0.00% (`0/495`) | 100.0% | 0.0052 |
| `M2 INT8` — Port 443 Forced | **98.89%** (`446/451`) | 0.00% (`0/495`) | 100.0% | 0.0020 |
| `M2 INT8` — Port 443 + Cold-Start Zero Endpoint Stats | **98.89%** (`446/451`) | 0.00% (`0/495`) | 100.0% | 0.0027 |
| `M2 INT8` — **Sequence-ONLY** (Tabular 100% Zeroed) | **41.46%** (`187/451`) | 0.00% (`0/495`) | 97.5% | — |

---

## 5. Signed `.ogml2` Activation & Target IPQ9570 Hardware Verification

- **Verified Bundle Export & Activation**:
  - `export_ogml2.py` exports tier-specific ONNX files (`m2_int8.onnx`: **329.5 KB**, `100.0%` FP32/INT8 Top-1 agreement, `1.185 ms/flow` single-thread host CPU) and packs `m1_tcp.lgb`, `m1_udp.lgb`, `multimodal_int8.onnx`, `osr_centroids.tsv`, and `golden_parity.tsv` into an Ed25519-signed `.ogml2` archive (`schema_hash = 0xb27a31e5365eac27`).
  - `opengfwd ml-activate --bundle <file.ogml2> --pubkey <pub.pem> --active-dir /var/run/opengfw-ml/active` verifies Ed25519 signature, `schema_hash`, and per-file SHA-256 digests before atomically writing active model paths and `env.sh` for `opengfw-ml.init`.
  - Host WSL verification (`g++ -std=c++20 -O3 -Wall -Wextra`, 0 warnings) confirmed live UDS C-ABI round-trip (`307 us`), real `osr_centroids.tsv` loading (`flags=0x18`), and explicit degraded-backend reporting when native `liblightgbm`/`libonnxruntime` are absent.
- **Target Board Acceptance Gate (Requires Physical IPQ9570 Hardware)**:
  - Host/WSL latency numbers do **not** substitute for on-board IPQ9570 load testing. Before flipping `ml.shadow: false` or enabling `hybrid` on target routers, run fixed-vector parity and full-load verification directly on IPQ9570:

```bash
# 1. Verify signed bundle activation & fixed-vector parity on target IPQ9570
opengfwd ml-activate \
  --bundle /etc/opengfw/models/opengfw_model.ogml2 \
  --pubkey /etc/opengfw/models/opengfw_ml_pub.pem \
  --active-dir /var/run/opengfw-ml/active

source /var/run/opengfw-ml/active/env.sh
opengfw-ml --tier m2 --escalate-policy gray_only \
  --tcp-lgb "$ACTIVE_TCP_LGB" --udp-lgb "$ACTIVE_UDP_LGB" \
  --onnx "$ACTIVE_ONNX" --osr-centroids "$ACTIVE_OSR_CENTROIDS" \
  --verify-golden "$ACTIVE_GOLDEN_PARITY"

# 2. Check live backend, bundle SHA-256, degraded flag, drop rate & shadow blast radius
opengfwd ctl ml-status
```

---

## 6. Runtime Control (CLI, API & LuCI)

```bash
# Inspect ML status, active backend, bundle SHA-256, degraded state & shadow blast radius
opengfwd ctl ml-status

# Switch to Streaming mode with orthogonal Shadow audit ON (default gray_only M1+M2 cascade)
opengfwd ctl ml-config streaming true m2

# Register a local false-positive endpoint as a persistent Local Benign Prototype
opengfwd ctl ml-proto-add 192.168.1.50 203.0.113.10 corp-video-app
```
