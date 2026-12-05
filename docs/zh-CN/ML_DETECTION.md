# 机器学习加密流量识别（`opengfw-ml`）

[English](../ML_DETECTION.md) | **简体中文** | [繁體中文](../zh-TW/ML_DETECTION.md) | [日本語](../ja/ML_DETECTION.md)

OpenGFW-for-OpenWrt 提供可选的、解耦且 Fail-Open 的 **Stage-2.5 机器学习加密流量识别** 子系统（`opengfw-ml`），用于在大内存 ARM64 路由器上补充确定性 L3–L7 DPI 流水线。

---

## 1. 工作原理

### 进程隔离与二进制 IPC

```mermaid
flowchart LR
    GO["opengfwd (Go)\n核心 0-1\n数据包捕获、Stage-1/2 DPI、\n多窗口特征提取"] -- "4096B 二进制请求\n(Unix Domain Socket)" --> ML["opengfw-ml (C++20)\n核心 2-3 (taskset)\nM1 LightGBM 快路径\n+ M2 ONNX Runtime 级联"]
    ML -- "256B 二进制响应\n(classified / abstain / novel)" --> GO
    GO --> L23["Layer 2 分类器与 Layer 3 策略\n(放行 / 审计 / 分流 / 单流五元组阻断)"]
```

- **`opengfwd`（Go）** 负责数据包捕获、Stage-1 共享解析（`dns`、`tls`、`quic`、`http`）、抓包点时间统计与多窗口特征提取。
- **`opengfw-ml`（C++20，`ml/sidecar/`）** 作为独立守护进程运行（可通过 `taskset` 绑定独立 CPU 核心），内部采用两级级联推理：
  - **M1 快路径**：基于流表格特征与 5 分钟端点聚合统计的 LightGBM GBDT 分类器。
  - **M2 灰区升级**：仅当 M1 落入灰区时才调用 INT8 ONNX Runtime 序列神经网络模型（默认 `escalate_policy: gray_only`），降低路由器 CPU 占用。
- **Fail-Open 二进制 C-ABI**：两进程通过 `/var/run/opengfw-ml.sock` 交换定长二进制帧（`4096B` 请求 / `256B` 响应），并校验 `schema_hash`、`extractor_version` 与 `extractor_fingerprint`。边车不可用、超时或降级时自动 Fail-Open，不阻塞正常转发。

### 识别与策略严格解耦

- `opengfw-ml` **不输出任何防火墙动作**，仅将识别元数据写入 `PropertyBag["ml"]`：
  - `ml.status`：`classified` | `abstain`（置信度或 Top1–Top2 间隔不足） | `novel`（开放集未知异常）
  - `ml.family`、`ml.is_proxy_family`、`ml.is_vpn_family`、`ml.is_benign_family`
  - `ml.prob`、`ml.margin`、`ml.osr_distance`、`ml.top_features`、`ml.shadow`
- **代理与企业 VPN 分离**：代理协议族（`proxy_*`）与企业/组网 VPN 协议族（`vpn_*`）独立输出，便于 Layer 2/3 分别制定放行、分流或阻断策略。
- **开放集未知类（`novel`）**：始终进入**仅审计**状态，永不自动阻断；管理员可将误报端点注册为持久化**本地良性原型**（`/etc/opengfw/ml_local_benign.list`）。
- **降级保护**：任何标记为 `degraded=true` 的推理结果会被强制限定为仅审计，不会触发 `block` 或 `route`。

### 观测窗口与爆炸半径控制

- **有效载荷包窗口**：按双向应用层有效载荷包（`len(payload) > 0`）触发特征快照，包括 `W1`（6 包）、`W2`（20 包）、`W_STREAM`（周期采样至 60 秒）与短流 `W_FINAL`。
- **早期释放休眠存根**：连续窗口判为良性的流会释放活跃特征缓冲，仅保留轻量存根以便流量突发时重新唤醒。
- **单流精细处置**：异步 ML 阻断默认使用 `ml.block_scope: flow`（严格单流五元组丢弃），不波及同目的 IP 的其他连接或局域网设备；即使显式开启 `block_scope: ip`，已知共享 CDN IP 也不会被整 IP 封禁。

### 签名模型包（`.ogml2`）激活

模型包（`.ogml2`）封装 LightGBM 模型、INT8 ONNX 模型、开放集质心与 Ed25519 签名清单：

- `opengfwd ml-activate` 在独立版本目录中校验 Ed25519 签名、`schema_hash`、`extractor_version`、`extractor_fingerprint` 及各文件 SHA-256 摘要，全部通过后原子切换 `current` 软链接并写入 `activated.json`。
- 当 `verify_signature=1` 且缺少有效签名包或验签失败时，`opengfw-ml` 以 `--abstain-only` 安全模式启动，拒绝加载未验签的散装模型文件。

---

## 2. 硬件要求

- **推荐硬件**：64 位 ARM（`aarch64`）路由器，**≥ 4 核 CPU** 且 **≥ 2 GB 内存**（如 Qualcomm IPQ9570 或 x86_64 软路由）。
- 低内存路由器（< 512 MB）保持 `ml.mode: off`，仅使用 Layer 0–3 确定性 DPI 流水线即可。

---

## 3. 配置与使用方法

### 1. 编译与安装 `opengfw-ml`

可通过 `openwrt/opengfw-ml/` 构建 OpenWrt 软件包（启用 `liblightgbm` 与 `libonnxruntime`），或使用 CMake（`ml/sidecar/CMakeLists.txt`）本地编译边车程序。

### 2. 激活签名模型包并启动边车

将签名 `.ogml2` 模型包和公钥放入 `/etc/opengfw/models/`，执行激活并启动服务：

```sh
opengfwd ml-activate \
  --bundle /etc/opengfw/models/opengfw_model.ogml2 \
  --pubkey /etc/opengfw/models/opengfw_ml_pub.pem \
  --active-dir /var/run/opengfw-ml/active

/etc/init.d/opengfw-ml enable
/etc/init.d/opengfw-ml start
```

### 3. 在 LuCI、UCI 或 CLI 中启用

推荐上线顺序：先以 `streaming` 模式配合 `shadow = 1`（仅审计观察）运行，在审计流中确认识别效果后再按需关闭 `shadow`。

**检测模式（`ml.mode`）**：
- `off`：关闭（默认）。
- `streaming`：异步流式推理，零转发延迟（推荐）。
- `realtime`：有界超时内联推理，超时自动 Fail-Open。
- `hybrid`：首窗口实时推理与异步流式结合（实验性）。

**正交影子开关（`ml.shadow`）**：
- `1`（`true`）：仅审计记录 ML 识别结果，不触发阻断或分流。
- `0`（`false`）：允许 Layer 2/3 策略根据 `ml.*` 分类结果执行处置。

**CLI 常用控制命令**：

```sh
# 查看边车连接状态、当前档位、模型包 SHA-256、推理时延与统计
opengfwd ctl ml-status

# 切换为流式模式并开启影子审计（m2 档位）
opengfwd ctl ml-config streaming true m2

# 将本地良性端点加入持久化良性原型库
opengfwd ctl ml-proto-add 192.168.1.50 203.0.113.10 corp-video-app
```

在 LuCI 中，可于 **服务 → OpenGFW → 概览** 的机器学习面板一键切换模式与影子开关，并在 **实时审计** 页点击 **Mark Benign** 登记良性端点。

---

## 4. 自定义训练与模型导出

仓库配套了离线特征提取与模型导出工具链，可用于构建自定义 `.ogml2` 模型包：

1. **提取特征（`cmd/ogml-extract`）**：
   ```sh
   go run ./cmd/ogml-extract -pcap capture.pcap -out features.jsonl -label benign_web_tls
   ```
2. **训练模型（`ml/trainer/`）**：
   按 `ml/trainer/requirements.txt` 安装依赖，使用 `ml/trainer/train_ablation.py` 训练 LightGBM 与序列神经网络模型。
3. **导出签名 `.ogml2` 包（`ml/trainer/export_ogml2.py`）**：
   将神经模型量化为 INT8 ONNX，计算清单哈希并使用 Ed25519 私钥签名，打包为可直接部署至路由器的 `.ogml2` 文件。
