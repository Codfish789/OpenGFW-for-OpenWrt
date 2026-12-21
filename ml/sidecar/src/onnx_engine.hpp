// SPDX-License-Identifier: LicenseRef-MITNC-1.0
#pragma once

#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef USE_ONNXRUNTIME
#include <onnxruntime_cxx_api.h>
#endif

namespace ogml {

struct NeuralOutput {
    bool               valid         = false;
    bool               has_embedding = false;
    ProtocolFamily     family        = ProtocolFamily::Unknown;
    ProtocolFamily     top2_family = ProtocolFamily::Unknown;
    float              prob        = 0.0f;
    float              top2_prob   = 0.0f;
    float              margin      = 0.0f;
    std::array<float, 16> embedding{}; // Compact SupCon embedding for OSR distance calculation
    float              modality_weights[4]{0.0f, 0.5f, 0.5f, 0.0f};
};

// Tier-2b ONNX Runtime engine for M2 (Seq-Mamba/1D-ResNet), M3 (6x256B NetMamba-S),
// and M4 (Endpoint Tabular MLP fusion). Uses 2 threads pinned to Cortex-A73 cores 2-3.
class ONNXEngine {
public:
    ONNXEngine() = default;
    ~ONNXEngine() { unload(); }
    ONNXEngine(const ONNXEngine&) = delete;
    ONNXEngine& operator=(const ONNXEngine&) = delete;
    ONNXEngine(ONNXEngine&&) = delete;
    ONNXEngine& operator=(ONNXEngine&&) = delete;

    void unload() {
        loaded_ = false;
#ifdef USE_ONNXRUNTIME
        session_.reset();
#endif
    }

    bool load(const std::string& onnx_path, ActiveTier tier) {
        unload();
        (void)tier;
#ifdef USE_ONNXRUNTIME
        if (onnx_path.empty()) return false;
        try {
            Ort::SessionOptions opts;
            opts.SetIntraOpNumThreads(2);
            opts.SetInterOpNumThreads(1);
            opts.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_ALL);
            session_ = std::make_unique<Ort::Session>(shared_ort_env(), onnx_path.c_str(), opts);
            loaded_ = true;
            return true;
        } catch (...) {
            session_.reset();
            loaded_ = false;
            return false;
        }
#else
        (void)onnx_path;
        return false;
#endif
    }

    bool is_loaded() const { return loaded_; }

    // Runs batched inference over B=1..16 requests (micro-batching maximizes NEON SIMD utilization).
    std::vector<NeuralOutput> infer_batch(const std::vector<FlowRequestWire>& batch,
                                          const std::vector<std::array<float, 16>>& graph_feats) const {
        std::vector<NeuralOutput> outs(batch.size());
        if (batch.empty() || graph_feats.size() != batch.size()) {
            return outs;
        }
#ifdef USE_ONNXRUNTIME
        if (loaded_ && session_) {
            try {
                const int64_t B = static_cast<int64_t>(batch.size());
                std::vector<float> tab_buf(static_cast<size_t>(B) * kMaxTabularDims);
                std::vector<float> seq_buf(static_cast<size_t>(B) * kMaxSeqSteps * kSeqStepDims);
                std::vector<float> raw_buf(static_cast<size_t>(B) * kMaxRawPackets * kRawPacketBytes);
                std::vector<float> grp_buf(static_cast<size_t>(B) * 16);

                for (size_t i = 0; i < batch.size(); ++i) {
                    for (size_t k = 0; k < kMaxTabularDims; ++k) {
                        float v = batch[i].tab_feats[k];
                        tab_buf[i * kMaxTabularDims + k] = std::isfinite(v) ? v : 0.0f;
                    }
                    for (size_t t = 0; t < kMaxSeqSteps; ++t) {
                        for (size_t d = 0; d < kSeqStepDims; ++d) {
                            float v = batch[i].seq_feats[t][d];
                            seq_buf[(i * kMaxSeqSteps + t) * kSeqStepDims + d] = std::isfinite(v) ? v : 0.0f;
                        }
                    }
                    for (size_t p = 0; p < kMaxRawPackets; ++p) {
                        for (size_t b = 0; b < kRawPacketBytes; ++b) {
                            raw_buf[i * (kMaxRawPackets * kRawPacketBytes) + p * kRawPacketBytes + b] =
                                static_cast<float>(batch[i].raw_bytes[p][b]) / 255.0f;
                        }
                    }
                    for (size_t k = 0; k < 16; ++k) {
                        float v = graph_feats[i][k];
                        grp_buf[i * 16 + k] = std::isfinite(v) ? v : 0.0f;
                    }
                }

                auto mem = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
                std::array<int64_t, 2> tab_shape{B, static_cast<int64_t>(kMaxTabularDims)};
                std::array<int64_t, 3> seq_shape{B, static_cast<int64_t>(kMaxSeqSteps), static_cast<int64_t>(kSeqStepDims)};
                std::array<int64_t, 3> raw_shape{B, static_cast<int64_t>(kMaxRawPackets), static_cast<int64_t>(kRawPacketBytes)};
                std::array<int64_t, 2> grp_shape{B, 16};

                std::vector<Ort::Value> inputs;
                inputs.push_back(Ort::Value::CreateTensor<float>(mem, tab_buf.data(), tab_buf.size(), tab_shape.data(), tab_shape.size()));
                inputs.push_back(Ort::Value::CreateTensor<float>(mem, seq_buf.data(), seq_buf.size(), seq_shape.data(), seq_shape.size()));
                inputs.push_back(Ort::Value::CreateTensor<float>(mem, raw_buf.data(), raw_buf.size(), raw_shape.data(), raw_shape.size()));
                inputs.push_back(Ort::Value::CreateTensor<float>(mem, grp_buf.data(), grp_buf.size(), grp_shape.data(), grp_shape.size()));

                const char* in_names[]  = {"tab_feats", "seq_feats", "raw_bytes", "graph_feats"};
                const char* out_names[] = {"probs", "embedding"};
                auto outputs = session_->Run(Ort::RunOptions{nullptr}, in_names, inputs.data(), 4, out_names, 2);

                if (outputs.empty() || !outputs[0].IsTensor()) {
                    return outs;
                }
                auto p_info = outputs[0].GetTensorTypeAndShapeInfo();
                if (p_info.GetElementType() != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
                    return outs;
                }
                auto p_shape = p_info.GetShape();
                if (p_shape.size() != 2 || p_shape[0] != B || p_shape[1] != static_cast<int64_t>(kNumClasses) ||
                    p_info.GetElementCount() != static_cast<size_t>(B) * static_cast<size_t>(kNumClasses)) {
                    return outs;
                }
                const float* probs_ptr = outputs[0].GetTensorData<float>();
                const size_t n_cls = static_cast<size_t>(p_shape[1]);

                const float* emb_ptr = nullptr;
                size_t emb_dim = 0;
                if (outputs.size() >= 2 && outputs[1].IsTensor()) {
                    auto e_info = outputs[1].GetTensorTypeAndShapeInfo();
                    if (e_info.GetElementType() == ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
                        auto e_shape = e_info.GetShape();
                        if (e_shape.size() == 2 && e_shape[0] == B && e_shape[1] >= 16 &&
                            e_info.GetElementCount() == static_cast<size_t>(B) * static_cast<size_t>(e_shape[1])) {
                            emb_ptr = outputs[1].GetTensorData<float>();
                            emb_dim = static_cast<size_t>(e_shape[1]);
                        }
                    }
                }

                for (size_t i = 0; i < batch.size(); ++i) {
                    int b1 = 0, b2 = 1;
                    float p1 = -1.0f, p2 = -1.0f;
                    for (size_t c = 0; c < n_cls; ++c) {
                        float v = probs_ptr[i * n_cls + c];
                        if (!std::isfinite(v)) v = 0.0f;
                        if (v > p1) { p2 = p1; b2 = b1; p1 = v; b1 = static_cast<int>(c); }
                        else if (v > p2) { p2 = v; b2 = static_cast<int>(c); }
                    }
                    outs[i].valid = true;
                    outs[i].prob = std::clamp(p1, 0.0f, 1.0f);
                    outs[i].top2_prob = std::clamp(p2, 0.0f, 1.0f);
                    outs[i].margin = outs[i].prob - outs[i].top2_prob;
                    outs[i].family = class_index_to_family(b1);
                    outs[i].top2_family = class_index_to_family(b2);
                    if (emb_ptr != nullptr && emb_dim >= 16) {
                        double emb_norm2 = 0.0;
                        bool emb_ok = true;
                        for (size_t k = 0; k < 16; ++k) {
                            float ev = emb_ptr[i * emb_dim + k];
                            if (!std::isfinite(ev)) {
                                emb_ok = false;
                                ev = 0.0f;
                            }
                            outs[i].embedding[k] = ev;
                            emb_norm2 += static_cast<double>(ev) * static_cast<double>(ev);
                        }
                        outs[i].has_embedding = emb_ok && std::isfinite(emb_norm2) && emb_norm2 > 1e-6;
                    }
                }
                return outs;
            } catch (...) {
                // Fail-open cleanly to M1 output if ONNX session encounters malformed tensor.
            }
        }
#endif
        return outs;
    }

private:
#ifdef USE_ONNXRUNTIME
    // Single process-wide Ort::Env guarantees strict ORT lifetime ordering across SIGHUP reloads.
    static Ort::Env& shared_ort_env() {
        static Ort::Env env(ORT_LOGGING_LEVEL_WARNING, "opengfw-ml");
        return env;
    }
#endif

    bool            loaded_ = false;
#ifdef USE_ONNXRUNTIME
    std::unique_ptr<Ort::Session> session_;
#endif
};

} // namespace ogml
