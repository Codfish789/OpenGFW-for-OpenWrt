// SPDX-License-Identifier: GPL-3.0-or-later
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
    bool               valid       = false;
    ProtocolFamily     family      = ProtocolFamily::Unknown;
    ProtocolFamily     top2_family = ProtocolFamily::Unknown;
    float              prob        = 0.0f;
    float              top2_prob   = 0.0f;
    float              margin      = 0.0f;
    std::array<float, 16> embedding{}; // Compact SupCon embedding for OSR distance calculation
    float              modality_weights[4]{0.0f, 0.5f, 0.5f, 0.0f};
};

// Bounded LRU streaming hidden-state pool (max 4,096 concurrent flows * ~2KB = ~8MB RAM,
// strictly bounded well inside IPQ9570's 2GB RAM budget).
class HiddenStatePool {
public:
    static constexpr size_t kMaxFlows   = 4096;
    static constexpr size_t kStateFloats = 128;

    using StateVec = std::array<float, kStateFloats>;

    StateVec get_or_init(uint64_t stream_id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(stream_id);
        if (it != map_.end()) {
            lru_.splice(lru_.begin(), lru_, it->second);
            return it->second->second;
        }
        StateVec z{};
        return z;
    }

    void put(uint64_t stream_id, const StateVec& st) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(stream_id);
        if (it != map_.end()) {
            it->second->second = st;
            lru_.splice(lru_.begin(), lru_, it->second);
            return;
        }
        if (lru_.size() >= kMaxFlows) {
            auto last = lru_.back().first;
            map_.erase(last);
            lru_.pop_back();
        }
        lru_.emplace_front(stream_id, st);
        map_[stream_id] = lru_.begin();
    }

    void evict(uint64_t stream_id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(stream_id);
        if (it != map_.end()) {
            lru_.erase(it->second);
            map_.erase(it);
        }
    }

private:
    std::mutex mu_;
    std::list<std::pair<uint64_t, StateVec>> lru_;
    std::unordered_map<uint64_t, decltype(lru_)::iterator> map_;
};

// Tier-2b ONNX Runtime engine for M2 (Seq-Mamba/1D-ResNet), M3 (6x256B NetMamba-S),
// and M4 (Endpoint Flow-GAT). Uses 2 threads pinned to Cortex-A73 cores 2-3.
class ONNXEngine {
public:
    ONNXEngine() = default;

    bool load(const std::string& onnx_path, ActiveTier tier) {
        tier_ = tier;
        loaded_ = false;
#ifdef USE_ONNXRUNTIME
        if (onnx_path.empty()) return false;
        try {
            env_ = std::make_unique<Ort::Env>(ORT_LOGGING_LEVEL_WARNING, "opengfw-ml");
            Ort::SessionOptions opts;
            opts.SetIntraOpNumThreads(2);
            opts.SetInterOpNumThreads(1);
            opts.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_ALL);
            session_ = std::make_unique<Ort::Session>(*env_, onnx_path.c_str(), opts);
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
                                          const std::vector<std::array<float, 16>>& graph_feats) {
        std::vector<NeuralOutput> outs(batch.size());
#ifdef USE_ONNXRUNTIME
        if (loaded_ && session_ && !batch.empty()) {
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

                const float* probs_ptr = outputs[0].GetTensorData<float>();
                auto p_shape = outputs[0].GetTensorTypeAndShapeInfo().GetShape();
                size_t n_cls = (p_shape.size() >= 2) ? static_cast<size_t>(p_shape[1]) : 0;
                const float* emb_ptr = (outputs.size() >= 2) ? outputs[1].GetTensorData<float>() : nullptr;

                for (size_t i = 0; i < batch.size() && n_cls >= 2; ++i) {
                    int b1 = 0, b2 = 1;
                    float p1 = -1.0f, p2 = -1.0f;
                    for (size_t c = 0; c < n_cls; ++c) {
                        float v = probs_ptr[i * n_cls + c];
                        if (v > p1) { p2 = p1; b2 = b1; p1 = v; b1 = static_cast<int>(c); }
                        else if (v > p2) { p2 = v; b2 = static_cast<int>(c); }
                    }
                    outs[i].valid = true;
                    outs[i].prob = std::clamp(p1, 0.0f, 1.0f);
                    outs[i].top2_prob = std::clamp(p2, 0.0f, 1.0f);
                    outs[i].margin = outs[i].prob - outs[i].top2_prob;
                    outs[i].family = class_index_to_family(b1);
                    outs[i].top2_family = class_index_to_family(b2);
                    if (emb_ptr != nullptr) {
                        std::memcpy(outs[i].embedding.data(), emb_ptr + i * 16, 16 * sizeof(float));
                    }
                }
                return outs;
            } catch (...) {
                // Fail-open cleanly to M1 output if ONNX session encounters malformed tensor.
            }
        }
#endif
        // Compute deterministic 16-dim sequence/tabular embedding summary for OSR distance even without ORT.
        for (size_t i = 0; i < batch.size(); ++i) {
            outs[i].valid = false;
            outs[i].embedding = compute_lightweight_embedding(batch[i], graph_feats[i]);
            if (batch[i].window_id == static_cast<uint8_t>(WindowID::Final)) {
                state_pool_.evict(batch[i].stream_id);
            }
        }
        return outs;
    }

private:
    static std::array<float, 16> compute_lightweight_embedding(const FlowRequestWire& req,
                                                               const std::array<float, 16>& g) {
        std::array<float, 16> e{};
        for (size_t k = 0; k < 8; ++k) {
            float acc = 0.0f;
            size_t n = std::min<size_t>(req.seq_len, kMaxSeqSteps);
            for (size_t t = 0; t < n; ++t) {
                acc += req.seq_feats[t][k];
            }
            e[k] = (n > 0) ? std::tanh(acc / static_cast<float>(n)) : 0.0f;
        }
        for (size_t k = 0; k < 4; ++k) {
            e[8 + k] = std::tanh(req.tab_feats[k * 7] * 0.1f);
        }
        for (size_t k = 0; k < 4; ++k) {
            e[12 + k] = std::tanh(g[k] * 0.25f);
        }
        return e;
    }

    ActiveTier      tier_   = ActiveTier::M1;
    bool            loaded_ = false;
    HiddenStatePool state_pool_;
#ifdef USE_ONNXRUNTIME
    std::unique_ptr<Ort::Env>     env_;
    std::unique_ptr<Ort::Session> session_;
#endif
};

} // namespace ogml
