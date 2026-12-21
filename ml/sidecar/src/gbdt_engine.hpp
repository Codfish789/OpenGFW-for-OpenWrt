// SPDX-License-Identifier: LicenseRef-MITNC-1.0
#pragma once

#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>

#ifdef USE_LIGHTGBM
#include <LightGBM/c_api.h>
#endif

namespace ogml {

enum class ExplainMode : uint8_t {
    Off       = 0, // Zero SHAP overhead (fastest M1 path: ~0.25ms TCP / ~0.22ms UDP)
    NonBenign = 1, // Compute top-3 SHAP only for non-benign or escalated windows (default)
    Always    = 2, // Compute top-3 SHAP on every window (debug / profiling only)
};

struct GBDTOutput {
    ProtocolFamily family      = ProtocolFamily::Unknown;
    ProtocolFamily top2_family = ProtocolFamily::Unknown;
    float          prob        = 0.0f;
    float          top2_prob   = 0.0f;
    float          margin      = 0.0f;
    bool           escalate    = false; // True -> escalate ambiguous gray-zone flow to M2/M3/M4
    bool           used_native = false; // True iff native LightGBM booster produced this score
    TopFeatureWire top_features[3]{};
};

// M1 Fast-Path Engine: LightGBM over 64-dim TCP / 48-dim UDP tabular features
// (explicitly including the 12 cheap 5-minute endpoint aggregate statistics).
// Targets ~0.25 ms single-flow latency (~4,000 req/s on IPQ9570 Cortex-A73 cores 2-3).
class GBDTEngine {
public:
    GBDTEngine() = default;
    ~GBDTEngine() { unload(); }
    GBDTEngine(const GBDTEngine&) = delete;
    GBDTEngine& operator=(const GBDTEngine&) = delete;
    GBDTEngine(GBDTEngine&&) = delete;
    GBDTEngine& operator=(GBDTEngine&&) = delete;

    bool load_models(const std::string& tcp_model_path, const std::string& udp_model_path) {
#ifdef USE_LIGHTGBM
        BoosterHandle next_tcp = nullptr;
        BoosterHandle next_udp = nullptr;
        int next_tcp_classes = 0, next_tcp_features = 0;
        int next_udp_classes = 0, next_udp_features = 0;
        bool failed = false;
        int n_iter = 0;

        if (!tcp_model_path.empty()) {
            if (LGBM_BoosterCreateFromModelfile(tcp_model_path.c_str(), &n_iter, &next_tcp) == 0) {
                int n_cls = 0, n_feat = 0;
                if (LGBM_BoosterGetNumClasses(next_tcp, &n_cls) == 0 &&
                    LGBM_BoosterGetNumFeature(next_tcp, &n_feat) == 0 &&
                    n_cls == static_cast<int>(kNumClasses) &&
                    n_feat == static_cast<int>(kTCPTabularDims)) {
                    next_tcp_classes = n_cls;
                    next_tcp_features = n_feat;
                } else {
                    std::cerr << "[opengfw-ml] error: rejecting TCP LightGBM model with invalid shape (classes="
                              << n_cls << " features=" << n_feat << ", expected "
                              << kNumClasses << "x" << kTCPTabularDims << ")\n";
                    LGBM_BoosterFree(next_tcp);
                    next_tcp = nullptr;
                    failed = true;
                }
            } else {
                std::cerr << "[opengfw-ml] error: failed to load TCP LightGBM model: " << tcp_model_path << "\n";
                next_tcp = nullptr;
                failed = true;
            }
        }
        if (!failed && !udp_model_path.empty()) {
            if (LGBM_BoosterCreateFromModelfile(udp_model_path.c_str(), &n_iter, &next_udp) == 0) {
                int n_cls = 0, n_feat = 0;
                if (LGBM_BoosterGetNumClasses(next_udp, &n_cls) == 0 &&
                    LGBM_BoosterGetNumFeature(next_udp, &n_feat) == 0 &&
                    n_cls == static_cast<int>(kNumClasses) &&
                    n_feat == static_cast<int>(kUDPTabularDims)) {
                    next_udp_classes = n_cls;
                    next_udp_features = n_feat;
                } else {
                    std::cerr << "[opengfw-ml] error: rejecting UDP LightGBM model with invalid shape (classes="
                              << n_cls << " features=" << n_feat << ", expected "
                              << kNumClasses << "x" << kUDPTabularDims << ")\n";
                    LGBM_BoosterFree(next_udp);
                    next_udp = nullptr;
                    failed = true;
                }
            } else {
                std::cerr << "[opengfw-ml] error: failed to load UDP LightGBM model: " << udp_model_path << "\n";
                next_udp = nullptr;
                failed = true;
            }
        }

        if (failed || (next_tcp == nullptr && next_udp == nullptr)) {
            if (next_tcp) LGBM_BoosterFree(next_tcp);
            if (next_udp) LGBM_BoosterFree(next_udp);
            unload();
            return false;
        }

        std::scoped_lock lk(tcp_mu_, udp_mu_);
        if (tcp_booster_) LGBM_BoosterFree(tcp_booster_);
        if (udp_booster_) LGBM_BoosterFree(udp_booster_);
        tcp_booster_  = next_tcp;
        udp_booster_  = next_udp;
        tcp_classes_  = next_tcp_classes;
        udp_classes_  = next_udp_classes;
        tcp_features_ = next_tcp_features;
        udp_features_ = next_udp_features;
        return true;
#else
        unload();
        (void)tcp_model_path;
        (void)udp_model_path;
        return false;
#endif
    }

    void unload() {
#ifdef USE_LIGHTGBM
        std::scoped_lock lk(tcp_mu_, udp_mu_);
        if (tcp_booster_) {
            LGBM_BoosterFree(tcp_booster_);
            tcp_booster_ = nullptr;
        }
        if (udp_booster_) {
            LGBM_BoosterFree(udp_booster_);
            udp_booster_ = nullptr;
        }
        tcp_classes_ = 0;
        udp_classes_ = 0;
        tcp_features_ = 0;
        udp_features_ = 0;
#endif
    }

    bool has_native_model(uint8_t proto) const {
#ifdef USE_LIGHTGBM
        if (proto == 6) {
            std::lock_guard<std::mutex> lk(tcp_mu_);
            return tcp_booster_ != nullptr;
        }
        std::lock_guard<std::mutex> lk(udp_mu_);
        return udp_booster_ != nullptr;
#else
        (void)proto;
        return false;
#endif
    }

    GBDTOutput predict(const FlowRequestWire& req, float min_prob, float min_margin,
                       ExplainMode explain = ExplainMode::NonBenign) const {
#ifdef USE_LIGHTGBM
        // LightGBM C API single-row prediction mutates per-Booster predictor state
        // (and switches between NORMAL / CONTRIB modes), so serialize access per handle.
        std::mutex& handle_mu = (req.proto == 6) ? tcp_mu_ : udp_mu_;
        std::lock_guard<std::mutex> lk(handle_mu);
        BoosterHandle bh = (req.proto == 6) ? tcp_booster_ : udp_booster_;
        int n_cls = (req.proto == 6) ? tcp_classes_ : udp_classes_;
        int m_feat = (req.proto == 6) ? tcp_features_ : udp_features_;
        int n_feat = (req.proto == 6) ? static_cast<int>(kTCPTabularDims) : static_cast<int>(kUDPTabularDims);
        if (bh != nullptr && n_cls == static_cast<int>(kNumClasses) && m_feat == n_feat) {
            std::array<float, kMaxTabularDims> clean{};
            for (int i = 0; i < n_feat; ++i) {
                clean[i] = std::isfinite(req.tab_feats[i]) ? req.tab_feats[i] : 0.0f;
            }
            std::vector<double> out(static_cast<size_t>(n_cls), 0.0);
            int64_t out_len = 0;
            if (LGBM_BoosterPredictForMatSingleRow(
                    bh,
                    clean.data(),
                    C_API_DTYPE_FLOAT32,
                    n_feat,
                    1,
                    C_API_PREDICT_NORMAL,
                    0,
                    -1,
                    "num_threads=1",
                    &out_len,
                    out.data()) == 0 && out_len == static_cast<int64_t>(n_cls)) {
                GBDTOutput res = parse_class_probs(out, min_prob, min_margin);
                res.used_native = true;
                // Compute per-flow SHAP feature contributions ONLY on demand (avoids 14x latency
                // blowup from ~0.25ms to ~3.59ms on high-volume benign flows!).
                const bool want_contrib =
                    (explain == ExplainMode::Always) ||
                    (explain == ExplainMode::NonBenign && (!is_benign_family(res.family) || res.escalate));
                if (want_contrib) {
                    std::vector<double> contrib(static_cast<size_t>(n_cls) * static_cast<size_t>(n_feat + 1), 0.0);
                    int64_t c_len = 0;
                    if (LGBM_BoosterPredictForMatSingleRow(
                            bh, clean.data(), C_API_DTYPE_FLOAT32, n_feat, 1,
                            C_API_PREDICT_CONTRIB, 0, -1, "num_threads=1", &c_len, contrib.data()) == 0) {
                        int best_idx = 0;
                        double best_p = -1.0;
                        for (int c = 0; c < n_cls; ++c) {
                            double p = std::isfinite(out[c]) ? out[c] : 0.0;
                            if (p > best_p) { best_p = p; best_idx = c; }
                        }
                        size_t base = static_cast<size_t>(best_idx) * static_cast<size_t>(n_feat + 1);
                        if (c_len > 0 && base + static_cast<size_t>(n_feat) <= static_cast<size_t>(c_len)) {
                            struct FC { uint16_t idx; float val; };
                            std::vector<FC> top;
                            top.reserve(static_cast<size_t>(n_feat));
                            for (int fi = 0; fi < n_feat; ++fi) {
                                float v = static_cast<float>(contrib[base + fi]);
                                if (!std::isfinite(v)) v = 0.0f;
                                top.push_back({static_cast<uint16_t>(fi), v});
                            }
                            std::partial_sort(top.begin(), top.begin() + std::min<size_t>(3, top.size()), top.end(),
                                              [](const FC& a, const FC& b) { return std::abs(a.val) > std::abs(b.val); });
                            for (size_t k = 0; k < 3 && k < top.size(); ++k) {
                                res.top_features[k] = {top[k].idx, top[k].val};
                            }
                        }
                    }
                }
                return res;
            }
        }
#endif
        return predict_builtin_m1(req, min_prob, min_margin, explain);
    }

private:
    static GBDTOutput parse_class_probs(const std::vector<double>& probs, float min_prob, float min_margin) {
        GBDTOutput res{};
        int best_i = 0, second_i = 1;
        double best_p = -1.0, second_p = -1.0;
        for (size_t i = 0; i < probs.size(); ++i) {
            double p = std::isfinite(probs[i]) ? probs[i] : 0.0;
            if (p > best_p) {
                second_p = best_p;
                second_i = best_i;
                best_p = p;
                best_i = static_cast<int>(i);
            } else if (p > second_p) {
                second_p = p;
                second_i = static_cast<int>(i);
            }
        }
        res.family = class_index_to_family(best_i);
        res.top2_family = class_index_to_family(second_i);
        res.prob = static_cast<float>(std::clamp(best_p, 0.0, 1.0));
        res.top2_prob = static_cast<float>(std::clamp(second_p, 0.0, 1.0));
        res.margin = res.prob - res.top2_prob;
        // Escalate all uncertain / gray-zone flows (below min_prob or low margin) to M2/M3/M4.
        res.escalate = (res.prob < min_prob || res.margin < min_margin);
        return res;
    }

    // Calibrated built-in M1 scorer matching Go bridge fallback when no external LightGBM
    // booster is loaded yet (ensures consistent schema attribution and zero-crash boot).
    static GBDTOutput predict_builtin_m1(const FlowRequestWire& req, float min_prob, float min_margin,
                                         ExplainMode explain) {
        GBDTOutput res{};
        auto safe = [&](size_t idx) -> float {
            float v = req.tab_feats[idx];
            return std::isfinite(v) ? v : 0.0f;
        };

        if (req.proto == 6) {
            // Exact TCP indices aligned with internal/ml/extractor.go sniConsistencyCode():
            // [5]=delta_cross_ms, [30]=popcount_mean, [31]=shannon_entropy,
            // [32]=first6_printable_ratio, [36]=first_byte_is_tls,
            // [48]=sni_consistency_code (0=consistent, 1=unknown, 2=bare_ip, 3=mismatch),
            // [49]=is_known_cdn, [58]=ep_duplex_asym_pairs_5m, [61]=ep_rule_suspect_hits_5m
            float proxy_logit = -2.2f;
            float delta_cross = safe(5);
            float pop = safe(30);
            float ent = safe(31);
            float first6_print = safe(32);
            float first_is_tls = safe(36);
            float sni_code = safe(48);
            float is_cdn = safe(49);
            float ep_duplex = safe(58);
            float ep_suspect = safe(61);
            bool sni_bare_ip  = (sni_code >= 1.5f && sni_code <= 2.5f);
            bool sni_mismatch = (sni_code >= 2.5f && sni_code <= 3.5f);

            struct FeatContrib { uint16_t idx; float val; };
            std::vector<FeatContrib> contribs;

            if (sni_mismatch) { proxy_logit += 2.6f; contribs.push_back({48, 2.6f}); }
            if (delta_cross > 15.0f && delta_cross < 5000.0f) {
                float w = std::min(2.2f, delta_cross / 40.0f);
                proxy_logit += w;
                contribs.push_back({5, w});
            }
            if (ent > 7.4f && pop >= 3.4f && pop <= 4.6f && first6_print < 0.5f && first_is_tls < 0.5f) {
                proxy_logit += 1.9f;
                contribs.push_back({31, 1.9f});
            }
            if (ep_duplex >= 1.0f) { proxy_logit += 1.4f; contribs.push_back({58, 1.4f}); }
            if (ep_suspect >= 1.0f) { proxy_logit += 1.1f; contribs.push_back({61, 1.1f}); }
            if (sni_bare_ip && is_cdn < 0.5f) { proxy_logit += 0.7f; contribs.push_back({48, 0.7f}); }
            if (is_cdn > 0.5f && !sni_mismatch) { proxy_logit -= 1.8f; contribs.push_back({49, -1.8f}); }

            float p_proxy = 1.0f / (1.0f + std::exp(-proxy_logit));
            float p_benign = 1.0f - p_proxy;
            if (p_proxy >= p_benign) {
                res.family = sni_mismatch          ? ProtocolFamily::ProxyVLESSReality
                           : (ep_duplex >= 1.0f)   ? ProtocolFamily::ProxyXHTTPNaive
                           : (delta_cross > 15.0f) ? ProtocolFamily::ProxyVLESSXUDP
                                                   : ProtocolFamily::ProxyFETStream;
                res.top2_family = ProtocolFamily::BenignWebTLS;
                res.prob = p_proxy;
                res.top2_prob = p_benign;
            } else {
                res.family = ProtocolFamily::BenignWebTLS;
                res.top2_family = ProtocolFamily::ProxyFETStream;
                res.prob = p_benign;
                res.top2_prob = p_proxy;
            }
            if (explain != ExplainMode::Off) {
                std::sort(contribs.begin(), contribs.end(),
                          [](const FeatContrib& a, const FeatContrib& b) { return std::abs(a.val) > std::abs(b.val); });
                for (size_t i = 0; i < 3 && i < contribs.size(); ++i) {
                    res.top_features[i] = {contribs[i].idx, contribs[i].val};
                }
            }
        } else {
            // Exact UDP indices aligned with internal/ml/extractor.go sniConsistencyCode():
            // [22]=shannon_entropy_mean, [36]=sni_consistency_code (2=bare_ip, 3=mismatch),
            // [42]=ep_distinct_dst_ports_5m, [47]=p2p_fanout_score (normalized [0,1])
            float proxy_logit = -2.1f;
            float ent = safe(22);
            bool quic_mis = (safe(36) >= 2.5f && safe(36) <= 3.5f);
            float ep_ports = safe(42);
            float p2p = safe(47);

            struct FeatContrib { uint16_t idx; float val; };
            std::vector<FeatContrib> contribs;

            if (quic_mis) { proxy_logit += 2.5f; contribs.push_back({36, 2.5f}); }
            if (ep_ports >= 4.0f) { proxy_logit += 2.3f; contribs.push_back({42, 2.3f}); }
            if (ent > 7.5f && p2p < 0.5f) { proxy_logit += 1.4f; contribs.push_back({22, 1.4f}); }
            if (p2p >= 0.5f) { proxy_logit -= 2.4f; contribs.push_back({47, -2.4f}); }

            float p_proxy = 1.0f / (1.0f + std::exp(-proxy_logit));
            float p_benign = 1.0f - p_proxy;
            if (p_proxy >= p_benign) {
                res.family = (ep_ports >= 4.0f) ? ProtocolFamily::ProxyHysteria2
                           : quic_mis           ? ProtocolFamily::ProxyTUICMasque
                                                : ProtocolFamily::ProxyFETStream;
                res.top2_family = ProtocolFamily::BenignWebQUIC;
                res.prob = p_proxy;
                res.top2_prob = p_benign;
            } else {
                res.family = (p2p >= 0.5f) ? ProtocolFamily::BenignP2PUTP : ProtocolFamily::BenignWebQUIC;
                res.top2_family = ProtocolFamily::ProxyHysteria2;
                res.prob = p_benign;
                res.top2_prob = p_proxy;
            }
            if (explain != ExplainMode::Off) {
                std::sort(contribs.begin(), contribs.end(),
                          [](const FeatContrib& a, const FeatContrib& b) { return std::abs(a.val) > std::abs(b.val); });
                for (size_t i = 0; i < 3 && i < contribs.size(); ++i) {
                    res.top_features[i] = {contribs[i].idx, contribs[i].val};
                }
            }
        }

        res.margin = res.prob - res.top2_prob;
        res.escalate = (res.prob < min_prob || res.margin < min_margin);
        res.used_native = false;
        return res;
    }

#ifdef USE_LIGHTGBM
    mutable std::mutex tcp_mu_;
    mutable std::mutex udp_mu_;
    BoosterHandle      tcp_booster_  = nullptr;
    BoosterHandle      udp_booster_  = nullptr;
    int                tcp_classes_  = 0;
    int                udp_classes_  = 0;
    int                tcp_features_ = 0;
    int                udp_features_ = 0;
#endif
};

} // namespace ogml
