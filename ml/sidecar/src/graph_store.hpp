// SPDX-License-Identifier: LicenseRef-MITNC-1.0
#pragma once

#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>

namespace ogml {

// Stateless, lock-free canonical 16-dim causal endpoint graph feature builder.
// Unified 1:1 with ml/trainer/dataset.py build_graph_feats() so M4 offline training,
// evaluation, golden parity, and C++20 online inference consume identical feature
// semantics with zero circular verdict-vote leakage and zero per-endpoint heap overhead.
class EndpointGraphStore {
public:
    std::array<float, 16> update_and_embed(const FlowRequestWire& req) const {
        auto safe_tab = [&](size_t idx) -> float {
            float v = (idx < kMaxTabularDims) ? req.tab_feats[idx] : 0.0f;
            return std::isfinite(v) ? v : 0.0f;
        };
        std::array<float, 16> feat{};
        if (req.proto == 6) {
            feat[0]  = std::log2(1.0f + std::max(0.0f, safe_tab(52))); // ep_conn_cnt_5m
            feat[1]  = std::log2(1.0f + std::max(0.0f, safe_tab(53))); // ep_concurrent_cnt
            feat[2]  = std::log2(1.0f + std::max(0.0f, safe_tab(54))); // ep_distinct_dst_ports_5m
            feat[3]  = std::log2(1.0f + std::max(0.0f, safe_tab(55))); // ep_distinct_src_ports_5m
            feat[4]  = std::log2(1.0f + std::max(0.0f, safe_tab(56))); // ep_subnet24_dst_ips_5m
            feat[5]  = std::clamp(safe_tab(31) / 8.0f, 0.0f, 1.0f);    // shannon_entropy / 8
            feat[6]  = std::tanh(safe_tab(59) / 50.0f);                // ep_rtt_delta_mean_5m
            feat[7]  = std::log2(1.0f + std::max(0.0f, safe_tab(61))); // ep_rule_suspect_hits_5m
            feat[8]  = std::clamp(safe_tab(62), 0.0f, 1.0f);           // ep_byte_ratio_5m
            feat[9]  = std::clamp(safe_tab(63), 0.0f, 1.0f);           // ep_short_long_mix_5m
            feat[10] = std::log2(1.0f + std::max(0.0f, safe_tab(57))); // ep_sni_diversity_5m
            feat[11] = std::log2(1.0f + std::max(0.0f, safe_tab(58))); // ep_duplex_asym_pairs_5m
            feat[15] = 0.0f;
        } else {
            feat[0]  = std::log2(1.0f + std::max(0.0f, safe_tab(40))); // ep_conn_cnt_5m
            feat[1]  = std::log2(1.0f + std::max(0.0f, safe_tab(41))); // ep_concurrent_cnt
            feat[2]  = std::log2(1.0f + std::max(0.0f, safe_tab(42))); // ep_distinct_dst_ports_5m
            feat[3]  = std::log2(1.0f + std::max(0.0f, safe_tab(43))); // ep_distinct_src_ports_5m
            feat[4]  = std::log2(1.0f + std::max(0.0f, safe_tab(44))); // ep_subnet24_dst_ips_5m
            feat[5]  = std::clamp(safe_tab(22) / 8.0f, 0.0f, 1.0f);    // shannon_entropy_mean / 8
            feat[6]  = 0.0f;
            feat[7]  = std::log2(1.0f + std::max(0.0f, safe_tab(45))); // ep_rule_suspect_hits_5m
            feat[8]  = std::clamp(safe_tab(46), 0.0f, 1.0f);           // ep_byte_ratio_5m
            feat[9]  = std::clamp(safe_tab(47), 0.0f, 1.0f);           // p2p_fanout_score
            feat[15] = 1.0f;
        }
        return feat;
    }

    void record_verdict(uint64_t, uint64_t, ProtocolFamily) const {}
};

} // namespace ogml
