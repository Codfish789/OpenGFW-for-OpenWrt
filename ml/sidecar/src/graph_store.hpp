// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace ogml {

// Bounded 5-minute sliding-window endpoint graph store (< 16 MB RAM cap on IPQ9570).
// Feeds M4 Endpoint Flow-GAT ONLY if ablation confirms M4 beats the 12 cheap 5-minute
// endpoint statistics already included in M1 LightGBM.
class EndpointGraphStore {
public:
    static constexpr size_t   kMaxEndpoints = 8192;
    static constexpr uint64_t kWindowNS     = 300ULL * 1000000000ULL;

    struct NodeState {
        uint64_t last_seen_ns   = 0;
        uint32_t flow_count     = 0;
        uint32_t proxy_votes    = 0;
        uint32_t vpn_votes      = 0;
        uint32_t benign_votes   = 0;
        float    ema_entropy    = 0.0f;
        float    ema_delta_rtt  = 0.0f;
        float    ema_byte_ratio = 0.5f;
    };

    std::array<float, 16> update_and_embed(const FlowRequestWire& req) {
        std::lock_guard<std::mutex> lk(mu_);
        uint64_t now = req.timestamp_ns;
        if (nodes_.size() >= kMaxEndpoints && nodes_.find(req.endpoint_hash) == nodes_.end()) {
            evict_expired_locked(now);
            if (nodes_.size() >= kMaxEndpoints) {
                nodes_.erase(nodes_.begin());
            }
        }
        auto& n = nodes_[req.endpoint_hash];
        if (n.last_seen_ns > 0 && now > n.last_seen_ns && (now - n.last_seen_ns) > kWindowNS) {
            n = NodeState{};
        }
        n.last_seen_ns = now;
        n.flow_count++;
        float ent = (req.proto == 6) ? req.tab_feats[31] : req.tab_feats[22];
        float drtt = (req.proto == 6) ? req.tab_feats[5] : 0.0f;
        if (!std::isfinite(ent)) ent = n.ema_entropy;
        if (!std::isfinite(drtt)) drtt = n.ema_delta_rtt;
        n.ema_entropy = (n.flow_count == 1) ? ent : (0.8f * n.ema_entropy + 0.2f * ent);
        n.ema_delta_rtt = (n.flow_count == 1) ? drtt : (0.8f * n.ema_delta_rtt + 0.2f * drtt);

        auto& sn = subnets_[req.subnet_hash];
        if (sn.last_seen_ns > 0 && now > sn.last_seen_ns && (now - sn.last_seen_ns) > kWindowNS) {
            sn = NodeState{};
        }
        sn.last_seen_ns = now;
        sn.flow_count++;

        std::array<float, 16> feat{};
        feat[0] = std::log2(1.0f + static_cast<float>(n.flow_count));
        feat[1] = n.ema_entropy;
        feat[2] = std::tanh(n.ema_delta_rtt / 50.0f);
        feat[3] = static_cast<float>(n.proxy_votes) / static_cast<float>(std::max<uint32_t>(1, n.flow_count));
        feat[4] = static_cast<float>(n.vpn_votes) / static_cast<float>(std::max<uint32_t>(1, n.flow_count));
        feat[5] = static_cast<float>(n.benign_votes) / static_cast<float>(std::max<uint32_t>(1, n.flow_count));
        feat[6] = std::log2(1.0f + static_cast<float>(sn.flow_count));
        feat[7] = static_cast<float>(sn.proxy_votes) / static_cast<float>(std::max<uint32_t>(1, sn.flow_count));
        // Protocol indicator in slot 15 (0.0 = TCP, 1.0 = UDP) for protocol-aware ONNX tabular stems.
        feat[15] = (req.proto == 17) ? 1.0f : 0.0f;
        return feat;
    }

    void record_verdict(uint64_t endpoint_hash, uint64_t subnet_hash, ProtocolFamily fam) {
        std::lock_guard<std::mutex> lk(mu_);
        auto apply = [&](std::unordered_map<uint64_t, NodeState>& m, uint64_t h) {
            auto it = m.find(h);
            if (it == m.end()) return;
            if (is_proxy_family(fam)) it->second.proxy_votes++;
            else if (is_vpn_family(fam)) it->second.vpn_votes++;
            else if (is_benign_family(fam)) it->second.benign_votes++;
        };
        apply(nodes_, endpoint_hash);
        apply(subnets_, subnet_hash);
    }

private:
    void evict_expired_locked(uint64_t now) {
        for (auto it = nodes_.begin(); it != nodes_.end();) {
            if (now > it->second.last_seen_ns && (now - it->second.last_seen_ns) > kWindowNS) {
                it = nodes_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = subnets_.begin(); it != subnets_.end();) {
            if (now > it->second.last_seen_ns && (now - it->second.last_seen_ns) > kWindowNS) {
                it = subnets_.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::mutex mu_;
    std::unordered_map<uint64_t, NodeState> nodes_;
    std::unordered_map<uint64_t, NodeState> subnets_;
};

} // namespace ogml
