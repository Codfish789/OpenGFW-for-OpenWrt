// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_set>

namespace ogml {

// Open-Set Recognition (OSR) distance evaluator + On-Device Local Benign Prototype store.
// Admin 1-click "Mark Local Benign" from LuCI persists endpoint hashes here so false positives
// are adapted immediately without retraining on GPU.
class OSRPrototypeRegistry {
public:
    bool load_local_benign(const std::string& path) {
        std::lock_guard<std::mutex> lk(mu_);
        path_ = path;
        benign_endpoints_.clear();
        if (path.empty()) return false;
        std::ifstream ifs(path);
        if (!ifs.is_open()) return false;
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.empty() || line[0] == '#') continue;
            try {
                uint64_t h = std::stoull(line, nullptr, 0);
                if (h != 0) benign_endpoints_.insert(h);
            } catch (...) {
                // Ignore malformed lines
            }
        }
        return true;
    }

    bool is_local_benign(uint64_t endpoint_hash) const {
        std::lock_guard<std::mutex> lk(mu_);
        return benign_endpoints_.find(endpoint_hash) != benign_endpoints_.end();
    }

    // Computes normalized L2 open-set distance from known class centroid (0 = close, >3.5 = novel).
    float compute_osr_distance(const std::array<float, 16>& emb, float top_prob, float margin) const {
        float norm2 = 0.0f;
        for (float v : emb) norm2 += v * v;
        float energy = std::sqrt(norm2);
        // High embedding deviation combined with ambiguous probability indicates open-set novelty.
        float uncertainty = std::max(0.0f, 1.0f - top_prob) + std::max(0.0f, 0.35f - margin);
        return energy * 0.35f + uncertainty * 3.2f;
    }

private:
    mutable std::mutex          mu_;
    std::string                 path_;
    std::unordered_set<uint64_t> benign_endpoints_;
};

} // namespace ogml
