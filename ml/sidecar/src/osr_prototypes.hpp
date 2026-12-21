// SPDX-License-Identifier: LicenseRef-MITNC-1.0
#pragma once

#include "protocol.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <limits>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

namespace ogml {

// Open-Set Recognition (OSR) distance evaluator + On-Device Local Benign Prototype store.
// Supports real exported SupCon class centroids (16D unit-normalized mu_c + sigma_c)
// loaded from osr_centroids.tsv so OSR distance measures genuine standardized cosine
// distance to the nearest known protocol manifold (0 = on-manifold, >threshold = novel).
class OSRPrototypeRegistry {
public:
    struct ClassCentroid {
        int                   class_idx = 0;
        float                 sigma     = 0.05f;
        std::array<float, 16> mu{};
    };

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

    // Loads per-class SupCon unit centroids from TSV:
    //   <class_idx> <sigma> <mu0> <mu1> ... <mu15>
    bool load_centroids(const std::string& path) {
        std::lock_guard<std::mutex> lk(mu_);
        centroids_.clear();
        if (path.empty()) return false;
        std::ifstream ifs(path);
        if (!ifs.is_open()) return false;
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.empty() || line[0] == '#') continue;
            std::istringstream iss(line);
            ClassCentroid c{};
            if (!(iss >> c.class_idx >> c.sigma)) continue;
            if (!std::isfinite(c.sigma) || c.sigma <= 0.0f) continue;
            bool ok = true;
            float norm2 = 0.0f;
            for (int k = 0; k < 16; ++k) {
                if (!(iss >> c.mu[k]) || !std::isfinite(c.mu[k])) {
                    ok = false;
                    break;
                }
                norm2 += c.mu[k] * c.mu[k];
            }
            if (!ok || !std::isfinite(norm2) || norm2 < 1e-6f) continue;
            float inv = 1.0f / std::sqrt(norm2);
            for (int k = 0; k < 16; ++k) c.mu[k] *= inv;
            c.sigma = std::clamp(c.sigma, 0.02f, 100.0f);
            centroids_.push_back(c);
        }
        return !centroids_.empty();
    }

    bool has_centroids() const {
        std::lock_guard<std::mutex> lk(mu_);
        return !centroids_.empty();
    }

    bool is_local_benign(uint64_t endpoint_hash) const {
        std::lock_guard<std::mutex> lk(mu_);
        return benign_endpoints_.find(endpoint_hash) != benign_endpoints_.end();
    }

    // Computes standardized minimum cosine distance to known SupCon class centroids when loaded,
    // or falls back to calibrated uncertainty distance when running without neural centroids.
    float compute_osr_distance(const std::array<float, 16>& emb, float top_prob, float margin) const {
        std::lock_guard<std::mutex> lk(mu_);
        double norm2 = 0.0;
        for (float v : emb) {
            if (std::isfinite(v)) {
                const double dv = static_cast<double>(v);
                norm2 += dv * dv;
            }
        }
        if (!centroids_.empty() && std::isfinite(norm2) && norm2 > 1e-6) {
            const double inv = 1.0 / std::sqrt(norm2);
            float best_z = std::numeric_limits<float>::infinity();
            for (const auto& c : centroids_) {
                double dot = 0.0;
                for (int k = 0; k < 16; ++k) {
                    double ev = std::isfinite(emb[k]) ? static_cast<double>(emb[k]) * inv : 0.0;
                    dot += ev * static_cast<double>(c.mu[k]);
                }
                float cos_dist = std::clamp(static_cast<float>(1.0 - dot), 0.0f, 2.0f);
                float z = cos_dist / c.sigma;
                if (z < best_z) best_z = z;
            }
            if (std::isfinite(best_z)) {
                return best_z;
            }
        }
        // Fallback when centroids are unavailable (e.g. M1-only mode): calibrated uncertainty score.
        float uncertainty = std::max(0.0f, 1.0f - top_prob) + std::max(0.0f, 0.35f - margin);
        return uncertainty * 3.2f;
    }

private:
    mutable std::mutex          mu_;
    std::string                 path_;
    std::unordered_set<uint64_t> benign_endpoints_;
    std::vector<ClassCentroid>  centroids_;
};

} // namespace ogml
