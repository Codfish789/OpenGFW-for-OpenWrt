// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// opengfw-ml: Decoupled C++20 ML Encrypted Traffic Recognition Sidecar for OpenGFW.
// Target minimum router hardware: Qualcomm IPQ9570 (Quad Cortex-A73 @ 2.2 GHz, 2 GB RAM, 8 GB ROM).
// - Pinned to CPU cores 2-3 so cores 0-1 stay dedicated to opengfwd & Linux softirq forwarding.
// - Strictly separates pure protocol recognition (classified / abstain / audit-only novel)
//   from business policy disposition (handled exclusively by opengfwd Layer 2 / Layer 3).
// - Fail-Open IPC over Unix Domain Socket using exact 4096B request / 256B response C-ABI.

#include "gbdt_engine.hpp"
#include "graph_store.hpp"
#include "onnx_engine.hpp"
#include "osr_prototypes.hpp"
#include "protocol.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <queue>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef __linux__
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace {

std::atomic<bool> g_running{true};
std::atomic<bool> g_reload{false};

void handle_signal(int sig) {
    if (sig == SIGHUP) {
        g_reload.store(true);
    } else {
        g_running.store(false);
    }
}

struct SidecarConfig {
    std::string socket_path        = "/var/run/opengfw-ml.sock";
    std::string activated_json     = "";
    std::string tcp_lgb_path       = "";
    std::string udp_lgb_path       = "";
    std::string onnx_model_path    = "";
    std::string osr_centroids      = "";
    std::string golden_file        = "";
    std::string local_benign_txt   = "/etc/opengfw/ml_local_benign.list";
    std::string model_version      = "opengfw-ml-v2.1-m2";
    std::string escalate_policy    = "gray_only"; // "gray_only" (recommended) | "mid_plus_gray"
    ogml::ActiveTier active_tier   = ogml::ActiveTier::M2;
    bool tier_auto                 = false;
    bool escalate_explicit         = false;
    bool osr_threshold_explicit    = false;
    ogml::ExplainMode explain_mode = ogml::ExplainMode::NonBenign;
    bool abstain_only              = false;
    bool require_verified          = false;
    float min_prob                 = 0.90f;
    float min_margin               = 0.25f;
    float osr_threshold            = 2.50f;
    int   pin_cpu_start            = 2;
    int   pin_cpu_end              = 3;

    // CLI defaults snapshot preserved so SIGHUP reload resets activated.json-derived
    // fields cleanly when a newly activated bundle omits optional metadata keys.
    std::string cli_model_version  = "opengfw-ml-v2.1-m2";
    std::string cli_escalate_policy = "gray_only";
    ogml::ActiveTier cli_active_tier = ogml::ActiveTier::M2;
    float cli_osr_threshold        = 2.50f;
};

// Bounded, RFC 8259-compliant JSON string literal scanner supporting \uXXXX escapes
// (Go's json.Marshal encodes '<', '>', '&' as \u003c/\u003e/\u0026).
static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool parse_json_string_at(const std::string& json, size_t& pos, std::string& out) {
    if (pos >= json.size() || json[pos] != '"') return false;
    pos++;
    out.clear();
    out.reserve(64);
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '"') return true;
        if (c == '\\') {
            if (pos >= json.size()) return false;
            char esc = json[pos++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    if (pos + 4 > json.size()) return false;
                    int h0 = hex_val(json[pos]), h1 = hex_val(json[pos + 1]),
                        h2 = hex_val(json[pos + 2]), h3 = hex_val(json[pos + 3]);
                    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return false;
                    pos += 4;
                    uint32_t cp = static_cast<uint32_t>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                    if (cp == 0) return false; // Reject embedded NUL bytes that truncate POSIX paths.
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default:
                    return false;
            }
        } else {
            if (c == '\0') return false;
            out.push_back(c);
        }
        if (out.size() > 4096) return false;
    }
    return false;
}

static void skip_json_ws(const std::string& s, size_t& pos) {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
        pos++;
    }
}

// Extracts top-level string or numeric scalar value for `target_key` from flat activated.json.
std::string extract_json_scalar(const std::string& json, const std::string& target_key, bool want_string) {
    size_t pos = 0;
    skip_json_ws(json, pos);
    if (pos >= json.size() || json[pos] != '{') return "";
    pos++;
    int depth = 1;
    while (pos < json.size() && depth > 0) {
        skip_json_ws(json, pos);
        if (pos >= json.size()) break;
        if (json[pos] == '}') {
            depth--;
            pos++;
            continue;
        }
        if (json[pos] == ',') {
            pos++;
            continue;
        }
        if (depth == 1 && json[pos] == '"') {
            std::string key;
            if (!parse_json_string_at(json, pos, key)) return "";
            skip_json_ws(json, pos);
            if (pos >= json.size() || json[pos] != ':') return "";
            pos++;
            skip_json_ws(json, pos);
            if (pos >= json.size()) return "";
            if (json[pos] == '"') {
                std::string val;
                if (!parse_json_string_at(json, pos, val)) return "";
                if (want_string && key == target_key) return val;
            } else if (json[pos] == '{' || json[pos] == '[') {
                char open = json[pos++];
                char close = (open == '{') ? '}' : ']';
                int sub = 1;
                while (pos < json.size() && sub > 0) {
                    if (json[pos] == '"') {
                        std::string dummy;
                        if (!parse_json_string_at(json, pos, dummy)) return "";
                    } else if (json[pos] == open) {
                        sub++;
                        pos++;
                    } else if (json[pos] == close) {
                        sub--;
                        pos++;
                    } else {
                        pos++;
                    }
                }
            } else {
                size_t start = pos;
                while (pos < json.size() && json[pos] != ',' && json[pos] != '}' &&
                       json[pos] != ' ' && json[pos] != '\t' && json[pos] != '\r' && json[pos] != '\n') {
                    pos++;
                }
                if (!want_string && key == target_key) {
                    return json.substr(start, pos - start);
                }
            }
            continue;
        }
        pos++;
    }
    return "";
}

std::string extract_json_string(const std::string& json, const std::string& key) {
    return extract_json_scalar(json, key, true);
}

ogml::ActiveTier parse_tier_str(const std::string& t, ogml::ActiveTier fallback) {
    if (t == "m1" || t == "M1") return ogml::ActiveTier::M1;
    if (t == "m2" || t == "M2") return ogml::ActiveTier::M2;
    if (t == "m3" || t == "M3") return ogml::ActiveTier::M3;
    if (t == "m4" || t == "M4") return ogml::ActiveTier::M4;
    return fallback;
}

float safe_stof(const std::string& s, float fallback) {
    try {
        float v = std::stof(s);
        return std::isfinite(v) ? v : fallback;
    } catch (...) {
        return fallback;
    }
}

bool eq_icase(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] + 32) : a[i];
        char cb = (b[i] >= 'A' && b[i] <= 'Z') ? static_cast<char>(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

bool is_safe_model_artifact_path(const std::string& p) {
    if (p.empty() || p.front() != '/' || p.find("..") != std::string::npos) return false;
    return true;
}

bool apply_activated_json(SidecarConfig& cfg) {
    if (cfg.activated_json.empty()) return false;
    std::ifstream ifs(cfg.activated_json);
    if (!ifs.is_open()) return false;
    std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (raw.empty() || raw.size() > 65536) return false;

    // Require ALL THREE schema/extractor contract fields to be present and exact-matching
    // before trusting any artifact paths (fail-closed against stripped/stale activated.json).
    const auto sh = extract_json_string(raw, "schema_hash");
    if (sh.empty() || !eq_icase(sh, ogml::kExpectedSchemaHash)) {
        std::cerr << "[opengfw-ml] error: activated.json missing or mismatched schema_hash: got '"
                  << sh << "' want '" << ogml::kExpectedSchemaHash << "'\n";
        return false;
    }
    const auto ev = extract_json_string(raw, "extractor_version");
    if (ev.empty() || ev != ogml::kExpectedExtractorVer) {
        std::cerr << "[opengfw-ml] error: activated.json missing or mismatched extractor_version: got '"
                  << ev << "' want '" << ogml::kExpectedExtractorVer << "'\n";
        return false;
    }
    const auto fp = extract_json_string(raw, "extractor_fingerprint");
    if (fp.empty() || !eq_icase(fp, ogml::kExpectedExtractorFP)) {
        std::cerr << "[opengfw-ml] error: activated.json missing or mismatched extractor_fingerprint: got '"
                  << fp << "' want '" << ogml::kExpectedExtractorFP << "'\n";
        return false;
    }
    if (cfg.require_verified) {
        const auto ver = extract_json_scalar(raw, "verified_ed25519", false);
        if (ver != "true") {
            std::cerr << "[opengfw-ml] error: activated.json lacks verified_ed25519=true under --require-verified\n";
            return false;
        }
    }

    auto assign_artifact = [&](const char* key, std::string& dst) -> bool {
        auto v = extract_json_string(raw, key);
        if (v.empty()) return true;
        if (!is_safe_model_artifact_path(v)) {
            std::cerr << "[opengfw-ml] error: rejecting unsafe artifact path for " << key << ": " << v << "\n";
            return false;
        }
        dst = v;
        return true;
    };
    if (!assign_artifact("tcp_lgb_path", cfg.tcp_lgb_path)) return false;
    if (!assign_artifact("udp_lgb_path", cfg.udp_lgb_path)) return false;
    if (!assign_artifact("onnx_path", cfg.onnx_model_path)) return false;
    if (!assign_artifact("osr_centroids_path", cfg.osr_centroids)) return false;
    if (auto v = extract_json_string(raw, "version"); !v.empty()) cfg.model_version = v;
    if (!cfg.escalate_explicit) {
        if (auto v = extract_json_string(raw, "escalate_policy");
            v == "gray_only" || v == "mid_and_gray" || v == "mid_plus_gray" || v == "always" || v == "never") {
            cfg.escalate_policy = v;
        }
    }
    if (cfg.tier_auto) {
        if (auto v = extract_json_string(raw, "active_tier"); !v.empty()) {
            cfg.active_tier = parse_tier_str(v, cfg.active_tier);
        }
    }
    if (!cfg.osr_threshold_explicit) {
        if (auto v = extract_json_scalar(raw, "osr_threshold", false); !v.empty()) {
            float parsed = safe_stof(v, -1.0f);
            if (parsed >= 0.5f && parsed <= 20.0f) {
                cfg.osr_threshold = parsed;
            }
        }
    }
    return true;
}

#ifdef __linux__
void pin_process_to_cores(int start_cpu, int end_cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    for (int c = start_cpu; c <= end_cpu; ++c) {
        CPU_SET(c, &set);
    }
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        std::cerr << "[opengfw-ml] warn: sched_setaffinity(" << start_cpu << "-" << end_cpu
                  << ") skipped (insufficient cores or permissions)\n";
    }
}

// Single overall-deadline poll()-backed read/write with EINTR retry prevents slow-loris
// byte-by-byte client stalls and signal-interrupted frame drops.
bool read_exact_deadline(int fd, void* buf, size_t n,
                         std::chrono::steady_clock::time_point deadline) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (rem_ms <= 0) rem_ms = 1;
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        ssize_t r = ::recv(fd, p + got, n - got, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        if (r == 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

bool write_exact_deadline(int fd, const void* buf, size_t n,
                          std::chrono::steady_clock::time_point deadline) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (rem_ms <= 0) rem_ms = 1;
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int pr = ::poll(&pfd, 1, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        ssize_t w = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        if (w == 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}
#endif

ogml::FlowResponseWire infer_single(
    const ogml::FlowRequestWire& req,
    const SidecarConfig& cfg,
    const ogml::GBDTEngine& gbdt,
    const ogml::ONNXEngine& onnx,
    const ogml::EndpointGraphStore& graph,
    const ogml::OSRPrototypeRegistry& osr,
    uint16_t* raw_family_out = nullptr) {

    auto t0 = std::chrono::steady_clock::now();
    ogml::FlowResponseWire resp{};
    resp.magic       = ogml::kWireMagic;
    resp.version     = ogml::kWireVersion;
    resp.size        = static_cast<uint16_t>(ogml::kResponseWireSize);
    resp.stream_id   = req.stream_id;
    resp.window_id   = req.window_id;
    resp.active_tier = static_cast<uint8_t>(ogml::ActiveTier::M1);
    uint8_t bflags = static_cast<uint8_t>(req.flags & 1U);
    const bool has_lgb = !cfg.abstain_only && gbdt.has_native_model(req.proto);
    const bool has_onnx = !cfg.abstain_only && onnx.is_loaded();
    const bool has_osr = !cfg.abstain_only && osr.has_centroids();
    const bool needs_onnx = static_cast<uint8_t>(cfg.active_tier) >= static_cast<uint8_t>(ogml::ActiveTier::M2);
    bool degraded = cfg.abstain_only || (!has_lgb) || (needs_onnx && !has_onnx);
    if (has_lgb)  bflags |= 0x02U;
    if (has_onnx) bflags |= 0x04U;
    if (has_osr)  bflags |= 0x08U;
    if (degraded) bflags |= 0x10U;
    resp.flags = bflags;
    ogml::write_cstr(resp.model_version, sizeof(resp.model_version), cfg.model_version);

    // 0a. Validate request envelope invariants (size and transport protocol).
    if (req.size != ogml::kRequestWireSize || (req.proto != 6 && req.proto != 17)) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Abstain);
        resp.family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        resp.top2_family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        ogml::write_cstr(resp.abstain_reason, sizeof(resp.abstain_reason), "invalid_request");
        auto dt = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0);
        resp.inference_us = static_cast<uint32_t>(dt.count());
        return resp;
    }

    // 0b. Strict verification fail-safe: when verify_signature=1 and no verified bundle exists,
    //     sidecar runs in --abstain-only mode and NEVER loads unverified loose models.
    if (cfg.abstain_only) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Abstain);
        resp.family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        resp.top2_family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        resp.prob = 0.0f;
        resp.top2_prob = 0.0f;
        ogml::write_cstr(resp.abstain_reason, sizeof(resp.abstain_reason), "unverified_model_abstain");
        auto dt = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0);
        resp.inference_us = static_cast<uint32_t>(dt.count());
        return resp;
    }

    // 1. On-Device Adaptation: admin-marked local benign endpoints never false-positive.
    if (osr.is_local_benign(req.endpoint_hash)) {
        resp.status         = static_cast<uint8_t>(ogml::StatusCode::Classified);
        resp.family_id      = static_cast<uint16_t>(req.proto == 6 ? ogml::ProtocolFamily::BenignWebTLS
                                                                   : ogml::ProtocolFamily::BenignWebQUIC);
        resp.top2_family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        resp.prob           = 0.99f;
        resp.top2_prob      = 0.01f;
        resp.osr_distance   = 0.05f;
        resp.modality_weights[2] = 1.0f;
        auto dt = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0);
        resp.inference_us = static_cast<uint32_t>(dt.count());
        return resp;
    }

    // 2. Build canonical 16-dim causal endpoint graph vector (lock-free, unified with trainer).
    auto g_feat = graph.update_and_embed(req);

    // 3. Tier-2a M1 fast-path (LightGBM + 12 cheap 5-minute endpoint stats).
    auto m1 = gbdt.predict(req, cfg.min_prob, cfg.min_margin, cfg.explain_mode);
    if (!m1.used_native) {
        degraded = true;
        resp.flags |= 0x10U;
    }
    resp.family_id      = static_cast<uint16_t>(m1.family);
    resp.top2_family_id = static_cast<uint16_t>(m1.top2_family);
    resp.prob           = m1.prob;
    resp.top2_prob      = m1.top2_prob;
    for (int i = 0; i < 3; ++i) resp.top_features[i] = m1.top_features[i];
    resp.modality_weights[2] = 1.0f;

    // 4. Tier-2b escalation to M2/M3/M4 governed by explicit --escalate-policy.
    //    Default "gray_only" escalates ONLY ambiguous M1 gray-zone windows (avoiding unnecessary
    //    50%+ CPU escalation on Mid+ windows that M1 already classified with high confidence).
    std::array<float, 16> emb{};
    bool has_real_embedding = false;
    bool should_escalate = false;
    if (needs_onnx) {
        if (cfg.escalate_policy == "never") {
            should_escalate = false;
        } else if (cfg.escalate_policy == "always") {
            should_escalate = true;
        } else if (cfg.escalate_policy == "mid_and_gray" || cfg.escalate_policy == "mid_plus_gray") {
            should_escalate = m1.escalate || (req.window_id >= static_cast<uint8_t>(ogml::WindowID::Mid));
        } else {
            // Default "gray_only": escalate strictly on M1 gray-zone ambiguity.
            should_escalate = m1.escalate;
        }
    }
    if (should_escalate) {
        std::vector<ogml::FlowRequestWire> b{req};
        std::vector<std::array<float, 16>> g{g_feat};
        auto nn = onnx.infer_batch(b, g);
        if (!nn.empty() && nn[0].valid) {
            emb = nn[0].embedding;
            has_real_embedding = nn[0].has_embedding && has_osr;
            resp.active_tier    = static_cast<uint8_t>(cfg.active_tier);
            resp.family_id      = static_cast<uint16_t>(nn[0].family);
            resp.top2_family_id = static_cast<uint16_t>(nn[0].top2_family);
            resp.prob           = nn[0].prob;
            resp.top2_prob      = nn[0].top2_prob;
            // Clear M1 GBDT SHAP contributions when neural model overrides the decision!
            for (int i = 0; i < 3; ++i) resp.top_features[i] = ogml::TopFeatureWire{0, 0.0f};
            for (int k = 0; k < 4; ++k) resp.modality_weights[k] = nn[0].modality_weights[k];
        } else if (has_onnx) {
            // Runtime ONNX inference failed unexpectedly -> flag response as degraded!
            degraded = true;
            resp.flags |= 0x10U;
        }
    }

    // 5. Open-Set Recognition (OSR) + Explicit Abstain gates.
    if (raw_family_out != nullptr) {
        *raw_family_out = resp.family_id;
    }
    float margin = resp.prob - resp.top2_prob;
    // Only compute and expose centroid OSR distance when a real neural embedding was produced
    // and OSR centroids are loaded; M1-only/fallback responses emit 0.0f to prevent false OSR promotion.
    resp.osr_distance = has_real_embedding ? osr.compute_osr_distance(emb, resp.prob, margin) : 0.0f;

    if (has_real_embedding && resp.osr_distance > cfg.osr_threshold && resp.prob < cfg.min_prob) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Novel);
        resp.family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        resp.top2_family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        ogml::write_cstr(resp.abstain_reason, sizeof(resp.abstain_reason), "osr_distance_exceeded");
    } else if (resp.prob < cfg.min_prob) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Abstain);
        resp.family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        resp.top2_family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        ogml::write_cstr(resp.abstain_reason, sizeof(resp.abstain_reason), "low_prob");
    } else if (margin < cfg.min_margin) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Abstain);
        resp.family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        resp.top2_family_id = static_cast<uint16_t>(ogml::ProtocolFamily::Unknown);
        ogml::write_cstr(resp.abstain_reason, sizeof(resp.abstain_reason), "low_margin");
    } else {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Classified);
        graph.record_verdict(req.endpoint_hash, req.subnet_hash,
                             static_cast<ogml::ProtocolFamily>(resp.family_id));
    }

    auto dt = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0);
    resp.inference_us = static_cast<uint32_t>(dt.count());
    return resp;
}

SidecarConfig parse_args(int argc, char** argv) {
    SidecarConfig cfg;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            return (i + 1 < argc) ? std::string(argv[++i]) : std::string();
        };
        if (a == "--socket") cfg.socket_path = next();
        else if (a == "--activated-json") cfg.activated_json = next();
        else if (a == "--abstain-only") cfg.abstain_only = true;
        else if (a == "--require-verified") cfg.require_verified = true;
        else if (a == "--tcp-lgb") cfg.tcp_lgb_path = next();
        else if (a == "--udp-lgb") cfg.udp_lgb_path = next();
        else if (a == "--onnx") cfg.onnx_model_path = next();
        else if (a == "--osr-centroids") cfg.osr_centroids = next();
        else if (a == "--model-version") cfg.model_version = next();
        else if (a == "--escalate-policy") {
            cfg.escalate_policy = next();
            cfg.escalate_explicit = true;
        } else if (a == "--explain-mode") {
            auto em = next();
            if (em == "off") cfg.explain_mode = ogml::ExplainMode::Off;
            else if (em == "always") cfg.explain_mode = ogml::ExplainMode::Always;
            else cfg.explain_mode = ogml::ExplainMode::NonBenign;
        }
        else if (a == "--verify-golden") cfg.golden_file = next();
        else if (a == "--benign-list") cfg.local_benign_txt = next();
        else if (a == "--tier") {
            auto t = next();
            if (t == "auto" || t == "AUTO") {
                cfg.tier_auto = true;
            } else {
                cfg.tier_auto = false;
                cfg.active_tier = parse_tier_str(t, ogml::ActiveTier::M2);
            }
        } else if (a == "--min-prob") cfg.min_prob = std::clamp(safe_stof(next(), cfg.min_prob), 0.5f, 0.999f);
        else if (a == "--min-margin") cfg.min_margin = std::clamp(safe_stof(next(), cfg.min_margin), 0.01f, 0.9f);
        else if (a == "--osr-threshold") {
            cfg.osr_threshold = std::clamp(safe_stof(next(), cfg.osr_threshold), 0.5f, 20.0f);
            cfg.osr_threshold_explicit = true;
        }
    }
    cfg.cli_model_version   = cfg.model_version;
    cfg.cli_escalate_policy = cfg.escalate_policy;
    cfg.cli_active_tier     = cfg.active_tier;
    cfg.cli_osr_threshold   = cfg.osr_threshold;
    if (!cfg.activated_json.empty()) {
        if (!apply_activated_json(cfg)) {
            std::cerr << "[opengfw-ml] warn: invalid or incompatible activated.json; entering abstain-only mode\n";
            cfg.abstain_only = true;
        }
    }
    return cfg;
}

// Runs fixed-vector parity verification against golden_parity.tsv (packed inside .ogml2)
// so operators on target IPQ9570 hardware can prove identical LightGBM + ONNX outputs!
// Format per line:
//   <name> <proto> <window_id> <expected_family_id> <expected_prob> <prob_tol> <seq_len> <tab0..tab63> <seq0_0..seq63_7>
int run_golden_verification(
    const SidecarConfig& cfg,
    const ogml::GBDTEngine& gbdt,
    const ogml::ONNXEngine& onnx,
    const ogml::EndpointGraphStore& graph,
    const ogml::OSRPrototypeRegistry& osr) {
    std::ifstream ifs(cfg.golden_file);
    if (!ifs.is_open()) {
        std::cerr << "[opengfw-ml] golden verify failed: cannot open " << cfg.golden_file << "\n";
        return 2;
    }
    int total = 0, passed = 0, onnx_hits = 0;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream iss(line);
        std::string name;
        int proto = 6, win = 1, exp_fam = 0, seq_len = 0;
        float exp_prob = 0.0f, tol = 0.05f;
        if (!(iss >> name >> proto >> win >> exp_fam >> exp_prob >> tol >> seq_len)) continue;
        ogml::FlowRequestWire req{};
        req.magic = ogml::kWireMagic;
        req.version = ogml::kWireVersion;
        req.size = static_cast<uint16_t>(ogml::kRequestWireSize);
        req.stream_id = static_cast<uint64_t>(total + 1);
        req.proto = static_cast<uint8_t>(proto);
        req.window_id = static_cast<uint8_t>(win);
        req.seq_len = static_cast<uint16_t>(std::clamp(seq_len, 0, static_cast<int>(ogml::kMaxSeqSteps)));
        for (size_t i = 0; i < ogml::kMaxTabularDims; ++i) {
            if (!(iss >> req.tab_feats[i])) req.tab_feats[i] = 0.0f;
        }
        for (size_t t = 0; t < ogml::kMaxSeqSteps; ++t) {
            for (size_t d = 0; d < ogml::kSeqStepDims; ++d) {
                if (!(iss >> req.seq_feats[t][d])) req.seq_feats[t][d] = 0.0f;
            }
        }
        uint16_t raw_fam = 0;
        auto resp = infer_single(req, cfg, gbdt, onnx, graph, osr, &raw_fam);
        total++;
        if (resp.active_tier >= static_cast<uint8_t>(ogml::ActiveTier::M2)) {
            onnx_hits++;
        }
        const bool non_degraded = (resp.flags & 0x10U) == 0;
        float diff = std::abs(resp.prob - exp_prob);
        // Compare against pre-abstain argmax family when golden_parity.tsv specifies a known class
        // (gray-zone vectors may abstain on wire while still matching the raw ONNX/LGB argmax).
        const uint16_t got_fam = (exp_fam == 0) ? resp.family_id : raw_fam;
        bool fam_ok = (static_cast<int>(got_fam) == exp_fam);
        bool prob_ok = (diff <= tol);
        if (non_degraded && fam_ok && prob_ok) {
            passed++;
            std::cout << "[golden] PASS " << name << " tier=m" << static_cast<int>(resp.active_tier)
                      << " fam=" << got_fam << " status=" << static_cast<int>(resp.status)
                      << " prob=" << resp.prob << " (exp=" << exp_prob << ", diff=" << diff << ")\n";
        } else {
            std::cerr << "[golden] FAIL " << name << " degraded=" << (!non_degraded ? "true" : "false")
                      << " tier=m" << static_cast<int>(resp.active_tier)
                      << " got_fam=" << got_fam << " wire_fam=" << resp.family_id
                      << " exp_fam=" << exp_fam << " got_prob=" << resp.prob
                      << " exp_prob=" << exp_prob << " tol=" << tol
                      << " flags=0x" << std::hex << static_cast<int>(resp.flags) << std::dec << "\n";
        }
    }
    std::cout << "[golden] summary: " << passed << "/" << total << " passed (onnx_escalated=" << onnx_hits << ")\n";
    return (total > 0 && passed == total) ? 0 : 2;
}

} // namespace

int main(int argc, char** argv) {
    SidecarConfig cfg = parse_args(argc, argv);

#ifdef __linux__
    std::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // Do not set SA_RESTART so accept() wakes immediately on SIGTERM/SIGHUP.
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);
#else
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
#endif

    auto gbdt = std::make_unique<ogml::GBDTEngine>();
    auto onnx = std::make_unique<ogml::ONNXEngine>();
    ogml::EndpointGraphStore graph;
    auto osr = std::make_unique<ogml::OSRPrototypeRegistry>();

    bool lgb_ok = false, onnx_ok = false, osr_ok = false;
    if (!cfg.abstain_only) {
        lgb_ok = gbdt->load_models(cfg.tcp_lgb_path, cfg.udp_lgb_path);
        onnx_ok = onnx->load(cfg.onnx_model_path, cfg.active_tier);
        osr_ok = osr->load_centroids(cfg.osr_centroids);
        osr->load_local_benign(cfg.local_benign_txt);
    }

    std::cout << "[opengfw-ml] backends: lgb=" << (lgb_ok ? "native" : "fallback")
              << " onnx=" << (onnx_ok ? "native" : "disabled")
              << " osr_centroids=" << (osr_ok ? "loaded" : "fallback")
              << " abstain_only=" << (cfg.abstain_only ? "true" : "false")
              << " escalate=" << cfg.escalate_policy
              << " tier=m" << static_cast<int>(cfg.active_tier) << "\n";

    if (!cfg.golden_file.empty()) {
        return run_golden_verification(cfg, *gbdt, *onnx, graph, *osr);
    }

#ifdef __linux__
    pin_process_to_cores(cfg.pin_cpu_start, cfg.pin_cpu_end);

    sockaddr_un addr{};
    if (cfg.socket_path.empty() || cfg.socket_path.size() >= sizeof(addr.sun_path)) {
        std::cerr << "[opengfw-ml] fatal: invalid or overly long unix socket path ("
                  << cfg.socket_path.size() << " >= " << sizeof(addr.sun_path) << ")\n";
        return 1;
    }
    const auto ends_with = [](const std::string& s, const char* suffix) {
        const size_t n = std::strlen(suffix);
        return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
    };
    const bool allowed_sock_prefix =
        (cfg.socket_path == "/var/run/opengfw-ml.sock" ||
         cfg.socket_path.rfind("/var/run/opengfw-ml/", 0) == 0 ||
         cfg.socket_path.rfind("/tmp/", 0) == 0);
    const bool forbidden_sock_sub =
        (cfg.socket_path.find("..") != std::string::npos ||
         cfg.socket_path.find("//") != std::string::npos ||
         cfg.socket_path.find("/active") != std::string::npos ||
         cfg.socket_path.find("/releases") != std::string::npos);
    if (!allowed_sock_prefix || forbidden_sock_sub || !ends_with(cfg.socket_path, ".sock")) {
        std::cerr << "[opengfw-ml] fatal: refusing unsafe unix socket path: " << cfg.socket_path << "\n";
        return 1;
    }

    // Refuse to unlink arbitrary non-socket files or symlinks (prevents UCI socket_path abuse).
    {
        struct stat existing_st{};
        if (::lstat(cfg.socket_path.c_str(), &existing_st) == 0) {
            if (!S_ISSOCK(existing_st.st_mode)) {
                std::cerr << "[opengfw-ml] fatal: refusing to unlink non-socket path: "
                          << cfg.socket_path << "\n";
                return 1;
            }
            if (::unlink(cfg.socket_path.c_str()) != 0 && errno != ENOENT) {
                std::cerr << "[opengfw-ml] fatal: failed to remove stale socket: "
                          << cfg.socket_path << "\n";
                return 1;
            }
        } else if (errno != ENOENT) {
            std::cerr << "[opengfw-ml] fatal: lstat(" << cfg.socket_path << ") failed\n";
            return 1;
        }
    }

    int srv = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (srv < 0) {
        std::cerr << "[opengfw-ml] fatal: socket(AF_UNIX) failed\n";
        return 1;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, cfg.socket_path.c_str(), cfg.socket_path.size() + 1);
    // Atomically create Unix socket with 0600 permissions via umask(0177) around bind().
    mode_t old_umask = ::umask(0177);
    int bind_rc = ::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    ::umask(old_umask);
    if (bind_rc != 0) {
        std::cerr << "[opengfw-ml] fatal: bind(" << cfg.socket_path << ") failed\n";
        ::close(srv);
        return 1;
    }
    struct stat bound_st{};
    const bool have_bound_st = (::lstat(cfg.socket_path.c_str(), &bound_st) == 0);
    if (::chmod(cfg.socket_path.c_str(), 0600) != 0) {
        std::cerr << "[opengfw-ml] fatal: chmod(0600, " << cfg.socket_path << ") failed\n";
        ::close(srv);
        ::unlink(cfg.socket_path.c_str());
        return 1;
    }
    if (::listen(srv, 64) != 0) {
        std::cerr << "[opengfw-ml] fatal: listen() failed\n";
        ::close(srv);
        ::unlink(cfg.socket_path.c_str());
        return 1;
    }
    std::cout << "[opengfw-ml] listening on " << cfg.socket_path
              << " tier=m" << static_cast<int>(cfg.active_tier)
              << " abi=" << ogml::kRequestWireSize << "/" << ogml::kResponseWireSize << "\n";

    // Bounded 2-thread worker pool prevents slow clients from stalling accept() while
    // shared_mutex allows concurrent inference with atomic double-buffered SIGHUP swaps.
    std::shared_mutex model_mu;
    std::mutex q_mu;
    std::condition_variable q_cv;
    std::queue<int> fd_queue;
    constexpr size_t kMaxPendingFDs = 64;

    auto worker_fn = [&]() {
        while (g_running.load()) {
            int cli = -1;
            {
                std::unique_lock<std::mutex> lk(q_mu);
                q_cv.wait(lk, [&]() { return !fd_queue.empty() || !g_running.load(); });
                if (!g_running.load()) return;
                if (fd_queue.empty()) continue;
                cli = fd_queue.front();
                fd_queue.pop();
            }
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
            ogml::FlowRequestWire req{};
            if (read_exact_deadline(cli, &req, sizeof(req), deadline) &&
                req.magic == ogml::kWireMagic &&
                req.version == ogml::kWireVersion) {
                ogml::FlowResponseWire resp{};
                {
                    std::shared_lock<std::shared_mutex> rlk(model_mu);
                    resp = infer_single(req, cfg, *gbdt, *onnx, graph, *osr);
                }
                write_exact_deadline(cli, &resp, sizeof(resp), deadline);
            }
            ::close(cli);
        }
    };

    // Block SIGINT/SIGTERM/SIGHUP in worker threads so signals always wake the main loop.
    sigset_t worker_mask{}, prev_mask{};
    sigemptyset(&worker_mask);
    sigaddset(&worker_mask, SIGINT);
    sigaddset(&worker_mask, SIGTERM);
    sigaddset(&worker_mask, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &worker_mask, &prev_mask);
    std::thread workers[2] = {std::thread(worker_fn), std::thread(worker_fn)};
    pthread_sigmask(SIG_SETMASK, &prev_mask, nullptr);

    while (g_running.load()) {
        if (g_reload.exchange(false)) {
            SidecarConfig next_cfg = cfg;
            const bool was_abstain = cfg.abstain_only;
            // Clear stale artifact paths and reset activated.json-derived metadata to CLI defaults
            // before re-reading activated.json so removed tiers/settings never linger across reloads.
            if (!next_cfg.activated_json.empty()) {
                next_cfg.tcp_lgb_path.clear();
                next_cfg.udp_lgb_path.clear();
                next_cfg.onnx_model_path.clear();
                next_cfg.osr_centroids.clear();
                next_cfg.model_version = next_cfg.cli_model_version;
                if (!next_cfg.escalate_explicit) {
                    next_cfg.escalate_policy = next_cfg.cli_escalate_policy;
                }
                if (next_cfg.tier_auto) {
                    next_cfg.active_tier = next_cfg.cli_active_tier;
                }
                if (!next_cfg.osr_threshold_explicit) {
                    next_cfg.osr_threshold = next_cfg.cli_osr_threshold;
                }
                if (!apply_activated_json(next_cfg)) {
                    std::cerr << "[opengfw-ml] warn: reload rejected (invalid activated.json); preserving previous models\n";
                    continue;
                }
            }
            if (!next_cfg.abstain_only || !next_cfg.activated_json.empty()) {
                auto next_gbdt = std::make_unique<ogml::GBDTEngine>();
                auto next_onnx = std::make_unique<ogml::ONNXEngine>();
                auto next_osr  = std::make_unique<ogml::OSRPrototypeRegistry>();
                bool next_lgb_ok = next_gbdt->load_models(next_cfg.tcp_lgb_path, next_cfg.udp_lgb_path);
                bool next_onnx_ok = next_onnx->load(next_cfg.onnx_model_path, next_cfg.active_tier);
                if (!next_cfg.osr_centroids.empty() && !next_osr->load_centroids(next_cfg.osr_centroids)) {
                    std::cerr << "[opengfw-ml] warn: failed to load OSR centroids on reload: " << next_cfg.osr_centroids << "\n";
                }
                next_osr->load_local_benign(next_cfg.local_benign_txt);

                bool prev_had_lgb = false;
                bool prev_had_onnx = false;
                {
                    std::shared_lock<std::shared_mutex> rlk(model_mu);
                    prev_had_lgb = gbdt->has_native_model(6) || gbdt->has_native_model(17);
                    prev_had_onnx = onnx->is_loaded();
                }
                const bool next_needs_onnx =
                    static_cast<uint8_t>(next_cfg.active_tier) >= static_cast<uint8_t>(ogml::ActiveTier::M2);
                const bool lgb_acceptable = was_abstain ? next_lgb_ok : (next_lgb_ok || !prev_had_lgb);
                const bool onnx_acceptable = (!next_needs_onnx) || (was_abstain ? next_onnx_ok : (next_onnx_ok || !prev_had_onnx));

                if (lgb_acceptable && onnx_acceptable) {
                    next_cfg.abstain_only = false;
                    std::unique_lock<std::shared_mutex> wlk(model_mu);
                    gbdt = std::move(next_gbdt);
                    onnx = std::move(next_onnx);
                    osr  = std::move(next_osr);
                    cfg  = next_cfg;
                    std::cout << "[opengfw-ml] double-buffered reload ok: version=" << cfg.model_version
                              << " tier=m" << static_cast<int>(cfg.active_tier) << "\n";
                } else {
                    std::cerr << "[opengfw-ml] warn: reload failed (lgb_ok=" << next_lgb_ok
                              << " onnx_ok=" << next_onnx_ok << "); preserving previous verified models\n";
                }
            }
        }
        pollfd pfd{};
        pfd.fd = srv;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 200);
        if (pr <= 0) {
            if (pr < 0 && errno != EINTR) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            continue;
        }
        int cli = ::accept4(srv, nullptr, nullptr, SOCK_CLOEXEC);
        if (cli < 0) {
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                // Prevent 100% CPU busy-spin on EMFILE/ENFILE/ENOBUFS.
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            continue;
        }

        {
            std::lock_guard<std::mutex> lk(q_mu);
            if (fd_queue.size() >= kMaxPendingFDs) {
                ::close(cli);
                continue;
            }
            fd_queue.push(cli);
        }
        q_cv.notify_one();
    }

    q_cv.notify_all();
    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }
    while (!fd_queue.empty()) {
        ::close(fd_queue.front());
        fd_queue.pop();
    }
    ::close(srv);
    if (have_bound_st) {
        struct stat cur_st{};
        if (::lstat(cfg.socket_path.c_str(), &cur_st) == 0 &&
            cur_st.st_dev == bound_st.st_dev &&
            cur_st.st_ino == bound_st.st_ino &&
            S_ISSOCK(cur_st.st_mode)) {
            ::unlink(cfg.socket_path.c_str());
        }
    }
    return 0;
#else
    // Portable self-test when compiled on non-Linux hosts (e.g., Windows CI validation).
    ogml::FlowRequestWire probe{};
    probe.magic = ogml::kWireMagic;
    probe.version = ogml::kWireVersion;
    probe.size = static_cast<uint16_t>(ogml::kRequestWireSize);
    probe.stream_id = 1;
    probe.proto = 6;
    probe.window_id = static_cast<uint8_t>(ogml::WindowID::Early);
    auto resp = infer_single(probe, cfg, *gbdt, *onnx, graph, *osr);
    std::cout << "[opengfw-ml] portable ABI self-test ok: status="
              << static_cast<int>(resp.status)
              << " family=" << resp.family_id
              << " prob=" << resp.prob << "\n";
    return 0;
#endif
}
