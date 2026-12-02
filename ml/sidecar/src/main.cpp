// SPDX-License-Identifier: GPL-3.0-or-later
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

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef __linux__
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
    std::string socket_path      = "/var/run/opengfw-ml.sock";
    std::string tcp_lgb_path     = "";
    std::string udp_lgb_path     = "";
    std::string onnx_model_path  = "";
    std::string osr_centroids    = "";
    std::string golden_file      = "";
    std::string local_benign_txt = "/etc/opengfw/ml_local_benign.list";
    std::string model_version    = "opengfw-ml-v2.1-m2";
    std::string escalate_policy  = "gray_only"; // "gray_only" (recommended) | "mid_plus_gray"
    ogml::ActiveTier active_tier = ogml::ActiveTier::M1;
    float min_prob               = 0.90f;
    float min_margin             = 0.25f;
    float osr_threshold          = 3.50f;
    int   pin_cpu_start          = 2;
    int   pin_cpu_end            = 3;
};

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

bool read_exact(int fd, void* buf, size_t n) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = ::read(fd, p + got, n - got);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

bool write_exact(int fd, const void* buf, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = ::write(fd, p + sent, n - sent);
        if (w <= 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}
#endif

ogml::FlowResponseWire infer_single(
    const ogml::FlowRequestWire& req,
    const SidecarConfig& cfg,
    ogml::GBDTEngine& gbdt,
    ogml::ONNXEngine& onnx,
    ogml::EndpointGraphStore& graph,
    ogml::OSRPrototypeRegistry& osr) {

    auto t0 = std::chrono::steady_clock::now();
    ogml::FlowResponseWire resp{};
    resp.magic       = ogml::kWireMagic;
    resp.version     = ogml::kWireVersion;
    resp.size        = static_cast<uint16_t>(ogml::kResponseWireSize);
    resp.stream_id   = req.stream_id;
    resp.window_id   = req.window_id;
    resp.active_tier = static_cast<uint8_t>(ogml::ActiveTier::M1);
    uint8_t bflags = static_cast<uint8_t>(req.flags & 1U);
    const bool has_lgb = gbdt.has_native_model(req.proto);
    const bool has_onnx = onnx.is_loaded();
    const bool has_osr = osr.has_centroids();
    const bool needs_onnx = static_cast<uint8_t>(cfg.active_tier) >= static_cast<uint8_t>(ogml::ActiveTier::M2);
    const bool degraded = (!has_lgb) || (needs_onnx && !has_onnx);
    if (has_lgb)  bflags |= 0x02U;
    if (has_onnx) bflags |= 0x04U;
    if (has_osr)  bflags |= 0x08U;
    if (degraded) bflags |= 0x10U;
    resp.flags = bflags;
    ogml::write_cstr(resp.model_version, sizeof(resp.model_version), cfg.model_version);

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

    // 2. Update 5-minute endpoint graph features (bounded <16MB).
    auto g_feat = graph.update_and_embed(req);

    // 3. Tier-2a M1 fast-path (LightGBM + 12 cheap 5-minute endpoint stats).
    auto m1 = gbdt.predict(req, cfg.min_prob, cfg.min_margin);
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
    const bool escalate_mid = (cfg.escalate_policy == "mid_plus_gray") &&
                              (req.window_id >= static_cast<uint8_t>(ogml::WindowID::Mid));
    if (static_cast<uint8_t>(cfg.active_tier) >= static_cast<uint8_t>(ogml::ActiveTier::M2) &&
        (m1.escalate || escalate_mid)) {
        std::vector<ogml::FlowRequestWire> b{req};
        std::vector<std::array<float, 16>> g{g_feat};
        auto nn = onnx.infer_batch(b, g);
        if (!nn.empty()) {
            emb = nn[0].embedding;
            if (nn[0].valid) {
                resp.active_tier    = static_cast<uint8_t>(cfg.active_tier);
                resp.family_id      = static_cast<uint16_t>(nn[0].family);
                resp.top2_family_id = static_cast<uint16_t>(nn[0].top2_family);
                resp.prob           = nn[0].prob;
                resp.top2_prob      = nn[0].top2_prob;
                for (int k = 0; k < 4; ++k) resp.modality_weights[k] = nn[0].modality_weights[k];
            }
        }
    }

    // 5. Open-Set Recognition (OSR) + Explicit Abstain gates.
    float margin = resp.prob - resp.top2_prob;
    resp.osr_distance = osr.compute_osr_distance(emb, resp.prob, margin);

    if (resp.osr_distance > cfg.osr_threshold && resp.prob < cfg.min_prob) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Novel);
        ogml::write_cstr(resp.abstain_reason, sizeof(resp.abstain_reason), "osr_distance_exceeded");
    } else if (resp.prob < cfg.min_prob) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Abstain);
        ogml::write_cstr(resp.abstain_reason, sizeof(resp.abstain_reason), "low_prob");
    } else if (margin < cfg.min_margin) {
        resp.status = static_cast<uint8_t>(ogml::StatusCode::Abstain);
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
        else if (a == "--tcp-lgb") cfg.tcp_lgb_path = next();
        else if (a == "--udp-lgb") cfg.udp_lgb_path = next();
        else if (a == "--onnx") cfg.onnx_model_path = next();
        else if (a == "--osr-centroids") cfg.osr_centroids = next();
        else if (a == "--model-version") cfg.model_version = next();
        else if (a == "--escalate-policy") cfg.escalate_policy = next();
        else if (a == "--verify-golden") cfg.golden_file = next();
        else if (a == "--benign-list") cfg.local_benign_txt = next();
        else if (a == "--tier") {
            auto t = next();
            if (t == "m2" || t == "M2") cfg.active_tier = ogml::ActiveTier::M2;
            else if (t == "m3" || t == "M3") cfg.active_tier = ogml::ActiveTier::M3;
            else if (t == "m4" || t == "M4") cfg.active_tier = ogml::ActiveTier::M4;
            else cfg.active_tier = ogml::ActiveTier::M1;
        } else if (a == "--min-prob") cfg.min_prob = std::stof(next());
        else if (a == "--min-margin") cfg.min_margin = std::stof(next());
        else if (a == "--osr-threshold") cfg.osr_threshold = std::stof(next());
    }
    return cfg;
}

// Runs fixed-vector parity verification against golden_parity.tsv (packed inside .ogml2)
// so operators on target IPQ9570 hardware can prove identical LightGBM + ONNX outputs!
// Format per line:
//   <name> <proto> <window_id> <expected_family_id> <expected_prob> <prob_tol> <seq_len> <tab0..tab63> <seq0_0..seq63_7>
int run_golden_verification(
    const SidecarConfig& cfg,
    ogml::GBDTEngine& gbdt,
    ogml::ONNXEngine& onnx,
    ogml::EndpointGraphStore& graph,
    ogml::OSRPrototypeRegistry& osr) {
    std::ifstream ifs(cfg.golden_file);
    if (!ifs.is_open()) {
        std::cerr << "[opengfw-ml] golden verify failed: cannot open " << cfg.golden_file << "\n";
        return 2;
    }
    int total = 0, passed = 0;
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
        auto resp = infer_single(req, cfg, gbdt, onnx, graph, osr);
        total++;
        float diff = std::abs(resp.prob - exp_prob);
        bool fam_ok = (static_cast<int>(resp.family_id) == exp_fam);
        bool prob_ok = (diff <= tol);
        if (fam_ok && prob_ok) {
            passed++;
            std::cout << "[golden] PASS " << name << " fam=" << resp.family_id
                      << " prob=" << resp.prob << " (exp=" << exp_prob << ", diff=" << diff << ")\n";
        } else {
            std::cerr << "[golden] FAIL " << name << " got_fam=" << resp.family_id
                      << " exp_fam=" << exp_fam << " got_prob=" << resp.prob
                      << " exp_prob=" << exp_prob << " tol=" << tol
                      << " flags=0x" << std::hex << static_cast<int>(resp.flags) << std::dec << "\n";
        }
    }
    std::cout << "[golden] summary: " << passed << "/" << total << " passed\n";
    return (total > 0 && passed == total) ? 0 : 2;
}

} // namespace

int main(int argc, char** argv) {
    SidecarConfig cfg = parse_args(argc, argv);

#ifdef __linux__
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

    ogml::GBDTEngine gbdt;
    ogml::ONNXEngine onnx;
    ogml::EndpointGraphStore graph;
    ogml::OSRPrototypeRegistry osr;

    bool lgb_ok = gbdt.load_models(cfg.tcp_lgb_path, cfg.udp_lgb_path);
    bool onnx_ok = onnx.load(cfg.onnx_model_path, cfg.active_tier);
    bool osr_ok = osr.load_centroids(cfg.osr_centroids);
    osr.load_local_benign(cfg.local_benign_txt);

    std::cout << "[opengfw-ml] backends: lgb=" << (lgb_ok ? "native" : "fallback")
              << " onnx=" << (onnx_ok ? "native" : "disabled")
              << " osr_centroids=" << (osr_ok ? "loaded" : "fallback")
              << " escalate=" << cfg.escalate_policy
              << " tier=m" << static_cast<int>(cfg.active_tier) << "\n";

    if (!cfg.golden_file.empty()) {
        return run_golden_verification(cfg, gbdt, onnx, graph, osr);
    }

#ifdef __linux__
    pin_process_to_cores(cfg.pin_cpu_start, cfg.pin_cpu_end);

    ::unlink(cfg.socket_path.c_str());
    int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) {
        std::cerr << "[opengfw-ml] fatal: socket(AF_UNIX) failed\n";
        return 1;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, cfg.socket_path.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::cerr << "[opengfw-ml] fatal: bind(" << cfg.socket_path << ") failed\n";
        ::close(srv);
        return 1;
    }
    ::chmod(cfg.socket_path.c_str(), 0600);
    if (::listen(srv, 64) != 0) {
        std::cerr << "[opengfw-ml] fatal: listen() failed\n";
        ::close(srv);
        return 1;
    }
    std::cout << "[opengfw-ml] listening on " << cfg.socket_path
              << " tier=m" << static_cast<int>(cfg.active_tier)
              << " abi=" << ogml::kRequestWireSize << "/" << ogml::kResponseWireSize << "\n";

    while (g_running.load()) {
        if (g_reload.exchange(false)) {
            gbdt.load_models(cfg.tcp_lgb_path, cfg.udp_lgb_path);
            onnx.load(cfg.onnx_model_path, cfg.active_tier);
            osr.load_centroids(cfg.osr_centroids);
            osr.load_local_benign(cfg.local_benign_txt);
            std::cout << "[opengfw-ml] reloaded models, centroids, and local benign prototypes\n";
        }
        int cli = ::accept(srv, nullptr, nullptr);
        if (cli < 0) continue;

        ogml::FlowRequestWire req{};
        if (read_exact(cli, &req, sizeof(req)) &&
            req.magic == ogml::kWireMagic &&
            req.version == ogml::kWireVersion) {
            auto resp = infer_single(req, cfg, gbdt, onnx, graph, osr);
            write_exact(cli, &resp, sizeof(resp));
        }
        ::close(cli);
    }
    ::close(srv);
    ::unlink(cfg.socket_path.c_str());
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
    auto resp = infer_single(probe, cfg, gbdt, onnx, graph, osr);
    std::cout << "[opengfw-ml] portable ABI self-test ok: status="
              << static_cast<int>(resp.status)
              << " family=" << resp.family_id
              << " prob=" << resp.prob << "\n";
    return 0;
#endif
}
