// SPDX-License-Identifier: LicenseRef-MITNC-1.0
#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

static_assert(std::endian::native == std::endian::little,
              "opengfw-ml binary wire ABI requires a little-endian host");

namespace ogml {

constexpr uint32_t kWireMagic        = 0x4F474D32U; // "OGM2" (matches pkg/ml/types.go)
constexpr uint16_t kWireVersion      = 1;
constexpr size_t   kRequestWireSize  = 4096;
constexpr size_t   kResponseWireSize = 256;
constexpr size_t   kNumClasses       = 23;
constexpr const char* kExpectedSchemaHash      = "0xb27a31e5365eac27";
constexpr const char* kExpectedExtractorVer    = "ext-v2.2.0";
constexpr const char* kExpectedExtractorFP     = "0x0a19042496b8a0f3";

constexpr size_t kMaxRawPackets  = 6;
constexpr size_t kRawPacketBytes = 256;
constexpr size_t kMaxSeqSteps    = 64;
constexpr size_t kSeqStepDims    = 8;
constexpr size_t kMaxTabularDims = 64;
constexpr size_t kTCPTabularDims = 64;
constexpr size_t kUDPTabularDims = 48;

// Canonical status codes (strict separation of recognition vs business disposition).
enum class StatusCode : uint8_t {
    Abstain    = 0,
    Classified = 1,
    Novel      = 2, // Open-set anomaly: MUST be Audit-Only in opengfwd
};

enum class WindowID : uint8_t {
    Unknown = 0,
    Early   = 1, // W1: 6 bidirectional payload packets
    Mid     = 2, // W2: 20 bidirectional payload packets
    Stream  = 3, // W3..Wn: every 32 pkts / 5s up to 60s
    Final   = 4, // W_FINAL: short-flow on-close
};

enum class ActiveTier : uint8_t {
    M1 = 1, // LightGBM + 12 cheap 5-min endpoint stats
    M2 = 2, // + Length/IAT/RTT Sequence model
    M3 = 3, // + 6x256B Raw-Byte NetMamba-S
    M4 = 4, // + Endpoint Flow-GAT GNN
};

// Matches pkg/ml/types.go ProtocolFamily exact IDs.
enum class ProtocolFamily : uint16_t {
    Unknown = 0,

    // Benign families (1..9)
    BenignWebTLS    = 1,
    BenignWebQUIC   = 2,
    BenignVideoSRTP = 3,
    BenignP2PUTP    = 4,
    BenignGame      = 5,
    BenignBulk      = 6,

    // Enterprise / Mesh VPN families (10..19)
    VPNWireGuard = 10,
    VPNOpenVPN   = 11,
    VPNIPsec     = 12,
    VPNMesh      = 13,
    VPNSSL       = 14,

    // Circumvention / Obfuscated Proxy families (20..39)
    ProxyVLESSXUDP       = 20,
    ProxyVLESSReality    = 21,
    ProxyVLESSVision     = 22,
    ProxyXHTTPNaive      = 23,
    ProxyHysteria2       = 24,
    ProxyTUICMasque      = 25,
    ProxyTrojanNested    = 26,
    ProxyAnyTLSShadowTLS = 27,
    ProxyFETStream       = 28,
    ProxyTor             = 29,
    ProxyMTProto         = 30,
    ProxyDNSTunnel       = 31,
};

inline bool is_proxy_family(ProtocolFamily f) {
    auto v = static_cast<uint16_t>(f);
    return v >= 20 && v <= 39;
}

inline bool is_vpn_family(ProtocolFamily f) {
    auto v = static_cast<uint16_t>(f);
    return v >= 10 && v <= 19;
}

inline bool is_benign_family(ProtocolFamily f) {
    auto v = static_cast<uint16_t>(f);
    return v >= 1 && v <= 9;
}

// Canonical 23-class model output index (0..22) -> ProtocolFamily enum mapping.
// Shared by both LightGBM (m1_tcp.lgb / m1_udp.lgb) and ONNX (M2/M3/M4) engines;
// matches ml/trainer/dataset.py IDX_TO_CLASS exactly.
inline ProtocolFamily class_index_to_family(int idx) {
    static constexpr ProtocolFamily kClassMap[] = {
        ProtocolFamily::BenignWebTLS,
        ProtocolFamily::BenignWebQUIC,
        ProtocolFamily::BenignVideoSRTP,
        ProtocolFamily::BenignP2PUTP,
        ProtocolFamily::BenignGame,
        ProtocolFamily::BenignBulk,
        ProtocolFamily::VPNWireGuard,
        ProtocolFamily::VPNOpenVPN,
        ProtocolFamily::VPNIPsec,
        ProtocolFamily::VPNMesh,
        ProtocolFamily::VPNSSL,
        ProtocolFamily::ProxyVLESSXUDP,
        ProtocolFamily::ProxyVLESSReality,
        ProtocolFamily::ProxyVLESSVision,
        ProtocolFamily::ProxyXHTTPNaive,
        ProtocolFamily::ProxyHysteria2,
        ProtocolFamily::ProxyTUICMasque,
        ProtocolFamily::ProxyTrojanNested,
        ProtocolFamily::ProxyAnyTLSShadowTLS,
        ProtocolFamily::ProxyFETStream,
        ProtocolFamily::ProxyTor,
        ProtocolFamily::ProxyMTProto,
        ProtocolFamily::ProxyDNSTunnel,
    };
    if (idx >= 0 && static_cast<size_t>(idx) < sizeof(kClassMap) / sizeof(kClassMap[0])) {
        return kClassMap[idx];
    }
    return ProtocolFamily::Unknown;
}

#pragma pack(push, 1)
// Exact 4096-byte little-endian C-ABI matching Go FlowRequest.Encode().
struct FlowRequestWire {
    uint32_t magic;
    uint16_t version;
    uint16_t size;
    uint64_t stream_id;
    uint64_t endpoint_hash;
    uint64_t subnet_hash;
    uint64_t timestamp_ns;
    uint8_t  proto;       // 6=TCP, 17=UDP
    uint8_t  window_id;   // WindowID
    uint8_t  priority;    // 0=streaming, 1=realtime
    uint8_t  flags;       // bit0=holdout_probe, bit1=short_flow_final, bit2=has_raw_bytes
    uint16_t raw_pkt_count;
    uint16_t seq_len;
    uint32_t payload_pkts;
    uint64_t bytes_forwarded;
    uint8_t  raw_bytes[kMaxRawPackets][kRawPacketBytes]; // 1536B
    float    seq_feats[kMaxSeqSteps][kSeqStepDims];      // 2048B
    float    tab_feats[kMaxTabularDims];                 // 256B
    uint8_t  reserved[kRequestWireSize - 3900];          // 196B padding -> 4096B
};

struct TopFeatureWire {
    uint16_t idx;
    float    contribution;
};

// Exact 256-byte little-endian C-ABI matching Go DecodeResponse().
struct FlowResponseWire {
    uint32_t       magic;
    uint16_t       version;
    uint16_t       size;
    uint64_t       stream_id;
    float          prob;
    float          top2_prob;
    float          osr_distance;
    uint16_t       family_id;
    uint16_t       top2_family_id;
    uint8_t        status;       // StatusCode
    uint8_t        window_id;    // WindowID
    uint8_t        active_tier;  // ActiveTier
    uint8_t        flags;        // bit0=holdout_probe
    uint32_t       inference_us;
    float          modality_weights[4]; // [byte, seq, tab, graph] -> bytes 40..56
    TopFeatureWire top_features[3];     // 3 * 6 = 18B -> bytes 56..74
    uint8_t        pad_74_80[6];        // bytes 74..80
    char           abstain_reason[32];  // bytes 80..112
    char           model_version[32];   // bytes 112..144
    uint8_t        reserved[112];       // bytes 144..256
};
#pragma pack(pop)

static_assert(sizeof(FlowRequestWire) == kRequestWireSize, "FlowRequestWire MUST be 4096 bytes");
static_assert(sizeof(FlowResponseWire) == kResponseWireSize, "FlowResponseWire MUST be 256 bytes");
static_assert(offsetof(FlowResponseWire, top_features) == 56, "top_features offset mismatch");
static_assert(offsetof(FlowResponseWire, abstain_reason) == 80, "abstain_reason offset mismatch");
static_assert(offsetof(FlowResponseWire, model_version) == 112, "model_version offset mismatch");

// Helper to write a null-terminated C string safely into fixed-width response buffers.
inline void write_cstr(char* dst, size_t cap, const std::string& s) {
    std::memset(dst, 0, cap);
    if (cap == 0) return;
    size_t n = s.size() < (cap - 1) ? s.size() : (cap - 1);
    std::memcpy(dst, s.data(), n);
}

} // namespace ogml
