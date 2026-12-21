// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package ml

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"math"
	"strings"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Mode controls HOW flows are submitted to the ML engine.
// Policy enforcement is controlled independently by the orthogonal MLConfig.Shadow switch.
type Mode string

const (
	ModeOff       Mode = "off"
	ModeStreaming Mode = "streaming" // Default: async zero-stall multi-window streaming inspection
	ModeRealtime  Mode = "realtime"  // Bounded-timeout early fast-path synchronous gate
	ModeHybrid    Mode = "hybrid"    // Experimental until IPQ9570 hardware benchmark passes: W1 realtime + W2..Wn streaming
)

// Valid reports whether m is a supported ML operating mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeOff, ModeStreaming, ModeRealtime, ModeHybrid:
		return true
	default:
		return false
	}
}

// Tier selects the active progressive ablation tier (M1..M4 or auto cascade).
type Tier string

const (
	TierAuto Tier = "auto" // Cascaded escalation: M1 -> M2 -> M3 -> M4 (only on abstain / ambiguous flows)
	TierM1   Tier = "M1"   // Tabular LightGBM + 12 cheap 5-minute endpoint stats
	TierM2   Tier = "M2"   // M1 + 64-step bidirectional length/IAT/RTT sequence model
	TierM3   Tier = "M3"   // M2 + 6x256B anonymized raw-byte NetMamba encoder
	TierM4   Tier = "M4"   // M3 + 5-minute Endpoint Flow-GAT graph neural network
)

// Normalize maps case-insensitive tier strings (e.g. "m1", "M1", "AUTO") to canonical Tier values.
func (t Tier) Normalize() Tier {
	switch strings.ToLower(strings.TrimSpace(string(t))) {
	case "auto":
		return TierAuto
	case "m1":
		return TierM1
	case "m2":
		return TierM2
	case "m3":
		return TierM3
	case "m4":
		return TierM4
	default:
		return t
	}
}

// Valid reports whether t is a supported ablation tier (case-insensitive).
func (t Tier) Valid() bool {
	switch t.Normalize() {
	case TierAuto, TierM1, TierM2, TierM3, TierM4:
		return true
	default:
		return false
	}
}

// Status represents the pure recognition outcome of the ML model.
// The ML layer NEVER outputs enforcement actions (block/route/allow); it only reports
// protocol identity, calibrated confidence, explicit abstention, or open-set novelty.
type Status string

const (
	StatusClassified Status = "classified" // High-confidence protocol family recognition
	StatusAbstain    Status = "abstain"    // Insufficient evidence (low prob / low margin / short flow / timeout)
	StatusNovel      Status = "novel"      // Open-set anomaly (d_osr > threshold): MUST route to Audit-Only first
)

// WindowID identifies which bidirectional application-payload packet window produced a prediction.
type WindowID uint8

const (
	WindowEarly  WindowID = 1 // W1: 6 bidirectional application-payload packets
	WindowMid    WindowID = 2 // W2: 20 bidirectional application-payload packets
	WindowStream WindowID = 3 // W3..Wn: incremental 32-packet or 5s sliding stream tick (up to 60s)
	WindowFinal  WindowID = 4 // W_FINAL: short-flow on-close scoring before W1/W2 completes
)

func (w WindowID) String() string {
	switch w {
	case WindowEarly:
		return "W1"
	case WindowMid:
		return "W2"
	case WindowStream:
		return "W_STREAM"
	case WindowFinal:
		return "W_FINAL"
	default:
		return "W0"
	}
}

// ProtocolFamily is the fine-grained protocol family ID predicted by the ML model.
// Crucially, circumvention proxy families (proxy_*) are strictly separated from
// enterprise/mesh VPN families (vpn_*) and benign traffic families (benign_*).
type ProtocolFamily uint16

const (
	FamilyUnknown ProtocolFamily = 0

	// Benign application families (1..9)
	FamilyBenignWebTLS    ProtocolFamily = 1
	FamilyBenignWebQUIC   ProtocolFamily = 2
	FamilyBenignVideoSRTP ProtocolFamily = 3
	FamilyBenignP2PUTP    ProtocolFamily = 4
	FamilyBenignGame      ProtocolFamily = 5
	FamilyBenignBulk      ProtocolFamily = 6

	// Enterprise / Mesh VPN families (10..19) — recognized accurately, policy decides allow/route/block!
	FamilyVPNWireGuard ProtocolFamily = 10
	FamilyVPNOpenVPN   ProtocolFamily = 11
	FamilyVPNIPsec     ProtocolFamily = 12
	FamilyVPNMesh      ProtocolFamily = 13 // Tailscale / ZeroTier
	FamilyVPNSSL       ProtocolFamily = 14 // SoftEther / SSTP / AnyConnect

	// Circumvention / Obfuscated Proxy families (20..39)
	FamilyProxyVLESSXUDP       ProtocolFamily = 20
	FamilyProxyVLESSReality    ProtocolFamily = 21
	FamilyProxyVLESSVision     ProtocolFamily = 22
	FamilyProxyXHTTPNaive      ProtocolFamily = 23
	FamilyProxyHysteria2       ProtocolFamily = 24
	FamilyProxyTUICMasque      ProtocolFamily = 25
	FamilyProxyTrojanNested    ProtocolFamily = 26
	FamilyProxyAnyTLSShadowTLS ProtocolFamily = 27
	FamilyProxyFETStream       ProtocolFamily = 28 // Shadowsocks / SS-2022 / VMess / Mieru / obfs
	FamilyProxyTor             ProtocolFamily = 29
	FamilyProxyMTProto         ProtocolFamily = 30
	FamilyProxyDNSTunnel       ProtocolFamily = 31
)

var familyNames = map[ProtocolFamily]string{
	FamilyUnknown:              "unknown",
	FamilyBenignWebTLS:         "benign_web_tls",
	FamilyBenignWebQUIC:        "benign_web_quic",
	FamilyBenignVideoSRTP:      "benign_video_srtp",
	FamilyBenignP2PUTP:         "benign_p2p_utp",
	FamilyBenignGame:           "benign_game",
	FamilyBenignBulk:           "benign_bulk",
	FamilyVPNWireGuard:         "vpn_wireguard",
	FamilyVPNOpenVPN:           "vpn_openvpn",
	FamilyVPNIPsec:             "vpn_ipsec",
	FamilyVPNMesh:              "vpn_mesh",
	FamilyVPNSSL:               "vpn_ssl",
	FamilyProxyVLESSXUDP:       "proxy_vless_xudp",
	FamilyProxyVLESSReality:    "proxy_vless_reality",
	FamilyProxyVLESSVision:     "proxy_vless_vision",
	FamilyProxyXHTTPNaive:      "proxy_xhttp_naive",
	FamilyProxyHysteria2:       "proxy_hysteria2",
	FamilyProxyTUICMasque:      "proxy_tuic_masque",
	FamilyProxyTrojanNested:    "proxy_trojan_nested",
	FamilyProxyAnyTLSShadowTLS: "proxy_anytls_shadowtls",
	FamilyProxyFETStream:       "proxy_fet_stream",
	FamilyProxyTor:             "proxy_tor",
	FamilyProxyMTProto:         "proxy_mtproto",
	FamilyProxyDNSTunnel:       "proxy_dns_tunnel",
}

// String returns the canonical snake_case name of the protocol family.
func (f ProtocolFamily) String() string {
	if s, ok := familyNames[f]; ok {
		return s
	}
	return "unknown"
}

// ParseFamily converts a canonical string name back to ProtocolFamily.
func ParseFamily(name string) ProtocolFamily {
	name = strings.ToLower(strings.TrimSpace(name))
	for k, v := range familyNames {
		if v == name {
			return k
		}
	}
	return FamilyUnknown
}

// IsProxyFamily reports whether f belongs to the circumvention/proxy group.
func (f ProtocolFamily) IsProxyFamily() bool {
	return f >= 20 && f <= 39
}

// IsEnterpriseVPNFamily reports whether f belongs to the enterprise/mesh VPN group.
func (f ProtocolFamily) IsEnterpriseVPNFamily() bool {
	return f >= 10 && f <= 19
}

// IsBenignFamily reports whether f belongs to the benign application group.
func (f ProtocolFamily) IsBenignFamily() bool {
	return f >= 1 && f <= 9
}

// Feature layout constants shared across Go extractor, C++20 sidecar, and Python trainer.
const (
	MaxRawPackets   = 6
	RawPacketBytes  = 256
	MaxSeqSteps     = 64
	SeqStepDims     = 8
	MaxTabularDims  = 64
	TCPTabularDims  = 64
	UDPTabularDims  = 48
	WireMagic       = 0x4F474D32 // "OGM2"
	WireVersion     = 1
	RequestWireSize = 4096
	ResponseWireSize = 256
)

// TCPFeatureNames defines the exact ordered 64-dim TCP tabular feature vector
// (Group A: Cross-layer RTT & timing [0..11], Group B: Sequence/burst stats [12..29],
// Group C: Byte/entropy stats [30..37], Group D: Stage-1 TLS structure [38..47],
// Group E: First-hop gateway + 12 cheap 5-min endpoint aggregates [48..63]).
var TCPFeatureNames = [TCPTabularDims]string{
	// A. Cross-Layer RTT & Timing (12)
	"tcp_rtt_ms", "tls_hs_rtt_ms", "app_turn1_rtt_ms", "ratio_o_t", "ratio_a_t", "delta_cross_ms",
	"iat_c2s_p50_ms", "iat_s2c_p50_ms", "iat_c2s_std_ms", "iat_s2c_std_ms", "turn_flip_count", "flow_duration_ms",
	// B. Bidirectional Payload & TLS Record Sequence Stats (18)
	"turn_bytes_0", "turn_bytes_1", "turn_bytes_2", "turn_bytes_3", "turn_ratio_01", "turn_ratio_23",
	"post_hs_recs", "c2s_rec_mean", "c2s_rec_std", "s2c_rec_mean", "s2c_rec_std",
	"small_rec_ratio", "mtu_rec_ratio", "bimodal_gap_score", "max_same_flight_recs",
	"c2s_s2c_byte_ratio", "first_c2s_app_len", "payload_pkt_count",
	// C. Payload Cryptography & Byte Distribution (8)
	"popcount_mean", "shannon_entropy", "first6_printable_ratio", "printable_ratio",
	"max_contig_printable", "chi_square_uniformity", "first_byte_is_tls", "first_payload_len",
	// D. Stage-1 Shared TLS Structure (10)
	"tls13_supported", "server_tls13", "sid_len_32", "sid_entropy", "server_sid_echo",
	"has_ech", "has_psk", "server_cert_flight_bytes", "ch_ext_count", "ch_cipher_count",
	// E. First-Hop Gateway Context + 12 Cheap 5-Min Endpoint Aggregates (16)
	"sni_consistency_code", "is_known_cdn", "is_domestic_cn", "dst_port_bucket",
	"ep_conn_cnt_5m", "ep_concurrent_cnt", "ep_distinct_dst_ports_5m", "ep_distinct_src_ports_5m",
	"ep_subnet24_dst_ips_5m", "ep_sni_diversity_5m", "ep_duplex_asym_pairs_5m", "ep_rtt_delta_mean_5m",
	"ep_rtt_delta_std_5m", "ep_rule_suspect_hits_5m", "ep_byte_ratio_5m", "ep_short_long_mix_5m",
}

// UDPFeatureNames defines the exact ordered 48-dim UDP tabular feature vector.
var UDPFeatureNames = [UDPTabularDims]string{
	// A. Timing & RTT (10)
	"first_rtt_ms", "iat_c2s_p50_ms", "iat_c2s_p90_ms", "iat_c2s_std_ms", "iat_s2c_p50_ms",
	"iat_s2c_std_ms", "burst_rate_pps", "dir_flip_ratio", "is_bidirectional", "window_duration_ms",
	// B. Packet Length & MTU Profile (12)
	"signed_len_0", "signed_len_1", "signed_len_2", "signed_len_3", "signed_len_4", "signed_len_5",
	"len_mean", "len_std", "len_max", "len_min", "large_mtu_ratio", "small_tick_ratio",
	// C. Entropy & Header Invariants (8)
	"shannon_entropy_mean", "popcount_mean", "printable_ratio", "fixed_bit_0x40_ratio",
	"first_byte_unique_ratio", "header_constancy_score", "payload_len_mod16_ratio", "chi_square_mean",
	// D. Stage-1 Shared QUIC Structure (6)
	"quic_initial_decrypted", "quic_ch_parsed", "quic_has_datagram", "quic_max_datagram_size",
	"quic_disable_migration", "quic_alpn_non_h3",
	// E. First-Hop Gateway Context + Cheap 5-Min Endpoint Aggregates (12)
	"sni_consistency_code", "is_known_cdn", "is_domestic_cn", "dst_port_bucket",
	"ep_conn_cnt_5m", "ep_concurrent_cnt", "ep_distinct_dst_ports_5m", "ep_distinct_src_ports_5m",
	"ep_subnet24_dst_ips_5m", "ep_rule_suspect_hits_5m", "ep_byte_ratio_5m", "p2p_fanout_score",
}

// FeatureExtractorVersion tracks the exact feature-extraction semantics (including DNS/SNI
// scoping, capture-point IAT/RTT timing, and missing-value encoding) independently from
// column names/order so subtle extraction drift is always detectable at activation time.
const (
	FeatureExtractorVersion = "ext-v2.2.0"
	FeatureIntelProfile     = "gateway-scoped-v1"
)

// CanonicalClassOrder defines the exact 23-class output index ordering (0..22)
// shared across Go bundle validation, C++20 sidecar (protocol.hpp), and Python trainer (dataset.py).
var CanonicalClassOrder = []string{
	"benign_web_tls",
	"benign_web_quic",
	"benign_video_srtp",
	"benign_p2p_utp",
	"benign_game",
	"benign_bulk",
	"vpn_wireguard",
	"vpn_openvpn",
	"vpn_ipsec",
	"vpn_mesh",
	"vpn_ssl",
	"proxy_vless_xudp",
	"proxy_vless_reality",
	"proxy_vless_vision",
	"proxy_xhttp_naive",
	"proxy_hysteria2",
	"proxy_tuic_masque",
	"proxy_trojan_nested",
	"proxy_anytls_shadowtls",
	"proxy_fet_stream",
	"proxy_tor",
	"proxy_mtproto",
	"proxy_dns_tunnel",
}

// ComputeSchemaHash produces a deterministic FNV-64a hash over both TCP and UDP feature names
// so model files (.ogml2) and runtime extractors can never drift silently.
func ComputeSchemaHash() uint64 {
	h := fnv.New64a()
	for _, n := range TCPFeatureNames {
		_, _ = h.Write([]byte("T:" + n + "\n"))
	}
	for _, n := range UDPFeatureNames {
		_, _ = h.Write([]byte("U:" + n + "\n"))
	}
	return h.Sum64()
}

// ComputeExtractorFingerprint hashes FeatureExtractorVersion together with feature names &
// ordering so bundles can strictly validate both column layout AND extraction semantics.
func ComputeExtractorFingerprint() uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("V:" + FeatureExtractorVersion + "\n"))
	for _, n := range TCPFeatureNames {
		_, _ = h.Write([]byte("T:" + n + "\n"))
	}
	for _, n := range UDPFeatureNames {
		_, _ = h.Write([]byte("U:" + n + "\n"))
	}
	return h.Sum64()
}

// FlowRequest is the fixed-layout multi-modal snapshot sent from opengfwd to opengfw-ml.
type FlowRequest struct {
	StreamID           uint64
	EndpointHash       uint64 // FNV-64a(srcIP, dstIP) — no raw IP leaves opengfwd!
	SubnetHash         uint64 // FNV-64a(srcIP, dst/24)
	TimestampNS        uint64 // Capture-point monotonic timestamp (ns)
	Proto              uint8  // 6=TCP, 17=UDP
	Window             WindowID
	Priority           uint8 // 0=streaming, 1=realtime
	Flags              uint8 // bit0=holdout_probe, bit1=short_flow_final, bit2=has_raw_bytes
	RawPktCount        uint16
	SeqLen             uint16
	PayloadPkts        uint32
	BytesForwarded     uint64
	RawBytes           [MaxRawPackets][RawPacketBytes]byte
	SeqFeats           [MaxSeqSteps][SeqStepDims]float32
	TabFeats           [MaxTabularDims]float32
}

// Encode serializes FlowRequest into an exact 4096-byte little-endian frame matching C++20 ABI.
func (r *FlowRequest) Encode(dst []byte) ([]byte, error) {
	if len(dst) < RequestWireSize {
		dst = make([]byte, RequestWireSize)
	} else {
		clear(dst[:RequestWireSize])
	}
	pos := 0
	binary.LittleEndian.PutUint32(dst[pos:], WireMagic)
	pos += 4
	binary.LittleEndian.PutUint16(dst[pos:], WireVersion)
	pos += 2
	binary.LittleEndian.PutUint16(dst[pos:], uint16(RequestWireSize))
	pos += 2
	binary.LittleEndian.PutUint64(dst[pos:], r.StreamID)
	pos += 8
	binary.LittleEndian.PutUint64(dst[pos:], r.EndpointHash)
	pos += 8
	binary.LittleEndian.PutUint64(dst[pos:], r.SubnetHash)
	pos += 8
	binary.LittleEndian.PutUint64(dst[pos:], r.TimestampNS)
	pos += 8
	dst[pos] = r.Proto
	dst[pos+1] = uint8(r.Window)
	dst[pos+2] = r.Priority
	dst[pos+3] = r.Flags
	pos += 4
	binary.LittleEndian.PutUint16(dst[pos:], r.RawPktCount)
	pos += 2
	binary.LittleEndian.PutUint16(dst[pos:], r.SeqLen)
	pos += 2
	binary.LittleEndian.PutUint32(dst[pos:], r.PayloadPkts)
	pos += 4
	binary.LittleEndian.PutUint64(dst[pos:], r.BytesForwarded)
	pos += 8
	// RawBytes: 6 * 256 = 1536 bytes
	for i := 0; i < MaxRawPackets; i++ {
		copy(dst[pos:pos+RawPacketBytes], r.RawBytes[i][:])
		pos += RawPacketBytes
	}
	// SeqFeats: 64 * 8 * 4 = 2048 bytes (sanitize NaN/Inf -> 0.0f for zero training-serving skew)
	for i := 0; i < MaxSeqSteps; i++ {
		for j := 0; j < SeqStepDims; j++ {
			v := r.SeqFeats[i][j]
			if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
				v = 0
			}
			binary.LittleEndian.PutUint32(dst[pos:], math.Float32bits(v))
			pos += 4
		}
	}
	// TabFeats: 64 * 4 = 256 bytes (sanitize NaN/Inf -> 0.0f so ONNX LayerNorm & GBDT match offline training)
	for i := 0; i < MaxTabularDims; i++ {
		v := r.TabFeats[i]
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			v = 0
		}
		binary.LittleEndian.PutUint32(dst[pos:], math.Float32bits(v))
		pos += 4
	}
	// Header(60) + Raw(1536) + Seq(2048) + Tab(256) = 3900 <= 4096 bytes.
	return dst[:RequestWireSize], nil
}

// DecodeRequest decodes a 4096-byte little-endian request frame (exact inverse of Encode).
func DecodeRequest(src []byte) (FlowRequest, error) {
	if len(src) < RequestWireSize {
		return FlowRequest{}, fmt.Errorf("ml request too short: %d < %d", len(src), RequestWireSize)
	}
	if magic := binary.LittleEndian.Uint32(src[0:4]); magic != WireMagic {
		return FlowRequest{}, fmt.Errorf("ml request bad magic: 0x%x", magic)
	}
	if ver := binary.LittleEndian.Uint16(src[4:6]); ver != WireVersion {
		return FlowRequest{}, fmt.Errorf("ml request unsupported version: %d", ver)
	}
	if sz := binary.LittleEndian.Uint16(src[6:8]); sz != RequestWireSize {
		return FlowRequest{}, fmt.Errorf("ml request invalid size field: %d", sz)
	}
	var r FlowRequest
	pos := 8
	r.StreamID = binary.LittleEndian.Uint64(src[pos:])
	pos += 8
	r.EndpointHash = binary.LittleEndian.Uint64(src[pos:])
	pos += 8
	r.SubnetHash = binary.LittleEndian.Uint64(src[pos:])
	pos += 8
	r.TimestampNS = binary.LittleEndian.Uint64(src[pos:])
	pos += 8
	r.Proto = src[pos]
	r.Window = WindowID(src[pos+1])
	r.Priority = src[pos+2]
	r.Flags = src[pos+3]
	pos += 4
	r.RawPktCount = binary.LittleEndian.Uint16(src[pos:])
	pos += 2
	r.SeqLen = binary.LittleEndian.Uint16(src[pos:])
	pos += 2
	r.PayloadPkts = binary.LittleEndian.Uint32(src[pos:])
	pos += 4
	r.BytesForwarded = binary.LittleEndian.Uint64(src[pos:])
	pos += 8
	for i := 0; i < MaxRawPackets; i++ {
		copy(r.RawBytes[i][:], src[pos:pos+RawPacketBytes])
		pos += RawPacketBytes
	}
	for i := 0; i < MaxSeqSteps; i++ {
		for j := 0; j < SeqStepDims; j++ {
			r.SeqFeats[i][j] = math.Float32frombits(binary.LittleEndian.Uint32(src[pos:]))
			pos += 4
		}
	}
	for i := 0; i < MaxTabularDims; i++ {
		r.TabFeats[i] = math.Float32frombits(binary.LittleEndian.Uint32(src[pos:]))
		pos += 4
	}
	return r, nil
}

// Prediction is the decoded pure-recognition result returned by opengfw-ml (or local M1 fallback).
type Prediction struct {
	StreamID           uint64         `json:"stream_id"`
	Status             Status         `json:"status"`
	Family             ProtocolFamily `json:"family_id"`
	FamilyName         string         `json:"family"`
	Prob               float32        `json:"prob"`
	Top2Family         ProtocolFamily `json:"top2_family_id,omitempty"`
	Top2Prob           float32        `json:"top2_prob,omitempty"`
	Margin             float32        `json:"margin"`
	AbstainReason      string         `json:"abstain_reason,omitempty"`
	OSRDistance        float32        `json:"osr_distance"`
	Window             WindowID       `json:"window_id"`
	PayloadPkts        uint32         `json:"payload_pkts"`
	BytesBeforeVerdict uint64         `json:"bytes_before_verdict"`
	ActiveTier         Tier           `json:"active_tier"`
	HoldoutProbe       bool           `json:"holdout_probe,omitempty"`
	ModalityWeights    [4]float32     `json:"modality_weights"` // [byte, seq, tab, graph]
	TopFeatures        string         `json:"top_features,omitempty"`
	ModelVersion       string         `json:"model_version,omitempty"`
	InferenceUS        uint32         `json:"inference_us"`
	BackendFlags       uint8          `json:"backend_flags,omitempty"` // bit1=lgb, bit2=onnx, bit3=osr_centroids, bit4=degraded
	Degraded           bool           `json:"degraded,omitempty"`      // True when built-in heuristic fallback or missing native model ran -> audit-only!
}

// DecodeResponse decodes a 256-byte C-ABI response frame from opengfw-ml.
func DecodeResponse(src []byte, proto uint8) (Prediction, error) {
	if len(src) < ResponseWireSize {
		return Prediction{}, fmt.Errorf("ml response too short: %d < %d", len(src), ResponseWireSize)
	}
	if magic := binary.LittleEndian.Uint32(src[0:4]); magic != WireMagic {
		return Prediction{}, fmt.Errorf("ml response bad magic: 0x%x", magic)
	}
	if ver := binary.LittleEndian.Uint16(src[4:6]); ver != WireVersion {
		return Prediction{}, fmt.Errorf("ml response unsupported version: %d", ver)
	}
	if sz := binary.LittleEndian.Uint16(src[6:8]); sz != ResponseWireSize {
		return Prediction{}, fmt.Errorf("ml response invalid size field: %d", sz)
	}
	var p Prediction
	p.StreamID = binary.LittleEndian.Uint64(src[8:16])
	rawProb := math.Float32frombits(binary.LittleEndian.Uint32(src[16:20]))
	rawTop2 := math.Float32frombits(binary.LittleEndian.Uint32(src[20:24]))
	rawOSR := math.Float32frombits(binary.LittleEndian.Uint32(src[24:28]))
	invalidFloat := false
	if math.IsNaN(float64(rawProb)) || math.IsInf(float64(rawProb), 0) || rawProb < 0 || rawProb > 1.0001 {
		rawProb = 0
		invalidFloat = true
	} else if rawProb > 1 {
		rawProb = 1
	}
	if math.IsNaN(float64(rawTop2)) || math.IsInf(float64(rawTop2), 0) || rawTop2 < 0 || rawTop2 > 1.0001 {
		rawTop2 = 0
		invalidFloat = true
	} else if rawTop2 > 1 {
		rawTop2 = 1
	}
	if math.IsNaN(float64(rawOSR)) || math.IsInf(float64(rawOSR), 0) || rawOSR < 0 {
		rawOSR = 0
		invalidFloat = true
	}
	p.Prob = rawProb
	p.Top2Prob = rawTop2
	p.Margin = p.Prob - p.Top2Prob
	if p.Margin < 0 {
		p.Margin = 0
	}
	p.OSRDistance = rawOSR
	p.Family = ProtocolFamily(binary.LittleEndian.Uint16(src[28:30]))
	p.FamilyName = p.Family.String()
	p.Top2Family = ProtocolFamily(binary.LittleEndian.Uint16(src[30:32]))
	switch src[32] {
	case 1:
		p.Status = StatusClassified
	case 2:
		p.Status = StatusNovel
	default:
		p.Status = StatusAbstain
	}
	p.Window = WindowID(src[33])
	switch src[34] {
	case 1:
		p.ActiveTier = TierM1
	case 2:
		p.ActiveTier = TierM2
	case 3:
		p.ActiveTier = TierM3
	case 4:
		p.ActiveTier = TierM4
	default:
		p.ActiveTier = TierM1
	}
	if (src[35] & 1) != 0 {
		p.HoldoutProbe = true
	}
	p.BackendFlags = src[35] & 0xFE
	p.Degraded = (p.BackendFlags & (1 << 4)) != 0
	p.InferenceUS = binary.LittleEndian.Uint32(src[36:40])
	for i := 0; i < 4; i++ {
		w := math.Float32frombits(binary.LittleEndian.Uint32(src[40+i*4 : 44+i*4]))
		if math.IsNaN(float64(w)) || math.IsInf(float64(w), 0) {
			w = 0
		}
		p.ModalityWeights[i] = w
	}
	// Top-3 feature indices + contributions at bytes [56..74]
	var parts []string
	for i := 0; i < 3; i++ {
		fIdx := int(binary.LittleEndian.Uint16(src[56+i*6 : 58+i*6]))
		fVal := math.Float32frombits(binary.LittleEndian.Uint32(src[58+i*6 : 62+i*6]))
		if fVal == 0 || math.IsNaN(float64(fVal)) || math.IsInf(float64(fVal), 0) {
			continue
		}
		fName := fmt.Sprintf("f%d", fIdx)
		if proto == 6 && fIdx >= 0 && fIdx < TCPTabularDims {
			fName = TCPFeatureNames[fIdx]
		} else if proto == 17 && fIdx >= 0 && fIdx < UDPTabularDims {
			fName = UDPFeatureNames[fIdx]
		}
		parts = append(parts, fmt.Sprintf("%s:%+.2f", fName, fVal))
	}
	p.TopFeatures = strings.Join(parts, ",")
	p.AbstainReason = cString(src[80:112])
	p.ModelVersion = cString(src[112:144])
	if invalidFloat {
		p.Status = StatusAbstain
		p.Family = FamilyUnknown
		p.FamilyName = FamilyUnknown.String()
		p.AbstainReason = "invalid_float"
	}
	return p, nil
}

// EncodeResponse serializes Prediction into the 256-byte C-ABI wire frame (used in mock/in-proc servers & tests).
func (p *Prediction) EncodeResponse(dst []byte) []byte {
	if len(dst) < ResponseWireSize {
		dst = make([]byte, ResponseWireSize)
	} else {
		clear(dst[:ResponseWireSize])
	}
	binary.LittleEndian.PutUint32(dst[0:4], WireMagic)
	binary.LittleEndian.PutUint16(dst[4:6], WireVersion)
	binary.LittleEndian.PutUint16(dst[6:8], ResponseWireSize)
	binary.LittleEndian.PutUint64(dst[8:16], p.StreamID)
	binary.LittleEndian.PutUint32(dst[16:20], math.Float32bits(p.Prob))
	binary.LittleEndian.PutUint32(dst[20:24], math.Float32bits(p.Top2Prob))
	binary.LittleEndian.PutUint32(dst[24:28], math.Float32bits(p.OSRDistance))
	binary.LittleEndian.PutUint16(dst[28:30], uint16(p.Family))
	binary.LittleEndian.PutUint16(dst[30:32], uint16(p.Top2Family))
	switch p.Status {
	case StatusClassified:
		dst[32] = 1
	case StatusNovel:
		dst[32] = 2
	default:
		dst[32] = 0
	}
	dst[33] = uint8(p.Window)
	switch p.ActiveTier {
	case TierM1:
		dst[34] = 1
	case TierM2:
		dst[34] = 2
	case TierM3:
		dst[34] = 3
	case TierM4:
		dst[34] = 4
	}
	if p.HoldoutProbe {
		dst[35] |= 1
	}
	dst[35] |= p.BackendFlags & 0xFE
	if p.Degraded {
		dst[35] |= 1 << 4
	}
	binary.LittleEndian.PutUint32(dst[36:40], p.InferenceUS)
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(dst[40+i*4:44+i*4], math.Float32bits(p.ModalityWeights[i]))
	}
	copy(dst[80:111], p.AbstainReason)
	copy(dst[112:143], p.ModelVersion)
	return dst[:ResponseWireSize]
}

// ToProps converts a pure ML recognition Prediction into PropertyBag["ml"].
// Notice: zero enforcement/action fields are emitted; Layer 2 & Layer 3 own all dispositions.
func (p Prediction) ToProps(shadow bool) protocol.Props {
	return protocol.Props{
		"status":               string(p.Status),
		"family":               p.FamilyName,
		"family_id":            int(p.Family),
		"is_proxy_family":      p.Status == StatusClassified && p.Family.IsProxyFamily(),
		"is_vpn_family":        p.Status == StatusClassified && p.Family.IsEnterpriseVPNFamily(),
		"is_benign_family":     p.Status == StatusClassified && p.Family.IsBenignFamily(),
		"abstain":              p.Status == StatusAbstain,
		"novel":                p.Status == StatusNovel,
		"prob":                 float64(p.Prob),
		"top2_family":          p.Top2Family.String(),
		"top2_prob":            float64(p.Top2Prob),
		"margin":               float64(p.Margin),
		"abstain_reason":       p.AbstainReason,
		"osr_distance":         float64(p.OSRDistance),
		"window":               p.Window.String(),
		"payload_pkts":         int(p.PayloadPkts),
		"bytes_before_verdict": int64(p.BytesBeforeVerdict),
		"active_tier":          string(p.ActiveTier),
		"holdout_probe":        p.HoldoutProbe,
		"shadow":               shadow,
		"degraded":             p.Degraded,
		"top_features":         p.TopFeatures,
		"model_version":        p.ModelVersion,
		"inference_us":         int(p.InferenceUS),
	}
}

// TelemetrySnapshot exposes operational & hardware benchmark metrics required for IPQ9570 gating
// (window drop rate, realtime timeouts, holdout probe RAM/recall tracking, bytes-before-verdict quantiles).
type TelemetrySnapshot struct {
	Mode                        Mode    `json:"mode"`
	Shadow                      bool    `json:"shadow"`
	RequestedTier               Tier    `json:"requested_tier"`
	ActiveTier                  Tier    `json:"active_tier"`
	EscalatePolicy              string  `json:"escalate_policy,omitempty"`
	BlockScope                  string  `json:"block_scope,omitempty"`
	SidecarConnected            bool    `json:"sidecar_connected"`
	Backend                     string  `json:"backend"`
	Degraded                    bool    `json:"degraded"`
	DegradedReason              string  `json:"degraded_reason,omitempty"`
	BundleSHA256                string  `json:"bundle_sha256,omitempty"`
	ModelVersion                string  `json:"model_version,omitempty"`
	SchemaHash                  string  `json:"schema_hash"`
	ExtractorVersion            string  `json:"extractor_version,omitempty"`
	ExtractorFingerprint        string  `json:"extractor_fingerprint,omitempty"`
	WindowsSubmitted            uint64  `json:"windows_submitted"`
	WindowsCompleted            uint64  `json:"windows_completed"`
	WindowsDropped              uint64  `json:"windows_dropped"`
	WindowDropRate              float64 `json:"window_drop_rate"`
	RealtimeTimeouts            uint64  `json:"realtime_timeouts"`
	M2Escalations               uint64  `json:"m2_escalations"`
	ClassifiedCount             uint64  `json:"classified_count"`
	AbstainCount                uint64  `json:"abstain_count"`
	NovelCount                  uint64  `json:"novel_count"`
	EarlyReleasedFlows          uint64  `json:"early_released_flows"`
	HoldoutProbedFlows          uint64  `json:"holdout_probed_flows"`
	HoldoutLateFlips            uint64  `json:"holdout_late_flips"`
	ShadowBlastRadiusEvents     uint64  `json:"shadow_blast_radius_events"`
	ShadowBlastRadiusMaxFlows   uint64  `json:"shadow_blast_radius_max_flows"`
	ShadowBlastRadiusTotalFlows uint64  `json:"shadow_blast_radius_total_flows"`
	BytesBeforeVerdictP50       uint64  `json:"bytes_before_verdict_p50"`
	BytesBeforeVerdictP95       uint64  `json:"bytes_before_verdict_p95"`
	BytesBeforeVerdictP99       uint64  `json:"bytes_before_verdict_p99"`
	InferenceLatencyP50US       uint32  `json:"inference_latency_p50_us"`
	InferenceLatencyP99US       uint32  `json:"inference_latency_p99_us"`
	LocalBenignPrototypes       int     `json:"local_benign_prototypes"`
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
