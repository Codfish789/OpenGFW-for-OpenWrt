// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package fet

import (
	"bytes"
	"math/bits"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Metrics captures statistical properties of a candidate encrypted payload.
type Metrics struct {
	PopCount           float64
	ShannonEntropy     float64
	FirstSixPrintable  bool
	PrintableRatio     float64
	MaxContigPrintable int
	KnownProtocol      bool
	IsFullyEncrypted   bool
}

// AnalyzeTCP evaluates a first-packet TCP payload for fully encrypted proxy
// streams (e.g., Shadowsocks, SS-2022, raw VMess, raw VLESS) using popcount,
// ASCII distribution, Shannon entropy, and standard protocol exemptions.
func AnalyzeTCP(data []byte) Metrics {
	m := computeCommon(data)
	m.KnownProtocol = isKnownTCPProtocol(data)
	minEnt := 4.8
	if len(data) >= 128 {
		minEnt = 5.6
	}
	exempt := len(data) < 16 ||
		m.PopCount <= 3.4 || m.PopCount >= 4.6 ||
		m.FirstSixPrintable ||
		m.PrintableRatio > 0.50 ||
		m.MaxContigPrintable > 20 ||
		(len(data) >= 64 && m.ShannonEntropy < minEnt) ||
		m.KnownProtocol
	m.IsFullyEncrypted = !exempt
	return m
}

// AnalyzeUDP evaluates a UDP datagram for high-entropy obfuscated tunnels
// (e.g., Hysteria 2 Salamander, AmneziaWG, Shadowsocks-UDP, Mieru) while exempting
// standard cleartext, WebRTC, and structured game/accelerator protocols (KCP, RakNet, Steam).
func AnalyzeUDP(data []byte) Metrics {
	m := computeCommon(data)
	m.KnownProtocol = isKnownUDPProtocol(data)
	// Size-scaled entropy threshold: true cryptographic AEAD ciphertext on larger
	// tunnel frames approaches 7.0+ bits/byte, preventing false positives on lightly
	// obfuscated or compressed small game packets.
	minEntropy := 5.2
	if len(data) >= 256 {
		minEntropy = 6.6
	} else if len(data) >= 128 {
		minEntropy = 5.8
	}
	exempt := len(data) < 40 ||
		m.PopCount <= 3.45 || m.PopCount >= 4.55 ||
		m.FirstSixPrintable ||
		m.PrintableRatio > 0.48 ||
		m.MaxContigPrintable > 14 ||
		m.ShannonEntropy < minEntropy ||
		m.KnownProtocol
	m.IsFullyEncrypted = !exempt
	return m
}

func computeCommon(data []byte) Metrics {
	if len(data) == 0 {
		return Metrics{}
	}
	var ones int
	var printable int
	var curContig, maxContig int
	firstSix := len(data) >= 6

	for i, b := range data {
		ones += bits.OnesCount8(b)
		if b >= 0x20 && b <= 0x7e {
			printable++
			curContig++
			if curContig > maxContig {
				maxContig = curContig
			}
		} else {
			if i < 6 {
				firstSix = false
			}
			curContig = 0
		}
	}
	n := float64(len(data))
	return Metrics{
		PopCount:           float64(ones) / n,
		ShannonEntropy:     tlsanalyzer.ShannonEntropy(data),
		FirstSixPrintable:  firstSix,
		PrintableRatio:     float64(printable) / n,
		MaxContigPrintable: maxContig,
	}
}

func isKnownTCPProtocol(b []byte) bool {
	if len(b) < 3 {
		return true
	}
	// TLS record header: RFC 8446 §5.1 accepts any 0x03xx legacy_record_version.
	if b[0] >= 0x14 && b[0] <= 0x17 && b[1] == 0x03 {
		return true
	}
	// HTTP/1.x & HTTP/2 preface
	for _, p := range [][]byte{
		[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
		[]byte("DELETE "), []byte("OPTIONS "), []byte("CONNECT "), []byte("PATCH "),
		[]byte("HTTP/"), []byte("PRI * HTTP/2.0"),
	} {
		if bytes.HasPrefix(b, p) {
			return true
		}
	}
	// SSH / SMB / SOCKS / RDP / PostgreSQL / MQTT / BGP / BitTorrent
	if bytes.HasPrefix(b, []byte("SSH-")) ||
		bytes.HasPrefix(b, []byte{0x00, 0x00}) ||
		bytes.HasPrefix(b, []byte{0xfe, 'S', 'M', 'B'}) ||
		(b[0] == 0x03 && b[1] == 0x00) || // TPKT / RDP
		(len(b) >= 8 && bytes.Equal(b[:8], []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f})) || // PostgreSQL SSLRequest
		(len(b) >= 10 && b[0] == 0x10 && (bytes.Contains(b[:minInt(len(b), 16)], []byte("MQTT")) || bytes.Contains(b[:minInt(len(b), 16)], []byte("MQIsdp")))) || // MQTT CONNECT
		(len(b) >= 19 && bytes.HasPrefix(b, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})) || // BGP-4 16-byte 0xFF marker
		(len(b) >= 20 && b[0] == 19 && bytes.HasPrefix(b[1:], []byte("BitTorrent protocol"))) {
		return true
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// IsBitTorrentUTP validates a BEP-29 uTP (Micro Transport Protocol) 20-byte UDP header
// so BitTorrent uTP streams are exempted on packet #1 without waiting for peer fan-out.
func IsBitTorrentUTP(b []byte) bool {
	if len(b) < 20 {
		return false
	}
	ver := b[0] & 0x0F
	pktType := b[0] >> 4
	ext := b[1]
	// RFC/BEP-29: version must be 1, type in {0=DATA,1=FIN,2=STATE,3=RESET,4=SYN}, ext in {0..3}.
	if ver != 1 || pktType > 4 || ext > 3 {
		return false
	}
	// SYN (4) and STATE (2) packets have strict compact structure: SYN is 20B (or small ext),
	// and timestamp_diff_microseconds on SYN is always 0!
	if pktType == 4 && len(b) <= 36 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
		return true
	}
	if pktType == 2 && len(b) >= 20 && len(b) <= 44 {
		return true
	}
	return false
}

func isKnownUDPProtocol(b []byte) bool {
	if len(b) < 4 {
		return true
	}
	// BitTorrent BEP-15 UDP Tracker Connect (protocol_id 0x41727101980)
	if len(b) >= 16 && bytes.Equal(b[:8], []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}) {
		return true
	}
	// BitTorrent Mainline DHT KRPC bencoded dictionary (must end in 'e' and carry KRPC keys)
	if len(b) >= 24 && b[len(b)-1] == 'e' &&
		(bytes.HasPrefix(b, []byte("d1:ad2:id20:")) ||
			bytes.HasPrefix(b, []byte("d1:rd2:id20:")) ||
			bytes.HasPrefix(b, []byte("d1:el")) ||
			(bytes.HasPrefix(b, []byte("d1:")) && bytes.Contains(b[:minInt(len(b), 32)], []byte("1:y1:")))) {
		return true
	}
	// BitTorrent uTP (BEP-29) SYN/STATE header
	if IsBitTorrentUTP(b) {
		return true
	}
	// Tailscale Disco magic ("TS💬": 0x54 0x53 0xf0 0x9f 0x92 0xac — handled by wireguard/vpn analyzer)
	if len(b) >= 38 && bytes.HasPrefix(b, []byte{0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac}) {
		return true
	}
	// QUIC v1 / v2 / draft-29+ Long Header (support RFC 9287 Fixed-Bit Greasing on v1/v2)
	if (b[0]&0x80) == 0x80 && len(b) >= 5 {
		v := uint32(b[1])<<24 | uint32(b[2])<<16 | uint32(b[3])<<8 | uint32(b[4])
		if v == 0x00000001 || v == 0x6b3343cf {
			return true
		}
		if (b[0]&0x40) == 0x40 && ((v&0xffffff00) == 0xff000000 || (v&0x0f0f0f0f) == 0x0a0a0a0a) {
			return true
		}
	}
	// DTLS (WebRTC / Zoom / game voice): ContentType 0x14..0x17, version 0xfe 0xff/0xfd
	if b[0] >= 0x14 && b[0] <= 0x17 && b[1] == 0xfe && (b[2] == 0xff || b[2] == 0xfd) {
		return true
	}
	// STUN / TURN (WebRTC): magic cookie 0x2112A442 at bytes 4..8
	if len(b) >= 20 && b[4] == 0x21 && b[5] == 0x12 && b[6] == 0xa4 && b[7] == 0x42 {
		return true
	}
	// Standard WireGuard handshake / data (reserved bytes [1:4] == 0; Cloudflare WARP handled by vpn analyzer)
	if b[0] >= 1 && b[0] <= 4 && b[1] == 0 && b[2] == 0 && b[3] == 0 {
		return true
	}
	// OpenVPN classic/tls-auth/tls-crypt HARD_RESET handshakes (compact 14..128B, key_id=0, non-zero session ID;
	// handled by dedicated OpenVPN analyzer; tls-crypt-v2 is additionally protected in classifier).
	if len(b) >= 14 && len(b) <= 128 && (b[0]&0x07) == 0 &&
		(b[1]|b[2]|b[3]|b[4]|b[5]|b[6]|b[7]|b[8]) != 0 {
		op := b[0] >> 3
		if op == 1 || op == 2 || op == 7 || op == 8 {
			return true
		}
	}
	// NTP (48 bytes, VN 3 or 4, Mode 3 or 4)
	if len(b) == 48 && ((b[0]>>3)&0x07 == 3 || (b[0]>>3)&0x07 == 4) && ((b[0]&0x07) == 3 || (b[0]&0x07) == 4) {
		return true
	}
	// Game / Accelerator wire protocols (RakNet, Steam/Source, Discord Voice; Raw KCP only if game-sized
	// so large-MTU overseas VLESS/VMess mKCP proxy tunnels are NOT mistakenly exempted!)
	if gameaccel.IsRakNet(b) || gameaccel.IsSteamOrSourceUDP(b) || gameaccel.IsDiscordVoiceDiscovery(b) {
		return true
	}
	if gameaccel.IsRawKCP(b) && len(b) <= 600 {
		return true
	}
	// RTP/RTCP moderate-entropy audio frames (high-entropy SRTP video is handled statefully via SSRC+seq below).
	if len(b) >= 12 && (b[0]&0xC0) == 0x80 && (b[1]&0x7f) >= 96 && (b[1]&0x7f) <= 127 && len(b) <= 1350 {
		if tlsanalyzer.ShannonEntropy(b) < 7.4 {
			return true
		}
	}
	return false
}

// TCPAnalyzer inspects TCP streams for fully encrypted proxy protocols.
type TCPAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*TCPAnalyzer)(nil)

func (a *TCPAnalyzer) Name() string   { return "fet" }
func (a *TCPAnalyzer) ByteLimit() int { return 8192 }

func (a *TCPAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &tcpStream{ctx: ctx}
}

type tcpStream struct {
	ctx pkganalyzer.Context
	buf []byte
}

// IsBGPHeader reports whether data starts with an RFC 4271 16-byte 0xFF BGP marker.
func IsBGPHeader(data []byte) bool {
	if len(data) < 19 {
		return false
	}
	for i := 0; i < 16; i++ {
		if data[i] != 0xFF {
			return false
		}
	}
	msgLen := int(data[16])<<8 | int(data[17])
	return msgLen >= 19 && msgLen <= 4096 && data[18] >= 1 && data[18] <= 5
}

// IsLikelyInfraUDP validates minimal wire framing for well-known infrastructure UDP ports
// so arbitrary proxy tunnels listening on UDP 123/500/4500/5353 cannot trivially bypass DPI.
func IsLikelyInfraUDP(port uint16, payload []byte) bool {
	switch port {
	case 53, 67, 68, 161:
		return true
	case 123: // RFC 5905 NTPv1..v4 (48B standard or 68B with MAC, mode 1..6)
		if len(payload) < 48 || len(payload) > 96 {
			return false
		}
		vn := (payload[0] >> 3) & 0x07
		mode := payload[0] & 0x07
		return vn >= 1 && vn <= 4 && mode >= 1 && mode <= 6
	case 500: // RFC 7296 IKEv1/IKEv2 header (>=28B, major version 1 or 2)
		if len(payload) < 28 {
			return false
		}
		maj := payload[17] >> 4
		return maj == 1 || maj == 2
	case 4500: // RFC 3948 NAT-T keepalive (1B 0xFF), IKE non-ESP marker (4x0x00 + IKE), or ESP
		if len(payload) == 1 && payload[0] == 0xFF {
			return true
		}
		if len(payload) >= 32 && payload[0] == 0 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0 {
			maj := payload[21] >> 4
			return maj == 1 || maj == 2
		}
		return false
	case 5353: // RFC 6762 mDNS (12-byte DNS header, reserved Z bits 0, non-zero counts)
		if len(payload) < 12 {
			return false
		}
		qd := int(payload[4])<<8 | int(payload[5])
		an := int(payload[6])<<8 | int(payload[7])
		return (qd > 0 || an > 0) && qd <= 64 && an <= 128
	default:
		return false
	}
}

func (s *tcpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, false
	}
	if (s.ctx.Flow.DstPort == 179 || s.ctx.Flow.SrcPort == 179) && IsBGPHeader(data) {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "known": true, "reason": "infra_port_bgp"},
		}, true
	}
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "reason": "private_destination"},
		}, true
	}
	if s.ctx.Intel != nil {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "reason": "exempt_game_accel_" + vendor},
			}, true
		}
		if matched, vendor := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "reason": "exempt_game_accel_" + vendor},
			}, true
		}
		if matched, prov := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, ""); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "suspect": false, "reason": "exempt_trusted_provider_" + prov},
			}, true
		}
	}

	// Accumulate small split TCP segments (anti-evasion against tiny first-chunk splitting)
	// up to 64 bytes before running statistical FET analysis, unless a known protocol
	// prefix is already unmistakably present.
	if len(s.buf) < 256 {
		rem := 256 - len(s.buf)
		if len(data) < rem {
			rem = len(data)
		}
		s.buf = append(s.buf, data[:rem]...)
	}
	if len(s.buf) < 64 {
		if len(s.buf) >= 5 && isKnownTCPProtocol(s.buf) {
			if len(s.buf) >= 20 && s.buf[0] == 19 && bytes.HasPrefix(s.buf[1:], []byte("BitTorrent protocol")) && s.ctx.Intel != nil {
				now := time.Now()
				s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now)
				pkgintel.RecordP2PClient(s.ctx.Intel, s.ctx.Flow.SrcIP, now)
			}
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "known": true},
			}, true
		}
		return nil, false
	}

	m := AnalyzeTCP(s.buf)
	if !m.IsFullyEncrypted && len(s.buf) >= 20 && s.buf[0] == 19 && bytes.HasPrefix(s.buf[1:], []byte("BitTorrent protocol")) && s.ctx.Intel != nil {
		now := time.Now()
		s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now)
		pkgintel.RecordP2PClient(s.ctx.Intel, s.ctx.Flow.SrcIP, now)
	}
	yes := m.IsFullyEncrypted
	reason := ""
	if yes && s.ctx.Intel != nil {
		now := time.Now()
		if s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now) ||
			(s.ctx.Flow.DstPort > 1024 && s.ctx.Flow.DstPort != 8443 && pkgintel.IsActiveP2PClient(s.ctx.Intel, s.ctx.Flow.SrcIP, now)) {
			// High-port encrypted TCP burst to >= 5 distinct /24 peer subnets or from a host
			// actively participating in BitTorrent/DHT/uTP swarms is P2P/BT MSE rather than a proxy VPS.
			yes = false
			reason = "p2p_pcdn_fanout"
		}
	}
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"yes":        yes,
			"suspect":    m.IsFullyEncrypted,
			"reason":     reason,
			"popcount":   m.PopCount,
			"entropy":    m.ShannonEntropy,
			"printable":  m.PrintableRatio,
			"max_contig": m.MaxContigPrintable,
			"known":      m.KnownProtocol,
		},
	}, true
}

func (s *tcpStream) Close(_ bool) *protocol.PropUpdate {
	if len(s.buf) >= 16 {
		m := AnalyzeTCP(s.buf)
		s.buf = nil
		yes := m.IsFullyEncrypted
		reason := ""
		if yes && s.ctx.Intel != nil && s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now()) {
			yes = false
			reason = "p2p_pcdn_fanout"
		}
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": yes, "suspect": m.IsFullyEncrypted, "reason": reason, "popcount": m.PopCount, "entropy": m.ShannonEntropy},
		}
	}
	s.buf = nil
	return nil
}

// UDPAnalyzer detects fully encrypted / obfuscated UDP tunnels (e.g., AmneziaWG, Salamander, SS-UDP).
type UDPAnalyzer struct{}

var _ pkganalyzer.UDPAnalyzer = (*UDPAnalyzer)(nil)

func (a *UDPAnalyzer) Name() string   { return "udp_fet" }
func (a *UDPAnalyzer) ByteLimit() int { return 16384 }

func (a *UDPAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &udpStream{ctx: ctx}
}

type srtpSlot struct {
	used    bool
	ssrc    uint32
	lastSeq uint16
	hits    int
}

type utpDirState struct {
	set     bool
	connID  uint16
	lastSeq uint16
	hits    int
}

// UDPExemptTracker is a zero-allocation per-flow tracker shared by UDP-FET,
// Hysteria 2 Salamander, Mieru, WireGuard/AmneziaWG, and ML analyzers to statefully
// identify benign high-entropy UDP streams:
//   - Multi-SSRC WebRTC/VoIP SRTP/SRTCP (up to 16 concurrent SSRCs + monotonic seq)
//   - Bidirectional BitTorrent uTP (BEP-29) with independent C2S/S2C seq_nr spaces
//     and conn_id / conn_id±1 pairing!
type UDPExemptTracker struct {
	srtp [16]srtpSlot
	rtcp int

	utp         [2]utpDirState
	utpTotalHit int
}

// Track inspects one UDP payload assuming single-direction tracking (backward compatible).
func (t *UDPExemptTracker) Track(p []byte) (string, bool) {
	return t.TrackDir(pkganalyzer.DirClientToServer, p)
}

// TrackDir inspects one UDP payload with explicit packet direction and returns (reason, true)
// once structural invariants prove benign SRTP/RTCP media or BitTorrent uTP.
func (t *UDPExemptTracker) TrackDir(dir pkganalyzer.Direction, p []byte) (string, bool) {
	if t.trackSRTP(p) {
		return "srtp_media_seq", true
	}
	if t.trackUTP(dir, p) {
		return "bittorrent_utp_seq", true
	}
	return "", false
}

// HasActiveCandidate reports whether this flow is actively accumulating structural
// SRTP or BitTorrent uTP evidence so heuristic detectors wait before flagging it.
func (t *UDPExemptTracker) HasActiveCandidate() bool {
	if t.utpTotalHit >= 1 || t.rtcp >= 1 {
		return true
	}
	for i := range t.srtp {
		if t.srtp[i].used && t.srtp[i].hits >= 2 {
			return true
		}
	}
	return false
}

// IsLikelyRTPOrRTCP reports whether p has a valid RFC 3550 / RFC 5761 RTP or RTCP V=2 header.
func IsLikelyRTPOrRTCP(p []byte) bool {
	if len(p) < 12 || (p[0]&0xC0) != 0x80 {
		return false
	}
	// RFC 5761 multiplexed RTCP packet types (SR=200..209 / feedback).
	if p[1] >= 200 && p[1] <= 213 {
		return true
	}
	pt := p[1] & 0x7F
	return (pt >= 96 && pt <= 127) || pt <= 34
}

func (t *UDPExemptTracker) trackSRTP(p []byte) bool {
	if len(p) < 12 || (p[0]&0xC0) != 0x80 {
		return false
	}
	// RFC 5761 multiplexed RTCP alongside SRTP (e.g., Sender/Receiver Reports PT=200..213).
	if p[1] >= 200 && p[1] <= 213 {
		t.rtcp++
		return t.rtcp >= 3
	}
	pt := p[1] & 0x7F
	if !((pt >= 96 && pt <= 127) || pt <= 34) {
		return false
	}
	seq := uint16(p[2])<<8 | uint16(p[3])
	ssrc := uint32(p[8])<<24 | uint32(p[9])<<16 | uint32(p[10])<<8 | uint32(p[11])
	if ssrc == 0 {
		return false
	}
	freeIdx := -1
	for i := range t.srtp {
		if t.srtp[i].used {
			if t.srtp[i].ssrc == ssrc {
				diff := int16(seq - t.srtp[i].lastSeq)
				if diff > 0 && diff < 128 {
					t.srtp[i].lastSeq = seq
					t.srtp[i].hits++
					return t.srtp[i].hits >= 3
				}
				// Tolerate minor UDP reordering/retransmits without breaking SSRC match.
				if diff >= -8 && diff <= 0 {
					return t.srtp[i].hits >= 3
				}
				return false
			}
		} else if freeIdx < 0 {
			freeIdx = i
		}
	}
	if freeIdx >= 0 {
		t.srtp[freeIdx] = srtpSlot{used: true, ssrc: ssrc, lastSeq: seq, hits: 1}
	}
	return false
}

func (t *UDPExemptTracker) trackUTP(dir pkganalyzer.Direction, p []byte) bool {
	if len(p) < 20 {
		return false
	}
	ver := p[0] & 0x0F
	pktType := p[0] >> 4
	ext := p[1]
	// BEP-29: version=1, type in {0=DATA,1=FIN,2=STATE,3=RESET,4=SYN}, ext in {0..3}.
	if ver != 1 || pktType > 4 || ext > 3 {
		return false
	}
	// If extension header is present, verify extension length fits inside packet.
	if ext != 0 {
		if len(p) < 22 {
			return false
		}
		extLen := int(p[21])
		if 22+extLen > len(p) {
			return false
		}
	}
	connID := uint16(p[2])<<8 | uint16(p[3])
	seq := uint16(p[16])<<8 | uint16(p[17])
	dIdx := 0
	if dir == pkganalyzer.DirServerToClient {
		dIdx = 1
	}
	otherIdx := 1 - dIdx

	// Cross-direction conn_id validation: BEP-29 pairs initiator/responder conn_id as (id, id+1) or (id, id).
	if t.utp[otherIdx].set {
		oc := t.utp[otherIdx].connID
		if !(connID == oc || connID == oc+1 || connID+1 == oc) {
			return false
		}
	}

	st := &t.utp[dIdx]
	if !st.set {
		st.set = true
		st.connID = connID
		st.lastSeq = seq
		st.hits = 1
		t.utpTotalHit++
		return t.utpTotalHit >= 3
	}

	idMatch := connID == st.connID || connID == st.connID+1 || connID+1 == st.connID
	if !idMatch {
		return false
	}
	if pktType == 2 { // ST_STATE ACK (seq_nr does not advance on pure ACKs)
		st.hits++
		t.utpTotalHit++
		return st.hits >= 2 || t.utpTotalHit >= 3
	}
	diff := int16(seq - st.lastSeq)
	if diff > 0 && diff < 128 {
		st.lastSeq = seq
		st.hits++
		t.utpTotalHit++
		return st.hits >= 2 || t.utpTotalHit >= 3
	}
	// Duplicate/reordered uTP segment within sliding window.
	if diff >= -8 && diff <= 0 && pktType == 0 {
		t.utpTotalHit++
		return t.utpTotalHit >= 3
	}
	return false
}

type udpStream struct {
	ctx              pkganalyzer.Context
	pkts             int
	highEntHits      int
	knownHits        int
	infraHits        int
	quicShortHdrHits int
	totalBytes       int
	maxPktLen        int
	bidirectional    bool
	sawClient        bool
	sawServer        bool
	exemptTracker    UDPExemptTracker
}

func (s *udpStream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "reason": "private_destination"},
		}, true
	}
	if s.ctx.Intel != nil {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "suspect": false, "reason": "exempt_game_accel_" + vendor},
			}, true
		}
		if matched, vendor := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "suspect": false, "reason": "exempt_game_accel_" + vendor},
			}, true
		}
		if matched, prov := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, ""); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "suspect": false, "reason": "exempt_trusted_provider_" + prov},
			}, true
		}
	}
	if dir == pkganalyzer.DirClientToServer {
		s.sawClient = true
	} else {
		s.sawServer = true
	}
	if s.sawClient && s.sawServer {
		s.bidirectional = true
	}
	// Exempt verified infrastructure UDP protocols. For DNS/DHCP/SNMP (53/67/68/161) exit
	// immediately; for NTP/IKE/mDNS (123/500/4500/5353) require bidirectional or multi-packet
	// confirmation so a single spoofed client decoy cannot blind UDP-FET on those ports.
	if IsLikelyInfraUDP(s.ctx.Flow.DstPort, payload) {
		switch s.ctx.Flow.DstPort {
		case 53, 67, 68, 161:
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "reason": "infra_port"},
			}, true
		default:
			s.infraHits++
			if (s.infraHits >= 2 && s.bidirectional) || s.infraHits >= 3 {
				return &protocol.PropUpdate{
					Op:    protocol.UpdateReplace,
					Props: protocol.Props{"yes": false, "reason": "infra_port"},
				}, true
			}
			return nil, false
		}
	}
	// Once Stage-1 QUIC analyzer decrypted a valid QUIC Initial on this flow, let QUIC/Hysteria2/TUIC
	// decide instead of UDP-FET flagging subsequent 1-RTT frames (including RFC 9287 bit-greased frames).
	if s.ctx.Shared != nil && s.ctx.Shared.QUIC.InitialDecrypted {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "suspect": false, "known": true, "reason": "quic_initial_decrypted"},
		}, true
	}

	s.pkts++
	s.totalBytes += len(payload)
	if len(payload) > s.maxPktLen {
		s.maxPktLen = len(payload)
	}
	// Stateful SRTP video & bidirectional BitTorrent uTP exemption (prevents 1200B high-entropy FPs).
	if reason, ok := s.exemptTracker.TrackDir(dir, payload); ok {
		if reason == "bittorrent_utp_seq" && s.ctx.Intel != nil {
			now := time.Now()
			pkgintel.RecordP2PClient(s.ctx.Intel, s.ctx.Flow.SrcIP, now)
			s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now)
		}
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "suspect": false, "known": true, "reason": reason},
		}, true
	}
	// Mark active BitTorrent P2P clients on first BEP-15 UDP tracker, Mainline DHT KRPC, or uTP SYN/STATE.
	if s.ctx.Intel != nil && isBitTorrentUDP(payload) {
		now := time.Now()
		pkgintel.RecordP2PClient(s.ctx.Intel, s.ctx.Flow.SrcIP, now)
		s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now)
	}
	// RFC 9000 / RFC 9287 QUIC 1-RTT Short Header invariant on UDP 443:
	// Standard QUIC sets bit7=0, bit6=1 (0x40..0x7F); RFC 9287 Fixed-Bit Greasing on major CDNs
	// randomizes bit6 while preserving bit7=0 (Form=0). Require 6 consecutive packets.
	isCDN := s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP)
	if s.ctx.Flow.DstPort == 443 && len(payload) >= 16 &&
		((payload[0]&0xC0) == 0x40 || (isCDN && (payload[0]&0x80) == 0)) {
		s.quicShortHdrHits++
		if s.pkts >= 6 && s.quicShortHdrHits == s.pkts {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "suspect": false, "known": true, "reason": "quic_1rtt_short_header"},
			}, true
		}
	}
	m := AnalyzeUDP(payload)
	if m.IsFullyEncrypted {
		s.highEntHits++
	} else if m.KnownProtocol {
		// Require bidirectional confirmation (2 packets) or >=3 known-protocol packets before
		// closing UDP-FET so a single forged client decoy (STUN/DTLS/DHT/OpenVPN/etc.) cannot
		// disable detection for subsequent obfuscated proxy packets.
		s.knownHits++
		if (s.knownHits >= 2 && s.bidirectional) || s.knownHits >= 3 {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"yes": false, "known": true},
			}, true
		}
	}

	// Confirm UDP FET once at least 3 packets show full encryption.
	// Wait until >= 6 packets when candidate uTP/SRTP structural evidence is accumulating or
	// on UDP 443 QUIC short-header candidates so evidence-insufficient flows stay undecided (ActionMaybe)
	// rather than prematurely triggering false positives.
	waitForExempt := s.exemptTracker.HasActiveCandidate() && s.pkts < 6
	if !waitForExempt && s.highEntHits >= 3 && (s.ctx.Flow.DstPort != 443 || s.quicShortHdrHits < s.pkts || s.pkts >= 6) {
		avgLen := s.totalBytes / s.pkts
		gameLike := s.maxPktLen <= 420 && avgLen <= 280
		yes := !gameLike
		reason := ""
		if yes && s.ctx.Intel != nil {
			now := time.Now()
			if s.ctx.Intel.RecordUDPSocketPeer(s.ctx.Flow.SrcIP, s.ctx.Flow.SrcPort, s.ctx.Flow.DstIP, now) ||
				s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now) {
				yes = false
				reason = "p2p_pcdn_fanout"
			}
		}
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"yes":           yes,
				"suspect":       true,
				"game_like":     gameLike,
				"reason":        reason,
				"packets":       s.pkts,
				"hits":          s.highEntHits,
				"avg_size":      avgLen,
				"max_size":      s.maxPktLen,
				"bidirectional": s.bidirectional,
				"entropy":       m.ShannonEntropy,
				"popcount":      m.PopCount,
			},
		}, true
	}
	if s.pkts >= 8 {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "suspect": false, "packets": s.pkts, "hits": s.highEntHits},
		}, true
	}
	return nil, false
}

func (s *udpStream) Close(_ bool) *protocol.PropUpdate { return nil }

func isBitTorrentUDP(b []byte) bool {
	if len(b) >= 16 && bytes.Equal(b[:8], []byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}) {
		return true
	}
	if len(b) >= 24 && b[len(b)-1] == 'e' &&
		(bytes.HasPrefix(b, []byte("d1:ad2:id20:")) ||
			bytes.HasPrefix(b, []byte("d1:rd2:id20:")) ||
			bytes.HasPrefix(b, []byte("d1:el")) ||
			(bytes.HasPrefix(b, []byte("d1:")) && bytes.Contains(b[:minInt(len(b), 32)], []byte("1:y1:")))) {
		return true
	}
	return IsBitTorrentUTP(b)
}
