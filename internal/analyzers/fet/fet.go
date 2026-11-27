// SPDX-License-Identifier: GPL-3.0-or-later

package fet

import (
	"bytes"
	"math/bits"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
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
	exempt := len(data) < 16 ||
		m.PopCount <= 3.4 || m.PopCount >= 4.6 ||
		m.FirstSixPrintable ||
		m.PrintableRatio > 0.50 ||
		m.MaxContigPrintable > 20 ||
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
	// TLS record header: ContentType 0x14..0x17, Major 0x03, Minor 0x00..0x04
	if b[0] >= 0x14 && b[0] <= 0x17 && b[1] == 0x03 && b[2] <= 0x04 {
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
	// SSH / SMB / SOCKS / RDP / MySQL / Redis / SMTP / FTP / BGP / BitTorrent
	if bytes.HasPrefix(b, []byte("SSH-")) ||
		bytes.HasPrefix(b, []byte{0x00, 0x00}) ||
		bytes.HasPrefix(b, []byte{0xfe, 'S', 'M', 'B'}) ||
		(b[0] == 0x03 && b[1] == 0x00) || // TPKT / RDP
		(len(b) >= 19 && bytes.HasPrefix(b, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})) || // BGP-4 16-byte 0xFF marker
		(len(b) >= 20 && b[0] == 19 && bytes.HasPrefix(b[1:], []byte("BitTorrent protocol"))) {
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
	// BitTorrent Mainline DHT KRPC bencoded dictionary (d1:ad2:id... / d1:rd2:id...)
	if len(b) >= 12 && (bytes.HasPrefix(b, []byte("d1:")) || bytes.HasPrefix(b, []byte("d2:"))) {
		return true
	}
	// QUIC v1 / v2 / draft-29+ Long Header (bit7=1, bit6=1)
	if (b[0]&0xC0) == 0xC0 && len(b) >= 5 {
		v := uint32(b[1])<<24 | uint32(b[2])<<16 | uint32(b[3])<<8 | uint32(b[4])
		if v == 0x00000001 || v == 0x6b3343cf || (v&0xffffff00) == 0xff000000 || (v&0x0f0f0f0f) == 0x0a0a0a0a {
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
	// WireGuard handshake / data (handled by dedicated WireGuard analyzer)
	if b[0] >= 1 && b[0] <= 4 && b[1] == 0 && b[2] == 0 && b[3] == 0 {
		return true
	}
	// NTP (48 bytes, VN 3 or 4, Mode 3 or 4)
	if len(b) == 48 && ((b[0]>>3)&0x07 == 3 || (b[0]>>3)&0x07 == 4) && ((b[0]&0x07) == 3 || (b[0]&0x07) == 4) {
		return true
	}
	// Game / Accelerator wire protocols (Raw KCP, RakNet, Steam/Source, Discord Voice)
	if gameaccel.IsRawKCP(b) || gameaccel.IsRakNet(b) || gameaccel.IsSteamOrSourceUDP(b) || gameaccel.IsDiscordVoiceDiscovery(b) {
		return true
	}
	// RTP/RTCP (version 2: top 2 bits == 10, payload type common range)
	if len(b) >= 12 && (b[0]&0xC0) == 0x80 && (b[1]&0x7f) >= 96 && (b[1]&0x7f) <= 127 && len(b) <= 1350 {
		// Only exempt moderate-entropy media frames, not 100% uniform high-entropy large tunnels.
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

func (s *tcpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, false
	}
	if s.ctx.Flow.DstPort == 179 || s.ctx.Flow.SrcPort == 179 {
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
				s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now())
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
		s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now())
	}
	yes := m.IsFullyEncrypted
	reason := ""
	if yes && s.ctx.Intel != nil && s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now()) {
		// High-port encrypted TCP burst to >= 5 distinct /16 peer subnets in 15s is
		// characteristic of domestic PCDN / BitTorrent MSE rather than a dedicated proxy VPS.
		yes = false
		reason = "p2p_pcdn_fanout"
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

type udpStream struct {
	ctx              pkganalyzer.Context
	pkts             int
	highEntHits      int
	quicShortHdrHits int
	totalBytes       int
	maxPktLen        int
	bidirectional    bool
	sawClient        bool
	sawServer        bool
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
	}
	// Exempt standard well-known infrastructure ports (DNS/NTP/DHCP/QUIC443/IKE/SNMP).
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 500, 4500, 5353:
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "reason": "infra_port"},
		}, true
	}
	if dir == pkganalyzer.DirClientToServer {
		s.sawClient = true
	} else {
		s.sawServer = true
	}
	if s.sawClient && s.sawServer {
		s.bidirectional = true
	}

	s.pkts++
	s.totalBytes += len(payload)
	if len(payload) > s.maxPktLen {
		s.maxPktLen = len(payload)
	}
	// RFC 9000 QUIC 1-RTT Short Header invariant on UDP 443: bit7=0, bit6=1 (0x40..0x7F).
	if s.ctx.Flow.DstPort == 443 && len(payload) >= 16 && (payload[0]&0xC0) == 0x40 {
		s.quicShortHdrHits++
		if s.pkts >= 3 && s.quicShortHdrHits == s.pkts {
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
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "known": true},
		}, true
	}

	// Confirm UDP FET once at least 3 packets show full encryption.
	// Anti-FP game discriminator: small encrypted game ticks (max <= 420B & avg <= 280B)
	// are classified as `suspect` + `game_like` rather than hard `yes` in Smart mode.
	if s.highEntHits >= 3 {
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
	if s.pkts >= 6 {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"yes": false, "suspect": false, "packets": s.pkts, "hits": s.highEntHits},
		}, true
	}
	return nil, false
}

func (s *udpStream) Close(_ bool) *protocol.PropUpdate { return nil }
