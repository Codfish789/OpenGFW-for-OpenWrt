// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package gameaccel

import (
	"bytes"
	"encoding/binary"
	"time"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// RakNet offline 16-byte magic constant (Minecraft Bedrock, Rust, etc.).
var rakNetMagic = []byte{
	0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
	0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
}

// IsRawKCP reports whether p conforms strictly to the 24-byte KCP ARQ wire header
// widely used by game accelerators (UU, Leigod, Qiyou) and online games.
// Invariant: len >= 24, cmd in {81..84}, frg < 128, and 24 + le32(len) == len(p).
func IsRawKCP(p []byte) bool {
	if len(p) < 24 {
		return false
	}
	cmd := p[4]
	frg := p[5]
	if cmd < 81 || cmd > 84 || frg >= 128 {
		return false
	}
	segLen := binary.LittleEndian.Uint32(p[20:24])
	return uint64(24)+uint64(segLen) == uint64(len(p))
}

// IsRakNet reports whether p contains the 16-byte RakNet offline handshake magic.
func IsRakNet(p []byte) bool {
	return len(p) >= 17 && bytes.Contains(p[:minInt(len(p), 48)], rakNetMagic)
}

// IsSteamOrSourceUDP reports whether p matches Valve Source/Steam A2S or Quake3 connectionless
// framing (0xFFFFFFFF prefix + known query/response command byte, bounded size <= 1400B).
func IsSteamOrSourceUDP(p []byte) bool {
	if len(p) < 5 || len(p) > 1400 {
		return false
	}
	if p[0] != 0xff || p[1] != 0xff || p[2] != 0xff || p[3] != 0xff {
		return false
	}
	switch p[4] {
	case 'T', 'U', 'V', 'I', 'm', 'q', 'i', 'c', 'A', 'D', 'l', 'j', 'k', 's', 'E', 'g', 'p':
		return true
	default:
		return false
	}
}

// IsDiscordVoiceDiscovery matches Discord UDP voice IP discovery packets (74 bytes).
func IsDiscordVoiceDiscovery(p []byte) bool {
	return len(p) == 74 && p[0] == 0x00 && (p[1] == 0x01 || p[1] == 0x02) && p[2] == 0x00 && p[3] == 0x46
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Analyzer identifies commercial game accelerators (NetEase UU, Leigod, Qiyou,
// XunYou, Biubiu, Tencent, GearUP, ExitLag, Mudfish) and native multiplayer game
// transport protocols (Raw KCP, RakNet, Steam SDR) so they can be cleanly exempted
// from proxy blocks or steered onto a dedicated low-latency Gaming WAN.
type Analyzer struct{}

var (
	_ pkganalyzer.UDPAnalyzer = (*Analyzer)(nil)
	_ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)
)

func (a *Analyzer) Name() string   { return "game_accel" }
func (a *Analyzer) ByteLimit() int { return 8192 }

func (a *Analyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &udpStream{ctx: ctx}
}

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &tcpStream{ctx: ctx}
}

type udpStream struct {
	ctx                 pkganalyzer.Context
	pkts                int
	totalBytes          int
	maxBytes            int
	sawC2S              bool
	sawS2C              bool
	kcpCandidateC2S     bool
	raknetCandidateC2S  bool
	steamCandidateC2S   bool
	discordCandidateC2S bool
}

func (s *udpStream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return nil, true
	}

	// 1. Cross-layer DNS/CIDR accelerator classification (highest confidence, zero FP).
	if s.ctx.Intel != nil {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   vendor,
					"category": "commercial_accelerator",
					"reason":   "dns_vendor_" + vendor,
				},
			}, true
		}
		if matched, vendor := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   vendor,
					"category": "commercial_accelerator_relay",
					"reason":   "active_accel_cn_relay_" + vendor,
				},
			}, true
		}
	}

	// 2. Wire-level game protocol signatures — ALL require bidirectional C2S+S2C confirmation
	//    so a single forged client packet prepended to a UDP proxy can NEVER trigger
	//    allow-game-accelerators and permanently offload the flow!
	// Guard against VLESS/VMess mKCP (header=none) masquerading as game KCP:
	// genuine gaming KCP uses compact tick frames (<= 650B) or moderate entropy, whereas
	// overseas proxy mKCP tunnels blast >= 850B high-entropy (>= 6.6) bulk frames.
	if IsRawKCP(payload) {
		isProxyMKCP := len(payload) >= 850 && tlsanalyzer.ShannonEntropy(payload[24:]) >= 6.6 &&
			(s.ctx.Intel == nil || !s.ctx.Intel.IsDomesticCN(s.ctx.Flow.DstIP))
		if !isProxyMKCP {
			if dir == pkganalyzer.DirClientToServer {
				s.kcpCandidateC2S = true
			} else if s.kcpCandidateC2S {
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected": true,
						"vendor":   "kcp_game",
						"category": "game_protocol",
						"reason":   "kcp_wire_bidir_header",
					},
				}, true
			}
		}
	}
	if IsRakNet(payload) {
		if dir == pkganalyzer.DirClientToServer {
			s.raknetCandidateC2S = true
		} else if s.raknetCandidateC2S {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   "raknet",
					"category": "game_protocol",
					"reason":   "raknet_bidir_magic",
				},
			}, true
		}
	}
	if IsSteamOrSourceUDP(payload) {
		// Require bidirectional confirmation (client query + server 0xFFFFFFFF response) before
		// emitting game_accel.detected=true so a single forged 5-byte C->S 0xFFFFFFFF packet
		// cannot trigger allow-game-accelerators and bypass all proxy DPI!
		if dir == pkganalyzer.DirClientToServer {
			s.steamCandidateC2S = true
		} else if s.steamCandidateC2S {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   "steam_valve",
					"category": "game_protocol",
					"reason":   "steam_source_bidir_header",
				},
			}, true
		}
	}
	if IsDiscordVoiceDiscovery(payload) {
		if dir == pkganalyzer.DirClientToServer {
			s.discordCandidateC2S = true
		} else if s.discordCandidateC2S {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   "discord_voice",
					"category": "game_voice",
					"reason":   "discord_bidir_ip_discovery",
				},
			}, true
		}
	}

	// Track low-MTU symmetric bidirectional gaming flow shape (observable for rules).
	s.pkts++
	s.totalBytes += len(payload)
	if len(payload) > s.maxBytes {
		s.maxBytes = len(payload)
	}
	if dir == pkganalyzer.DirClientToServer {
		s.sawC2S = true
	} else {
		s.sawS2C = true
	}
	if s.pkts >= 6 {
		avg := s.totalBytes / s.pkts
		gameShaped := s.sawC2S && s.sawS2C && s.maxBytes <= 450 && avg <= 280
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"detected":    false,
				"game_shaped": gameShaped,
				"avg_size":    avg,
				"max_size":    s.maxBytes,
				"category":    "behavioral",
			},
		}, true
	}
	return nil, false
}

func (s *udpStream) Close(_ bool) *protocol.PropUpdate { return nil }

type tcpStream struct {
	ctx pkganalyzer.Context
	buf []byte
}

func (s *tcpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return nil, true
	}
	// Check DNS/CIDR and active commercial accelerator domestic relays immediately on first packet.
	if s.ctx.Intel != nil {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   vendor,
					"category": "commercial_accelerator",
					"reason":   "dns_vendor_" + vendor,
				},
			}, true
		}
		if matched, vendor := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   vendor,
					"category": "commercial_accelerator_relay",
					"reason":   "active_accel_cn_relay_" + vendor,
				},
			}, true
		}
	}
	if dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, false
	}
	if len(s.buf)+len(data) > 8192 {
		return nil, true
	}
	s.buf = append(s.buf, data...)

	body, needMore, invalid := tlsanalyzer.ExtractClientHelloFromRecords(s.buf)
	if invalid {
		return nil, true
	}
	if needMore {
		return nil, false
	}
	ch, ok := tlsanalyzer.ParseClientHello(body)
	if !ok {
		return nil, true
	}
	if s.ctx.Intel != nil && ch.SNI != "" {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ch.SNI); matched {
			s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"vendor":   vendor,
					"sni":      ch.SNI,
					"category": "commercial_accelerator",
					"reason":   "tls_sni_" + vendor,
				},
			}, true
		}
	}
	return &protocol.PropUpdate{
		Op:    protocol.UpdateReplace,
		Props: protocol.Props{"detected": false},
	}, true
}

func (s *tcpStream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	return nil
}
