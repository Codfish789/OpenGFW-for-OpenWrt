// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package mieru

import (
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	detectedThreshold = 75
	suspectThreshold  = 50
)

// Analyzer detects Mieru (enfein/mieru) TCP & UDP encrypted proxy transports:
//   - TCP: bidirectional XChaCha20-Poly1305 encrypted handshake (uniform high-entropy
//     client & server exchanges with zero plaintext protocol framing).
//   - UDP: non-QUIC, non-WireGuard, non-game high-entropy datagrams combined with
//     multi-port hopping or large-MTU payload framing.
// Strictly exempts private destinations, standard protocols, and commercial game accelerators.
type Analyzer struct{}

var (
	_ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)
	_ pkganalyzer.UDPAnalyzer = (*Analyzer)(nil)
)

func (a *Analyzer) Name() string   { return "mieru" }
func (a *Analyzer) ByteLimit() int { return 16384 }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &tcpStream{ctx: ctx}
}

func (a *Analyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &udpStream{ctx: ctx}
}

type tcpStream struct {
	ctx        pkganalyzer.Context
	cBuf       []byte
	sBuf       []byte
	cEvaluated bool
	cHighEnt   bool
}

func (s *tcpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	if (s.ctx.Flow.DstPort == 179 || s.ctx.Flow.SrcPort == 179) && fet.IsBGPHeader(data) {
		return nil, true
	}
	if s.ctx.Intel != nil {
		if s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return nil, true
		}
		if matched, _ := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, ""); matched {
			return nil, true
		}
	}

	if dir == pkganalyzer.DirClientToServer {
		if s.cEvaluated {
			return nil, false
		}
		if len(s.cBuf) < 256 {
			rem := 256 - len(s.cBuf)
			if len(data) < rem {
				rem = len(data)
			}
			s.cBuf = append(s.cBuf, data[:rem]...)
		}
		if len(s.cBuf) < 72 {
			// Mieru XChaCha20-Poly1305 TCP session initiation requires >= 72B (24B nonce + 16B tag + 32B metadata).
			// Also skip byte 0 == 0x00 raw VLESS headers (handled deterministically by vless analyzer).
			if len(s.cBuf) >= 2 && s.cBuf[0] == 0x00 {
				return nil, true
			}
			return nil, false
		}
		m := fet.AnalyzeTCP(s.cBuf)
		s.cEvaluated = true
		if !m.IsFullyEncrypted || m.ShannonEntropy < 5.4 {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "not_encrypted_tcp"},
			}, true
		}
		s.cHighEnt = true
		// Record high-port encrypted TCP peer fan-out on client handshake (before server reply)
		// so concurrent BitTorrent MSE/PE peer dials accumulate P2P fanout without killing early peers.
		if s.ctx.Intel != nil && s.ctx.Flow.DstPort > 1024 {
			s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now())
		}
		return nil, false
	}

	// Server-to-Client encrypted handshake response confirms bidirectional XChaCha20-Poly1305 tunnel.
	if !s.cHighEnt {
		return nil, false
	}
	if len(s.sBuf) < 256 {
		rem := 256 - len(s.sBuf)
		if len(data) < rem {
			rem = len(data)
		}
		s.sBuf = append(s.sBuf, data[:rem]...)
	}
	if len(s.sBuf) < 32 {
		return nil, false
	}
	ms := fet.AnalyzeTCP(s.sBuf)
	score := 0
	reason := "normal"
	if ms.IsFullyEncrypted && ms.ShannonEntropy >= 5.0 {
		now := time.Now()
		p2pFanout := s.ctx.Intel != nil && s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now)
		activeP2P := s.ctx.Intel != nil && s.ctx.Flow.DstPort > 1024 && s.ctx.Flow.DstPort != 8443 &&
			pkgintel.IsActiveP2PClient(s.ctx.Intel, s.ctx.Flow.SrcIP, now)
		if p2pFanout || activeP2P {
			score = 50
			reason = "p2p_pcdn_fanout"
		} else {
			score = 80
			reason = "mieru_bidir_encrypted_tcp"
			if s.ctx.Intel != nil && !pkgintel.HasAnyDNSForClient(s.ctx.Intel, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP) {
				score = 90
			}
		}
	}
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected": score >= detectedThreshold,
			"suspect":  score >= suspectThreshold,
			"score":    score,
			"proto":    "tcp",
			"reason":   reason,
			"entropy":  ms.ShannonEntropy,
		},
	}, true
}

func (s *tcpStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

type udpStream struct {
	ctx           pkganalyzer.Context
	pkts          int
	highEntHits   int
	largePkts     int
	hopRecorded   bool
	portHopping   bool
	distinctPorts int
	exemptTracker fet.UDPExemptTracker
}

func (s *udpStream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil {
		if s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
			return nil, true
		}
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "exempt_game_accel_" + vendor},
			}, true
		}
		if matched, vendor := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "exempt_game_accel_" + vendor},
			}, true
		}
		if matched, prov := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, ""); matched {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "exempt_trusted_provider_" + prov},
			}, true
		}
	}
	if s.ctx.Flow.DstPort == 443 || fet.IsLikelyInfraUDP(s.ctx.Flow.DstPort, payload) {
		return nil, true
	}
	if gameaccel.IsRawKCP(payload) || gameaccel.IsRakNet(payload) || gameaccel.IsSteamOrSourceUDP(payload) || gameaccel.IsDiscordVoiceDiscovery(payload) {
		return nil, true
	}

	s.pkts++
	if len(payload) >= 600 {
		s.largePkts++
	}
	// Stateful SRTP encrypted video & BitTorrent uTP exemption (prevents false port-hop/MTU alerts).
	if reason, ok := s.exemptTracker.TrackDir(dir, payload); ok {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": reason},
		}, true
	}
	m := fet.AnalyzeUDP(payload)
	if m.IsFullyEncrypted {
		s.highEntHits++
		// Wait until >=3 verified non-SRTP/non-uTP encrypted packets before recording UDP port-hopping.
		if !s.hopRecorded && !s.exemptTracker.HasActiveCandidate() && s.highEntHits >= 3 && dir == pkganalyzer.DirClientToServer && s.ctx.Intel != nil && len(payload) >= 600 {
			s.hopRecorded = true
			s.distinctPorts, s.portHopping = s.ctx.Intel.RecordUDPPort(
				s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now(),
			)
		}
	} else if m.KnownProtocol {
		return nil, true
	}

	if s.exemptTracker.HasActiveCandidate() && s.pkts < 6 {
		return nil, false
	}
	if (s.portHopping && s.highEntHits >= 2 && s.largePkts >= 1) || (s.highEntHits >= 3 && s.largePkts >= 2) {
		score := 0
		reason := "normal"
		if s.portHopping {
			score += 55
			reason = "mieru_udp_port_hopping"
		}
		if s.highEntHits >= 1 {
			score += 30
		}
		if s.largePkts >= 2 {
			score += 45
			if reason == "normal" {
				reason = "mieru_udp_encrypted_mtu"
			}
		}
		if !s.portHopping && s.ctx.Intel != nil {
			now := time.Now()
			if s.ctx.Intel.RecordUDPSocketPeer(s.ctx.Flow.SrcIP, s.ctx.Flow.SrcPort, s.ctx.Flow.DstIP, now) ||
				s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now) {
				score = suspectThreshold
				reason = "p2p_pcdn_fanout"
			}
		}
		if score > 100 {
			score = 100
		}
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"detected":       score >= detectedThreshold,
				"suspect":        score >= suspectThreshold,
				"score":          score,
				"proto":          "udp",
				"port_hopping":   s.portHopping,
				"distinct_ports": s.distinctPorts,
				"reason":         reason,
			},
		}, true
	}
	if s.pkts >= 6 {
		return nil, true
	}
	return nil, false
}

func (s *udpStream) Close(_ bool) *protocol.PropUpdate { return nil }
