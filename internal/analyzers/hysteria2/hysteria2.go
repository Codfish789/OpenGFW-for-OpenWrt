// SPDX-License-Identifier: GPL-3.0-or-later

package hysteria2

import (
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxObservePackets  = 10
	detectedThreshold  = 70
	suspectThreshold   = 45
)

// Analyzer provides multi-vector detection for Hysteria 2 and similar QUIC/UDP
// proxy tunnels (TUIC, Naive-QUIC):
//  1. RFC 9001 QUIC Initial decryption -> SNI/ALPN extraction + DNS-SNI-IP verification
//  2. Sliding-window UDP port-hopping detection (srcIP -> dstIP across distinct UDP ports)
//  3. Salamander obfuscation detection (sustained high-entropy non-QUIC UDP-FET)
//  4. Non-443 HTTP/3 QUIC anomaly correlation
type Analyzer struct{}

var _ pkganalyzer.UDPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "hysteria2" }
func (a *Analyzer) ByteLimit() int { return 32768 }

func (a *Analyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx              pkganalyzer.Context
	pkts             int
	quicParsed       bool
	quicShortHdrHits int
	quicFixedBitHits int
	nonQuicFixedHits int
	crypto           quic.CryptoReassembler
	salamanderHits   int
	largePkts        int
	hopRecorded      bool
	distinctPorts    int
	portHopping      bool
	sni              string
	hasH3ALPN        bool
	sniConsistency   pkgintel.SNIConsistency
	sniDetail        string
}

func (s *stream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "private_destination"},
		}, true
	}
	if s.ctx.Intel != nil {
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
	}
	// Exempt core infrastructure UDP ports.
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 500, 4500, 5353:
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "infra_port"},
		}, true
	}

	s.pkts++
	if len(payload) >= 1100 {
		s.largePkts++
	}

	// RFC 9000 QUIC invariant on UDP 443: EVERY standard QUIC packet (Long Header Initial/
	// 0-RTT/Handshake/Retry AND 1-RTT Short Header) carries Fixed Bit 0x40 ((b[0]&0x40)==0x40),
	// whereas Salamander XORs byte 0 uniformly across 0..255 (P(bit6==1) = 0.50).
	if s.ctx.Flow.DstPort == 443 && len(payload) >= 16 {
		if (payload[0] & 0xC0) == 0x40 {
			s.quicShortHdrHits++
		}
		if (payload[0] & 0x40) == 0x40 {
			s.quicFixedBitHits++
		} else {
			s.nonQuicFixedHits++
		}
		if s.pkts >= 3 && s.quicFixedBitHits == s.pkts {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "quic_443_fixed_bit"},
			}, true
		}
	}

	// Path A: Try decrypting QUIC Initial packet to inspect embedded ClientHello SNI & ALPN.
	if dir == pkganalyzer.DirClientToServer && !s.quicParsed {
		_, _, _, segs, err := quic.DecryptInitial(payload)
		if err == nil {
			for _, seg := range segs {
				s.crypto.Insert(seg.Offset, seg.Data)
			}
			if ch, ok := s.crypto.TryClientHello(); ok {
				s.quicParsed = true
				s.sni = ch.SNI
				for _, a := range ch.ALPN {
					if a == "h3" || a == "h3-29" {
						s.hasH3ALPN = true
						break
					}
				}
				if s.ctx.Intel != nil && s.sni != "" {
					s.sniConsistency, s.sniDetail = s.ctx.Intel.VerifySNIConsistency(s.sni, s.ctx.Flow.DstIP)
				}
				// Record UDP port-hopping for suspicious non-443 or SNI-mismatched QUIC flows.
				if !s.hopRecorded && s.ctx.Intel != nil && (s.ctx.Flow.DstPort != 443 || s.sniConsistency != pkgintel.SNIConsistent) {
					s.hopRecorded = true
					s.distinctPorts, s.portHopping = s.ctx.Intel.RecordUDPPort(
						s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now(),
					)
				}
				return s.emit(), true
			}
		}
	}

	// Path B: If not valid QUIC, test for Hysteria 2 Salamander obfuscation (UDP-FET).
	if !s.quicParsed {
		m := fet.AnalyzeUDP(payload)
		if m.IsFullyEncrypted {
			s.salamanderHits++
			// Only count port-hopping for genuinely high-entropy encrypted UDP flows
			// (never for cleartext/media/STUN/PCDN UDP port probing).
			if !s.hopRecorded && dir == pkganalyzer.DirClientToServer && s.ctx.Intel != nil && len(payload) >= 800 {
				s.hopRecorded = true
				s.distinctPorts, s.portHopping = s.ctx.Intel.RecordUDPPort(
					s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now(),
				)
			}
		} else if m.KnownProtocol && !s.portHopping {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "known_udp_proto"},
			}, true
		}
	}

	// Emit early if port-hopping or Salamander obfuscation hits high confidence.
	if s.portHopping && (s.salamanderHits >= 2 || (s.quicParsed && s.sniConsistency != pkgintel.SNIConsistent)) {
		return s.emit(), true
	}
	if s.ctx.Flow.DstPort == 443 {
		// On UDP:443, require >= 2 packets clearing RFC 9000 QUIC Fixed Bit (0x40) before
		// firing Salamander so normal HTTP/3 QUIC handshakes/0-RTT/1-RTT never false-positive.
		if s.salamanderHits >= 4 && s.nonQuicFixedHits >= 2 {
			return s.emit(), true
		}
	} else if s.salamanderHits >= 3 {
		return s.emit(), true
	}
	if s.pkts >= maxObservePackets {
		if s.ctx.Flow.DstPort == 443 && !s.quicParsed && !s.portHopping && s.nonQuicFixedHits < 2 {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "quic_443_probabilistic_exempt"},
			}, true
		}
		return s.emit(), true
	}
	return nil, false
}

func (s *stream) emit() *protocol.PropUpdate {
	score := 0
	mode := "none"
	reason := "normal"
	nonStdPort := s.ctx.Flow.DstPort != 443

	if s.portHopping {
		score += 75
		mode = "port_hopping"
		reason = "udp_port_hopping"
	}

	if s.quicParsed {
		switch s.sniConsistency {
		case pkgintel.SNIMismatch:
			score += 75
			mode = "quic_proxy"
			reason = "quic_" + s.sniDetail
		case pkgintel.SNIBareIP:
			score += 40
			if mode == "none" {
				mode = "quic_proxy"
				reason = "quic_bare_ip"
			}
		}
		if s.hasH3ALPN && nonStdPort {
			score += 35
			if mode == "none" {
				mode = "quic_proxy"
				reason = "h3_non_standard_port"
			}
		}
	} else if s.salamanderHits >= 3 {
		// Distinguish large-MTU Salamander/QUIC-obfs tunnels (>=1100B Initial/data frames)
		// from small encrypted gaming tick packets and P2P/uTP peer fan-out bursts.
		if s.largePkts >= 2 {
			now := time.Now()
			if !s.portHopping && s.ctx.Intel != nil &&
				(s.ctx.Intel.RecordUDPSocketPeer(s.ctx.Flow.SrcIP, s.ctx.Flow.SrcPort, s.ctx.Flow.DstIP, now) ||
					s.ctx.Intel.RecordP2PFanout(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, now)) {
				score += 45
				if mode == "none" {
					mode = "p2p_fanout"
					reason = "p2p_pcdn_fanout"
				}
			} else {
				score += 85
				if mode == "none" {
					mode = "salamander"
					reason = "udp_salamander_fet"
				}
			}
		} else {
			score += 45
			if mode == "none" {
				mode = "salamander_small"
				reason = "udp_high_entropy_small_pkts"
			}
		}
	}

	if score > 100 {
		score = 100
	}

	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected":          score >= detectedThreshold,
			"suspect":           score >= suspectThreshold,
			"score":             score,
			"mode":              mode,
			"reason":            reason,
			"quic":              s.quicParsed,
			"sni":               s.sni,
			"h3_alpn":           s.hasH3ALPN,
			"sni_consistency":   string(s.sniConsistency),
			"port_hopping":      s.portHopping,
			"distinct_ports":    s.distinctPorts,
			"salamander":        s.salamanderHits >= 3,
			"non_standard_port": nonStdPort,
		},
	}
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.crypto = quic.CryptoReassembler{}
	return nil
}
