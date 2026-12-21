// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package hysteria2

import (
	"strings"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxObservePackets = 16
	detectedThreshold = 70
	suspectThreshold  = 45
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
	quicDecryptedAny bool // True as soon as packet #1 of a 2-packet PQ QUIC Initial decrypts!
	quicShortHdrHits int
	quicFixedBitHits int
	quicFixedDirC    bool
	quicFixedDirS    bool
	nonQuicFixedHits int
	crypto           quic.CryptoReassembler
	salamanderHits   int
	largePkts        int
	hopRecorded      bool
	distinctPorts    int
	portHopping      bool
	sni              string
	hasECH           bool
	hasH3ALPN        bool
	hasDatagram      bool
	maxDatagramSize  uint64
	sniConsistency   pkgintel.SNIConsistency
	sniDetail        string
	pendingVerify    bool
	exemptTracker    fet.UDPExemptTracker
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
	if s.ctx.Intel != nil && s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP) {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "public_dns_resolver"},
		}, true
	}
	// Exempt verified infrastructure UDP protocols (validates wire framing on 123/500/4500/5353).
	if fet.IsLikelyInfraUDP(s.ctx.Flow.DstPort, payload) {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "infra_port"},
		}, true
	}

	s.pkts++
	if len(payload) >= 1100 {
		s.largePkts++
	}
	// Stateful SRTP video & BitTorrent uTP exemption so 1200B WebRTC/Zoom/Moonlight video
	// and mid-stream BitTorrent uTP NEVER false-positive as Hysteria 2 Salamander!
	if reason, ok := s.exemptTracker.TrackDir(dir, payload); ok {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": reason},
		}, true
	}

	// RFC 9000 QUIC invariant on UDP 443: EVERY standard QUIC packet carries Fixed Bit 0x40.
	// Bidirectional Fixed-Bit=1 flows confirm real QUIC at 3 packets (zero FP on HTTP/3);
	// unidirectional floods require 7 consecutive Fixed-Bit=1 packets so Salamander cannot
	// bypass UDP 443 on a 12.5% coin-flip (0.5^7 = 0.78%)!
	if s.ctx.Flow.DstPort == 443 && len(payload) >= 16 {
		if (payload[0] & 0xC0) == 0x40 {
			s.quicShortHdrHits++
		}
		if (payload[0] & 0x40) == 0x40 {
			s.quicFixedBitHits++
			if dir == pkganalyzer.DirClientToServer {
				s.quicFixedDirC = true
			} else {
				s.quicFixedDirS = true
			}
		} else {
			s.nonQuicFixedHits++
		}
		// Require >=6 consecutive Fixed-Bit=1 packets even when bidirectional (0.5^6 = 1.56%)
		// and >=7 when unidirectional (0.78%) so Salamander cannot bypass UDP 443 on a 12.5% roll.
		bidirQuic := s.quicFixedDirC && s.quicFixedDirS && s.pkts >= 6
		if !s.quicDecryptedAny && s.quicFixedBitHits == s.pkts && (bidirQuic || s.pkts >= 7) {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "quic_443_fixed_bit"},
			}, true
		}
	}

	// Deferred 1-RTT async DNS re-verification for QUIC flows that saw SNIBareIP on packet #1.
	if s.pendingVerify && s.quicParsed {
		upd, done := s.finalizeQUIC()
		if done || s.pkts >= maxObservePackets {
			s.pendingVerify = false
			return upd, true
		}
		return upd, false
	}

	// Path A: Consume Stage-1 SharedFlowState.QUIC (zero redundant decryption) or decrypt inline.
	if dir == pkganalyzer.DirClientToServer && !s.quicParsed {
		if s.ctx.Shared != nil && s.ctx.Shared.QUIC.InitialDecrypted {
			s.quicDecryptedAny = true
			if s.ctx.Shared.QUIC.ClientHelloParsed {
				sq := &s.ctx.Shared.QUIC
				s.quicParsed = true
				s.sni = sq.SNI
				s.hasECH = sq.HasECH
				s.hasDatagram = sq.HasDatagram
				s.maxDatagramSize = sq.MaxDatagramSize
				for _, a := range sq.ALPN {
					if a == "h3" || a == "h3-29" {
						s.hasH3ALPN = true
						break
					}
				}
				return s.finalizeQUIC()
			}
			// Fragmented Post-Quantum QUIC Initial (e.g. X25519MLKEM768) still waiting for packet #2:
			// NEVER fall through to fet.AnalyzeUDP() where KnownProtocol would prematurely kill detection!
			return nil, s.pkts >= maxObservePackets
		}

		_, _, _, segs, err := quic.DecryptInitial(payload)
		if err == nil {
			s.quicDecryptedAny = true
			for _, seg := range segs {
				s.crypto.Insert(seg.Offset, seg.Data)
			}
			if ch, ok := s.crypto.TryClientHello(); ok {
				s.quicParsed = true
				s.sni = ch.SNI
				s.hasECH = ch.HasECH
				tp := quic.ParseTransportParams(ch.QUICTransportParams)
				s.hasDatagram = tp.HasDatagram
				s.maxDatagramSize = tp.MaxDatagramSize
				for _, a := range ch.ALPN {
					if a == "h3" || a == "h3-29" {
						s.hasH3ALPN = true
						break
					}
				}
				return s.finalizeQUIC()
			}
			// Wait cleanly for subsequent QUIC Initial fragments (fixes 2-packet PQ Hysteria 2 bug!).
			return nil, s.pkts >= maxObservePackets
		}
	}

	// Path B: If not valid QUIC, test for Hysteria 2 Salamander obfuscation (UDP-FET).
	if !s.quicParsed && !s.quicDecryptedAny {
		m := fet.AnalyzeUDP(payload)
		if m.IsFullyEncrypted {
			s.salamanderHits++
			// Delay port-hopping registration until >=3 non-SRTP/non-uTP encrypted packets
			// are confirmed so WebRTC SRTP video & BitTorrent uTP never poison port-hop state!
			if !s.hopRecorded && s.salamanderHits >= 3 && dir == pkganalyzer.DirClientToServer && s.ctx.Intel != nil && len(payload) >= 800 {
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
		// On UDP:443, require >= 2 packets clearing RFC 9000 QUIC Fixed Bit (0x40) AND
		// exclude verified shared CDNs (which legally use RFC 9287 Fixed-Bit greasing)
		// before firing Salamander so HTTP/3 QUIC handshakes/greasing never false-positive.
		if s.salamanderHits >= 4 && s.nonQuicFixedHits >= 2 && (s.ctx.Intel == nil || !s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP)) {
			return s.emit(), true
		}
	} else if s.salamanderHits >= 3 {
		return s.emit(), true
	}
	if s.pkts >= maxObservePackets {
		if s.ctx.Flow.DstPort == 443 && !s.quicParsed && !s.portHopping &&
			(s.nonQuicFixedHits < 2 || (s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP))) {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "quic_443_probabilistic_exempt"},
			}, true
		}
		return s.emit(), true
	}
	return nil, false
}

func (s *stream) finalizeQUIC() (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil && s.sni != "" {
		s.sniConsistency, s.sniDetail = pkgintel.VerifySNIForClient(s.ctx.Intel, s.sni, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP)
		// Verified shared CDN serving ECH HTTP/3: exempt outer ECH SNI cleanly.
		if s.hasECH && s.sniConsistency != pkgintel.SNIMismatch && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP) {
			s.sniConsistency = pkgintel.SNIConsistent
			s.sniDetail = "ech_cdn_exempt"
		}
	}
	// If packet #1 saw SNIBareIP while async upstream DNS verification is in flight, emit
	// provisional properties and wait up to 1 RTT (next packet) before finalizing!
	if s.sniConsistency == pkgintel.SNIBareIP && s.ctx.Intel != nil && !s.pendingVerify && s.pkts < maxObservePackets-1 {
		s.pendingVerify = true
		return s.emit(), false
	}
	s.pendingVerify = false
	if !s.hopRecorded && s.ctx.Intel != nil && (s.ctx.Flow.DstPort != 443 || s.sniConsistency != pkgintel.SNIConsistent) {
		s.hopRecorded = true
		s.distinctPorts, s.portHopping = s.ctx.Intel.RecordUDPPort(
			s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now(),
		)
	}
	return s.emit(), true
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
		upstreamOnly := strings.HasPrefix(s.sniDetail, "sni_ip_mismatch_upstream") ||
			strings.HasPrefix(s.sniDetail, "cdn_ip_spoofed_non_cdn_sni")
		switch s.sniConsistency {
		case pkgintel.SNIMismatch:
			if upstreamOnly {
				// Upstream DNS mismatch alone on UDP:443 is vulnerable to DNS poisoning,
				// CDN optimal-IP, or DoH; keep as suspect (< 70) unless corroborated by
				// non-443 port, port-hopping, or non-H3 proxy indicators.
				score += 45
			} else {
				score += 75
			}
			mode = "quic_proxy"
			reason = "quic_" + s.sniDetail
		case pkgintel.SNIBareIP:
			if s.ctx.Intel != nil && s.ctx.Intel.InWarmup() {
				score += 15
				if mode == "none" {
					mode = "quic_proxy"
					reason = "quic_bare_ip_warmup"
				}
			} else {
				score += 40
				if mode == "none" {
					mode = "quic_proxy"
					reason = "quic_bare_ip"
				}
			}
		}
		if s.hasH3ALPN && nonStdPort {
			score += 35
			if mode == "none" {
				mode = "quic_proxy"
				reason = "h3_non_standard_port"
			}
		} else if nonStdPort && s.sniConsistency == pkgintel.SNIMismatch {
			score += 25
		}
		// Hysteria 2 & MASQUE advertise RFC 9221 max_datagram_frame_size >= 1200 in QUIC Transport Parameters.
		// Keep weight conservative on standard port 443 (WebTransport / iCloud Private Relay) and boost only
		// when combined with non-standard port and non-consistent DNS.
		if s.hasDatagram && s.maxDatagramSize >= 1200 {
			if nonStdPort && s.sniConsistency != pkgintel.SNIConsistent {
				score += 20
				if reason == "normal" {
					mode = "quic_datagram_proxy"
					reason = "quic_datagram_tp_anomaly"
				}
			} else if nonStdPort || s.sniConsistency == pkgintel.SNIMismatch {
				score += 10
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
			"h3_alpn":                s.hasH3ALPN,
			"sni_consistency":        string(s.sniConsistency),
			"sni_consistency_detail": s.sniDetail,
			"port_hopping":           s.portHopping,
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
