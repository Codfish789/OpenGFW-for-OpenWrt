// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package tuic

import (
	"strings"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxTUICPackets    = 16
	detectedThreshold = 70
	suspectThreshold  = 45
)

// Analyzer detects TUIC v4/v5 QUIC-based proxy tunnels by decrypting RFC 9001/9369
// QUIC Initial packets and correlating ALPN (`tuic`, missing/custom ALPN, or `h3`
// on non-443 ports), DNS-SNI-IP consistency, and non-game large-MTU framing while
// strictly exempting known CDNs and commercial game accelerators.
type Analyzer struct{}

var _ pkganalyzer.UDPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "tuic" }
func (a *Analyzer) ByteLimit() int { return 32768 }

func (a *Analyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx             pkganalyzer.Context
	pkts            int
	crypto          quic.CryptoReassembler
	quicParsed      bool
	sni             string
	hasECH          bool
	alpn            []string
	hasTuicALPN     bool
	hasJuicityALPN  bool
	hasH3ALPN       bool
	noALPN          bool
	hasDatagram     bool
	maxDatagramSize uint64
	disableMig      bool
	initSize        int
	largePkts       int
	pendingVerify   bool
}

func (s *stream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return nil, true
	}
	if s.ctx.Intel != nil && s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP) {
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": false, "suspect": false, "score": 0, "reason": "public_dns_resolver"},
		}, true
	}
	if fet.IsLikelyInfraUDP(s.ctx.Flow.DstPort, payload) {
		return nil, true
	}
	// Never misclassify raw game protocols or verified commercial game accelerators.
	if gameaccel.IsRawKCP(payload) || gameaccel.IsRakNet(payload) || gameaccel.IsSteamOrSourceUDP(payload) {
		return nil, true
	}
	if s.ctx.Intel != nil {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": false, "suspect": false, "score": 0,
					"reason": "exempt_game_accel_" + vendor,
				},
			}, true
		}
	}

	s.pkts++
	if len(payload) >= 1150 {
		s.largePkts++
	}

	if s.pendingVerify && s.quicParsed {
		upd, done := s.evaluate()
		if done || s.pkts >= maxTUICPackets {
			s.pendingVerify = false
			return upd, true
		}
		return upd, false
	}

	if dir == pkganalyzer.DirClientToServer && !s.quicParsed {
		if s.ctx.Shared != nil && s.ctx.Shared.QUIC.InitialDecrypted {
			if !s.ctx.Shared.QUIC.ClientHelloParsed {
				return nil, s.pkts >= maxTUICPackets
			}
			sq := &s.ctx.Shared.QUIC
			s.quicParsed = true
			s.sni = sq.SNI
			s.hasECH = sq.HasECH
			s.alpn = sq.ALPN
			s.noALPN = len(sq.ALPN) == 0
			s.hasDatagram = sq.HasDatagram
			s.maxDatagramSize = sq.MaxDatagramSize
			s.disableMig = sq.DisableMigration
			for _, a := range sq.ALPN {
				switch a {
				case "tuic", "tuic-v5", "tuic/5":
					s.hasTuicALPN = true
				case "juicity":
					s.hasJuicityALPN = true
				case "h3", "h3-29":
					s.hasH3ALPN = true
				}
			}
			return s.evaluate()
		}

		_, _, _, segs, err := quic.DecryptInitial(payload)
		if err != nil {
			if s.pkts >= 6 {
				return nil, true
			}
			return nil, false
		}
		if s.initSize == 0 {
			s.initSize = len(payload)
		}
		for _, seg := range segs {
			s.crypto.Insert(seg.Offset, seg.Data)
		}
		ch, ok := s.crypto.TryClientHello()
		if !ok {
			return nil, s.pkts >= maxTUICPackets
		}
		s.quicParsed = true
		s.sni = ch.SNI
		s.hasECH = ch.HasECH
		s.alpn = ch.ALPN
		s.noALPN = len(ch.ALPN) == 0
		tp := quic.ParseTransportParams(ch.QUICTransportParams)
		s.hasDatagram = tp.HasDatagram
		s.maxDatagramSize = tp.MaxDatagramSize
		s.disableMig = tp.DisableMigration
		for _, a := range ch.ALPN {
			switch a {
			case "tuic", "tuic-v5", "tuic/5":
				s.hasTuicALPN = true
			case "juicity":
				s.hasJuicityALPN = true
			case "h3", "h3-29":
				s.hasH3ALPN = true
			}
		}
		return s.evaluate()
	}

	if s.pkts >= maxTUICPackets {
		return nil, true
	}
	return nil, false
}

func (s *stream) evaluate() (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil && s.sni != "" {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, s.sni); matched {
			s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": false, "suspect": false, "score": 0, "sni": s.sni,
					"reason": "exempt_game_accel_" + vendor,
				},
			}, true
		}
	}

	score := 0
	reason := "normal"
	consistency := pkgintel.SNIUnknown
	consDetail := ""
	nonStdPort := s.ctx.Flow.DstPort != 443

	if s.ctx.Intel != nil && s.sni != "" {
		consistency, consDetail = pkgintel.VerifySNIForClient(s.ctx.Intel, s.sni, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP)
		if s.hasECH && consistency != pkgintel.SNIMismatch && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP) {
			consistency = pkgintel.SNIConsistent
			consDetail = "ech_cdn_exempt"
		}
	}

	// Explicit TUIC / Juicity ALPN is a direct deterministic signature.
	if s.hasTuicALPN {
		score += 90
		reason = "explicit_tuic_alpn"
	} else if s.hasJuicityALPN {
		score += 90
		reason = "explicit_juicity_alpn"
	}

	// DNS-SNI-IP mismatch on QUIC Initial.
	upstreamOnly := strings.HasPrefix(consDetail, "sni_ip_mismatch_upstream") ||
		strings.HasPrefix(consDetail, "cdn_ip_spoofed_non_cdn_sni")
	switch consistency {
	case pkgintel.SNIMismatch:
		if upstreamOnly {
			// Upstream-only mismatch on UDP:443 stays suspect (< 70) without TUIC/non-443 corroboration.
			score += 45
		} else {
			score += 70
		}
		if reason == "normal" {
			reason = "quic_" + consDetail
		}
	case pkgintel.SNIBareIP:
		if s.ctx.Intel != nil && s.ctx.Intel.InWarmup() {
			score += 15
		} else {
			score += 35
			if reason == "normal" {
				reason = "quic_bare_ip"
			}
		}
	}

	// TUIC / MASQUE commonly use QUIC with empty ALPN, RFC 9221 DATAGRAM extension,
	// or h3 on non-443 ports to bare/VPS IPs.
	if s.noALPN && nonStdPort && consistency != pkgintel.SNIConsistent {
		score += 40
		if reason == "normal" {
			reason = "quic_no_alpn_nonstd_port"
		}
	} else if s.hasH3ALPN && nonStdPort && consistency != pkgintel.SNIConsistent {
		score += 35
		if reason == "normal" {
			reason = "quic_h3_nonstd_port"
		}
	}
	if s.hasDatagram && s.maxDatagramSize >= 1200 && nonStdPort && consistency != pkgintel.SNIConsistent {
		score += 25
		if reason == "normal" {
			reason = "quic_masque_datagram_proxy"
		}
	}

	deferVerify := consistency == pkgintel.SNIBareIP && score < detectedThreshold &&
		s.ctx.Intel != nil && !s.pendingVerify && s.pkts < maxTUICPackets-1
	if deferVerify {
		s.pendingVerify = true
	} else {
		s.pendingVerify = false
		// Only record UDP port-hopping for suspicious non-443 or SNI-mismatched QUIC flows
		// (never pollute port-hopping tracker with legitimate UDP:443 HTTP/3 traffic!).
		if s.ctx.Intel != nil && (nonStdPort || consistency != pkgintel.SNIConsistent || s.hasTuicALPN || s.hasJuicityALPN) {
			if _, hopping := s.ctx.Intel.RecordUDPPort(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now()); hopping {
				score += 30
			}
		}
	}

	if score > 100 {
		score = 100
	}
	conf := "low"
	if score >= 85 {
		conf = "high"
	} else if score >= detectedThreshold {
		conf = "medium"
	}

	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected":          score >= detectedThreshold,
			"suspect":           score >= suspectThreshold,
			"score":             score,
			"confidence":        conf,
			"reason":            reason,
			"sni":               s.sni,
			"alpn":                   s.alpn,
			"sni_consistency":        string(consistency),
			"sni_consistency_detail": consDetail,
			"non_standard_port":      nonStdPort,
		},
	}, !deferVerify
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.crypto = quic.CryptoReassembler{}
	return nil
}
