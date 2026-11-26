// SPDX-License-Identifier: GPL-3.0-or-later

package tuic

import (
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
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
	ctx        pkganalyzer.Context
	pkts       int
	crypto     quic.CryptoReassembler
	quicParsed bool
	sni        string
	alpn       []string
	hasTuicALPN bool
	hasH3ALPN  bool
	noALPN     bool
	initSize   int
	largePkts  int
}

func (s *stream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return nil, true
	}
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 500, 4500, 5353:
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

	if dir == pkganalyzer.DirClientToServer && !s.quicParsed {
		_, _, _, segs, err := quic.DecryptInitial(payload)
		if err != nil {
			if s.pkts >= 3 {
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
			return nil, s.pkts >= 5
		}
		s.quicParsed = true
		s.sni = ch.SNI
		s.alpn = ch.ALPN
		s.noALPN = len(ch.ALPN) == 0
		for _, a := range ch.ALPN {
			switch a {
			case "tuic", "tuic-v5", "tuic/5":
				s.hasTuicALPN = true
			case "h3", "h3-29":
				s.hasH3ALPN = true
			}
		}
		return s.evaluate(), true
	}

	if s.pkts >= 6 {
		return nil, true
	}
	return nil, false
}

func (s *stream) evaluate() *protocol.PropUpdate {
	if s.ctx.Intel != nil && s.sni != "" {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, s.sni); matched {
			s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": false, "suspect": false, "score": 0, "sni": s.sni,
					"reason": "exempt_game_accel_" + vendor,
				},
			}
		}
	}

	score := 0
	reason := "normal"
	consistency := pkgintel.SNIUnknown
	consDetail := ""
	nonStdPort := s.ctx.Flow.DstPort != 443

	if s.ctx.Intel != nil && s.sni != "" {
		consistency, consDetail = s.ctx.Intel.VerifySNIConsistency(s.sni, s.ctx.Flow.DstIP)
	}

	// Explicit TUIC ALPN is a direct deterministic signature.
	if s.hasTuicALPN {
		score += 90
		reason = "explicit_tuic_alpn"
	}

	// DNS-SNI-IP mismatch on QUIC Initial.
	switch consistency {
	case pkgintel.SNIMismatch:
		score += 70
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

	// TUIC commonly uses QUIC with empty ALPN or h3 on non-443 ports to bare/VPS IPs.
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

	// Track port hopping lightly as corroboration.
	if s.ctx.Intel != nil {
		if _, hopping := s.ctx.Intel.RecordUDPPort(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, time.Now()); hopping {
			score += 30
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
			"alpn":              s.alpn,
			"sni_consistency":   string(consistency),
			"non_standard_port": nonStdPort,
		},
	}
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.crypto = quic.CryptoReassembler{}
	return nil
}
