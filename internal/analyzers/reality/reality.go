// SPDX-License-Identifier: GPL-3.0-or-later

package reality

import (
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxBuffer            = 16384
	scoreDetectedThresh  = 70
	scoreSuspectThresh   = 45
	highSessionEntropy   = 3.8 // 32-byte random/encrypted SessionID typically >= 4.2 bits/byte
)

// Analyzer detects VLESS+REALITY and SNI-spoofing TLS tunnels by correlating
// TLS 1.3 handshake features with the router's live DNS-SNI-IP intelligence hub.
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "reality" }
func (a *Analyzer) ByteLimit() int { return maxBuffer }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx pkganalyzer.Context
	buf []byte
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, false
	}
	if len(s.buf)+len(data) > maxBuffer {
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

	// Private/LAN TLS traffic is exempted to avoid interfering with local services.
	if s.ctx.Intel != nil && s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"detected":        false,
				"suspect":         false,
				"score":           0,
				"sni":             ch.SNI,
				"sni_consistency": string(pkgintel.SNIConsistent),
				"reason":          "private_destination",
			},
		}, true
	}
	// Verified commercial game accelerators & game services are exempted unless spoofing an unrelated SNI.
	if s.ctx.Intel != nil {
		if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ch.SNI); matched {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected":        false,
					"suspect":         false,
					"score":           0,
					"sni":             ch.SNI,
					"sni_consistency": string(pkgintel.SNIConsistent),
					"reason":          "exempt_game_accel_" + vendor,
				},
			}, true
		}
	}

	score := 0
	reason := "normal"
	consistency := pkgintel.SNIUnknown
	consistencyDetail := ""

	if s.ctx.Intel != nil && ch.SNI != "" {
		consistency, consistencyDetail = s.ctx.Intel.VerifySNIConsistency(ch.SNI, s.ctx.Flow.DstIP)
	}

	switch consistency {
	case pkgintel.SNIMismatch:
		// Strongest signal: SNI belongs to a different domain/owner than dst_ip.
		score += 70
		reason = consistencyDetail
	case pkgintel.SNIBareIP:
		// During cold-start warmup grace, LAN devices may still hold pre-startup OS DNS caches.
		if s.ctx.Intel != nil && s.ctx.Intel.InWarmup() {
			score += 15
			reason = "bare_ip_warmup_grace"
		} else {
			score += 35
			reason = "bare_ip_tls_sni"
		}
	}

	// VLESS+REALITY mandates TLS 1.3 and embeds its encrypted auth token in the 32-byte SessionID.
	tls13HighEntropySID := ch.SupportsTLS13() && len(ch.SessionID) == 32 && ch.SessionIDEntropy >= highSessionEntropy
	if tls13HighEntropySID {
		score += 15
	}

	// Borrowed public SNI sent to an uncommon TCP port (not 443/8443/993/995/465/853).
	nonStdPort := !isStandardTLSPort(s.ctx.Flow.DstPort)
	if nonStdPort && ch.SNI != "" && consistency != pkgintel.SNIConsistent {
		score += 20
		if reason == "normal" {
			reason = "non_standard_port_sni"
		}
	}

	// Absence of SNI on TLS 1.3 with 32-byte high-entropy SessionID to a bare public IP.
	if ch.SNI == "" && tls13HighEntropySID && s.ctx.Intel != nil && !s.ctx.Intel.HasAnyDNSRecord(s.ctx.Flow.DstIP) {
		score += 40
		reason = "nosni_bare_ip_tls13"
	}

	if score > 100 {
		score = 100
	}

	props := protocol.Props{
		"detected":          score >= scoreDetectedThresh,
		"suspect":           score >= scoreSuspectThresh,
		"score":             score,
		"reason":            reason,
		"sni":               ch.SNI,
		"ja4":               ch.JA4,
		"sni_consistency":   string(consistency),
		"sni_mismatch":      consistency == pkgintel.SNIMismatch,
		"bare_ip":           consistency == pkgintel.SNIBareIP,
		"non_standard_port": nonStdPort,
		"tls13_auth_sid":    tls13HighEntropySID,
		"session_entropy":   ch.SessionIDEntropy,
		"ech":               ch.HasECH,
	}
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, true
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	return nil
}

func isStandardTLSPort(p uint16) bool {
	switch p {
	case 443, 465, 587, 853, 993, 995, 5223, 5228, 8443:
		return true
	default:
		return false
	}
}
