// SPDX-License-Identifier: GPL-3.0-or-later

package reality

import (
	"time"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxBuffer           = 16384
	scoreDetectedThresh = 70
	scoreSuspectThresh  = 45
	highSessionEntropy  = 3.8 // 32-byte random/encrypted SessionID typically >= 4.2 bits/byte
)

// Analyzer detects VLESS+REALITY, ShadowTLS v3, and SNI-spoofing TLS 1.3 tunnels
// by correlating ClientHello & ServerHello (JA4/JA4S, TLS 1.3 SessionID echo) with
// the router's live DNS-SNI-IP intelligence hub while exempting game accelerators.
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "reality" }
func (a *Analyzer) ByteLimit() int { return maxBuffer * 2 }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx                pkganalyzer.Context
	cBuf               []byte
	sBuf               []byte
	chDone             bool
	ch                 tlsanalyzer.ClientHelloInfo
	score              int
	reason             string
	consistency        pkgintel.SNIConsistency
	nonStdPort         bool
	tls13AuthSID       bool
	serverTLS13        bool
	serverSessionEcho  bool
	ja4s               string
	shadowTLSSuspect   bool
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}

	// Stage 1: Parse ClientHello
	if !s.chDone {
		if dir != pkganalyzer.DirClientToServer {
			return nil, false
		}
		if len(s.cBuf)+len(data) > maxBuffer {
			return nil, true
		}
		s.cBuf = append(s.cBuf, data...)

		body, needMore, invalid := tlsanalyzer.ExtractClientHelloFromRecords(s.cBuf)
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
		s.ch = ch
		s.chDone = true
		s.cBuf = nil

		// Private/LAN TLS traffic and well-known public DoH/DoT resolvers are exempted.
		if s.ctx.Intel != nil && (s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) || s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP)) {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected":        false,
					"suspect":         false,
					"score":           0,
					"confidence":      "none",
					"sni":             ch.SNI,
					"sni_consistency": string(pkgintel.SNIConsistent),
					"reason":          "private_or_public_dns_destination",
				},
			}, true
		}
		// Verified commercial game accelerators & game services are exempted.
		if s.ctx.Intel != nil {
			if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ch.SNI); matched {
				s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":        false,
						"suspect":         false,
						"score":           0,
						"confidence":      "none",
						"sni":             ch.SNI,
						"sni_consistency": string(pkgintel.SNIConsistent),
						"reason":          "exempt_game_accel_" + vendor,
					},
				}, true
			}
		}

		s.scoreClientHello()

		// Fast-path decision:
		//  - Confirmed high-confidence mismatch (score >= 70) -> emit and finish immediately!
		//  - Clean consistent SNI (score == 0 or consistent) -> emit and finish immediately!
		//  - Borderline/suspect TLS 1.3 (e.g., bare-IP + non-std port) -> wait for ServerHello
		//    to verify TLS 1.3 negotiation & SessionID echo (eliminates TLS 1.2 false positives!).
		if s.score >= scoreDetectedThresh || s.consistency == pkgintel.SNIConsistent || s.score < 30 || !ch.SupportsTLS13() {
			return s.buildProps(), true
		}
		return s.buildProps(), false
	}

	// Stage 2: Correlate ServerHello for borderline TLS 1.3 candidates.
	if dir != pkganalyzer.DirServerToClient {
		return nil, false
	}
	if len(s.sBuf)+len(data) > maxBuffer {
		return s.buildProps(), true
	}
	s.sBuf = append(s.sBuf, data...)
	body, needMore, invalid := tlsanalyzer.ExtractHandshakeFromRecords(s.sBuf, tlsanalyzer.HandshakeServerHi)
	if invalid {
		return s.buildProps(), true
	}
	if needMore {
		return nil, false
	}
	sh, ok := tlsanalyzer.ParseServerHello(body)
	if !ok {
		return s.buildProps(), true
	}
	s.sBuf = nil
	isTLS13 := sh.SelectedVersion == 0x0304
	s.serverTLS13 = isTLS13
	s.ja4s = sh.JA4S
	if len(s.ch.SessionID) == 32 && len(sh.SessionID) == 32 && string(s.ch.SessionID) == string(sh.SessionID) {
		s.serverSessionEcho = true
	}

	if !isTLS13 {
		// VLESS+REALITY strictly requires TLS 1.3. A server negotiating TLS 1.2 cannot
		// be REALITY -> clear suspect score to eliminate TLS 1.2 legacy server false positives!
		s.score = 0
		s.reason = "downgraded_tls12_not_reality"
	} else if s.serverSessionEcho && s.tls13AuthSID && s.consistency == pkgintel.SNIBareIP && s.nonStdPort {
		// Domestic China bare-IP non-443 TLS 1.3 SDK/PCDN nodes (e.g. NXDOMAIN synthetic SNIs)
		// remain suspect-only (score 55) rather than confirmed REALITY; real REALITY either
		// produces SNIMismatch or targets an overseas VPS IP!
		if s.ctx.Intel != nil && s.ctx.Intel.IsDomesticCN(s.ctx.Flow.DstIP) {
			if s.score >= scoreDetectedThresh {
				s.score = 55
			}
			s.reason = "domestic_bare_ip_nonstd_tls13_suspect"
		} else {
			// Confirmed bidirectional TLS 1.3 + 32B SessionID echo + overseas bare IP + non-standard port.
			s.score += 15
			if s.score > 100 {
				s.score = 100
			}
			s.reason = "bare_ip_nonstd_tls13_server_echo"
		}
	} else if isTLS13 && !s.serverSessionEcho && len(s.ch.SessionID) == 32 {
		// Non-RFC8446 SessionID echo mismatch in TLS 1.3 can indicate custom TLS relay / ShadowTLS tampering.
		s.shadowTLSSuspect = true
		s.score += 10
		if s.score > 100 {
			s.score = 100
		}
	}

	return s.buildProps(), true
}

func (s *stream) scoreClientHello() {
	ch := s.ch
	score := 0
	reason := "normal"
	consistency := pkgintel.SNIUnknown
	consistencyDetail := ""

	if s.ctx.Intel != nil && ch.SNI != "" {
		consistency, consistencyDetail = s.ctx.Intel.VerifySNIConsistency(ch.SNI, s.ctx.Flow.DstIP)
	}

	switch consistency {
	case pkgintel.SNIMismatch:
		// Both local DNS mismatch (`resolved_as_<non_cdn>`) and cross-provider upstream
		// mismatch (`sni_ip_mismatch_upstream`, after same-/16, same-provider, and dynamic
		// CDN filtering) are high-confidence VLESS+REALITY / SNI-spoofing signals.
		score += 70
		reason = consistencyDetail
	case pkgintel.SNIBareIP:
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
	if tls13HighEntropySID && consistency != pkgintel.SNIConsistent {
		score += 15
	}

	// Borrowed public SNI sent to an uncommon TCP port (not 443/8443/993/995/465/853).
	nonStdPort := !isStandardTLSPort(s.ctx.Flow.DstPort)
	if nonStdPort && ch.SNI != "" && consistency != pkgintel.SNIConsistent {
		score += 15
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
	s.score = score
	s.reason = reason
	s.consistency = consistency
	s.nonStdPort = nonStdPort
	s.tls13AuthSID = tls13HighEntropySID
}

func (s *stream) buildProps() *protocol.PropUpdate {
	conf := "none"
	switch {
	case s.score >= 85:
		conf = "high"
	case s.score >= scoreDetectedThresh:
		conf = "medium"
	case s.score >= scoreSuspectThresh:
		conf = "low"
	}
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected":            s.score >= scoreDetectedThresh,
			"suspect":             s.score >= scoreSuspectThresh,
			"score":               s.score,
			"confidence":          conf,
			"reason":              s.reason,
			"sni":                 s.ch.SNI,
			"ja4":                 s.ch.JA4,
			"ja4s":                s.ja4s,
			"server_tls13":        s.serverTLS13,
			"server_session_echo": s.serverSessionEcho,
			"shadowtls_suspect":   s.shadowTLSSuspect,
			"sni_consistency":     string(s.consistency),
			"sni_mismatch":        s.consistency == pkgintel.SNIMismatch,
			"bare_ip":             s.consistency == pkgintel.SNIBareIP,
			"non_standard_port":   s.nonStdPort,
			"tls13_auth_sid":      s.tls13AuthSID,
			"session_entropy":     s.ch.SessionIDEntropy,
			"ech":                 s.ch.HasECH,
		},
	}
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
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
