// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package anytls

import (
	"encoding/binary"
	"time"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxObserveBytes   = 128 * 1024
	detectedThreshold = 75
	suspectThreshold  = 50
)

// Analyzer detects AnyTLS and ShadowTLS v3 padded TLS-tunnel proxy transports.
// Unlike standard HTTPS browsing (where C->S sends one HTTP request and S->C streams
// a response), AnyTLS immediately sends a structured padded session-init burst
// (32B password hash + padding + cmdSettings + cmdSYN) across multiple small/padded
// TLS 1.3 ApplicationData records, often to non-CDN VPS endpoints or with SNI mismatch.
// Known CDNs and commercial game accelerators are exempted to guarantee near-zero FPs.
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "anytls" }
func (a *Analyzer) ByteLimit() int { return maxObserveBytes }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx}
}

type appRecordTracker struct {
	hdr   [5]byte
	hLen  int
	rem   int
	inApp bool
	recSz int
	bad   bool
}

func (t *appRecordTracker) consume(data []byte) []int {
	if t.bad || len(data) == 0 {
		return nil
	}
	var out []int
	for len(data) > 0 {
		if t.rem > 0 {
			n := t.rem
			if n > len(data) {
				n = len(data)
			}
			t.rem -= n
			data = data[n:]
			if t.rem == 0 && t.inApp {
				out = append(out, t.recSz)
			}
			continue
		}
		need := 5 - t.hLen
		if len(data) < need {
			copy(t.hdr[t.hLen:], data)
			t.hLen += len(data)
			break
		}
		copy(t.hdr[t.hLen:], data[:need])
		data = data[need:]
		t.hLen = 0

		ct := t.hdr[0]
		// RFC 8446 §5.1: accept any 0x03xx legacy_record_version.
		if ct < 0x14 || ct > 0x17 || t.hdr[1] != 0x03 {
			t.bad = true
			break
		}
		recLen := int(binary.BigEndian.Uint16(t.hdr[3:5]))
		if recLen == 0 || recLen > 18432 {
			t.bad = true
			break
		}
		t.inApp = (ct == tlsanalyzer.RecordAppData)
		t.recSz = recLen
		t.rem = recLen
	}
	return out
}

type stream struct {
	ctx                pkganalyzer.Context
	chBuf              []byte
	chParsed           bool
	sni                string
	tls13              bool
	ja4                string
	consistency        pkgintel.SNIConsistency
	consDetail         string
	serverSawApp       bool
	clientPostHS       bool
	clientAppCount     int
	clientAppSizes     []int
	serverAppCount     int
	serverAppSizes     []int
	maxSameFlightRecs  int
	cTrack             appRecordTracker
	sTrack             appRecordTracker
	emitted            bool
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || s.emitted {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	if s.ctx.Intel != nil && (s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) || s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP)) {
		return nil, true
	}

	// Stage 1: Parse outer TLS ClientHello (reusing SharedFlowState.TLS when available).
	if !s.chParsed {
		if s.ctx.Shared != nil && s.ctx.Shared.TLS.ClientHelloParsed {
			st := &s.ctx.Shared.TLS
			s.chParsed = true
			s.chBuf = nil
			s.sni = st.SNI
			s.tls13 = st.TLS13
			s.ja4 = st.JA4
			if dir == pkganalyzer.DirClientToServer {
				_ = s.cTrack.consume(data)
			}
		} else {
			if dir != pkganalyzer.DirClientToServer {
				return nil, false
			}
			if len(s.chBuf)+len(data) > 16384 {
				return nil, true
			}
			s.chBuf = append(s.chBuf, data...)
			_ = s.cTrack.consume(data)
			body, needMore, invalid := tlsanalyzer.ExtractClientHelloFromRecords(s.chBuf)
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
			s.chParsed = true
			s.chBuf = nil
			s.sni = ch.SNI
			s.tls13 = ch.SupportsTLS13()
			s.ja4 = ch.JA4
		}

		if s.ctx.Intel != nil {
			if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, s.sni); matched {
				s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
				s.emitted = true
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected": false, "suspect": false, "score": 0, "sni": s.sni,
						"reason": "exempt_game_accel_" + vendor,
					},
				}, true
			}
			if s.sni != "" {
				s.consistency, s.consDetail = pkgintel.VerifySNIForClient(s.ctx.Intel, s.sni, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP)
			}
		}
		return nil, false
	}

	// Stage 2: Observe TLS ApplicationData record-size sequence across TCP segments after handshake.
	var recSizes []int
	if dir == pkganalyzer.DirServerToClient {
		recSizes = s.sTrack.consume(data)
	} else {
		recSizes = s.cTrack.consume(data)
	}
	if len(recSizes) == 0 {
		return nil, false
	}

	if dir == pkganalyzer.DirServerToClient {
		s.serverSawApp = true
		// Exclude TLS 1.3 handshake 0x17 records (EncryptedExtensions/Certificate/Finished)
		// and immediate post-Finished NewSessionTicket records by recording serverAppSizes
		// only after the client has sent post-Finished application data (len(clientAppSizes) >= 2).
		if s.clientPostHS && len(s.clientAppSizes) >= 2 {
			for _, sz := range recSizes {
				if len(s.serverAppSizes) < 8 {
					s.serverAppSizes = append(s.serverAppSizes, sz)
				}
				s.serverAppCount++
			}
		}
	} else if s.serverSawApp {
		s.clientPostHS = true
		paddedInFlight := 0
		for _, sz := range recSizes {
			if len(s.clientAppSizes) < 8 {
				s.clientAppSizes = append(s.clientAppSizes, sz)
			}
			if sz >= 100 && sz <= 1500 {
				paddedInFlight++
			}
			s.clientAppCount++
		}
		if paddedInFlight > s.maxSameFlightRecs {
			s.maxSameFlightRecs = paddedInFlight
		}
	}

	// Evaluate once we have post-handshake bidirectional bursts (3 client + >=1 post-burst server),
	// OR immediately on 3 client padded records when SNI mismatch is already confirmed.
	if len(s.clientAppSizes) >= 3 && (len(s.serverAppSizes) >= 1 || s.consistency == pkgintel.SNIMismatch) {
		s.emitted = true
		return s.evaluate(), true
	}
	if s.clientAppCount+s.serverAppCount >= 16 {
		s.emitted = true
		return s.evaluate(), true
	}
	return nil, false
}

func (s *stream) evaluate() *protocol.PropUpdate {
	score := 0
	reason := "normal"

	// Shared CDNs (Cloudflare/Fastly) require high caution to prevent false positives on normal HTTPS.
	isCDN := s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP)
	nonStdPort := s.ctx.Flow.DstPort != 443 && s.ctx.Flow.DstPort != 8443

	// Signal 1: Padded multi-record AnyTLS client bootstrap signature:
	// AnyTLS default padding scheme splits initial client frames into >=3 distinct TLS records
	// packed into a single TCP flight (check-mark 'c' splits), followed by server padded bursts.
	multiPaddedBurst := false
	serverPadded := 0
	for _, sz := range s.serverAppSizes {
		if sz >= 100 && sz <= 1500 {
			serverPadded++
		}
	}
	if len(s.clientAppSizes) >= 3 {
		padded := 0
		for _, sz := range s.clientAppSizes[1:] {
			if sz >= 100 && sz <= 1500 {
				padded++
			}
		}
		if padded >= 2 {
			multiPaddedBurst = true
			score += 35
			reason = "anytls_padded_record_burst"
			// Same-flight >=3 padded records (characteristic of AnyTLS default padding scheme
			// `2=400-500,c,500-1000,c,500-1000...`) plus symmetric server padded burst detects
			// AnyTLS even on legitimate DNS-consistent domains on port 443!
			if s.maxSameFlightRecs >= 3 && serverPadded >= 1 && !isCDN {
				score += 40
				reason = "anytls_same_flight_padded_burst"
			} else if s.maxSameFlightRecs >= 2 && serverPadded >= 1 && !isCDN && s.ctx.Intel != nil {
				epScore, distSigs, flows := pkgintel.RecordEndpointSignalForFlow(
					s.ctx.Intel, s.ctx.Flow.StreamID, s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, "anytls_padded_burst", 50, time.Now(),
				)
				if (flows >= 2 || distSigs >= 2) && epScore >= detectedThreshold {
					score = epScore
					reason = "anytls_multiflow_padded_burst"
				}
			}
		}
	}

	// Re-check SNI consistency after >=1 RTT if Stage 1 saw SNIBareIP (async upstream DNS
	// verification triggered during ClientHello has usually landed by post-handshake bursts).
	if s.consistency == pkgintel.SNIBareIP && s.sni != "" && s.ctx.Intel != nil {
		s.consistency, s.consDetail = pkgintel.VerifySNIForClient(s.ctx.Intel, s.sni, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP)
	}

	// Signal 2: Cross-layer SNI-IP mismatch or bare-IP destination (very strong discriminator).
	switch s.consistency {
	case pkgintel.SNIMismatch:
		score += 55
		reason = "anytls_" + s.consDetail
	case pkgintel.SNIBareIP:
		if s.ctx.Intel != nil && !s.ctx.Intel.InWarmup() {
			score += 30
		}
	}

	// Signal 3: Non-standard TLS port with non-consistent SNI.
	if nonStdPort && s.consistency != pkgintel.SNIConsistent && !isCDN {
		score += 20
	}

	// Signal 4: Known shared CDN without SNI mismatch -> cap below detection threshold to guarantee 0 FP.
	if isCDN && s.consistency != pkgintel.SNIMismatch && score >= detectedThreshold {
		score = suspectThreshold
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
			"ja4":               s.ja4,
			"padded_burst":      multiPaddedBurst,
			"sni_consistency":   string(s.consistency),
			"non_standard_port": nonStdPort,
		},
	}
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.chBuf = nil
	return nil
}
