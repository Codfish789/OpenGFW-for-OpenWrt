// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package trojan

import (
	"encoding/binary"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxObserveBytes = 256 * 1024
	maxTurns        = 14 // Sliding window covers Trojan/VMess/VLESS even after WS upgrade, gRPC SETTINGS, or NewSessionTicket!
)

// Analyzer detects TLS-in-TLS nested encrypted proxy tunnels (Trojan, VMess+TLS,
// VLESS+WS/gRPC+TLS) by tracking aligned outer TLS records from byte 0, filtering
// TLS 1.3 NewSessionTicket records, and scanning a sliding 4-turn window (Turns 0..12).
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "trojan" }
func (a *Analyzer) ByteLimit() int { return maxObserveBytes }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx, first: true}
}

type tlsRecordTracker struct {
	rem   int
	inApp bool
	hdr   [5]byte
	hLen  int
}

func (t *tlsRecordTracker) consume(data []byte) (total int, firstRec int, recCount int) {
	for len(data) > 0 {
		if t.rem > 0 {
			n := t.rem
			if n > len(data) {
				n = len(data)
			}
			if t.inApp {
				total += n
			}
			t.rem -= n
			data = data[n:]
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
			total += 5 + len(data)
			if firstRec == 0 {
				firstRec = 5 + len(data)
			}
			recCount++
			break
		}
		recLen := int(binary.BigEndian.Uint16(t.hdr[3:5]))
		if recLen == 0 || recLen > 18432 {
			total += len(data)
			if len(data) > 0 {
				if firstRec == 0 {
					firstRec = len(data)
				}
				recCount++
			}
			break
		}
		t.inApp = (ct == tlsanalyzer.RecordAppData)
		if t.inApp {
			if firstRec == 0 {
				firstRec = recLen
			}
			recCount++
		}
		t.rem = recLen
	}
	return total, firstRec, recCount
}

type turnEntry struct {
	dir      pkganalyzer.Direction
	bytes    int
	firstRec int
	recCount int
}

type stream struct {
	ctx           pkganalyzer.Context
	first         bool
	initBuf       [5]byte
	initLen       int
	outerDone     bool
	counting      bool
	emitted       bool
	ticketSkipped bool
	s2cSawApp     bool
	turns         []turnEntry
	cTrack        tlsRecordTracker
	sTrack        tlsRecordTracker
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || s.emitted {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}

	if s.first {
		if dir != pkganalyzer.DirClientToServer {
			if s.initLen == 0 {
				return nil, true
			}
			return nil, false
		}
		need := 5 - s.initLen
		if len(data) < need {
			copy(s.initBuf[s.initLen:], data)
			s.initLen += len(data)
			_, _, _ = s.cTrack.consume(data)
			return nil, false
		}
		copy(s.initBuf[s.initLen:], data[:need])
		s.initLen = 5
		s.first = false

		if s.initBuf[0] != tlsanalyzer.RecordHandshake || s.initBuf[1] != 0x03 {
			return nil, true
		}
		if s.ctx.Intel != nil && (s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) || s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP) || s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP)) {
			return nil, true
		}
		if s.ctx.Intel != nil {
			if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
				return nil, true
			}
			if matched, _ := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, ""); matched {
				return nil, true
			}
		}
		// Keep cTrack aligned from byte 0 through fragmented ClientHello!
		_, _, _ = s.cTrack.consume(data)
		return nil, false
	}

	// Always advance directional TLS record trackers so multi-segment outer handshakes stay 100% aligned!
	var appBytes, firstRec, recCount int
	if dir == pkganalyzer.DirClientToServer {
		appBytes, firstRec, recCount = s.cTrack.consume(data)
	} else {
		appBytes, firstRec, recCount = s.sTrack.consume(data)
	}
	if firstRec == 0 {
		firstRec = appBytes
	}
	if recCount == 0 && appBytes > 0 {
		recCount = 1
	}

	// Track transition from outer TLS handshake into encrypted application data.
	if !s.counting {
		if dir == pkganalyzer.DirServerToClient && appBytes > 0 {
			s.s2cSawApp = true
			return nil, false
		}
		if dir == pkganalyzer.DirClientToServer && (hasChangeCipherSpec(data) || (s.s2cSawApp && appBytes > 0)) {
			s.outerDone = true
			if appBytes > 80 {
				s.counting = true
				s.turns = append(s.turns, turnEntry{dir: dir, bytes: appBytes, firstRec: firstRec, recCount: recCount})
			}
			return nil, false
		}
		if s.outerDone && dir == pkganalyzer.DirClientToServer && appBytes > 0 {
			s.counting = true
			s.turns = append(s.turns, turnEntry{dir: dir, bytes: appBytes, firstRec: firstRec, recCount: recCount})
			return nil, false
		}
		return nil, false
	}

	if appBytes == 0 {
		return nil, false
	}

	// TLS 1.3 NewSessionTicket immunity: servers routinely emit 120..560B NewSessionTicket
	// records right after Client Finished (before the inner proxy response arrives).
	// If Turn 0 is C->S and the very first S->C record is a compact ticket-sized burst (< 600B)
	// followed by a larger S->C inner ServerHello burst, allow sliding-window matching AND
	// avoid letting a solitary NewSessionTicket abort the stream prematurely.
	if len(s.turns) == 1 && !s.ticketSkipped && dir == pkganalyzer.DirServerToClient && appBytes >= 100 && appBytes <= 560 {
		s.ticketSkipped = true
		s.turns = append(s.turns, turnEntry{dir: dir, bytes: appBytes, firstRec: firstRec, recCount: recCount})
		return nil, false
	}

	lastIdx := len(s.turns) - 1
	if s.turns[lastIdx].dir == dir {
		s.turns[lastIdx].bytes += appBytes
		s.turns[lastIdx].recCount += recCount
		if detected, score, reason, window, winIdx := evaluateSlidingTurns(s.turns); detected {
			return s.emitWindow(score, reason, window, winIdx), true
		}
		return nil, false
	}

	// Direction flipped -> evaluate completed turns before appending new turn.
	if detected, score, reason, window, winIdx := evaluateSlidingTurns(s.turns); detected {
		return s.emitWindow(score, reason, window, winIdx), true
	}
	if len(s.turns) >= maxTurns {
		return s.emit(false, false, 0, "normal", lastFourSlice(s.turns)), true
	}
	s.turns = append(s.turns, turnEntry{dir: dir, bytes: appBytes, firstRec: firstRec, recCount: recCount})
	if detected, score, reason, window, winIdx := evaluateSlidingTurns(s.turns); detected {
		return s.emitWindow(score, reason, window, winIdx), true
	}
	return nil, false
}

func (s *stream) emitWindow(score int, reason string, win []int, winIdx int) *protocol.PropUpdate {
	sni := ""
	if s.ctx.Shared != nil && s.ctx.Shared.TLS.ClientHelloParsed {
		sni = s.ctx.Shared.TLS.SNI
	}
	if s.ctx.Intel != nil {
		if matched, _ := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, sni); matched {
			return s.emit(false, false, 0, "exempt_trusted_provider", win)
		}
		if sni != "" {
			if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, sni); matched {
				return s.emit(false, false, 0, "exempt_game_accel", win)
			}
		}
	}
	// Standard mobile push notification ports (Google FCM 5228, Apple APNs 5223) exchange
	// multi-turn protobuf/binary auth frames right after TLS handshake that mimic TLS-in-TLS.
	if s.ctx.Flow.DstPort == 5228 || s.ctx.Flow.DstPort == 5223 {
		return s.emit(false, true, 50, reason+"_push_port_suspect", win)
	}
	// Mid-session delayed windows (winIdx >= 2) on standard port 443 with a DNS-verified domain
	// are prone to coincidental turn-size collisions on HTTP/2 sync/API connections; keep as
	// suspect (strict-only) unless on a non-standard port or bare/mismatched IP.
	if winIdx >= 2 && s.ctx.Flow.DstPort == 443 && s.ctx.Intel != nil && sni != "" {
		if c, _ := pkgintel.VerifySNIForClient(s.ctx.Intel, sni, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP); c == pkgintel.SNIConsistent {
			return s.emit(false, true, 55, reason+"_dns_consistent_suspect", win)
		}
	}
	return s.emit(true, true, score, reason, win)
}

func (s *stream) emit(detected, suspect bool, score int, reason string, win []int) *protocol.PropUpdate {
	s.emitted = true
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"yes":      detected,
			"detected": detected,
			"suspect":  suspect,
			"score":    score,
			"reason":   reason,
			"turns":    win,
		},
	}
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	if !s.emitted && len(s.turns) >= 4 {
		detected, score, reason, win, winIdx := evaluateSlidingTurns(s.turns)
		if detected {
			return s.emitWindow(score, reason, win, winIdx)
		}
		return s.emit(false, false, score, reason, win)
	}
	return nil
}

func lastFourSlice(turns []turnEntry) []int {
	out := make([]int, 0, 4)
	start := 0
	if len(turns) > 4 {
		start = len(turns) - 4
	}
	for _, t := range turns[start:] {
		out = append(out, t.bytes)
	}
	return out
}

// evaluateSlidingTurns scans all C->S aligned 4-turn windows (C1, S1, C2, S2) across Turns 0..12.
// This catches classic direct Trojan (window at i=0), Trojan after TLS 1.3 NewSessionTicket,
// and VMess/VLESS+WS/gRPC+TLS (inner TLS handshake at i=2..6 after WS Upgrade / gRPC SETTINGS).
func evaluateSlidingTurns(turns []turnEntry) (bool, int, string, []int, int) {
	if len(turns) < 4 {
		return false, 0, "normal", nil, -1
	}
	for i := 0; i+3 < len(turns); i++ {
		if turns[i].dir != pkganalyzer.DirClientToServer {
			continue
		}
		if turns[i+1].dir != pkganalyzer.DirServerToClient ||
			turns[i+2].dir != pkganalyzer.DirClientToServer ||
			turns[i+3].dir != pkganalyzer.DirServerToClient {
			continue
		}
		arr := [4]int{turns[i].bytes, turns[i+1].bytes, turns[i+2].bytes, turns[i+3].bytes}
		if det, sc, reason := evaluateTLSInTLSTurns(arr, turns[i+2].firstRec, turns[i+2].recCount); det {
			if i > 0 {
				reason = reason + "_delayed"
			}
			return true, sc, reason, arr[:], i
		}
	}
	return false, 0, "normal", nil, -1
}

// evaluateTLSInTLSTurns identifies the classic inner-TLS-handshake turn signature
// inside an outer TLS tunnel:
//   Turn 0 (C->S): Trojan/proxy header (~60-120B) + inner TLS ClientHello (~200-750B) => [220..1200]
//   Turn 1 (S->C): Inner TLS ServerHello + Certificate + Finished burst => [1400..8500]
//   Turn 2 (C->S): Inner TLS Client Finished / ChangeCipherSpec + first inner HTTP request
//   Turn 3 (S->C): Inner server response burst => [>= 120]
func evaluateTLSInTLSTurns(t [4]int, c2FirstRec, c2RecCount int) (detected bool, score int, reason string) {
	c1, s1, c2, s2 := t[0], t[1], t[2], t[3]

	// Primary signature: classic tightly bounded Turn-2 inner Finished / small GET.
	// Upper bound on c1 raised to 2200B to cover Post-Quantum X25519MLKEM768 inner ClientHellos.
	if c1 >= 240 && c1 <= 2200 && s1 >= 1600 && s1 <= 7200 && c2 >= 55 && c2 <= 240 && s2 >= 120 {
		score = 75
		reason = "tls_in_tls_handshake_turns"
		if c1 >= 300 && c1 <= 1900 && s1 >= 2200 && s1 <= 6200 && c2 >= 60 && c2 <= 210 {
			score = 90
		}
		return true, score, reason
	}

	// Dual-record Turn-2 signature: browsers with larger HTTP headers/cookies send
	// inner TLS 1.3 Client Finished (50..115B) as the first record of Turn 2,
	// immediately followed by a second ApplicationData record carrying the inner request.
	if c2RecCount >= 2 && c2FirstRec >= 50 && c2FirstRec <= 115 &&
		c1 >= 240 && c1 <= 2200 && s1 >= 1600 && s1 <= 7200 && c2 >= 130 && c2 <= 950 && s2 >= 120 {
		return true, 80, "tls_in_tls_dual_record_c2"
	}

	// Secondary signature: outer Finished coalesced with inner ClientHello.
	if c1 >= 220 && c1 <= 2400 && s1 >= 2400 && s1 <= 8800 && c2 >= 55 && c2 <= 220 && s2 >= 200 {
		return true, 70, "tls_in_tls_coalesced_turns"
	}
	return false, 0, "normal"
}

func hasChangeCipherSpec(data []byte) bool {
	for i := 0; i+6 <= len(data); i++ {
		if data[i] == tlsanalyzer.RecordChangeSpec && data[i+1] == 0x03 &&
			data[i+3] == 0x00 && data[i+4] == 0x01 && data[i+5] == 0x01 {
			return true
		}
	}
	return false
}
