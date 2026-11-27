// SPDX-License-Identifier: GPL-3.0-or-later

package trojan

import (
	"encoding/binary"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxObserveBytes = 256 * 1024
	maxTurns        = 5
)

// Analyzer detects TLS-in-TLS nested encrypted proxy tunnels (Trojan, VMess+TLS,
// VLESS+WS+TLS without Vision padding) by inspecting post-handshake TLS
// ApplicationData turn-length signatures characteristic of an inner TLS handshake
// inside an already established outer TLS session.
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

func (t *tlsRecordTracker) consume(data []byte) int {
	total := 0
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
		if ct < 0x14 || ct > 0x17 || t.hdr[1] != 0x03 || t.hdr[2] > 0x04 {
			// Framing out of sync; count remaining segment bytes once without double-counting.
			total += 5 + len(data)
			break
		}
		recLen := int(binary.BigEndian.Uint16(t.hdr[3:5]))
		if recLen == 0 || recLen > 18432 {
			total += len(data)
			break
		}
		t.inApp = (ct == tlsanalyzer.RecordAppData)
		t.rem = recLen
	}
	return total
}

type stream struct {
	ctx        pkganalyzer.Context
	first      bool
	initBuf    [5]byte
	initLen    int
	outerDone  bool
	counting   bool
	emitted    bool
	lastDir    pkganalyzer.Direction
	turnCount  int
	turns      [maxTurns]int
	c2FirstRec int
	c2RecCount int
	s2cSawApp  bool
	cTrack     tlsRecordTracker
	sTrack     tlsRecordTracker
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
		// Buffer split initial TCP ClientHello record headers (anti-evasion against 1..4B TCP splitting).
		need := 5 - s.initLen
		if len(data) < need {
			copy(s.initBuf[s.initLen:], data)
			s.initLen += len(data)
			return nil, false
		}
		copy(s.initBuf[s.initLen:], data[:need])
		s.initLen = 5
		s.first = false

		// Must start with a valid client TLS Handshake record.
		if s.initBuf[0] != tlsanalyzer.RecordHandshake || s.initBuf[1] != 0x03 || s.initBuf[2] > 0x04 {
			return nil, true
		}
		if s.ctx.Intel != nil && (s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) || s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP) || s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP)) {
			return nil, true
		}
		if s.ctx.Intel != nil {
			if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
				return nil, true
			}
		}
	}

	// Track transition from outer TLS handshake into encrypted application data.
	if !s.counting {
		if dir == pkganalyzer.DirServerToClient && hasAppDataRecord(data) {
			s.s2cSawApp = true
		}
		if dir == pkganalyzer.DirClientToServer && (hasChangeCipherSpec(data) || (s.s2cSawApp && hasAppDataRecord(data))) {
			s.outerDone = true
			// Start counting post-handshake application data bursts after client Finished/CCS.
			appBytes := s.cTrack.consume(data)
			if appBytes > 80 {
				s.counting = true
				s.lastDir = dir
				s.turns[0] = appBytes
				s.turnCount = 1
			}
			return nil, false
		}
		if s.outerDone && dir == pkganalyzer.DirClientToServer && hasAppDataRecord(data) {
			s.counting = true
			s.lastDir = dir
			s.turns[0] = s.cTrack.consume(data)
			s.turnCount = 1
			return nil, false
		}
		return nil, false
	}

	// Accumulate directional burst lengths with TLS record framing (avoids MTU double-counting).
	var appBytes int
	if dir == pkganalyzer.DirClientToServer {
		appBytes = s.cTrack.consume(data)
	} else {
		appBytes = s.sTrack.consume(data)
	}
	if appBytes == 0 {
		return nil, false
	}
	if dir == s.lastDir {
		s.turns[s.turnCount-1] += appBytes
		if s.turnCount == 3 {
			s.c2RecCount++
		}
		// Allow Turn 3 (S2) to accumulate across multiple TLS records (e.g., headers + body / NewSessionTicket).
		if s.turnCount == 4 {
			if detected, score, reason := evaluateTLSInTLSTurns(s.turns, s.c2FirstRec, s.c2RecCount); detected {
				return s.emit(detected, score, reason), true
			}
		}
		return nil, false
	}

	// Direction flipped -> advance turn.
	s.lastDir = dir
	if s.turnCount == 4 {
		// Turn 3 (S2) has now finished; emit final verdict.
		detected, score, reason := evaluateTLSInTLSTurns(s.turns, s.c2FirstRec, s.c2RecCount)
		return s.emit(detected, score, reason), true
	}
	if s.turnCount < maxTurns {
		s.turns[s.turnCount] = appBytes
		s.turnCount++
		if s.turnCount == 3 {
			s.c2FirstRec = appBytes
			s.c2RecCount = 1
		}
	}
	if s.turnCount == 4 {
		if detected, score, reason := evaluateTLSInTLSTurns(s.turns, s.c2FirstRec, s.c2RecCount); detected {
			return s.emit(detected, score, reason), true
		}
	}
	return nil, false
}

func (s *stream) emit(detected bool, score int, reason string) *protocol.PropUpdate {
	s.emitted = true
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"yes":      detected,
			"detected": detected,
			"score":    score,
			"reason":   reason,
			"turns":    s.turns[:4],
		},
	}
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	if !s.emitted && s.turnCount >= 4 {
		detected, score, reason := evaluateTLSInTLSTurns(s.turns, s.c2FirstRec, s.c2RecCount)
		return s.emit(detected, score, reason)
	}
	return nil
}

// evaluateTLSInTLSTurns identifies the classic inner-TLS-handshake turn signature
// inside an outer TLS tunnel:
//   Turn 0 (C->S): Trojan/proxy header (~60-120B) + inner TLS ClientHello (~200-750B) => [220..1200]
//   Turn 1 (S->C): Inner TLS ServerHello + Certificate + Finished burst => [1400..8500]
//   Turn 2 (C->S): Inner TLS Client Finished / ChangeCipherSpec + first inner HTTP request
//   Turn 3 (S->C): Inner server response burst => [>= 100]
func evaluateTLSInTLSTurns(t [maxTurns]int, c2FirstRec, c2RecCount int) (detected bool, score int, reason string) {
	c1, s1, c2, s2 := t[0], t[1], t[2], t[3]

	// Primary signature: classic tightly bounded Turn-2 inner Finished / small GET.
	if c1 >= 240 && c1 <= 1000 && s1 >= 1600 && s1 <= 7200 && c2 >= 55 && c2 <= 240 && s2 >= 120 {
		score = 75
		reason = "tls_in_tls_handshake_turns"
		if c1 >= 300 && c1 <= 850 && s1 >= 2200 && s1 <= 6200 && c2 >= 60 && c2 <= 210 {
			score = 90
		}
		return true, score, reason
	}

	// Dual-record Turn-2 signature: browsers with larger HTTP headers/cookies send
	// inner TLS 1.3 Client Finished (50..115B) as the first record of Turn 2,
	// immediately followed by a second ApplicationData record carrying the inner request.
	if c2RecCount >= 2 && c2FirstRec >= 50 && c2FirstRec <= 115 &&
		c1 >= 240 && c1 <= 1050 && s1 >= 1600 && s1 <= 7200 && c2 >= 130 && c2 <= 950 && s2 >= 120 {
		return true, 80, "tls_in_tls_dual_record_c2"
	}

	// Secondary signature: outer Finished coalesced with inner ClientHello.
	if c1 >= 220 && c1 <= 1350 && s1 >= 2400 && s1 <= 8800 && c2 >= 55 && c2 <= 220 && s2 >= 200 {
		return true, 70, "tls_in_tls_coalesced_turns"
	}
	return false, 0, "normal"
}

func hasChangeCipherSpec(data []byte) bool {
	for i := 0; i+6 <= len(data); i++ {
		if data[i] == tlsanalyzer.RecordChangeSpec && data[i+1] == 0x03 &&
			(data[i+2] == 0x03 || data[i+2] == 0x01) &&
			data[i+3] == 0x00 && data[i+4] == 0x01 && data[i+5] == 0x01 {
			return true
		}
	}
	return false
}

func hasAppDataRecord(data []byte) bool {
	return sumAppDataPayload(data) > 0
}

func sumAppDataPayload(data []byte) int {
	total := 0
	pos := 0
	for pos+5 <= len(data) {
		ct := data[pos]
		if ct < 0x14 || ct > 0x17 || data[pos+1] != 0x03 || data[pos+2] > 0x04 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 || recLen > 18432 {
			break
		}
		if ct == tlsanalyzer.RecordAppData {
			total += recLen
		}
		if pos+5+recLen > len(data) {
			break
		}
		pos += 5 + recLen
	}
	return total
}
