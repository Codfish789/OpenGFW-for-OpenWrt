// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package ml

import (
	"encoding/binary"
	"hash/fnv"
	"math"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	// Strict bidirectional application-payload packet window milestones.
	WindowEarlyPkts   = 6
	WindowMidPkts     = 20
	WindowStreamStep  = 32
	WindowMaxPkts     = 256
	WindowStreamTick  = 5 * time.Second
	WindowMaxDuration = 60 * time.Second

	// Dormant watch stub wake-up threshold after early release (64 KB burst in 5s).
	dormantWakeBytes = 64 * 1024
)

// FlowFeatureExtractor tracks one TCP or UDP flow's exact bidirectional application-payload
// packets, capture-point monotonic timestamps, 6x256B anonymized byte matrix, 64-step sequence
// tensor, and 64-dim TCP / 48-dim UDP tabular features (including 12 cheap 5-min endpoint stats).
type FlowFeatureExtractor struct {
	meta           protocol.FlowMeta
	intel          pkgintel.Hub
	shared         *pkganalyzer.SharedFlowState
	endpointHash   uint64
	subnetHash     uint64
	isTCP          bool
	openedRecorded bool

	// Monotonic capture-point timing anchors.
	firstPktTime  time.Time
	lastPktTime   time.Time
	lastC2STime   time.Time
	lastS2CTime   time.Time
	lastWindowTS  time.Time
	lastWindowPkt uint32

	// Strict bidirectional application-payload packet counters (len(payload) > 0 only!).
	payloadPkts  uint32
	clientBytes  uint64
	serverBytes  uint64
	turnCount    int
	lastDir      pkganalyzer.Direction
	hasLastDir   bool
	sameFlight   int
	maxFlight    int
	turnBytes    [4]float32
	turnIdx      int
	firstC2SApp  int
	sawC2S       bool
	sawS2C       bool
	udpFirstRTT  float64
	udpFirstSeen bool

	// Raw anonymized first 6 payload packets (256B each; freed right after W1!).
	sawPayloadBytes bool
	rawCount        uint16
	rawFreed        bool
	rawBytes        [pkgml.MaxRawPackets][pkgml.RawPacketBytes]byte

	// 64-step rolling sequence tensor + summary accumulators.
	seqLen       int
	seqFeats     [pkgml.MaxSeqSteps][pkgml.SeqStepDims]float32
	c2sIATs      []float64
	s2cIATs      []float64
	c2sLens      []float64
	s2cLens      []float64
	udpFirstByte map[byte]struct{}
	udpHdrRef    [4]byte
	udpHdrRefSet bool
	udpHdrMatch  int
	udpFixed0x40 int
	udpMod16     int
	entSum       float64
	popSum       float64
	printSum     float64
	chiSum       float64
	entCount     int

	// First-chunk cryptographic stats (for TCP Group C).
	firstCryptoDone bool
	firstBuf        []byte
	firstPayloadLen int
	firstPop        float64
	firstEnt        float64
	first6Print     float64
	firstPrintRatio float64
	firstMaxPrint   int
	firstChiSq      float64
	firstIsTLS      bool

	// Window emission & early-release + 5% shadow holdout state (protected by stateMu for async streaming callback).
	emittedW1          bool
	emittedW2          bool
	stateMu            sync.Mutex
	lowScoreRuns       int
	earlyReleased      bool
	holdoutProbe       bool
	holdoutEvaled      bool
	holdoutLateFlipped bool
	dormantWatchActive bool
	dormantBytesSince  uint64
	dormantLastCheck   time.Time
	wokeDeadline       time.Time // Extended streaming deadline after a late dormant-watch wakeup
	exhaustedByTime    bool
	closed             bool
}

// NewFlowFeatureExtractor initializes a per-flow multi-modal extractor.
func NewFlowFeatureExtractor(meta protocol.FlowMeta, hub pkgintel.Hub, shared *pkganalyzer.SharedFlowState, now time.Time) *FlowFeatureExtractor {
	if now.IsZero() {
		now = time.Now()
	}
	e := &FlowFeatureExtractor{
		meta:         meta,
		intel:        hub,
		shared:       shared,
		endpointHash: HashEndpoint(meta.SrcIP, meta.DstIP),
		subnetHash:   HashSubnet24(meta.SrcIP, meta.DstIP),
		isTCP:        meta.Proto == protocol.ProtoTCP,
		c2sIATs:      make([]float64, 0, 16),
		s2cIATs:      make([]float64, 0, 16),
		c2sLens:      make([]float64, 0, 16),
		s2cLens:      make([]float64, 0, 16),
	}
	if !e.isTCP {
		e.udpFirstByte = make(map[byte]struct{}, 8)
	}
	if hub != nil && meta.SrcIP != nil && meta.DstIP != nil {
		e.openedRecorded = true
		hub.RecordEndpointFlowStat(pkgintel.EndpointFlowUpdate{
			SrcIP:         meta.SrcIP,
			DstIP:         meta.DstIP,
			SrcPort:       meta.SrcPort,
			DstPort:       meta.DstPort,
			CrossRTTDelta: math.NaN(),
			IsOpening:     true,
			Now:           now,
		})
	}
	return e
}

// HashEndpoint produces a privacy-preserving FNV-64a identifier for (srcIP, dstIP).
func HashEndpoint(src, dst net.IP) uint64 {
	h := fnv.New64a()
	if src != nil {
		_, _ = h.Write(src.To16())
	}
	_, _ = h.Write([]byte{0xff})
	if dst != nil {
		_, _ = h.Write(dst.To16())
	}
	return h.Sum64()
}

// HashSubnet24 produces a privacy-preserving FNV-64a identifier for (srcIP, dst/24 or /48).
func HashSubnet24(src, dst net.IP) uint64 {
	h := fnv.New64a()
	if src != nil {
		_, _ = h.Write(src.To16())
	}
	_, _ = h.Write([]byte{0xfe})
	if dst != nil {
		if v4 := dst.To4(); v4 != nil {
			_, _ = h.Write(v4[:3])
		} else if v6 := dst.To16(); v6 != nil {
			_, _ = h.Write(v6[:6])
		}
	}
	return h.Sum64()
}

// ShouldHoldout deterministically samples a fraction of flows for the Shadow early-release
// holdout experiment (quantifying RAM saved vs late-activation recall lost).
func ShouldHoldout(streamID uint64, rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	// Deterministic splitmix64 mix on streamID so holdout assignment is reproducible.
	x := streamID + 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	x = x ^ (x >> 31)
	return float64(x%10000) < rate*10000.0
}

// RecordLowScore updates consecutive low-score tracking and returns (releasedNow, isHoldoutProbe).
// If earlyReleaseEnabled is true and 2 consecutive windows score below 0.03, the flow either
// enters early-release (activating a 32B dormant watch stub) or is retained as a Shadow holdout probe.
func (e *FlowFeatureExtractor) RecordLowScore(probProxy float32, earlyReleaseEnabled bool, holdoutRate float64, now time.Time) (releasedNow bool, holdout bool) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if probProxy < 0.03 {
		e.lowScoreRuns++
	} else {
		e.lowScoreRuns = 0
		return false, e.holdoutProbe
	}
	if !earlyReleaseEnabled || e.lowScoreRuns < 2 || e.earlyReleased {
		return false, e.holdoutProbe
	}
	if !e.holdoutEvaled {
		e.holdoutEvaled = true
		if ShouldHoldout(uint64(e.meta.StreamID), holdoutRate) {
			e.holdoutProbe = true
			return false, true
		}
	}
	if e.holdoutProbe {
		return false, true
	}
	e.earlyReleased = true
	e.freeRawBufferLocked()
	e.dormantWatchActive = true
	e.dormantBytesSince = 0
	e.dormantLastCheck = now
	return true, false
}

// IsHoldoutProbe reports whether this flow is retained as a Shadow early-release holdout sample.
func (e *FlowFeatureExtractor) IsHoldoutProbe() bool {
	e.stateMu.Lock()
	v := e.holdoutProbe
	e.stateMu.Unlock()
	return v
}

// MarkHoldoutLateFlipped records that a holdout probe flipped to proxy at most once per flow.
// Returns true only on the first transition so HoldoutLateFlips stays bounded by HoldoutProbedFlows.
func (e *FlowFeatureExtractor) MarkHoldoutLateFlipped() bool {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if !e.holdoutProbe || e.holdoutLateFlipped {
		return false
	}
	e.holdoutLateFlipped = true
	return true
}

// IsEarlyReleased reports whether this flow has released full ML state into dormant watch mode.
func (e *FlowFeatureExtractor) IsEarlyReleased() bool {
	e.stateMu.Lock()
	v := e.earlyReleased
	e.stateMu.Unlock()
	return v
}

// IsExhausted reports whether this flow has reached its ML observation limit (256 pkts / 60s)
// or been early-released WITHOUT an active dormant watch stub or holdout probe.
// Crucially, while dormantWatchActive is armed, the analyzer stays attached so a >=64KB burst
// within 5 seconds can genuinely wake up streaming inspection!
func (e *FlowFeatureExtractor) IsExhausted() bool {
	e.stateMu.Lock()
	er := e.earlyReleased
	hp := e.holdoutProbe
	dormant := e.dormantWatchActive
	closed := e.closed
	exTime := e.exhaustedByTime
	wokeDL := e.wokeDeadline
	e.stateMu.Unlock()
	if closed || exTime {
		return true
	}
	if er && !hp && !dormant {
		return true
	}
	if e.emittedW2 && !dormant {
		if e.payloadPkts >= WindowMaxPkts {
			return true
		}
		if wokeDL.IsZero() && !e.firstPktTime.IsZero() && e.lastPktTime.After(e.firstPktTime) && e.lastPktTime.Sub(e.firstPktTime) > WindowMaxDuration {
			return true
		}
		if !wokeDL.IsZero() && e.lastPktTime.After(wokeDL) {
			return true
		}
	}
	return false
}

func (e *FlowFeatureExtractor) freeRawBufferLocked() {
	if !e.rawFreed {
		clear(e.rawBytes[:])
		e.rawFreed = true
	}
}

// ObservePayload ingests ONE bidirectional application-payload packet (len(payload) > 0 strictly!).
// Pure TCP control packets (SYN/ACK/FIN/RST/0B) MUST NOT be passed here.
// Returns (windowID, shouldEmit) whenever W1(6), W2(20), or streaming W3..Wn triggers.
func (e *FlowFeatureExtractor) ObservePayload(dir pkganalyzer.Direction, payload []byte, captureTime time.Time) (pkgml.WindowID, bool) {
	if len(payload) == 0 {
		return 0, false
	}
	// Skip RFC 3948 1-byte NAT-T UDP keepalives (not application payload).
	if !e.isTCP && len(payload) == 1 && payload[0] == 0xFF {
		return 0, false
	}
	if captureTime.IsZero() {
		captureTime = time.Now()
	}

	// Handle closed state and Dormant Watch Stub under stateMu (race-free vs async callbacks).
	e.stateMu.Lock()
	if e.closed {
		e.stateMu.Unlock()
		return 0, false
	}
	if e.earlyReleased {
		if e.dormantWatchActive {
			if captureTime.Sub(e.dormantLastCheck) > WindowStreamTick {
				e.dormantBytesSince = 0
				e.dormantLastCheck = captureTime
			}
			e.dormantBytesSince += uint64(len(payload))
			if e.dormantBytesSince < dormantWakeBytes {
				e.stateMu.Unlock()
				return 0, false
			}
			// Burst spike detected -> wake flow back up into streaming inspection with a
			// fresh 30-second observation window even if the flow originally started >60s ago!
			e.earlyReleased = false
			e.lowScoreRuns = 0
			e.dormantWatchActive = false
			e.exhaustedByTime = false
			e.wokeDeadline = captureTime.Add(30 * time.Second)
		} else {
			e.stateMu.Unlock()
			return 0, false
		}
	}
	wokeDL := e.wokeDeadline
	e.stateMu.Unlock()

	if e.firstPktTime.IsZero() {
		e.firstPktTime = captureTime
		e.lastWindowTS = captureTime
	}
	// Enforce monotonic capture-point deltas (never negative even if wall clock shifts).
	iatMS := 0.0
	if !e.lastPktTime.IsZero() && captureTime.After(e.lastPktTime) {
		iatMS = float64(captureTime.Sub(e.lastPktTime).Microseconds()) / 1000.0
	}
	relMS := 0.0
	if captureTime.After(e.firstPktTime) {
		relMS = float64(captureTime.Sub(e.firstPktTime).Microseconds()) / 1000.0
	}
	expired := false
	if !wokeDL.IsZero() {
		expired = captureTime.After(wokeDL)
	} else {
		expired = relMS > float64(WindowMaxDuration.Milliseconds())
	}
	if expired && e.emittedW2 {
		// Advance lastPktTime and mark time-exhausted so IsExhausted() becomes reachable
		// and releases this extractor + streamCBs slot cleanly on long-lived flows.
		e.lastPktTime = captureTime
		e.stateMu.Lock()
		e.exhaustedByTime = true
		e.stateMu.Unlock()
		return 0, false
	}

	e.sawPayloadBytes = true
	e.payloadPkts++
	if e.shared != nil {
		e.shared.Timing.PayloadPkts = e.payloadPkts
		e.shared.Timing.BytesForwarded += uint64(len(payload))
	}

	// Track direction, turns, and per-direction IATs/lengths.
	if dir == pkganalyzer.DirClientToServer {
		e.sawC2S = true
		e.clientBytes += uint64(len(payload))
		if !e.lastC2STime.IsZero() && captureTime.After(e.lastC2STime) && len(e.c2sIATs) < 64 {
			e.c2sIATs = append(e.c2sIATs, float64(captureTime.Sub(e.lastC2STime).Microseconds())/1000.0)
		}
		e.lastC2STime = captureTime
		if len(e.c2sLens) < 64 {
			e.c2sLens = append(e.c2sLens, float64(len(payload)))
		}
		if e.firstC2SApp == 0 && e.payloadPkts >= 3 {
			e.firstC2SApp = len(payload)
		}
		if !e.isTCP && !e.udpFirstSeen {
			e.udpFirstSeen = true
		}
		if e.shared != nil && e.isTCP && e.shared.Timing.FirstAppClientTime.IsZero() {
			isTLSLike := e.firstIsTLS || e.shared.TLS.ClientHelloParsed || (len(payload) >= 3 && payload[0] == 0x16 && payload[1] == 0x03)
			if isTLSLike {
				// Skip tiny TLS 1.3 Client Finished/CCS control records (< 96B) so AppTurn1RTT
				// measures the genuine post-handshake application request -> response turn.
				if e.shared.TLS.ServerHelloParsed && len(payload) >= 96 {
					e.shared.Timing.FirstAppClientTime = captureTime
				}
			} else {
				// Non-TLS TCP (e.g. Shadowsocks-2022, VMess, Mieru): first C->S payload initiates Turn-1!
				e.shared.Timing.FirstAppClientTime = captureTime
			}
		}
	} else {
		e.sawS2C = true
		e.serverBytes += uint64(len(payload))
		if !e.lastS2CTime.IsZero() && captureTime.After(e.lastS2CTime) && len(e.s2cIATs) < 64 {
			e.s2cIATs = append(e.s2cIATs, float64(captureTime.Sub(e.lastS2CTime).Microseconds())/1000.0)
		}
		e.lastS2CTime = captureTime
		if len(e.s2cLens) < 64 {
			e.s2cLens = append(e.s2cLens, float64(len(payload)))
		}
		if !e.isTCP && e.udpFirstSeen && e.udpFirstRTT == 0 && captureTime.After(e.firstPktTime) {
			e.udpFirstRTT = float64(captureTime.Sub(e.firstPktTime).Microseconds()) / 1000.0
		}
		if e.shared != nil && e.isTCP && !e.shared.Timing.FirstAppClientTime.IsZero() && e.shared.Timing.FirstAppServerTime.IsZero() {
			dt := captureTime.Sub(e.shared.Timing.FirstAppClientTime)
			// Skip immediate sub-2ms TLS 1.3 NewSessionTicket (< 600B) emitted concurrently by server.
			isLikelyTicket := (e.firstIsTLS || e.shared.TLS.ServerHelloParsed) && len(payload) < 600 && dt < 2*time.Millisecond
			if dt > 0 && !isLikelyTicket {
				e.shared.Timing.FirstAppServerTime = captureTime
				e.shared.Timing.AppTurn1RTT = dt
			}
		}
	}

	if !e.hasLastDir {
		e.hasLastDir = true
		e.lastDir = dir
		e.sameFlight = 1
		e.maxFlight = 1
	} else if dir == e.lastDir {
		e.sameFlight++
		if e.sameFlight > e.maxFlight {
			e.maxFlight = e.sameFlight
		}
	} else {
		e.lastDir = dir
		e.turnCount++
		if e.turnIdx < 3 {
			e.turnIdx++
		}
		e.sameFlight = 1
	}
	if e.turnIdx < 4 {
		e.turnBytes[e.turnIdx] += float32(len(payload))
	}
	e.lastPktTime = captureTime

	// Capture anonymized first 6 payload packets (256B each; zero IP/port bytes!).
	e.stateMu.Lock()
	if !e.rawFreed && int(e.rawCount) < pkgml.MaxRawPackets {
		n := len(payload)
		if n > pkgml.RawPacketBytes {
			n = pkgml.RawPacketBytes
		}
		copy(e.rawBytes[e.rawCount][:n], payload[:n])
		e.rawCount++
	}
	e.stateMu.Unlock()

	// Capture TCP initial cryptographic stats on first C->S 256B.
	if e.isTCP && !e.firstCryptoDone && dir == pkganalyzer.DirClientToServer {
		if e.firstPayloadLen == 0 {
			e.firstPayloadLen = len(payload)
		}
		need := 256 - len(e.firstBuf)
		if need > 0 {
			take := len(payload)
			if take > need {
				take = need
			}
			e.firstBuf = append(e.firstBuf, payload[:take]...)
		}
		if len(e.firstBuf) >= 64 || e.payloadPkts >= 2 {
			m := fet.AnalyzeTCP(e.firstBuf)
			e.firstPop = m.PopCount
			e.firstEnt = m.ShannonEntropy
			if m.FirstSixPrintable {
				e.first6Print = 1.0
			}
			e.firstPrintRatio = m.PrintableRatio
			e.firstMaxPrint = m.MaxContigPrintable
			e.firstChiSq = chiSquareUniformity(e.firstBuf)
			e.firstIsTLS = len(e.firstBuf) >= 3 && e.firstBuf[0] == 0x16 && e.firstBuf[1] == 0x03
			e.firstCryptoDone = true
			e.firstBuf = nil
		}
	}

	// Per-packet entropy & UDP header invariants (first 12 packets).
	pktEnt := 0.0
	if e.payloadPkts <= 12 {
		sample := payload
		if len(sample) > 256 {
			sample = sample[:256]
		}
		pktEnt = tlsanalyzer.ShannonEntropy(sample)
		e.entSum += pktEnt
		e.chiSum += chiSquareUniformity(sample)
		if !e.isTCP {
			m := fet.AnalyzeUDP(sample)
			e.popSum += m.PopCount
			e.printSum += m.PrintableRatio
		}
		e.entCount++
	}
	if !e.isTCP && len(payload) >= 4 {
		e.udpFirstByte[payload[0]] = struct{}{}
		if (payload[0] & 0x40) != 0 {
			e.udpFixed0x40++
		}
		if len(payload)%16 == 0 {
			e.udpMod16++
		}
		if !e.udpHdrRefSet {
			copy(e.udpHdrRef[:], payload[:4])
			e.udpHdrRefSet = true
		} else {
			same := 0
			for i := 0; i < 4; i++ {
				if payload[i] == e.udpHdrRef[i] {
					same++
				}
			}
			e.udpHdrMatch += same
		}
	}

	// Append step to rolling 64-step sequence tensor.
	step := [pkgml.SeqStepDims]float32{
		signedLogLen(dir, len(payload)),
		float32(math.Log2(1.0 + iatMS*1000.0)),
		float32(math.Log2(1.0 + relMS*1000.0)),
		classifyRecordType(e.isTCP, payload),
		float32(e.sameFlight),
		float32(pktEnt),
		e.normRTTDelta(iatMS),
		float32(len(payload) % 16),
	}
	if e.seqLen < pkgml.MaxSeqSteps {
		e.seqFeats[e.seqLen] = step
		e.seqLen++
	} else {
		// Sliding ring shift for long-lived streaming windows (> 64 payload packets).
		copy(e.seqFeats[:pkgml.MaxSeqSteps-1], e.seqFeats[1:])
		e.seqFeats[pkgml.MaxSeqSteps-1] = step
	}

	// Evaluate strict window milestones: W1=6, W2=20, W3..Wn every 32 pkts or 5s.
	if !e.emittedW1 && e.payloadPkts >= WindowEarlyPkts {
		e.emittedW1 = true
		e.lastWindowTS = captureTime
		e.lastWindowPkt = e.payloadPkts
		return pkgml.WindowEarly, true
	}
	if !e.emittedW2 && e.payloadPkts >= WindowMidPkts {
		e.emittedW2 = true
		e.lastWindowTS = captureTime
		e.lastWindowPkt = e.payloadPkts
		return pkgml.WindowMid, true
	}
	if e.emittedW2 && e.payloadPkts <= WindowMaxPkts {
		if e.payloadPkts-e.lastWindowPkt >= WindowStreamStep || captureTime.Sub(e.lastWindowTS) >= WindowStreamTick {
			e.lastWindowTS = captureTime
			e.lastWindowPkt = e.payloadPkts
			return pkgml.WindowStream, true
		}
	}
	return 0, false
}

// ObservePacketMeta ingests ONE packet's authentic length, direction, and timestamp from
// payload-less metadata sources (e.g. CESNET PPI CSV or Zenodo packet-length traces).
// Unlike ObservePayload, it NEVER fabricates raw bytes, Shannon entropy, popcount, or TLS/QUIC
// headers, leaving unavailable payload-derived fields explicitly NaN (marked in missing_mask).
func (e *FlowFeatureExtractor) ObservePacketMeta(dir pkganalyzer.Direction, payloadLen int, captureTime time.Time) (pkgml.WindowID, bool) {
	if e.closed || payloadLen <= 0 {
		return 0, false
	}
	if captureTime.IsZero() {
		captureTime = time.Now()
	}
	if e.firstPktTime.IsZero() {
		e.firstPktTime = captureTime
		e.lastWindowTS = captureTime
	}
	iatMS := 0.0
	if !e.lastPktTime.IsZero() && captureTime.After(e.lastPktTime) {
		iatMS = float64(captureTime.Sub(e.lastPktTime).Microseconds()) / 1000.0
	}
	relMS := 0.0
	if captureTime.After(e.firstPktTime) {
		relMS = float64(captureTime.Sub(e.firstPktTime).Microseconds()) / 1000.0
	}
	if relMS > float64(WindowMaxDuration.Milliseconds()) && e.emittedW2 {
		e.lastPktTime = captureTime
		e.stateMu.Lock()
		e.exhaustedByTime = true
		e.stateMu.Unlock()
		return 0, false
	}

	e.payloadPkts++
	if e.shared != nil {
		e.shared.Timing.PayloadPkts = e.payloadPkts
		e.shared.Timing.BytesForwarded += uint64(payloadLen)
	}

	if dir == pkganalyzer.DirClientToServer {
		e.sawC2S = true
		e.clientBytes += uint64(payloadLen)
		if !e.lastC2STime.IsZero() && captureTime.After(e.lastC2STime) && len(e.c2sIATs) < 64 {
			e.c2sIATs = append(e.c2sIATs, float64(captureTime.Sub(e.lastC2STime).Microseconds())/1000.0)
		}
		e.lastC2STime = captureTime
		if len(e.c2sLens) < 64 {
			e.c2sLens = append(e.c2sLens, float64(payloadLen))
		}
		if e.firstC2SApp == 0 && e.payloadPkts >= 3 {
			e.firstC2SApp = payloadLen
		}
		if !e.isTCP && !e.udpFirstSeen {
			e.udpFirstSeen = true
		}
	} else {
		e.sawS2C = true
		e.serverBytes += uint64(payloadLen)
		if !e.lastS2CTime.IsZero() && captureTime.After(e.lastS2CTime) && len(e.s2cIATs) < 64 {
			e.s2cIATs = append(e.s2cIATs, float64(captureTime.Sub(e.lastS2CTime).Microseconds())/1000.0)
		}
		e.lastS2CTime = captureTime
		if len(e.s2cLens) < 64 {
			e.s2cLens = append(e.s2cLens, float64(payloadLen))
		}
		if !e.isTCP && e.udpFirstSeen && e.udpFirstRTT == 0 && captureTime.After(e.firstPktTime) {
			e.udpFirstRTT = float64(captureTime.Sub(e.firstPktTime).Microseconds()) / 1000.0
		}
	}

	if !e.hasLastDir {
		e.hasLastDir = true
		e.lastDir = dir
		e.sameFlight = 1
		e.maxFlight = 1
	} else if dir == e.lastDir {
		e.sameFlight++
		if e.sameFlight > e.maxFlight {
			e.maxFlight = e.sameFlight
		}
	} else {
		e.lastDir = dir
		e.turnCount++
		if e.turnIdx < 3 {
			e.turnIdx++
		}
		e.sameFlight = 1
	}
	if e.turnIdx < 4 {
		e.turnBytes[e.turnIdx] += float32(payloadLen)
	}
	e.lastPktTime = captureTime

	if !e.isTCP && payloadLen%16 == 0 {
		e.udpMod16++
	}

	step := [pkgml.SeqStepDims]float32{
		signedLogLen(dir, payloadLen),
		float32(math.Log2(1.0 + iatMS*1000.0)),
		float32(math.Log2(1.0 + relMS*1000.0)),
		0, // Record type unavailable without payload bytes
		float32(e.sameFlight),
		0, // Per-packet entropy unavailable without payload bytes
		e.normRTTDelta(iatMS),
		float32(payloadLen % 16),
	}
	if e.seqLen < pkgml.MaxSeqSteps {
		e.seqFeats[e.seqLen] = step
		e.seqLen++
	} else {
		copy(e.seqFeats[:pkgml.MaxSeqSteps-1], e.seqFeats[1:])
		e.seqFeats[pkgml.MaxSeqSteps-1] = step
	}

	if !e.emittedW1 && e.payloadPkts >= WindowEarlyPkts {
		e.emittedW1 = true
		e.lastWindowTS = captureTime
		e.lastWindowPkt = e.payloadPkts
		return pkgml.WindowEarly, true
	}
	if !e.emittedW2 && e.payloadPkts >= WindowMidPkts {
		e.emittedW2 = true
		e.lastWindowTS = captureTime
		e.lastWindowPkt = e.payloadPkts
		return pkgml.WindowMid, true
	}
	if e.emittedW2 && e.payloadPkts <= WindowMaxPkts {
		if e.payloadPkts-e.lastWindowPkt >= WindowStreamStep || captureTime.Sub(e.lastWindowTS) >= WindowStreamTick {
			e.lastWindowTS = captureTime
			e.lastWindowPkt = e.payloadPkts
			return pkgml.WindowStream, true
		}
	}
	return 0, false
}

// BuildRequest materializes a complete multi-modal FlowRequest for window win.
func (e *FlowFeatureExtractor) BuildRequest(win pkgml.WindowID, priority uint8, now time.Time) pkgml.FlowRequest {
	if now.IsZero() {
		now = time.Now()
	}
	e.stateMu.Lock()
	holdout := e.holdoutProbe
	rawAvailable := !e.rawFreed && e.rawCount > 0
	var rawCount uint16
	var rawCopy [pkgml.MaxRawPackets][pkgml.RawPacketBytes]byte
	if !e.rawFreed {
		rawCount = e.rawCount
		rawCopy = e.rawBytes
	}
	// Release 1.5 KB raw byte buffer right after W1 to keep per-flow RAM tiny.
	if win == pkgml.WindowEarly {
		e.freeRawBufferLocked()
	}
	e.stateMu.Unlock()

	var flags uint8
	if holdout {
		flags |= 1
	}
	if win == pkgml.WindowFinal {
		flags |= 2
	}
	if rawAvailable {
		flags |= 4
	}
	protoNum := uint8(17)
	if e.isTCP {
		protoNum = 6
	}
	req := pkgml.FlowRequest{
		StreamID:       uint64(e.meta.StreamID),
		EndpointHash:   e.endpointHash,
		SubnetHash:     e.subnetHash,
		TimestampNS:    uint64(now.UnixNano()),
		Proto:          protoNum,
		Window:         win,
		Priority:       priority,
		Flags:          flags,
		SeqLen:         uint16(e.seqLen),
		PayloadPkts:    e.payloadPkts,
		BytesForwarded: e.clientBytes + e.serverBytes,
		SeqFeats:       e.seqFeats,
		RawPktCount:    rawCount,
		RawBytes:       rawCopy,
	}
	if e.isTCP {
		e.fillTCPTabular(&req.TabFeats, now)
	} else {
		e.fillUDPTabular(&req.TabFeats, now)
	}
	return req
}

// Close marks flow completion, updates endpoint closing stats, and returns a final
// W_FINAL request if the flow ended before completing W1 or W2 (short-flow scoring!).
func (e *FlowFeatureExtractor) Close(now time.Time) (*pkgml.FlowRequest, bool) {
	e.stateMu.Lock()
	if e.closed {
		e.stateMu.Unlock()
		return nil, false
	}
	e.closed = true
	e.stateMu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	isShort := e.payloadPkts < WindowMidPkts
	if e.intel != nil && e.openedRecorded {
		sni := ""
		crossDelta := math.NaN()
		if e.shared != nil {
			if e.isTCP {
				sni = e.shared.TLS.SNI
				if e.shared.Timing.TCPRTT > 0 && e.shared.Timing.AppTurn1RTT > 0 {
					crossDelta = float64(e.shared.Timing.AppTurn1RTT-e.shared.Timing.TCPRTT) / float64(time.Millisecond)
				}
			} else {
				sni = e.shared.QUIC.SNI
			}
		}
		e.intel.RecordEndpointFlowStat(pkgintel.EndpointFlowUpdate{
			SrcIP:         e.meta.SrcIP,
			DstIP:         e.meta.DstIP,
			SrcPort:       e.meta.SrcPort,
			DstPort:       e.meta.DstPort,
			SNI:           sni,
			ClientBytes:   e.clientBytes,
			ServerBytes:   e.serverBytes,
			CrossRTTDelta: crossDelta,
			IsShortFlow:   isShort,
			IsClosing:     true,
			Now:           now,
		})
	}
	// Short-flow scoring: if flow closed with >= 2 payload packets before reaching W2,
	// emit W_FINAL using all observed evidence instead of silently dropping it!
	e.stateMu.Lock()
	earlyRel := e.earlyReleased
	e.stateMu.Unlock()
	if e.payloadPkts >= 2 && !e.emittedW2 && !earlyRel {
		req := e.BuildRequest(pkgml.WindowFinal, 0, now)
		e.stateMu.Lock()
		e.freeRawBufferLocked()
		e.stateMu.Unlock()
		return &req, true
	}
	e.stateMu.Lock()
	e.freeRawBufferLocked()
	e.stateMu.Unlock()
	return nil, false
}

func (e *FlowFeatureExtractor) fillTCPTabular(f *[pkgml.MaxTabularDims]float32, now time.Time) {
	nan32 := float32(math.NaN())
	for i := range f {
		f[i] = nan32
	}
	// Group A: Cross-Layer RTT & Timing [0..11]
	tRTT := math.NaN()
	oRTT := math.NaN()
	aRTT := math.NaN()
	if e.shared != nil {
		if e.shared.Timing.TCPRTT > 0 {
			tRTT = float64(e.shared.Timing.TCPRTT.Microseconds()) / 1000.0
		}
		if e.shared.TLS.HandshakeRTT > 0 {
			oRTT = float64(e.shared.TLS.HandshakeRTT.Microseconds()) / 1000.0
		}
		if e.shared.Timing.AppTurn1RTT > 0 {
			aRTT = float64(e.shared.Timing.AppTurn1RTT.Microseconds()) / 1000.0
		}
	}
	f[0] = float32(tRTT)
	f[1] = float32(oRTT)
	f[2] = float32(aRTT)
	if !math.IsNaN(tRTT) && tRTT > 0.1 {
		if !math.IsNaN(oRTT) {
			f[3] = float32(oRTT / tRTT)
		}
		if !math.IsNaN(aRTT) {
			f[4] = float32(aRTT / tRTT)
			f[5] = float32(aRTT - tRTT)
		}
	}
	f[6] = float32(percentile(e.c2sIATs, 0.50))
	f[7] = float32(percentile(e.s2cIATs, 0.50))
	f[8] = float32(stdDev(e.c2sIATs))
	f[9] = float32(stdDev(e.s2cIATs))
	f[10] = float32(e.turnCount)
	if !e.firstPktTime.IsZero() && e.lastPktTime.After(e.firstPktTime) {
		f[11] = float32(e.lastPktTime.Sub(e.firstPktTime).Microseconds()) / 1000.0
	} else {
		f[11] = 0
	}

	// Group B: Sequence & Burst Stats [12..29]
	f[12], f[13], f[14], f[15] = e.turnBytes[0], e.turnBytes[1], e.turnBytes[2], e.turnBytes[3]
	if e.turnBytes[1] > 0 {
		f[16] = e.turnBytes[0] / e.turnBytes[1]
	}
	if e.turnBytes[3] > 0 {
		f[17] = e.turnBytes[2] / e.turnBytes[3]
	}
	postHS := 0
	smallRec, mtuRec := 0, 0
	if e.shared != nil && len(e.shared.TLS.PostHSRecords) > 0 {
		postHS = len(e.shared.TLS.PostHSRecords)
		for _, r := range e.shared.TLS.PostHSRecords {
			if r.Length >= 45 && r.Length <= 185 {
				smallRec++
			}
			if r.Length >= 1150 && r.Length <= 1460 {
				mtuRec++
			}
		}
	}
	f[19] = float32(mean(e.c2sLens))
	f[20] = float32(stdDev(e.c2sLens))
	f[21] = float32(mean(e.s2cLens))
	f[22] = float32(stdDev(e.s2cLens))
	if e.sawPayloadBytes {
		f[18] = float32(postHS)
		if postHS > 0 {
			sr := float32(smallRec) / float32(postHS)
			mr := float32(mtuRec) / float32(postHS)
			f[23] = sr
			f[24] = mr
			f[25] = 4.0 * sr * mr // Bimodal XUDP score peaks when both small & MTU records coexist
		} else {
			f[23], f[24], f[25] = 0, 0, 0
		}
	}
	f[26] = float32(e.maxFlight)
	if e.serverBytes > 0 {
		f[27] = float32(float64(e.clientBytes) / float64(e.serverBytes))
	} else {
		f[27] = float32(e.clientBytes)
	}
	f[28] = float32(e.firstC2SApp)
	f[29] = float32(e.payloadPkts)

	// Group C: Payload Cryptography [30..37]
	if e.firstCryptoDone {
		f[30] = float32(e.firstPop)
		f[31] = float32(e.firstEnt)
		f[32] = float32(e.first6Print)
		f[33] = float32(e.firstPrintRatio)
		f[34] = float32(e.firstMaxPrint)
		f[35] = float32(e.firstChiSq)
		f[36] = bool32(e.firstIsTLS)
		f[37] = float32(e.firstPayloadLen)
	}

	// Group D: Stage-1 Shared TLS Structure [38..47]
	sni := ""
	if e.shared != nil && e.shared.TLS.ClientHelloParsed {
		st := &e.shared.TLS
		sni = st.SNI
		f[38] = bool32(st.TLS13)
		f[39] = bool32(st.ServerTLS13)
		f[40] = bool32(len(st.SessionID) == 32)
		f[41] = float32(st.SessionIDEntropy)
		f[42] = bool32(st.ServerSessionEcho)
		f[43] = bool32(st.HasECH)
		f[44] = bool32(hasExt(st.Extensions, 0x0029)) // PSK
		f[45] = float32(st.ServerCertFlightBytes)
		f[46] = float32(st.ExtCount)
		f[47] = float32(st.CipherCount)
	}

	// Group E: First-Hop Gateway Context + 12 Cheap 5-Min Endpoint Aggregates [48..63]
	// Leave context & endpoint stats explicitly NaN when IntelHub is absent (e.g. payload-less CSVs).
	f[51] = float32(dstPortBucket(e.meta.DstPort))
	if e.intel != nil {
		f[48] = float32(e.sniConsistencyCode(sni))
		f[49] = bool32(e.intel.IsKnownCDN(e.meta.DstIP))
		f[50] = bool32(e.intel.IsDomesticCN(e.meta.DstIP))
		ep := e.intel.GetEndpointStats(e.meta.SrcIP, e.meta.DstIP, now)
		f[52] = float32(ep.ConnCount5m)
		f[53] = float32(ep.ConcurrentCount)
		f[54] = float32(ep.DistinctDstPorts5m)
		f[55] = float32(ep.DistinctSrcPorts5m)
		f[56] = float32(ep.Subnet24DstIPs5m)
		f[57] = float32(ep.SNIDiversity5m)
		f[58] = float32(ep.DuplexAsymPairs5m)
		f[59] = float32(ep.RTTDeltaMean5m)
		f[60] = float32(ep.RTTDeltaStd5m)
		f[61] = float32(ep.RuleSuspectHits5m)
		f[62] = float32(ep.ByteRatio5m)
		f[63] = float32(ep.ShortLongMix5m)
	}
}

func (e *FlowFeatureExtractor) fillUDPTabular(f *[pkgml.MaxTabularDims]float32, now time.Time) {
	nan32 := float32(math.NaN())
	for i := range f {
		f[i] = nan32
	}
	// Group A: Timing & RTT [0..9]
	if e.udpFirstRTT > 0 {
		f[0] = float32(e.udpFirstRTT)
	}
	f[1] = float32(percentile(e.c2sIATs, 0.50))
	f[2] = float32(percentile(e.c2sIATs, 0.90))
	f[3] = float32(stdDev(e.c2sIATs))
	f[4] = float32(percentile(e.s2cIATs, 0.50))
	f[5] = float32(stdDev(e.s2cIATs))
	durMS := 0.0
	if !e.firstPktTime.IsZero() && e.lastPktTime.After(e.firstPktTime) {
		durMS = float64(e.lastPktTime.Sub(e.firstPktTime).Microseconds()) / 1000.0
	}
	if durMS > 1.0 {
		f[6] = float32(float64(e.payloadPkts) / (durMS / 1000.0))
	} else {
		f[6] = float32(e.payloadPkts)
	}
	if e.payloadPkts > 1 {
		f[7] = float32(e.turnCount) / float32(e.payloadPkts-1)
	} else {
		f[7] = 0
	}
	f[8] = bool32(e.sawC2S && e.sawS2C)
	f[9] = float32(durMS)

	// Group B: Packet Length & MTU Profile [10..21]
	for i := 0; i < 6; i++ {
		if i < e.seqLen {
			f[10+i] = e.seqFeats[i][0]
		}
	}
	allLens := make([]float64, 0, len(e.c2sLens)+len(e.s2cLens))
	allLens = append(allLens, e.c2sLens...)
	allLens = append(allLens, e.s2cLens...)
	largeCnt, smallCnt := 0, 0
	minL, maxL := math.MaxFloat64, 0.0
	for _, l := range allLens {
		if l >= 1100 {
			largeCnt++
		}
		if l <= 200 {
			smallCnt++
		}
		if l < minL {
			minL = l
		}
		if l > maxL {
			maxL = l
		}
	}
	f[16] = float32(mean(allLens))
	f[17] = float32(stdDev(allLens))
	f[18] = float32(maxL)
	if len(allLens) > 0 {
		f[19] = float32(minL)
		f[20] = float32(largeCnt) / float32(len(allLens))
		f[21] = float32(smallCnt) / float32(len(allLens))
	}

	// Group C: Entropy & Header Invariants [22..29]
	if e.entCount > 0 {
		f[22] = float32(e.entSum / float64(e.entCount))
		f[23] = float32(e.popSum / float64(e.entCount))
		f[24] = float32(e.printSum / float64(e.entCount))
		f[29] = float32(e.chiSum / float64(e.entCount))
	}
	if e.payloadPkts > 0 {
		f[28] = float32(e.udpMod16) / float32(e.payloadPkts)
		if e.sawPayloadBytes {
			f[25] = float32(e.udpFixed0x40) / float32(e.payloadPkts)
			f[26] = float32(len(e.udpFirstByte)) / float32(e.payloadPkts)
		}
	}
	if e.sawPayloadBytes && e.payloadPkts > 1 {
		f[27] = float32(e.udpHdrMatch) / float32(4*(e.payloadPkts-1))
	}

	// Group D: Stage-1 Shared QUIC Structure [30..35]
	// Leave explicitly NaN when payload bytes were unavailable.
	sni := ""
	if e.sawPayloadBytes {
		if e.shared != nil && e.shared.QUIC.InitialDecrypted {
			sq := &e.shared.QUIC
			sni = sq.SNI
			f[30] = 1
			f[31] = bool32(sq.ClientHelloParsed)
			f[32] = bool32(sq.HasDatagram)
			f[33] = float32(sq.MaxDatagramSize)
			f[34] = bool32(sq.DisableMigration)
			nonH3 := false
			for _, a := range sq.ALPN {
				if a != "h3" && a != "h3-29" && a != "h3-32" {
					nonH3 = true
					break
				}
			}
			f[35] = bool32(nonH3)
		} else {
			f[30], f[31], f[32], f[33], f[34], f[35] = 0, 0, 0, 0, 0, 0
		}
	}

	// Group E: First-Hop Gateway Context + Cheap 5-Min Endpoint Aggregates [36..47]
	f[39] = float32(dstPortBucket(e.meta.DstPort))
	if e.intel != nil {
		f[36] = float32(e.sniConsistencyCode(sni))
		f[37] = bool32(e.intel.IsKnownCDN(e.meta.DstIP))
		f[38] = bool32(e.intel.IsDomesticCN(e.meta.DstIP))
		ep := e.intel.GetEndpointStats(e.meta.SrcIP, e.meta.DstIP, now)
		f[40] = float32(ep.ConnCount5m)
		f[41] = float32(ep.ConcurrentCount)
		f[42] = float32(ep.DistinctDstPorts5m)
		f[43] = float32(ep.DistinctSrcPorts5m)
		f[44] = float32(ep.Subnet24DstIPs5m)
		f[45] = float32(ep.RuleSuspectHits5m)
		f[46] = float32(ep.ByteRatio5m)
		// Normalized P2P fan-out score in [0, 1]: counts distinct remote /24 (IPv4) or /56 (IPv6)
		// peer subnets contacted by this LAN client in the last 5 minutes (0 for <=2 subnets, 1 for >=8).
		peerSubnets := ep.Subnet24DstIPs5m
		if fanoutReader, ok := e.intel.(pkgintel.ClientPeerFanoutReader); ok {
			peerSubnets = fanoutReader.GetClientPeerSubnets24(e.meta.SrcIP, now)
		}
		fanout := float64(peerSubnets-2) / 6.0
		if fanout < 0 {
			fanout = 0
		} else if fanout > 1 {
			fanout = 1
		}
		f[47] = float32(fanout)
	}
}

func (e *FlowFeatureExtractor) sniConsistencyCode(sni string) int {
	if e.intel == nil || sni == "" {
		return 1 // unknown
	}
	res, _ := pkgintel.VerifySNIForClient(e.intel, sni, e.meta.DstIP, e.meta.SrcIP)
	switch res {
	case pkgintel.SNIConsistent:
		return 0
	case pkgintel.SNIBareIP:
		return 2
	case pkgintel.SNIMismatch:
		return 3
	default:
		return 1
	}
}

func (e *FlowFeatureExtractor) normRTTDelta(iatMS float64) float32 {
	if e.shared == nil || e.shared.Timing.TCPRTT <= 0 {
		return 0
	}
	baseMS := float64(e.shared.Timing.TCPRTT.Microseconds()) / 1000.0
	if baseMS < 0.5 {
		baseMS = 0.5
	}
	return float32(iatMS / baseMS)
}

func signedLogLen(dir pkganalyzer.Direction, n int) float32 {
	v := float32(math.Log2(1.0 + float64(n)))
	if dir == pkganalyzer.DirServerToClient {
		return -v
	}
	return v
}

func classifyRecordType(isTCP bool, p []byte) float32 {
	if len(p) == 0 {
		return 0
	}
	if isTCP {
		if len(p) >= 3 && p[1] == 0x03 && p[2] <= 0x04 {
			switch p[0] {
			case 0x16:
				return 1 // TLS Handshake
			case 0x14:
				return 2 // TLS CCS
			case 0x17:
				return 3 // TLS AppData
			case 0x15:
				return 4 // TLS Alert
			}
		}
		return 0
	}
	if (p[0] & 0xC0) == 0xC0 {
		return 1 // QUIC Long Header
	}
	if (p[0] & 0xC0) == 0x40 {
		return 2 // QUIC Short Header
	}
	return 0
}

func dstPortBucket(p uint16) int {
	switch p {
	case 443:
		return 1
	case 80, 8080:
		return 2
	case 53, 123, 500, 853, 1701, 4500:
		return 3
	case 8443, 2053, 2083, 2087, 2096:
		return 4
	default:
		if p < 1024 {
			return 5
		}
		return 6
	}
}

func bool32(b bool) float32 {
	if b {
		return 1
	}
	return 0
}

func hasExt(exts []uint16, target uint16) bool {
	for _, x := range exts {
		if x == target {
			return true
		}
	}
	return false
}

func chiSquareUniformity(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	exp := float64(len(b)) / 256.0
	var chi float64
	for _, c := range counts {
		d := float64(c) - exp
		chi += (d * d) / exp
	}
	return chi
}

func mean(xs []float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	return sum / float64(len(xs))
}

func stdDev(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	m := mean(xs)
	var sum float64
	for _, x := range xs {
		d := x - m
		sum += d * d
	}
	return math.Sqrt(sum / float64(len(xs)-1))
}

func percentile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	cp := append([]float64(nil), xs...)
	sort.Float64s(cp)
	idx := int(math.Round(q * float64(len(cp)-1)))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// ComputeStreamEndHash is used for reproducible flow-atomic group splitting in offline extraction.
func ComputeFlowUID(meta protocol.FlowMeta) uint64 {
	h := fnv.New64a()
	var buf [12]byte
	binary.LittleEndian.PutUint64(buf[:8], uint64(meta.StreamID))
	binary.LittleEndian.PutUint16(buf[8:10], meta.SrcPort)
	binary.LittleEndian.PutUint16(buf[10:12], meta.DstPort)
	_, _ = h.Write(buf[:])
	if meta.SrcIP != nil {
		_, _ = h.Write(meta.SrcIP.To16())
	}
	if meta.DstIP != nil {
		_, _ = h.Write(meta.DstIP.To16())
	}
	return h.Sum64()
}
