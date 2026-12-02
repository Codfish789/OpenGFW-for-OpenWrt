// SPDX-License-Identifier: GPL-3.0-or-later

package mlscore

import (
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Analyzer is the Stage-2.5 ML protocol recognition module ("ml").
// It runs strictly AFTER Stage-1 parsers (dns, tls, quic, http) and Stage-2
// deterministic detectors, never alters forwarding inline in streaming mode,
// and emits pure protocol recognition + explicit abstain + audit-only novelty
// into PropertyBag["ml"] while leaving all business dispositions to Layer 2 / Layer 3.
type Analyzer struct {
	Bridge *ml.Bridge // Optional override; falls back to ml.DefaultBridge()
}

var (
	_ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)
	_ pkganalyzer.UDPAnalyzer = (*Analyzer)(nil)
)

func (a *Analyzer) Name() string   { return "ml" }
func (a *Analyzer) ByteLimit() int { return 0 } // Managed internally by 256-pkt / 60s window & early-release

func (a *Analyzer) bridge() *ml.Bridge {
	if a.Bridge != nil {
		return a.Bridge
	}
	return ml.DefaultBridge()
}

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &tcpStream{
		ctx:    ctx,
		bridge: a.bridge(),
	}
}

func (a *Analyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &udpStream{
		ctx:    ctx,
		bridge: a.bridge(),
	}
}

type tcpStream struct {
	ctx       pkganalyzer.Context
	bridge    *ml.Bridge
	extractor *ml.FlowFeatureExtractor
	disabled  bool
}

func captureNow(shared *pkganalyzer.SharedFlowState) time.Time {
	if shared != nil && !shared.Timing.LastPacketTime.IsZero() {
		return shared.Timing.LastPacketTime
	}
	return time.Now()
}

func (s *tcpStream) ensureInit(now time.Time) bool {
	if s.disabled {
		return false
	}
	if s.bridge == nil {
		s.disabled = true
		return false
	}
	cfg := s.bridge.Config()
	if cfg.Mode == pkgml.ModeOff {
		s.disabled = true
		return false
	}
	if s.ctx.Intel != nil {
		if s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
			s.disabled = true
			return false
		}
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			s.disabled = true
			return false
		}
		if matched, _ := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			s.disabled = true
			return false
		}
	}
	if s.extractor == nil {
		s.extractor = ml.NewFlowFeatureExtractor(s.ctx.Flow, s.ctx.Intel, s.ctx.Shared, now)
		if s.ctx.Flow.StreamID > 0 {
			s.bridge.RegisterStreamCallback(uint64(s.ctx.Flow.StreamID), func(pred pkgml.Prediction) {
				cfg := s.bridge.Config()
				applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, captureNow(s.ctx.Shared))
			})
		}
	}
	return true
}

func (s *tcpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || len(data) == 0 {
		return nil, skip != 0
	}
	now := captureNow(s.ctx.Shared)
	if !s.ensureInit(now) {
		return nil, true
	}
	win, ready := s.extractor.ObservePayload(dir, data, now)
	if !ready {
		return nil, s.extractor.IsExhausted()
	}
	upd := s.dispatchWindow(win, now)
	return upd, s.extractor.IsExhausted()
}

func (s *tcpStream) Close(_ bool) *protocol.PropUpdate {
	if s.bridge != nil && s.ctx.Flow.StreamID > 0 {
		s.bridge.UnregisterStreamCallback(uint64(s.ctx.Flow.StreamID))
	}
	if s.extractor == nil || s.bridge == nil {
		return nil
	}
	now := captureNow(s.ctx.Shared)
	req, hasFinal := s.extractor.Close(now)
	if !hasFinal || req == nil {
		return nil
	}
	cfg := s.bridge.Config()
	if cfg.Mode == pkgml.ModeRealtime {
		pred := s.bridge.InferRealtime(*req)
		return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: pred.ToProps(cfg.Shadow)}
	}
	s.bridge.SubmitStreaming(*req)
	return nil
}

func (s *tcpStream) dispatchWindow(win pkgml.WindowID, now time.Time) *protocol.PropUpdate {
	cfg := s.bridge.Config()
	useRealtime := cfg.Mode == pkgml.ModeRealtime || (cfg.Mode == pkgml.ModeHybrid && win == pkgml.WindowEarly)
	if useRealtime {
		req := s.extractor.BuildRequest(win, 1, now)
		pred := s.bridge.InferRealtime(req)
		applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, now)
		return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: pred.ToProps(cfg.Shadow)}
	}
	// Streaming mode: non-blocking async submission; zero forwarding latency!
	req := s.extractor.BuildRequest(win, 0, now)
	s.bridge.SubmitStreaming(req)
	return nil
}

func applyPostScore(ext *ml.FlowFeatureExtractor, bridge *ml.Bridge, pred pkgml.Prediction, earlyRelease bool, holdoutRate float64, now time.Time) {
	if ext == nil || bridge == nil {
		return
	}
	proxyScore := float32(0)
	if pred.Family.IsProxyFamily() {
		proxyScore = pred.Prob
	} else if pred.Status == pkgml.StatusNovel {
		proxyScore = 0.5
	}
	wasHoldout := ext.IsHoldoutProbe()
	released, isHoldout := ext.RecordLowScore(proxyScore, earlyRelease, holdoutRate, now)
	if released {
		bridge.RecordEarlyRelease(false)
	} else if isHoldout && !wasHoldout {
		bridge.RecordEarlyRelease(true)
	} else if wasHoldout && pred.Status == pkgml.StatusClassified && pred.Family.IsProxyFamily() {
		bridge.RecordHoldoutLateFlip()
	}
}

type udpStream struct {
	ctx           pkganalyzer.Context
	bridge        *ml.Bridge
	extractor     *ml.FlowFeatureExtractor
	exemptTracker fet.UDPExemptTracker
	disabled      bool
}

func (s *udpStream) ensureInit(now time.Time) bool {
	if s.disabled {
		return false
	}
	if s.bridge == nil {
		s.disabled = true
		return false
	}
	cfg := s.bridge.Config()
	if cfg.Mode == pkgml.ModeOff {
		s.disabled = true
		return false
	}
	if s.ctx.Intel != nil {
		if s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
			s.disabled = true
			return false
		}
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			s.disabled = true
			return false
		}
		if matched, _ := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			s.disabled = true
			return false
		}
	}
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 5353:
		s.disabled = true
		return false
	}
	if s.extractor == nil {
		s.extractor = ml.NewFlowFeatureExtractor(s.ctx.Flow, s.ctx.Intel, s.ctx.Shared, now)
		if s.ctx.Flow.StreamID > 0 {
			s.bridge.RegisterStreamCallback(uint64(s.ctx.Flow.StreamID), func(pred pkgml.Prediction) {
				cfg := s.bridge.Config()
				applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, captureNow(s.ctx.Shared))
			})
		}
	}
	return true
}

func (s *udpStream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	now := captureNow(s.ctx.Shared)
	if !s.ensureInit(now) {
		return nil, true
	}
	// Hard anti-FP exemption for verified 3-packet SRTP encrypted video & BitTorrent uTP.
	if _, exempt := s.exemptTracker.Track(payload); exempt {
		s.disabled = true
		return nil, true
	}
	win, ready := s.extractor.ObservePayload(dir, payload, now)
	if !ready {
		return nil, s.extractor.IsExhausted()
	}
	cfg := s.bridge.Config()
	useRealtime := cfg.Mode == pkgml.ModeRealtime || (cfg.Mode == pkgml.ModeHybrid && win == pkgml.WindowEarly)
	if useRealtime {
		req := s.extractor.BuildRequest(win, 1, now)
		pred := s.bridge.InferRealtime(req)
		applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, now)
		return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: pred.ToProps(cfg.Shadow)}, s.extractor.IsExhausted()
	}
	req := s.extractor.BuildRequest(win, 0, now)
	s.bridge.SubmitStreaming(req)
	return nil, s.extractor.IsExhausted()
}

func (s *udpStream) Close(_ bool) *protocol.PropUpdate {
	if s.bridge != nil && s.ctx.Flow.StreamID > 0 {
		s.bridge.UnregisterStreamCallback(uint64(s.ctx.Flow.StreamID))
	}
	if s.extractor == nil || s.bridge == nil {
		return nil
	}
	now := captureNow(s.ctx.Shared)
	req, hasFinal := s.extractor.Close(now)
	if !hasFinal || req == nil {
		return nil
	}
	cfg := s.bridge.Config()
	if cfg.Mode == pkgml.ModeRealtime {
		pred := s.bridge.InferRealtime(*req)
		return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: pred.ToProps(cfg.Shadow)}
	}
	s.bridge.SubmitStreaming(*req)
	return nil
}
