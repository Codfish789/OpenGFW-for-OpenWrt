// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package mlscore

import (
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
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
	if shared != nil {
		if ts := shared.GetLastPacketTime(); !ts.IsZero() {
			return ts
		}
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
		if s.ctx.Flow.StreamID > 0 && (cfg.Mode == pkgml.ModeStreaming || cfg.Mode == pkgml.ModeHybrid) {
			s.bridge.RegisterStreamCallback(uint64(s.ctx.Flow.StreamID), func(pred pkgml.Prediction) {
				cfg := s.bridge.Config()
				applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, captureNow(s.ctx.Shared))
			})
		}
	}
	return true
}

func (s *tcpStream) finalizeDone(now time.Time) {
	s.cleanupCallback()
	if s.extractor != nil {
		_, _ = s.extractor.Close(now)
	}
}

func (s *tcpStream) cleanupCallback() {
	if s.bridge != nil && s.ctx.Flow.StreamID > 0 {
		s.bridge.UnregisterStreamCallback(uint64(s.ctx.Flow.StreamID))
	}
}

func (s *tcpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || len(data) == 0 {
		if skip != 0 {
			s.finalizeDone(captureNow(s.ctx.Shared))
		}
		return nil, skip != 0
	}
	now := captureNow(s.ctx.Shared)
	if !s.ensureInit(now) {
		return nil, true
	}
	win, ready := s.extractor.ObservePayload(dir, data, now)
	if !ready {
		done := s.extractor.IsExhausted()
		if done {
			s.finalizeDone(now)
		}
		return nil, done
	}
	upd := s.dispatchWindow(win, now)
	done := s.extractor.IsExhausted()
	if done {
		s.finalizeDone(now)
	}
	return upd, done
}

func (s *tcpStream) Close(_ bool) *protocol.PropUpdate {
	s.cleanupCallback()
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
		return s.handleRealtimePrediction(cfg, pred)
	}
	s.bridge.SubmitStreaming(*req)
	return nil
}

func (s *tcpStream) handleRealtimePrediction(cfg config.MLConfig, pred pkgml.Prediction) *protocol.PropUpdate {
	// Shadow, degraded/fallback, and open-set Novel predictions are strictly audit-only and
	// MUST NEVER enter PropertyBag["ml"] where custom expressions could trigger enforcement.
	// Explicit Abstain is dropped cleanly without writing stale properties into PropertyBag["ml"].
	if pred.Status == pkgml.StatusAbstain {
		if cfg.Shadow {
			s.bridge.EmitShadowObservation(pred)
		}
		return nil
	}
	if cfg.Shadow || pred.Degraded || pred.Status == pkgml.StatusNovel {
		s.bridge.EmitShadowObservation(pred)
		return nil
	}
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: pred.ToProps(false)}
}

func (s *tcpStream) dispatchWindow(win pkgml.WindowID, now time.Time) *protocol.PropUpdate {
	cfg := s.bridge.Config()
	useRealtime := cfg.Mode == pkgml.ModeRealtime || (cfg.Mode == pkgml.ModeHybrid && win == pkgml.WindowEarly)
	if useRealtime {
		req := s.extractor.BuildRequest(win, 1, now)
		pred := s.bridge.InferRealtime(req)
		applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, now)
		return s.handleRealtimePrediction(cfg, pred)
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
	// Never let abstain, timeout, disconnected, or degraded heuristic fallback responses
	// trigger early-release or holdout flip accounting.
	if pred.Status == pkgml.StatusAbstain || pred.Degraded {
		return
	}
	proxyScore := float32(0)
	if pred.Family.IsProxyFamily() {
		proxyScore = pred.Prob
	} else if pred.Top2Family.IsProxyFamily() {
		proxyScore = pred.Top2Prob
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
		if ext.MarkHoldoutLateFlipped() {
			bridge.RecordHoldoutLateFlip()
		}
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
		if s.ctx.Flow.StreamID > 0 && (cfg.Mode == pkgml.ModeStreaming || cfg.Mode == pkgml.ModeHybrid) {
			s.bridge.RegisterStreamCallback(uint64(s.ctx.Flow.StreamID), func(pred pkgml.Prediction) {
				cfg := s.bridge.Config()
				applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, captureNow(s.ctx.Shared))
			})
		}
	}
	return true
}

func (s *udpStream) finalizeDone(now time.Time) {
	s.cleanupCallback()
	if s.extractor != nil {
		_, _ = s.extractor.Close(now)
	}
}

func (s *udpStream) cleanupCallback() {
	if s.bridge != nil && s.ctx.Flow.StreamID > 0 {
		s.bridge.UnregisterStreamCallback(uint64(s.ctx.Flow.StreamID))
	}
}

func (s *udpStream) handleRealtimePrediction(cfg config.MLConfig, pred pkgml.Prediction) *protocol.PropUpdate {
	if pred.Status == pkgml.StatusAbstain {
		if cfg.Shadow {
			s.bridge.EmitShadowObservation(pred)
		}
		return nil
	}
	if cfg.Shadow || pred.Degraded || pred.Status == pkgml.StatusNovel {
		s.bridge.EmitShadowObservation(pred)
		return nil
	}
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: pred.ToProps(false)}
}

func (s *udpStream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	now := captureNow(s.ctx.Shared)
	if !s.ensureInit(now) {
		return nil, true
	}
	// Hard anti-FP exemption for verified SRTP encrypted video & bidirectional BitTorrent uTP.
	if _, exempt := s.exemptTracker.TrackDir(dir, payload); exempt {
		s.disabled = true
		s.finalizeDone(now)
		return nil, true
	}
	win, ready := s.extractor.ObservePayload(dir, payload, now)
	if !ready {
		done := s.extractor.IsExhausted()
		if done {
			s.finalizeDone(now)
		}
		return nil, done
	}
	cfg := s.bridge.Config()
	useRealtime := cfg.Mode == pkgml.ModeRealtime || (cfg.Mode == pkgml.ModeHybrid && win == pkgml.WindowEarly)
	if useRealtime {
		req := s.extractor.BuildRequest(win, 1, now)
		pred := s.bridge.InferRealtime(req)
		applyPostScore(s.extractor, s.bridge, pred, cfg.EarlyReleaseEnabled, cfg.EarlyReleaseHoldoutRate, now)
		done := s.extractor.IsExhausted()
		if done {
			s.finalizeDone(now)
		}
		return s.handleRealtimePrediction(cfg, pred), done
	}
	req := s.extractor.BuildRequest(win, 0, now)
	s.bridge.SubmitStreaming(req)
	done := s.extractor.IsExhausted()
	if done {
		s.finalizeDone(now)
	}
	return nil, done
}

func (s *udpStream) Close(_ bool) *protocol.PropUpdate {
	s.cleanupCallback()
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
		return s.handleRealtimePrediction(cfg, pred)
	}
	s.bridge.SubmitStreaming(*req)
	return nil
}
