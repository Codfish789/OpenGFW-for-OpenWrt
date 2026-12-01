// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	pkgrouting "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/routing"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const maxTrackedMLFlows = 16384

// EventSink receives high-priority audit events asynchronously (e.g., Webhook/Syslog alerts).
type EventSink interface {
	Emit(ev pkgaudit.Event)
}

// Options wires decoupled subsystems into the DPI engine via dependency injection.
type Options struct {
	WorkersCfg config.WorkersConfig
	IO         dataplane.PacketIO
	Policy     pkgpolicy.Engine
	Classifier *classifier.Engine
	Intel      pkgintel.Hub
	Router     pkgrouting.PolicyRouter
	Audit      pkgaudit.Recorder
	Notifier   EventSink
	MLBridge   *ml.Bridge
	Logger     *slog.Logger
}

// Engine coordinates sharded flow-pinned DPI workers and the PacketIO callback.
type Engine struct {
	io         dataplane.PacketIO
	intel      pkgintel.Hub
	router     pkgrouting.PolicyRouter
	audit      pkgaudit.Recorder
	notifier   EventSink
	mlBridge   *ml.Bridge
	onBlockIP  func(net.IP, time.Duration)
	logger     *slog.Logger
	workers    []*worker
	policy     atomic.Pointer[policyHolder]
	classifier atomic.Pointer[classifier.Engine]

	flowMu    sync.RWMutex
	flowMeta  map[uint64]protocol.FlowMeta
	flowOrder [maxTrackedMLFlows]uint64
	flowPos   int

	streamSeq atomic.Int64
}

// New constructs a multi-worker DPI engine with strict memory budgets.
func New(opts Options) (*Engine, error) {
	if opts.IO == nil {
		return nil, fmt.Errorf("engine: PacketIO is required")
	}
	if opts.Policy == nil {
		return nil, fmt.Errorf("engine: Policy engine is required")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	numWorkers := opts.WorkersCfg.Count
	if numWorkers <= 0 {
		numWorkers = runtime.NumCPU()
		if numWorkers < 1 {
			numWorkers = 1
		}
	}

	type kernelBlocker interface {
		BlockIPNow(net.IP, time.Duration)
	}
	var onBlockIP func(net.IP, time.Duration)
	if kb, ok := opts.IO.(kernelBlocker); ok {
		onBlockIP = kb.BlockIPNow
	}

	e := &Engine{
		io:        opts.IO,
		intel:     opts.Intel,
		router:    opts.Router,
		audit:     opts.Audit,
		notifier:  opts.Notifier,
		mlBridge:  opts.MLBridge,
		onBlockIP: onBlockIP,
		logger:    logger,
		workers:   make([]*worker, numWorkers),
		flowMeta:  make(map[uint64]protocol.FlowMeta, 512),
	}
	e.policy.Store(&policyHolder{engine: opts.Policy})
	if opts.Classifier != nil {
		e.classifier.Store(opts.Classifier)
	} else {
		e.classifier.Store(classifier.DefaultEngine())
	}

	var trackFn func(protocol.FlowMeta, *pkganalyzer.SharedFlowState)
	if e.mlBridge != nil {
		trackFn = e.trackFlowMeta
		e.mlBridge.SetAsyncHandler(e.handleAsyncMLPrediction)
	}

	for i := 0; i < numWorkers; i++ {
		e.workers[i] = newWorker(workerOptions{
			id:         i,
			cfg:        opts.WorkersCfg,
			policy:     opts.Policy,
			classifier: opts.Classifier,
			intel:      opts.Intel,
			router:     opts.Router,
			audit:      opts.Audit,
			notifier:   opts.Notifier,
			onBlockIP:  onBlockIP,
			trackFlow:  trackFn,
			logger:     logger,
			nextStream: func() int64 { return e.streamSeq.Add(1) },
		})
	}
	return e, nil
}

// UpdatePolicy hot-swaps the active policy ruleset across all workers lock-free.
func (e *Engine) UpdatePolicy(p pkgpolicy.Engine) {
	e.policy.Store(&policyHolder{engine: p})
	for _, w := range e.workers {
		w.setPolicy(p)
	}
}

// UpdateClassifier hot-swaps the active Layer-2 traffic classifier across all workers lock-free.
func (e *Engine) UpdateClassifier(c *classifier.Engine) {
	if c == nil {
		c = classifier.DefaultEngine()
	}
	e.classifier.Store(c)
	for _, w := range e.workers {
		w.setClassifier(c)
	}
}

func (e *Engine) trackFlowMeta(meta protocol.FlowMeta, _ *pkganalyzer.SharedFlowState) {
	if meta.StreamID <= 0 {
		return
	}
	id := uint64(meta.StreamID)
	e.flowMu.Lock()
	if old := e.flowOrder[e.flowPos]; old != 0 && old != id {
		delete(e.flowMeta, old)
	}
	e.flowOrder[e.flowPos] = id
	e.flowPos = (e.flowPos + 1) % maxTrackedMLFlows
	e.flowMeta[id] = meta
	e.flowMu.Unlock()
}

func (e *Engine) lookupFlowMeta(streamID uint64) (protocol.FlowMeta, bool) {
	e.flowMu.RLock()
	meta, ok := e.flowMeta[streamID]
	e.flowMu.RUnlock()
	return meta, ok
}

// handleAsyncMLPrediction processes asynchronous streaming predictions returned by the
// decoupled opengfw-ml sidecar without ever blocking packet forwarding.
// Strictly preserves the separation of Recognition vs Business Disposition:
//   - StatusAbstain: never triggers alerts or policy actions.
//   - StatusNovel: strictly Audit-Only (never auto-blocked!).
//   - ml.shadow == true: strictly Audit-Only observation regardless of ml.mode.
//   - Enforced policy rules decide allow (e.g. enterprise VPN) vs route vs block.
func (e *Engine) handleAsyncMLPrediction(pred pkgml.Prediction) {
	if e.mlBridge == nil || pred.Status == pkgml.StatusAbstain {
		return
	}
	meta, ok := e.lookupFlowMeta(pred.StreamID)
	if !ok {
		return
	}
	cfg := e.mlBridge.Config()
	pol := e.policy.Load().engine
	polMode := protocol.ModeSmart
	if pol != nil {
		polMode = pol.Mode()
	}

	var geoCountry string
	var geoTags []string
	if e.intel != nil && meta.DstIP != nil {
		gi := e.intel.LookupGeoIP(meta.DstIP)
		geoCountry = gi.Country
		geoTags = gi.Categories
	}

	detail := fmt.Sprintf("ml_status=%s family=%s prob=%.3f margin=%.3f win=%s tier=%s osr=%.2f shadow=%v",
		pred.Status, pred.Family, pred.Prob, pred.Margin, pred.Window, pred.ActiveTier, pred.OSRDistance, cfg.Shadow)
	if pred.TopFeatures != "" {
		detail += " top=" + pred.TopFeatures
	}

	// Open-set novelty is ALWAYS Audit-Only first so unknown benign apps are never auto-blocked.
	if pred.Status == pkgml.StatusNovel {
		if e.audit != nil {
			e.audit.Record(pkgaudit.Event{
				Timestamp:        time.Now(),
				Transport:        meta.Proto.String(),
				SrcIP:            meta.SrcIP.String(),
				SrcPort:          meta.SrcPort,
				DstIP:            meta.DstIP.String(),
				DstPort:          meta.DstPort,
				DetectedProtocol: "ml_novel",
				Category:         string(protocol.CategoryOther),
				GeoCountry:       geoCountry,
				GeoTags:          geoTags,
				RuleName:         "ml-open-set-audit",
				Action:           "audit",
				Enforced:         false,
				Detail:           detail,
				Mode:             polMode,
			})
		}
		return
	}

	// Orthogonal Shadow switch: observe non-benign detections without any enforcement!
	if cfg.Shadow {
		if pred.Status == pkgml.StatusClassified && !pred.Family.IsBenignFamily() && e.audit != nil {
			e.audit.Record(pkgaudit.Event{
				Timestamp:        time.Now(),
				Transport:        meta.Proto.String(),
				SrcIP:            meta.SrcIP.String(),
				SrcPort:          meta.SrcPort,
				DstIP:            meta.DstIP.String(),
				DstPort:          meta.DstPort,
				DetectedProtocol: "ml_" + pred.Family.String(),
				GeoCountry:       geoCountry,
				GeoTags:          geoTags,
				RuleName:         "ml-shadow-observe",
				Action:           "shadow",
				Enforced:         false,
				Detail:           detail,
				Mode:             polMode,
			})
		}
		return
	}

	if pol == nil {
		return
	}
	bag := protocol.PropertyBag{
		"ml": pred.ToProps(false),
	}
	if cls := e.classifier.Load().Evaluate(meta, bag, e.intel); cls.Detected {
		bag["classify"] = cls.ToProps()
	}
	dec := pol.Evaluate(meta, bag)
	enforced := polMode != protocol.ModeAudit

	for _, lm := range dec.LogMatches {
		if e.audit != nil {
			e.audit.Record(pkgaudit.Event{
				Timestamp:        time.Now(),
				Transport:        meta.Proto.String(),
				SrcIP:            meta.SrcIP.String(),
				SrcPort:          meta.SrcPort,
				DstIP:            meta.DstIP.String(),
				DstPort:          meta.DstPort,
				DetectedProtocol: lm.DetectedProtocol,
				Category:         lm.Category,
				GeoCountry:       geoCountry,
				GeoTags:          geoTags,
				RuleName:         lm.RuleName,
				Action:           "audit",
				Enforced:         false,
				Detail:           appendDetailTag(lm.Detail, detail),
				Mode:             polMode,
			})
		}
	}

	if dec.Action == protocol.ActionMaybe || dec.Action == protocol.ActionModify {
		return
	}
	fullDetail := appendDetailTag(dec.Detail, detail)
	if dec.Log || dec.Action != protocol.ActionAllow {
		ev := pkgaudit.Event{
			Timestamp:        time.Now(),
			Transport:        meta.Proto.String(),
			SrcIP:            meta.SrcIP.String(),
			SrcPort:          meta.SrcPort,
			DstIP:            meta.DstIP.String(),
			DstPort:          meta.DstPort,
			DetectedProtocol: dec.DetectedProtocol,
			Category:         dec.Category,
			GeoCountry:       geoCountry,
			GeoTags:          geoTags,
			RuleName:         dec.RuleName,
			Action:           dec.Action.String(),
			Enforced:         enforced,
			RouteTarget:      dec.RouteTarget,
			Detail:           fullDetail,
			Mode:             polMode,
		}
		if e.audit != nil {
			e.audit.Record(ev)
			e.audit.IncDisposition(dec.Action, dec.DetectedProtocol, dec.RouteTarget, enforced)
			e.audit.IncCategory(dec.Category)
		}
		if e.notifier != nil {
			e.notifier.Emit(ev)
		}
	}
	if !enforced {
		return
	}
	switch dec.Action {
	case protocol.ActionBlock, protocol.ActionDrop:
		if e.intel != nil && meta.DstIP != nil {
			_ = e.intel.BlockIP(meta.DstIP, "ml:"+dec.RuleName, 10*time.Minute)
		}
		if e.onBlockIP != nil && meta.DstIP != nil {
			e.onBlockIP(meta.DstIP, 10*time.Minute)
		}
	case protocol.ActionRoute:
		if e.router != nil && dec.RouteTarget != "" {
			_, _, _ = e.router.RouteFlow(dec.RouteTarget, meta, "ml:"+dec.RuleName)
		}
	}
}

// Run starts all workers and processes packets until ctx is cancelled or a fatal IO error occurs.
func (e *Engine) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()

	for _, w := range e.workers {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.run(runCtx)
		}()
	}

	errCh := make(chan error, 1)
	if err := e.io.Register(runCtx, func(pkt protocol.Packet, err error) bool {
		if err != nil {
			select {
			case errCh <- err:
			default:
			}
			return false
		}
		return e.dispatch(runCtx, pkt)
	}); err != nil {
		return err
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return nil
	}
}

func (e *Engine) dispatch(ctx context.Context, pkt protocol.Packet) bool {
	if e.audit != nil {
		e.audit.IncPacket()
	}
	raw := pkt.Data()
	if len(raw) < 20 {
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream})
		return true
	}

	var layerType gopacket.LayerType
	switch raw[0] >> 4 {
	case 4:
		layerType = layers.LayerTypeIPv4
	case 6:
		layerType = layers.LayerTypeIPv6
	default:
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream})
		return true
	}

	gp := gopacket.NewPacket(raw, layerType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	idx := int(pkt.StreamID() % uint32(len(e.workers)))
	wp := &workerPacket{
		streamID: pkt.StreamID(),
		packet:   gp,
		setVerdict: func(dec protocol.VerdictDecision) error {
			return e.io.SetVerdict(pkt, dec)
		},
	}

	// Non-blocking fallback under extreme burst saturation: fail open rather than deadlock NFQUEUE.
	select {
	case e.workers[idx].ch <- wp:
	case <-ctx.Done():
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAccept})
		return false
	default:
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAccept})
	}
	return true
}
