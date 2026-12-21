// SPDX-License-Identifier: LicenseRef-MITNC-1.0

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

type trackedFlowEntry struct {
	workerID int
	meta     protocol.FlowMeta
	shared   *pkganalyzer.SharedFlowState
	seenAt   time.Time
}

type timestampedPacket interface {
	Timestamp() time.Time
}

// Engine coordinates sharded flow-pinned DPI workers and the PacketIO callback.
type Engine struct {
	io          dataplane.PacketIO
	ioCapsFn    func() dataplane.Capabilities
	flowBlocker dataplane.FlowBlocker
	ipBlocker   dataplane.IPBlocker
	intel       pkgintel.Hub
	router      pkgrouting.PolicyRouter
	audit       pkgaudit.Recorder
	notifier    EventSink
	mlBridge    *ml.Bridge
	onBlockIP   func(net.IP, time.Duration)
	logger      *slog.Logger
	workers     []*worker
	policy      atomic.Pointer[policyHolder]
	classifier  atomic.Pointer[classifier.Engine]

	modeTransitionMu sync.Mutex
	modeMu           sync.RWMutex
	modeEpoch        atomic.Uint64

	defrag *ipFragReassembler

	flowMu       sync.RWMutex
	flowCtx      map[uint64]trackedFlowEntry
	dstIPFlowCnt map[string]int
	flowOrder    [maxTrackedMLFlows]uint64
	flowPos      int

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

	// Default to full inline capabilities for minimal test PacketIO mocks that do not
	// implement CapabilityProvider; production Linux backends (NFQueueIO, AFPacketIO)
	// implement CapabilityProvider and are queried dynamically so late readiness
	// transitions inside Register() (e.g. AF_PACKET nftables table install) take effect immediately.
	defaultCaps := dataplane.Capabilities{
		InlinePacketDrop:   true,
		InlinePacketModify: true,
		Flow5TupleBlock:    true,
		StreamConntrack:    true,
		RoutePacketMark:    true,
		RouteStreamReset:   true,
	}
	ioCapsFn := func() dataplane.Capabilities { return defaultCaps }
	if cp, ok := opts.IO.(dataplane.CapabilityProvider); ok {
		ioCapsFn = cp.Capabilities
	}
	flowBlocker, _ := opts.IO.(dataplane.FlowBlocker)
	ipBlocker, _ := opts.IO.(dataplane.IPBlocker)

	type kernelBlocker interface {
		BlockIPNow(net.IP, time.Duration)
	}
	var onBlockIP func(net.IP, time.Duration)
	if kb, ok := opts.IO.(kernelBlocker); ok {
		onBlockIP = kb.BlockIPNow
	}

	e := &Engine{
		io:          opts.IO,
		ioCapsFn:    ioCapsFn,
		flowBlocker: flowBlocker,
		ipBlocker:   ipBlocker,
		intel:       opts.Intel,
		router:      opts.Router,
		audit:       opts.Audit,
		notifier:    opts.Notifier,
		mlBridge:    opts.MLBridge,
		onBlockIP:   onBlockIP,
		logger:      logger,
		workers:      make([]*worker, numWorkers),
		defrag:       newIPFragReassembler(),
		flowCtx:      make(map[uint64]trackedFlowEntry, 512),
		dstIPFlowCnt: make(map[string]int, 512),
	}
	e.modeEpoch.Store(1)
	e.policy.Store(&policyHolder{engine: opts.Policy})
	if opts.Classifier != nil {
		e.classifier.Store(opts.Classifier)
	} else {
		e.classifier.Store(classifier.DefaultEngine())
	}

	var trackFn func(int, protocol.FlowMeta, *pkganalyzer.SharedFlowState)
	if e.mlBridge != nil {
		trackFn = e.trackFlowMeta
		e.mlBridge.SetAsyncHandler(e.handleAsyncMLPrediction)
	}

	for i := 0; i < numWorkers; i++ {
		var idleFn func(time.Time)
		if i == 0 {
			idleFn = e.defrag.Sweep
		}
		e.workers[i] = newWorker(workerOptions{
			id:           i,
			cfg:          opts.WorkersCfg,
			policy:       opts.Policy,
			classifier:   opts.Classifier,
			intel:        opts.Intel,
			router:       opts.Router,
			audit:        opts.Audit,
			notifier:     opts.Notifier,
			ioCapsFn:     ioCapsFn,
			ioCapsSet:    true,
			modeEpochFn:  e.ModeEpoch,
			enforceGuard: e.withEnforceGuard,
			onIdleTick:   idleFn,
			flowBlocker:  flowBlocker,
			onBlockIP:    onBlockIP,
			trackFlow:    trackFn,
			logger:       logger,
			nextStream:   func() int64 { return e.streamSeq.Add(1) },
		})
	}
	return e, nil
}

// ModeEpoch returns the current monotonic runtime mode version counter.
func (e *Engine) ModeEpoch() uint64 {
	if e == nil {
		return 0
	}
	return e.modeEpoch.Load()
}

func (e *Engine) withEnforceGuard(fn func(mode protocol.Mode)) {
	e.modeMu.RLock()
	defer e.modeMu.RUnlock()
	mode := protocol.ModeSmart
	if h := e.policy.Load(); h != nil && h.engine != nil {
		mode = h.engine.Mode()
	}
	fn(mode)
}

func (e *Engine) flushAuditState() error {
	var flushErr error
	if cleaner, ok := e.io.(dataplane.AuditStateCleaner); ok {
		if err := cleaner.FlushForAudit(); err != nil {
			e.logger.Warn("audit mode dataplane flush returned error", slog.Any("err", err))
			flushErr = err
		}
	}
	type routeFlusher interface {
		FlushDynamicRoutes() error
	}
	if rf, ok := e.router.(routeFlusher); ok {
		if err := rf.FlushDynamicRoutes(); err != nil {
			e.logger.Warn("audit mode dynamic route flush returned error", slog.Any("err", err))
			if flushErr == nil {
				flushErr = err
			}
		}
	}
	return flushErr
}

// SetMode atomically and serially transitions the active enforcement mode, bumping the
// mode epoch so any queued async commands from the previous mode are discarded.
// When entering ModeAudit, releases modeMu before flushing kernel state so workers never
// stall on subprocess/netlink I/O while modeTransitionMu keeps mode switches serialized.
func (e *Engine) SetMode(mode protocol.Mode) (uint64, error) {
	if !mode.Valid() {
		return e.ModeEpoch(), fmt.Errorf("invalid enforcement mode %q", mode)
	}
	e.modeTransitionMu.Lock()
	defer e.modeTransitionMu.Unlock()

	e.modeMu.Lock()
	holder := e.policy.Load()
	if holder == nil || holder.engine == nil {
		e.modeMu.Unlock()
		return e.ModeEpoch(), fmt.Errorf("policy engine unavailable")
	}
	if err := holder.engine.SetMode(mode); err != nil {
		e.modeMu.Unlock()
		return e.ModeEpoch(), err
	}
	epoch := e.modeEpoch.Add(1)
	e.modeMu.Unlock()

	if mode == protocol.ModeAudit {
		if err := e.flushAuditState(); err != nil {
			return epoch, err
		}
	}
	return epoch, nil
}

// SyncPolicyAndMode atomically hot-swaps classifier and policy under modeMu, bumps
// modeEpoch if the enforcement mode changed, and flushes audit state outside modeMu
// when entering ModeAudit.
func (e *Engine) SyncPolicyAndMode(p pkgpolicy.Engine, c *classifier.Engine) (oldMode, newMode protocol.Mode, flushErr error) {
	e.modeTransitionMu.Lock()
	defer e.modeTransitionMu.Unlock()

	e.modeMu.Lock()
	if prev := e.policy.Load(); prev != nil && prev.engine != nil {
		oldMode = prev.engine.Mode()
	}
	if c != nil {
		e.classifier.Store(c)
		for _, w := range e.workers {
			w.setClassifier(c)
		}
	}
	needFlush := false
	if p != nil {
		newMode = p.Mode()
		e.policy.Store(&policyHolder{engine: p})
		for _, w := range e.workers {
			w.setPolicy(p)
		}
		if newMode != oldMode {
			e.modeEpoch.Add(1)
		}
		if newMode == protocol.ModeAudit {
			needFlush = true
		}
	}
	e.modeMu.Unlock()

	if needFlush {
		flushErr = e.flushAuditState()
	}
	return oldMode, newMode, flushErr
}

// UpdatePolicy hot-swaps the active policy ruleset across all workers lock-free.
func (e *Engine) UpdatePolicy(p pkgpolicy.Engine) {
	e.modeTransitionMu.Lock()
	defer e.modeTransitionMu.Unlock()
	e.modeMu.Lock()
	defer e.modeMu.Unlock()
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

func (e *Engine) trackFlowMeta(workerID int, meta protocol.FlowMeta, shared *pkganalyzer.SharedFlowState) {
	if meta.StreamID <= 0 {
		return
	}
	id := uint64(meta.StreamID)
	seen := meta.FirstSeen
	if seen.IsZero() {
		seen = time.Now()
	}
	e.flowMu.Lock()
	if old := e.flowOrder[e.flowPos]; old != 0 && old != id {
		if prev, exists := e.flowCtx[old]; exists {
			if k := ipKeyString(prev.meta.DstIP); k != "" {
				if n := e.dstIPFlowCnt[k] - 1; n <= 0 {
					delete(e.dstIPFlowCnt, k)
				} else {
					e.dstIPFlowCnt[k] = n
				}
			}
			delete(e.flowCtx, old)
		}
	}
	if prevSame, exists := e.flowCtx[id]; exists {
		if k := ipKeyString(prevSame.meta.DstIP); k != "" {
			if n := e.dstIPFlowCnt[k] - 1; n <= 0 {
				delete(e.dstIPFlowCnt, k)
			} else {
				e.dstIPFlowCnt[k] = n
			}
		}
	}
	e.flowOrder[e.flowPos] = id
	e.flowPos = (e.flowPos + 1) % maxTrackedMLFlows
	e.flowCtx[id] = trackedFlowEntry{workerID: workerID, meta: meta, shared: shared, seenAt: seen}
	if k := ipKeyString(meta.DstIP); k != "" {
		e.dstIPFlowCnt[k]++
	}
	e.flowMu.Unlock()
}

func (e *Engine) incMLOutcome(outcome string) {
	if rec, ok := e.audit.(pkgaudit.EnforcementStatsRecorder); ok {
		rec.IncMLOutcome(outcome)
	}
}

func (e *Engine) dispatchAsyncFlowCommand(workerID int, cmd asyncFlowCommand) asyncFlowResult {
	if workerID < 0 || workerID >= len(e.workers) {
		return asyncFlowResult{outcome: "flow_ended", enforced: false}
	}
	cmd.reply = make(chan asyncFlowResult, 1)
	cmd.cancelled = &atomic.Bool{}
	w := e.workers[workerID]
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case w.asyncCh <- cmd:
	case <-timer.C:
		cmd.cancelled.Store(true)
		return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
	}
	select {
	case res := <-cmd.reply:
		return res
	case <-timer.C:
		cmd.cancelled.Store(true)
		return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
	}
}

func (e *Engine) lookupFlowEntry(streamID uint64) (trackedFlowEntry, bool) {
	e.flowMu.RLock()
	entry, ok := e.flowCtx[streamID]
	e.flowMu.RUnlock()
	return entry, ok
}

// countDstIPBlastRadius returns in O(1) how many OTHER tracked connections in the recent ring
// shared the same destination IP, quantifying potential whole-IP collateral damage.
func (e *Engine) countDstIPBlastRadius(dstIP net.IP, excludeStreamID uint64, _ time.Time) int {
	key := ipKeyString(dstIP)
	if key == "" {
		return 0
	}
	e.flowMu.RLock()
	total := e.dstIPFlowCnt[key]
	if entry, ok := e.flowCtx[excludeStreamID]; ok && ipKeyString(entry.meta.DstIP) == key {
		total--
	}
	e.flowMu.RUnlock()
	if total < 0 {
		return 0
	}
	return total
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
	entry, ok := e.lookupFlowEntry(pred.StreamID)
	if !ok {
		return
	}
	meta := entry.meta
	cfg := e.mlBridge.Config()
	pol := e.policy.Load().engine
	polMode := protocol.ModeSmart
	if pol != nil {
		polMode = pol.Mode()
	}
	modeEpoch := e.ModeEpoch()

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

	// Orthogonal Shadow switch OR Degraded runtime (built-in heuristic fallback / missing native
	// LightGBM/ONNX backend): strictly observe non-benign detections as Audit-Only and NEVER enforce!
	if cfg.Shadow || pred.Degraded {
		if pred.Status == pkgml.StatusClassified && !pred.Family.IsBenignFamily() {
			blastFlows := e.countDstIPBlastRadius(meta.DstIP, pred.StreamID, time.Now())
			e.mlBridge.RecordShadowBlastRadius(uint64(blastFlows))
			isCDN := e.intel != nil && meta.DstIP != nil && e.intel.IsKnownCDN(meta.DstIP)
			ruleName := "ml-shadow-observe"
			action := "shadow"
			outcome := "shadow_only"
			if pred.Degraded && !cfg.Shadow {
				ruleName = "ml-degraded-audit"
				action = "audit"
				outcome = "degraded_audit_only"
			}
			shadowDetail := fmt.Sprintf("%s degraded=%v blast_radius_flows=%d cdn=%v", detail, pred.Degraded, blastFlows, isCDN)
			if e.audit != nil {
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
					RuleName:         ruleName,
					Action:           action,
					Enforced:         false,
					Outcome:          outcome,
					Detail:           shadowDetail,
					Mode:             polMode,
				})
			}
		}
		return
	}

	if pol == nil {
		return
	}
	bag := protocol.PropertyBag{
		"ml": pred.ToProps(false),
	}
	var sniForAccel string
	if entry.shared != nil {
		tlsSNI, quicSNI := entry.shared.SnapshotSNI()
		if tlsSNI != "" {
			// Populate both flat tls.sni and nested tls.req.sni to match Stage-1 TLS analyzer schema.
			bag["tls"] = protocol.Props{
				"sni": tlsSNI,
				"req": protocol.Props{"sni": tlsSNI},
			}
			sniForAccel = tlsSNI
		}
		if quicSNI != "" {
			bag["quic"] = protocol.Props{"sni": quicSNI}
			if sniForAccel == "" {
				sniForAccel = quicSNI
			}
		}
		if vendor := entry.shared.SnapshotGameAccel(); vendor != "" {
			bag["game_accel"] = protocol.Props{
				"detected": true,
				"vendor":   vendor,
				"reason":   "shared_game_accel_" + vendor,
			}
		}
		if vpnProto := entry.shared.SnapshotConfirmedVPN(); vpnProto != "" {
			bag[vpnProto] = protocol.Props{
				"detected": true,
				"reason":   "shared_confirmed_vpn",
			}
		}
	}
	if _, hasGA := bag["game_accel"]; !hasGA && e.intel != nil {
		if ok, vendor := e.intel.ClassifyGameAccelerator(meta.DstIP, sniForAccel); ok {
			bag["game_accel"] = protocol.Props{
				"detected": true,
				"vendor":   vendor,
				"reason":   "accel_vendor_" + vendor,
			}
		} else if ok, vendor := e.intel.ClassifyClientAcceleratorRelay(meta.SrcIP, meta.DstIP, meta.DstPort); ok {
			bag["game_accel"] = protocol.Props{
				"detected": true,
				"vendor":   vendor,
				"reason":   "accel_relay_" + vendor,
			}
		}
	}
	if cls := e.classifier.Load().Evaluate(meta, bag, e.intel); cls.Detected {
		bag["classify"] = cls.ToProps()
	}
	dec := pol.Evaluate(meta, bag)

	for _, lm := range dec.LogMatches {
		autoTag := e.applyAutoList(meta, lm.AutoList, lm.AutoListTTL, lm.RuleName, polMode != protocol.ModeAudit)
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
				Outcome:          "audit_only",
				Detail:           appendDetailTag(appendDetailTag(lm.Detail, detail), autoTag),
				Mode:             polMode,
			})
		}
	}

	if dec.Action == protocol.ActionMaybe || dec.Action == protocol.ActionModify {
		return
	}

	if dec.Action == protocol.ActionBlock || dec.Action == protocol.ActionDrop || dec.Action == protocol.ActionRoute {
		e.incMLOutcome("policy_hit")
	}

	enforced := false
	outcome := "audit_only"
	if polMode != protocol.ModeAudit {
		switch dec.Action {
		case protocol.ActionAllow:
			enforced = true
			outcome = "enforced_ok"
		case protocol.ActionBlock, protocol.ActionDrop:
			if cfg.BlockScope == "ip" && meta.DstIP != nil {
				isCDN := e.intel != nil && e.intel.IsKnownCDN(meta.DstIP)
				if isCDN {
					outcome = "skipped_cdn"
					e.logger.Warn("ml async whole-ip block skipped for shared CDN destination",
						slog.String("dst_ip", meta.DstIP.String()),
						slog.String("rule", dec.RuleName))
				} else {
					var (
						blockErr error
						stale    bool
					)
					e.withEnforceGuard(func(curMode protocol.Mode) {
						if curMode == protocol.ModeAudit || e.ModeEpoch() != modeEpoch {
							stale = true
							return
						}
						if e.ipBlocker != nil {
							blockErr = e.ipBlocker.BlockIPNowWithErr(meta.DstIP, 10*time.Minute)
						} else if e.onBlockIP != nil {
							e.onBlockIP(meta.DstIP, 10*time.Minute)
						}
						if blockErr == nil && e.intel != nil {
							_ = e.intel.BlockIP(meta.DstIP, "ml:"+dec.RuleName, 10*time.Minute)
						}
					})
					if stale {
						outcome = "stale_mode"
					} else if blockErr != nil {
						outcome = "enforcement_failed"
						e.logger.Warn("ml async ip block failed",
							slog.String("dst_ip", meta.DstIP.String()),
							slog.String("rule", dec.RuleName),
							slog.Any("err", blockErr))
					} else {
						enforced = true
						outcome = "enforced_ok"
					}
				}
			} else {
				// Default block_scope="flow": route the verdict back to the worker that owns
				// this connection, verify stream identity, mode epoch & lifecycle, and only
				// mark Enforced=true after actual backend confirmation!
				// On inline backends (e.g. NFQUEUE), worker returns "pending_apply" and commits
				// "enforced_ok" + BlockedTotal++ when the next packet executes setVerdict.
				receipt := &pendingAuditCommit{
					meta:          meta,
					action:        dec.Action,
					detectedProto: dec.DetectedProtocol,
					category:      dec.Category,
					ruleName:      dec.RuleName,
					detail:        appendDetailTag(dec.Detail, detail),
					mode:          polMode,
					logEvent:      dec.Log || dec.Action != protocol.ActionAllow,
					isAsyncML:     true,
				}
				res := e.dispatchAsyncFlowCommand(entry.workerID, asyncFlowCommand{
					streamID:  pred.StreamID,
					meta:      meta,
					action:    dec.Action,
					modeEpoch: modeEpoch,
					receipt:   receipt,
				})
				enforced = res.enforced
				outcome = res.outcome
				if res.err != nil {
					e.logger.Warn("ml async flow enforcement failed",
						slog.Uint64("stream_id", pred.StreamID),
						slog.String("dst_ip", meta.DstIP.String()),
						slog.String("rule", dec.RuleName),
						slog.String("outcome", outcome),
						slog.Any("err", res.err))
				}
			}
			e.incMLOutcome(outcome)
		case protocol.ActionRoute:
			if e.router == nil || dec.RouteTarget == "" {
				outcome = "enforcement_failed"
			} else if meta.SrcPort == 53 || meta.DstPort == 53 ||
				dataplane.IsPrivateOrSpecialIP(meta.DstIP) ||
				(e.intel != nil && e.intel.IsPrivateOrLocal(meta.DstIP)) {
				outcome = "skipped_local_or_dns"
			} else if e.ModeEpoch() != modeEpoch || pol.Mode() == protocol.ModeAudit {
				outcome = "stale_mode"
			} else {
				routeReceipt := &pendingAuditCommit{
					meta:          meta,
					action:        protocol.ActionRoute,
					detectedProto: dec.DetectedProtocol,
					category:      dec.Category,
					routeTarget:   dec.RouteTarget,
					ruleName:      dec.RuleName,
					detail:        appendDetailTag(dec.Detail, detail),
					mode:          polMode,
					logEvent:      dec.Log,
					isAsyncML:     true,
				}
				res := e.dispatchAsyncFlowCommand(entry.workerID, asyncFlowCommand{
					streamID:    pred.StreamID,
					meta:        meta,
					action:      protocol.ActionRoute,
					routeTarget: dec.RouteTarget,
					ruleName:    dec.RuleName,
					modeEpoch:   modeEpoch,
					receipt:     routeReceipt,
				})
				enforced = res.enforced
				outcome = res.outcome
				if res.err != nil {
					e.logger.Warn("ml async route enforcement failed",
						slog.String("dst_ip", meta.DstIP.String()),
						slog.String("target", dec.RouteTarget),
						slog.Any("err", res.err))
				}
			}
			e.incMLOutcome(outcome)
		}
	}

	autoTag := e.applyAutoList(meta, dec.AutoList, dec.AutoListTTL, dec.RuleName, polMode != protocol.ModeAudit && outcome != "stale_mode")
	fullDetail := appendDetailTag(appendDetailTag(dec.Detail, detail+" outcome="+outcome), autoTag)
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
			Outcome:          outcome,
			RouteTarget:      dec.RouteTarget,
			Detail:           fullDetail,
			Mode:             polMode,
		}
		if e.audit != nil {
			e.audit.Record(ev)
			// Only count confirmed dispositions now; pending_apply commits on actual packet setVerdict.
			if outcome != "pending_apply" && outcome != "stale_mode" {
				e.audit.IncDisposition(dec.Action, dec.DetectedProtocol, dec.RouteTarget, enforced)
				e.audit.IncCategory(dec.Category)
			}
		}
		if e.notifier != nil && enforced {
			e.notifier.Emit(ev)
		}
	}
}

func publishAsyncSafetySnapshots(shared *pkganalyzer.SharedFlowState, bag protocol.PropertyBag) {
	if shared == nil || len(bag) == 0 {
		return
	}
	if ga := bag["game_accel"]; ga != nil && ga.Bool("detected") {
		vendor := ga.String("vendor")
		if vendor == "" {
			vendor = "detected"
		}
		shared.PublishGameAccel(vendor)
	}
	for _, vpnProto := range []string{"wireguard", "openvpn", "ipsec", "zerotier", "tailscale", "softether", "sstp", "anyconnect"} {
		if p := bag[vpnProto]; p != nil && p.Bool("detected") {
			shared.PublishConfirmedVPN(vpnProto)
			break
		}
	}
}

func (e *Engine) applyAutoList(meta protocol.FlowMeta, autoList string, ttl time.Duration, ruleName string, enforced bool) string {
	if autoList == "" || autoList == "none" || e.intel == nil {
		return ""
	}
	if !enforced {
		return "auto_list_preview=" + autoList
	}
	var kind, scope string
	var targetIP net.IP
	switch autoList {
	case "whitelist_src":
		kind, scope, targetIP = "whitelist", "src", meta.SrcIP
	case "whitelist_dst":
		kind, scope, targetIP = "whitelist", "dst", meta.DstIP
	case "blacklist_src":
		kind, scope, targetIP = "blacklist", "src", meta.SrcIP
	case "blacklist_dst":
		kind, scope, targetIP = "blacklist", "dst", meta.DstIP
	default:
		return ""
	}
	if targetIP == nil {
		return ""
	}
	var added bool
	e.withEnforceGuard(func(curMode protocol.Mode) {
		if curMode == protocol.ModeAudit {
			return
		}
		if !e.intel.AddAutoAccessIP(kind, scope, targetIP, "L3-ML:"+ruleName, ttl) {
			return
		}
		added = true
		if kind == "blacklist" && scope == "dst" && e.onBlockIP != nil {
			kernTTL := ttl
			if kernTTL <= 0 {
				kernTTL = 24 * time.Hour
			}
			e.onBlockIP(targetIP, kernTTL)
		}
	})
	if !added {
		return ""
	}
	return "auto_list=" + autoList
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

func (e *Engine) dispatch(ctx context.Context, pkt protocol.Packet) (keep bool) {
	keep = true
	defer func() {
		if r := recover(); r != nil {
			e.logger.Error("recovered panic in engine dispatch; failing open", slog.Any("panic", r))
			if pkt != nil {
				_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAccept})
			}
			keep = true
		}
	}()
	if e.audit != nil {
		e.audit.IncPacket()
	}
	raw := pkt.Data()
	if len(raw) < 20 {
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream})
		return true
	}

	capTS := time.Now()
	if tp, ok := pkt.(timestampedPacket); ok {
		if t := tp.Timestamp(); !t.IsZero() {
			capTS = t
		}
	}

	streamID := pkt.StreamID()
	if isIPFragmentRaw(raw) {
		reassembled, status := e.defrag.ReassembleRawStatus(raw, capTS)
		switch status {
		case defragMalformed:
			if e.ioCapsFn().InlinePacketDrop {
				_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictDrop})
			} else {
				_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAccept})
			}
			return true
		case defragPending:
			_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAccept})
			return true
		}
		raw = reassembled
		// Only override streamID on copy-based packets (AF_PACKET) where StreamID was hashed
		// from zero ports on non-first fragments; preserve NFQUEUE's conntrack ID shard affinity.
		if rp, ok := pkt.(dataplane.ReassembledPacketProvider); ok {
			if meta, okMeta := dataplane.ComputeCanonicalStreamID(raw); okMeta {
				streamID = meta.StreamID
				pkt = rp.WithReassembledMeta(meta, raw)
			}
		}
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
	if md := gp.Metadata(); md != nil {
		md.CaptureInfo.Timestamp = capTS
		md.CaptureInfo.CaptureLength = len(raw)
		md.CaptureInfo.Length = len(raw)
	}
	skipTCPChecksum := false
	if cp, ok := pkt.(dataplane.ChecksumPartialPacket); ok && cp.ChecksumIncomplete() {
		skipTCPChecksum = true
	}
	var srcMAC, dstMAC [6]byte
	var hasMAC bool
	if mp, ok := pkt.(dataplane.MACMetadataProvider); ok {
		srcMAC, dstMAC, hasMAC = mp.PacketMACs()
	}
	idx := int(streamID % uint32(len(e.workers)))
	wp := &workerPacket{
		streamID:        streamID,
		packet:          gp,
		skipTCPChecksum: skipTCPChecksum,
		srcMAC:          srcMAC,
		dstMAC:          dstMAC,
		hasMAC:          hasMAC,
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
