// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	pkgrouting "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/routing"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/reassembly"
)

type workerPacket struct {
	streamID        uint32
	packet          gopacket.Packet
	skipTCPChecksum bool
	srcMAC          [6]byte
	dstMAC          [6]byte
	hasMAC          bool
	setVerdict      func(protocol.VerdictDecision) error
}

type asyncFlowResult struct {
	outcome  string // "enforced_ok", "pending_apply", "enforcement_failed", "flow_ended", "stale_mode"
	enforced bool
	err      error
}

type pendingAuditCommit struct {
	meta          protocol.FlowMeta
	action        protocol.Action
	detectedProto string
	category      string
	routeTarget   string
	ruleName      string
	detail        string
	autoList      string
	autoListTTL   time.Duration
	mode          protocol.Mode
	logEvent      bool
	isAsyncML     bool
}

type asyncFlowCommand struct {
	streamID    uint64
	meta        protocol.FlowMeta
	action      protocol.Action
	routeTarget string
	ruleName    string
	routeMark   uint32
	resetTCP    bool
	modeEpoch   uint64
	cancelled   *atomic.Bool
	receipt     *pendingAuditCommit
	reply       chan asyncFlowResult
}

type workerOptions struct {
	id           int
	cfg          config.WorkersConfig
	policy       pkgpolicy.Engine
	classifier   *classifier.Engine
	intel        pkgintel.Hub
	router       pkgrouting.PolicyRouter
	audit        pkgaudit.Recorder
	notifier     EventSink
	ioCaps       dataplane.Capabilities
	ioCapsFn     func() dataplane.Capabilities
	ioCapsSet    bool
	modeEpochFn  func() uint64
	enforceGuard func(func(protocol.Mode))
	onIdleTick   func(time.Time)
	flowBlocker  dataplane.FlowBlocker
	onBlockIP    func(net.IP, time.Duration)
	trackFlow    func(int, protocol.FlowMeta, *pkganalyzer.SharedFlowState)
	logger       *slog.Logger
	nextStream   func() int64
}

type policyHolder struct {
	engine pkgpolicy.Engine
}

type worker struct {
	id      int
	ch      chan *workerPacket
	asyncCh chan asyncFlowCommand
	logger  *slog.Logger

	policy      atomic.Pointer[policyHolder]
	classifier  atomic.Pointer[classifier.Engine]
	intel       pkgintel.Hub
	router      pkgrouting.PolicyRouter
	audit       pkgaudit.Recorder
	notifier    EventSink
	ioCaps       dataplane.Capabilities
	ioCapsFn     func() dataplane.Capabilities
	modeEpochFn  func() uint64
	enforceGuard func(func(protocol.Mode))
	onIdleTick   func(time.Time)
	flowBlocker  dataplane.FlowBlocker
	onBlockIP    func(net.IP, time.Duration)
	trackFlow    func(int, protocol.FlowMeta, *pkganalyzer.SharedFlowState)

	// Single-goroutine per-packet audit deferral so Enforced=true & BlockedTotal
	// are ONLY committed after wp.setVerdict(dec) confirms backend execution.
	deferSyncAudit bool
	pendingSync    *pendingAuditCommit
	inIdleFlush    bool
	curSrcMAC      [6]byte
	curDstMAC      [6]byte
	curHasMAC      bool

	activeTCP map[uint64]*tcpStream
	activeUDP map[uint64]*udpStream

	tcpFactory   *tcpStreamFactory
	tcpAssembler *reassembly.Assembler
	udpManager   *udpStreamManager
	serBuf       gopacket.SerializeBuffer
}

func newWorker(opts workerOptions) *worker {
	qSize := opts.cfg.QueueSize
	if qSize <= 0 {
		qSize = 128
	}
	maxPagesTotal := opts.cfg.TCPMaxBufferedPagesTotal
	if maxPagesTotal <= 0 {
		maxPagesTotal = 4096
	}
	maxPagesConn := opts.cfg.TCPMaxBufferedPagesPerConn
	if maxPagesConn <= 0 {
		maxPagesConn = 48
	}
	udpMax := opts.cfg.UDPMaxStreams
	if udpMax <= 0 {
		udpMax = 4096
	}
	ioCaps := opts.ioCaps
	if opts.ioCapsFn == nil && !opts.ioCapsSet && ioCaps == (dataplane.Capabilities{}) {
		ioCaps = dataplane.Capabilities{
			InlinePacketDrop:   true,
			InlinePacketModify: true,
			Flow5TupleBlock:    true,
			StreamConntrack:    true,
			RoutePacketMark:    true,
			RouteStreamReset:   true,
		}
	}

	w := &worker{
		id:          opts.id,
		ch:          make(chan *workerPacket, qSize),
		asyncCh:     make(chan asyncFlowCommand, 256),
		logger:      opts.logger,
		intel:       opts.intel,
		router:      opts.router,
		audit:       opts.audit,
		notifier:    opts.notifier,
		ioCaps:       ioCaps,
		ioCapsFn:     opts.ioCapsFn,
		modeEpochFn:  opts.modeEpochFn,
		enforceGuard: opts.enforceGuard,
		onIdleTick:   opts.onIdleTick,
		flowBlocker:  opts.flowBlocker,
		onBlockIP:    opts.onBlockIP,
		trackFlow:    opts.trackFlow,
		activeTCP:   make(map[uint64]*tcpStream, 256),
		activeUDP:   make(map[uint64]*udpStream, 256),
		serBuf:      gopacket.NewSerializeBuffer(),
	}
	w.policy.Store(&policyHolder{engine: opts.policy})
	if opts.classifier != nil {
		w.classifier.Store(opts.classifier)
	} else {
		w.classifier.Store(classifier.DefaultEngine())
	}

	w.tcpFactory = &tcpStreamFactory{
		worker:     w,
		nextStream: opts.nextStream,
	}
	pool := reassembly.NewStreamPool(w.tcpFactory)
	asm := reassembly.NewAssembler(pool)
	asm.MaxBufferedPagesTotal = maxPagesTotal
	asm.MaxBufferedPagesPerConnection = maxPagesConn
	w.tcpAssembler = asm

	w.udpManager = newUDPStreamManager(w, opts.nextStream, udpMax)
	return w
}

func (w *worker) capabilities() dataplane.Capabilities {
	if w.ioCapsFn != nil {
		return w.ioCapsFn()
	}
	return w.ioCaps
}

func (w *worker) currentModeEpoch() uint64 {
	if w.modeEpochFn != nil {
		return w.modeEpochFn()
	}
	return 0
}

func isEnforcingVerdict(v protocol.Verdict) bool {
	switch v {
	case protocol.VerdictDrop, protocol.VerdictDropStream,
		protocol.VerdictRoutePacket, protocol.VerdictRouteStream,
		protocol.VerdictAcceptModify:
		return true
	default:
		return false
	}
}

func (w *worker) incMLOutcome(outcome string) {
	if rec, ok := w.audit.(pkgaudit.EnforcementStatsRecorder); ok {
		rec.IncMLOutcome(outcome)
	}
}

func (w *worker) getPolicy() pkgpolicy.Engine {
	return w.policy.Load().engine
}

func (w *worker) setPolicy(p pkgpolicy.Engine) {
	w.policy.Store(&policyHolder{engine: p})
}

func (w *worker) getClassifier() *classifier.Engine {
	if c := w.classifier.Load(); c != nil {
		return c
	}
	return classifier.DefaultEngine()
}

func (w *worker) setClassifier(c *classifier.Engine) {
	if c == nil {
		c = classifier.DefaultEngine()
	}
	w.classifier.Store(c)
}

func (w *worker) enrichGeo(dstIP net.IP) (country string, tags []string) {
	if w.intel == nil || dstIP == nil {
		return "", nil
	}
	gi := w.intel.LookupGeoIP(dstIP)
	return gi.Country, gi.Categories
}

func (w *worker) registerActiveTCP(st *tcpStream) {
	if st != nil && st.meta.StreamID > 0 {
		w.activeTCP[uint64(st.meta.StreamID)] = st
	}
}

func (w *worker) unregisterActiveTCP(streamID uint64, st *tcpStream) {
	if cur, ok := w.activeTCP[streamID]; ok && cur == st {
		delete(w.activeTCP, streamID)
	}
}

func (w *worker) registerActiveUDP(st *udpStream) {
	if st != nil && st.meta.StreamID > 0 {
		w.activeUDP[uint64(st.meta.StreamID)] = st
	}
}

func (w *worker) unregisterActiveUDP(streamID uint64, st *udpStream) {
	if cur, ok := w.activeUDP[streamID]; ok && cur == st {
		delete(w.activeUDP, streamID)
	}
}

func flowIdentityMatches(a, b protocol.FlowMeta) bool {
	return a.StreamID == b.StreamID &&
		a.Proto == b.Proto &&
		a.SrcPort == b.SrcPort &&
		a.DstPort == b.DstPort &&
		a.SrcIP.Equal(b.SrcIP) &&
		a.DstIP.Equal(b.DstIP)
}

func (w *worker) runEnforceGuard(fn func(mode protocol.Mode)) {
	if w.enforceGuard != nil {
		w.enforceGuard(fn)
		return
	}
	mode := protocol.ModeSmart
	if pol := w.getPolicy(); pol != nil {
		mode = pol.Mode()
	}
	fn(mode)
}

func (w *worker) handleAsyncCommand(cmd asyncFlowCommand) asyncFlowResult {
	// Abort commands whose caller already timed out (closes 150ms timeout split-brain).
	if cmd.cancelled != nil && cmd.cancelled.Load() {
		return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
	}
	// Guard against stale-epoch enforcement commands queued before a mode switch (e.g. -> audit).
	if cmd.modeEpoch != 0 {
		if cur := w.currentModeEpoch(); cur != 0 && cmd.modeEpoch != cur {
			return asyncFlowResult{outcome: "stale_mode", enforced: false}
		}
	}
	if pol := w.getPolicy(); pol != nil && pol.Mode() == protocol.ModeAudit {
		return asyncFlowResult{outcome: "stale_mode", enforced: false}
	}

	var (
		found          bool
		finalized      *bool
		finalDec       *protocol.VerdictDecision
		pendingReceipt **pendingAuditCommit
		closeRemaining func()
	)
	switch cmd.meta.Proto {
	case protocol.ProtoTCP:
		if st, ok := w.activeTCP[cmd.streamID]; ok && st != nil && flowIdentityMatches(st.meta, cmd.meta) {
			found = true
			finalized = &st.finalized
			finalDec = &st.finalDec
			pendingReceipt = &st.pendingAsyncReceipt
			closeRemaining = st.closeRemaining
		}
	case protocol.ProtoUDP:
		if st, ok := w.activeUDP[cmd.streamID]; ok && st != nil && flowIdentityMatches(st.meta, cmd.meta) {
			if st.lastSeen.IsZero() || time.Since(st.lastSeen) <= 2*time.Minute {
				found = true
				finalized = &st.finalized
				finalDec = &st.finalDec
				pendingReceipt = &st.pendingAsyncReceipt
				closeRemaining = st.closeRemaining
			}
		}
	}

	if cmd.action == protocol.ActionRoute {
		// Never install a PBR route for an already-dropped stream!
		if found && *finalized && (finalDec.Verdict == protocol.VerdictDropStream || finalDec.Verdict == protocol.VerdictDrop) {
			return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
		}
		if w.router == nil || cmd.routeTarget == "" {
			return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
		}
		var (
			mark      uint32
			resetTCP  bool
			routeErr  error
			stale     bool
			cancelled bool
		)
		w.runEnforceGuard(func(curMode protocol.Mode) {
			if cmd.cancelled != nil && cmd.cancelled.Load() {
				cancelled = true
				return
			}
			if curMode == protocol.ModeAudit || (cmd.modeEpoch != 0 && w.currentModeEpoch() != cmd.modeEpoch) {
				stale = true
				return
			}
			mark, resetTCP, routeErr = w.router.RouteFlow(cmd.routeTarget, cmd.meta, "ml:"+cmd.ruleName)
		})
		if cancelled {
			return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
		}
		if stale {
			return asyncFlowResult{outcome: "stale_mode", enforced: false}
		}
		if routeErr != nil {
			return asyncFlowResult{outcome: "enforcement_failed", enforced: false, err: routeErr}
		}
		if !found || (*finalized && finalDec.Verdict == protocol.VerdictAcceptStream) {
			if resetTCP {
				return asyncFlowResult{outcome: "flow_ended", enforced: false}
			}
			return asyncFlowResult{outcome: "enforced_ok", enforced: true}
		}
		if !*finalized || finalDec.Verdict == protocol.VerdictAccept {
			*finalized = true
			*finalDec = protocol.VerdictDecision{
				Verdict:   protocol.VerdictRouteStream,
				RouteMark: mark,
				ResetTCP:  resetTCP,
			}
			if resetTCP && pendingReceipt != nil && cmd.receipt != nil {
				*pendingReceipt = cmd.receipt
			}
			closeRemaining()
			if resetTCP {
				return asyncFlowResult{outcome: "pending_apply", enforced: false}
			}
			return asyncFlowResult{outcome: "enforced_ok", enforced: true}
		}
		return asyncFlowResult{outcome: "enforced_ok", enforced: true}
	}

	if !found {
		return asyncFlowResult{outcome: "flow_ended", enforced: false}
	}
	return w.applyAsyncFlowVerdict(cmd, finalized, finalDec, pendingReceipt, closeRemaining)
}

func (w *worker) applyAsyncFlowVerdict(cmd asyncFlowCommand, finalized *bool, finalDec *protocol.VerdictDecision, pendingReceipt **pendingAuditCommit, closeRemaining func()) asyncFlowResult {
	switch cmd.action {
	case protocol.ActionBlock, protocol.ActionDrop:
		// Idempotency guard: if this exact stream is already dropped, avoid duplicate enforcement/counting.
		if *finalized && (finalDec.Verdict == protocol.VerdictDropStream || finalDec.Verdict == protocol.VerdictDrop) {
			return asyncFlowResult{outcome: "flow_ended", enforced: false}
		}
		// 1. Out-of-band strict 5-tuple blocker (e.g., AF_PACKET+nftables blocked_flow_v4/v6):
		// executes immediately in kernel under enforceGuard; requires explicit backend confirmation and NEVER widens scope.
		if w.flowBlocker != nil {
			var (
				blockErr  error
				stale     bool
				cancelled bool
			)
			w.runEnforceGuard(func(curMode protocol.Mode) {
				if cmd.cancelled != nil && cmd.cancelled.Load() {
					cancelled = true
					return
				}
				if curMode == protocol.ModeAudit || (cmd.modeEpoch != 0 && w.currentModeEpoch() != cmd.modeEpoch) {
					stale = true
					return
				}
				blockErr = w.flowBlocker.BlockFlow5Tuple(cmd.meta, 10*time.Minute)
			})
			if cancelled {
				return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
			}
			if stale {
				return asyncFlowResult{outcome: "stale_mode", enforced: false}
			}
			if blockErr != nil {
				return asyncFlowResult{outcome: "enforcement_failed", enforced: false, err: blockErr}
			}
			*finalized = true
			*finalDec = protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}
			closeRemaining()
			return asyncFlowResult{outcome: "enforced_ok", enforced: true}
		}
		// 2. Inline conntrack-capable backend (e.g., NFQUEUE): installing VerdictDropStream
		// on worker stream state only takes effect when the next packet arrives and setVerdict
		// succeeds. Report "pending_apply" now; confirm "enforced_ok" upon actual packet receipt
		// (or "flow_ended" if the flow closes without further packets).
		caps := w.capabilities()
		if !caps.StreamConntrack && !caps.Flow5TupleBlock {
			return asyncFlowResult{outcome: "enforcement_failed", enforced: false, err: dataplane.ErrUnsupportedEnforcementScope}
		}
		if *finalized && finalDec.Verdict == protocol.VerdictAcceptStream {
			return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
		}
		*finalized = true
		*finalDec = protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}
		if pendingReceipt != nil {
			*pendingReceipt = cmd.receipt
		}
		closeRemaining()
		return asyncFlowResult{outcome: "pending_apply", enforced: false}
	default:
		return asyncFlowResult{outcome: "enforcement_failed", enforced: false}
	}
}

const maxActiveTCPPerWorker = 4096

func (w *worker) safeFlushIdleTCP() {
	defer func() {
		w.inIdleFlush = false
		if r := recover(); r != nil {
			w.logger.Error("recovered panic in tcp idle flush", slog.Int("worker_id", w.id), slog.Any("panic", r))
		}
	}()
	now := time.Now()
	w.inIdleFlush = true
	w.tcpAssembler.FlushCloseOlderThan(now.Add(-2 * time.Minute))
	// Under SYN-flood / high half-open connection pressure, aggressively reap idle TCP streams >15s.
	if len(w.activeTCP) > maxActiveTCPPerWorker {
		w.tcpAssembler.FlushCloseOlderThan(now.Add(-15 * time.Second))
	}
	w.inIdleFlush = false
	if w.udpManager != nil {
		w.udpManager.evictIdle(now, udpStreamIdleTTL)
	}
	if w.onIdleTick != nil {
		w.onIdleTick(now)
	}
}

func (w *worker) incVerdictError() {
	if rec, ok := w.audit.(pkgaudit.EnforcementStatsRecorder); ok {
		rec.IncVerdictError()
	}
}

func (w *worker) run(ctx context.Context) {
	w.logger.Debug("dpi worker started", slog.Int("worker_id", w.id))
	defer w.logger.Debug("dpi worker stopped", slog.Int("worker_id", w.id))

	// Periodic idle stream sweep prevents unbounded RAM growth on embedded routers.
	flushTicker := time.NewTicker(30 * time.Second)
	defer flushTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-flushTicker.C:
			w.safeFlushIdleTCP()
		case cmd := <-w.asyncCh:
			res := w.safeHandleAsyncCommand(cmd)
			if cmd.reply != nil {
				cmd.reply <- res
			}
		case wp := <-w.ch:
			if wp == nil {
				return
			}
			w.deferSyncAudit = true
			w.pendingSync = nil
			w.curSrcMAC = wp.srcMAC
			w.curDstMAC = wp.dstMAC
			w.curHasMAC = wp.hasMAC
			dec := w.safeProcess(wp.streamID, wp.packet, wp.skipTCPChecksum)
			w.curHasMAC = false
			pending := w.pendingSync
			w.pendingSync = nil
			w.deferSyncAudit = false

			verdictErr := wp.setVerdict(dec)
			if verdictErr != nil {
				w.incVerdictError()
				w.logger.Warn("dataplane setVerdict failed",
					slog.Int("worker_id", w.id),
					slog.Uint64("stream_id", uint64(wp.streamID)),
					slog.Int("verdict", int(dec.Verdict)),
					slog.Any("err", verdictErr))
			}
			if pending != nil {
				commitErr := verdictErr
				if commitErr == nil && !isEnforcingVerdict(dec.Verdict) {
					commitErr = errors.New("verdict downgraded before dataplane enforcement")
				}
				w.commitPendingAudit(pending, commitErr)
			}
		}
	}
}

func (w *worker) commitPendingAudit(p *pendingAuditCommit, verdictErr error) {
	if p == nil {
		return
	}
	enforced := verdictErr == nil
	outcome := "enforced_ok"
	detail := p.detail
	if !enforced {
		outcome = "enforcement_failed"
		detail = appendDetailTag(detail, "verdict_err="+verdictErr.Error())
	} else {
		autoTag := w.applyAutoList(p.meta, p.autoList, p.autoListTTL, p.ruleName, true)
		detail = appendDetailTag(detail, autoTag)
	}

	if p.logEvent || !enforced {
		geoCountry, geoTags := w.enrichGeo(p.meta.DstIP)
		ev := pkgaudit.Event{
			Timestamp:        time.Now(),
			Transport:        p.meta.Proto.String(),
			SrcIP:            p.meta.SrcIP.String(),
			SrcPort:          p.meta.SrcPort,
			DstIP:            p.meta.DstIP.String(),
			DstPort:          p.meta.DstPort,
			DetectedProtocol: p.detectedProto,
			Category:         p.category,
			GeoCountry:       geoCountry,
			GeoTags:          geoTags,
			RuleName:         p.ruleName,
			Action:           p.action.String(),
			Enforced:         enforced,
			Outcome:          outcome,
			RouteTarget:      p.routeTarget,
			Detail:           detail,
			Mode:             p.mode,
		}
		if w.audit != nil {
			w.audit.Record(ev)
		}
		if w.notifier != nil && enforced {
			w.notifier.Emit(ev)
		}
	}

	if p.isAsyncML {
		w.incMLOutcome(outcome)
	}
	if w.audit != nil {
		w.audit.IncDisposition(p.action, p.detectedProto, p.routeTarget, enforced)
		w.audit.IncCategory(p.category)
	}
}

func (w *worker) safeHandleAsyncCommand(cmd asyncFlowCommand) (res asyncFlowResult) {
	res = asyncFlowResult{outcome: "enforcement_failed", enforced: false}
	defer func() {
		if r := recover(); r != nil {
			w.logger.Error("recovered panic in worker async command", slog.Int("worker_id", w.id), slog.Any("panic", r))
			res = asyncFlowResult{outcome: "enforcement_failed", enforced: false}
		}
	}()
	return w.handleAsyncCommand(cmd)
}

func (w *worker) safeProcess(streamID uint32, p gopacket.Packet, skipTCPChecksum bool) (dec protocol.VerdictDecision) {
	dec = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
	defer func() {
		if r := recover(); r != nil {
			w.pendingSync = nil
			w.logger.Error("recovered panic in dpi worker; failing open",
				slog.Int("worker_id", w.id),
				slog.Any("panic", r))
			dec = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
		}
	}()
	return w.processPacket(streamID, p, skipTCPChecksum)
}

func (w *worker) process(streamID uint32, p gopacket.Packet) protocol.VerdictDecision {
	return w.processPacket(streamID, p, false)
}

func (w *worker) processPacket(streamID uint32, p gopacket.Packet, skipTCPChecksum bool) protocol.VerdictDecision {
	netLayer := p.NetworkLayer()
	if netLayer == nil {
		return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
	}
	ipFlow := netLayer.NetworkFlow()
	trLayer := p.TransportLayer()
	if trLayer == nil {
		// Detect L3 VPN encapsulation protocols that lack TCP/UDP headers: IPsec ESP (50) and GRE (47).
		return w.handleL3Tunnel(ipFlow, netLayer)
	}
	switch tr := trLayer.(type) {
	case *layers.TCP:
		// Defeat bad-checksum chaff/desync DPI evasion before feeding the TCP reassembler,
		// while permitting Linux TX-offloaded CHECKSUM_PARTIAL outgoing frames on AF_PACKET.
		if !skipTCPChecksum && !verifyTCPChecksum(netLayer, tr) {
			return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
		}
		return w.handleTCP(ipFlow, p.Metadata(), tr)
	case *layers.UDP:
		var ts time.Time
		if md := p.Metadata(); md != nil {
			ts = md.CaptureInfo.Timestamp
		}
		dec := w.handleUDPAt(streamID, ipFlow, tr, ts)
		if dec.Verdict == protocol.VerdictAcceptModify && len(dec.ModifiedPayload) > 0 {
			failClosed := func() protocol.VerdictDecision {
				if w.capabilities().InlinePacketDrop {
					return protocol.VerdictDecision{Verdict: protocol.VerdictDrop}
				}
				return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
			}
			var netSer gopacket.SerializableLayer
			var isV6 bool
			switch nl := netLayer.(type) {
			case *layers.IPv4:
				ipCopy := *nl
				ipCopy.Protocol = layers.IPProtocolUDP
				netSer = &ipCopy
				_ = tr.SetNetworkLayerForChecksum(&ipCopy)
			case *layers.IPv6:
				// Build a clean 40-byte IPv6 header pointing directly to UDP so any
				// intermediate IPv6 extension headers do not corrupt NextHeader.
				ipCopy := &layers.IPv6{
					Version:      6,
					TrafficClass: nl.TrafficClass,
					FlowLabel:    nl.FlowLabel,
					NextHeader:   layers.IPProtocolUDP,
					HopLimit:     nl.HopLimit,
					SrcIP:        nl.SrcIP,
					DstIP:        nl.DstIP,
				}
				netSer = ipCopy
				isV6 = true
				_ = tr.SetNetworkLayerForChecksum(ipCopy)
			default:
				return failClosed()
			}
			_ = w.serBuf.Clear()
			err := gopacket.SerializeLayers(w.serBuf, gopacket.SerializeOptions{
				FixLengths:       true,
				ComputeChecksums: true,
			}, netSer, tr, gopacket.Payload(dec.ModifiedPayload))
			if err != nil {
				return failClosed()
			}
			cp := make([]byte, len(w.serBuf.Bytes()))
			copy(cp, w.serBuf.Bytes())
			// RFC 8200 §8.1: an IPv6 UDP checksum of 0x0000 MUST be transmitted as 0xFFFF.
			if isV6 && len(cp) >= 48 && cp[46] == 0 && cp[47] == 0 {
				cp[46] = 0xFF
				cp[47] = 0xFF
			}
			dec.ModifiedPayload = cp
		}
		return dec
	default:
		return protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
	}
}

// handleL3Tunnel inspects non-TCP/UDP L3 VPN protocols (IPsec ESP proto 50 and GRE proto 47)
// through Layer 0 -> Layer 1 (ipsec) -> Layer 2 -> Layer 3 so ESP/GRE tunnels are never blind spots.
func (w *worker) handleL3Tunnel(ipFlow gopacket.Flow, netLayer gopacket.NetworkLayer) protocol.VerdictDecision {
	var ipProto layers.IPProtocol
	switch nl := netLayer.(type) {
	case *layers.IPv4:
		ipProto = nl.Protocol
	case *layers.IPv6:
		ipProto = resolveIPv6UpperProto(nl)
	default:
		return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
	}

	var trProto protocol.TransportProto
	var subtype string
	switch ipProto {
	case layers.IPProtocolESP:
		trProto = protocol.ProtoESP
		subtype = "esp"
	case layers.IPProtocolGRE:
		trProto = protocol.ProtoGRE
		subtype = "gre"
	default:
		return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
	}

	srcIP := append(net.IP(nil), ipFlow.Src().Raw()...)
	dstIP := append(net.IP(nil), ipFlow.Dst().Raw()...)
	meta := protocol.FlowMeta{
		Proto:     trProto,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcMAC:    w.curSrcMAC,
		DstMAC:    w.curDstMAC,
		HasMAC:    w.curHasMAC,
		FirstSeen: time.Now(),
	}
	pol := w.getPolicy()
	if vd, final := w.checkDynamicBlock(meta, pol.Mode()); final {
		return vd
	}
	if w.intel != nil && w.intel.IsPrivateOrLocal(dstIP) {
		return protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
	}
	bag := protocol.PropertyBag{
		"ipsec": protocol.Props{"detected": true, "subtype": subtype},
	}
	if cls := w.getClassifier().Evaluate(meta, bag, w.intel); cls.Detected {
		bag["classify"] = cls.ToProps()
	}
	res := pol.Evaluate(meta, bag)
	if len(res.LogMatches) > 0 {
		w.recordLogMatches(meta, res.LogMatches, nil, pol.Mode())
	}
	if res.Action != protocol.ActionMaybe && res.Action != protocol.ActionModify {
		vd, _ := w.resolveDisposition(meta, res, pol.Mode())
		return vd
	}
	return protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
}

func resolveIPv6UpperProto(nl *layers.IPv6) layers.IPProtocol {
	proto := nl.NextHeader
	payload := nl.Payload
	off := 0
	for hops := 0; hops < 16; hops++ {
		switch proto {
		case layers.IPProtocolIPv6HopByHop, layers.IPProtocolIPv6Routing, layers.IPProtocolIPv6Destination, layers.IPProtocol(135):
			if len(payload) < off+2 {
				return proto
			}
			next := layers.IPProtocol(payload[off])
			hdrLen := (int(payload[off+1]) + 1) * 8
			if off+hdrLen > len(payload) {
				return proto
			}
			proto = next
			off += hdrLen
		case layers.IPProtocolAH:
			if len(payload) < off+2 {
				return proto
			}
			next := layers.IPProtocol(payload[off])
			hdrLen := (int(payload[off+1]) + 2) * 4
			if hdrLen < 12 || off+hdrLen > len(payload) {
				return proto
			}
			proto = next
			off += hdrLen
		default:
			return proto
		}
	}
	return proto
}

func (w *worker) checkDynamicBlock(meta protocol.FlowMeta, mode protocol.Mode) (protocol.VerdictDecision, bool) {
	if w.intel == nil {
		return protocol.VerdictDecision{}, false
	}
	if meta.HasMAC {
		pkgintel.ObserveIPMAC(w.intel, meta.SrcIP, meta.SrcMAC, meta.FirstSeen)
		pkgintel.ObserveIPMAC(w.intel, meta.DstIP, meta.DstMAC, meta.FirstSeen)
	}
	// 1. Global Whitelist ALWAYS takes highest priority (overrides blacklist, dynamic blocklist, and all DPI shields).
	// Keep port-53 DNS traffic flowing through DNSAnalyzer so local DNS-SNI cache stays warm.
	wlByMAC := meta.HasMAC && (pkgintel.IsWhitelistedMAC(w.intel, meta.SrcMAC) || pkgintel.IsWhitelistedMAC(w.intel, meta.DstMAC))
	if wlByMAC || w.intel.IsWhitelistedIP(meta.SrcIP, meta.DstIP) {
		if meta.SrcPort == 53 || meta.DstPort == 53 {
			return protocol.VerdictDecision{}, false
		}
		ruleName := "global-whitelist-ip"
		if wlByMAC {
			ruleName = "global-whitelist-mac"
		}
		dec := pkgpolicy.Decision{
			Action:           protocol.ActionAllow,
			RuleName:         ruleName,
			DetectedProtocol: "whitelist",
			Log:              false,
		}
		return w.resolveDisposition(meta, dec, mode)
	}
	// 2. Global Persistent Blacklist blocks immediately on first packet.
	blByMAC := meta.HasMAC && (pkgintel.IsBlacklistedMAC(w.intel, meta.SrcMAC) || pkgintel.IsBlacklistedMAC(w.intel, meta.DstMAC))
	if blByMAC || w.intel.IsBlacklistedIP(meta.SrcIP, meta.DstIP) {
		ruleName := "global-blacklist-ip"
		detail := "src=" + meta.SrcIP.String() + " dst=" + meta.DstIP.String()
		if blByMAC {
			ruleName = "global-blacklist-mac"
			macStr := net.HardwareAddr(meta.SrcMAC[:]).String()
			if pkgintel.IsBlacklistedMAC(w.intel, meta.DstMAC) {
				macStr = net.HardwareAddr(meta.DstMAC[:]).String()
			}
			detail = "mac=" + macStr + " " + detail
		}
		dec := pkgpolicy.Decision{
			Action:           protocol.ActionBlock,
			RuleName:         ruleName,
			DetectedProtocol: "blacklist",
			Detail:           detail,
			Log:              true,
		}
		return w.resolveDisposition(meta, dec, mode)
	}
	// 3. Runtime Dynamic Blocklist (1-click LuCI / CLI / DPI auto-block).
	if blocked, reason := w.intel.IsBlockedIP(meta.DstIP); blocked {
		dec := pkgpolicy.Decision{
			Action:           protocol.ActionBlock,
			RuleName:         "dynamic-blocklist",
			DetectedProtocol: "blocklist",
			Detail:           "dst=" + meta.DstIP.String() + " reason=" + reason,
			Log:              true,
		}
		return w.resolveDisposition(meta, dec, mode)
	}
	if blocked, reason := w.intel.IsBlockedIP(meta.SrcIP); blocked {
		dec := pkgpolicy.Decision{
			Action:           protocol.ActionBlock,
			RuleName:         "dynamic-blocklist",
			DetectedProtocol: "blocklist",
			Detail:           "src=" + meta.SrcIP.String() + " reason=" + reason,
			Log:              true,
		}
		return w.resolveDisposition(meta, dec, mode)
	}
	return protocol.VerdictDecision{}, false
}

func (w *worker) targetIsClientScoped(targetName string) bool {
	if w.router == nil || targetName == "" {
		return false
	}
	for _, t := range w.router.Targets() {
		if t.Name == targetName {
			return t.Granularity == protocol.GranularitySrcDstIP
		}
	}
	return false
}

// preRouteFromDNS inspects decoded DNS responses and pre-populates kernel multi-WAN
// PBR sets before the client sends TCP SYN #1, eliminating first-connection RST latency.
// Strictly consumes ONLY CNAME-validated IPs (`validated_ips`) — never falling back to
// unvalidated `resolved_ips`. Untrusted external resolver responses are further restricted
// to client-scoped (`src_dst`) targets so one client's external DNS cannot steer other clients.
func (w *worker) preRouteFromDNS(meta protocol.FlowMeta, bag protocol.PropertyBag, pol pkgpolicy.Engine) {
	if w.router == nil || pol == nil {
		return
	}
	dnsProps := bag["dns"]
	if dnsProps == nil || !dnsProps.Bool("qr") {
		return
	}
	trustedResolver := dnsProps.Bool("trusted_resolver")
	queryMatched := dnsProps.Bool("query_matched")
	if !trustedResolver && !queryMatched {
		return
	}
	qname := dnsProps.String("qname")
	rawIPs, ok := dnsProps["validated_ips"].([]string)
	if qname == "" || !ok || len(rawIPs) == 0 {
		return
	}

	mode := pol.Mode()
	enforced := mode != protocol.ModeAudit
	limit := len(rawIPs)
	if limit > 16 {
		limit = 16
	}

	// When NFQUEUE dns_snoop_out captures a router->LAN DNS reply without seeing the
	// client->router query first, meta.SrcPort == 53 and meta.DstIP is the LAN client!
	clientIP := meta.SrcIP
	if meta.SrcPort == 53 && meta.DstPort != 53 && meta.DstIP != nil {
		clientIP = meta.DstIP
	}

	for _, ipStr := range rawIPs[:limit] {
		ip := net.ParseIP(ipStr)
		if ip == nil || (w.intel != nil && w.intel.IsPrivateOrLocal(ip)) {
			continue
		}
		probeMeta := protocol.FlowMeta{
			StreamID: meta.StreamID,
			Proto:    protocol.ProtoTCP,
			SrcIP:    clientIP,
			DstIP:    ip,
			DstPort:  443,
		}
		dec := pol.EvaluatePreRouteDomain(probeMeta, qname, ip)
		if dec.Action != protocol.ActionRoute || dec.RouteTarget == "" {
			continue
		}
		// Untrusted query-matched external DNS answers must NEVER install global dst_ip
		// PBR rules that impact other LAN clients; require client-scoped (src_dst) targets.
		if !trustedResolver && !w.targetIsClientScoped(dec.RouteTarget) {
			continue
		}
		if enforced {
			var (
				routeErr error
				aborted  bool
			)
			w.runEnforceGuard(func(curMode protocol.Mode) {
				if curMode == protocol.ModeAudit {
					aborted = true
					return
				}
				_, _, routeErr = w.router.RouteFlow(dec.RouteTarget, probeMeta, dec.RuleName+":dns-preroute")
			})
			if aborted {
				enforced = false
				mode = protocol.ModeAudit
			} else if routeErr != nil {
				w.logger.Warn("dns pre-route failed",
					slog.String("qname", qname),
					slog.String("ip", ipStr),
					slog.String("target", dec.RouteTarget),
					slog.Any("err", routeErr))
				continue
			}
		}
		if w.audit != nil {
			w.audit.Record(pkgaudit.Event{
				Timestamp:        time.Now(),
				Transport:        "dns",
				SrcIP:            clientIP.String(),
				DstIP:            ipStr,
				DetectedProtocol: "dns_preroute",
				RuleName:         dec.RuleName,
				Action:           "preroute",
				Enforced:         enforced,
				RouteTarget:      dec.RouteTarget,
				Detail:           dec.Detail,
				Mode:             mode,
			})
			w.audit.IncDisposition(protocol.ActionRoute, "dns_preroute", dec.RouteTarget, enforced)
		}
	}
}

func (w *worker) flushDNSObservations(shared *pkganalyzer.SharedFlowState, commit bool) {
	if shared == nil || len(shared.PendingDNSObservations) == 0 {
		return
	}
	if commit && w.intel != nil {
		if scoped, ok := w.intel.(pkgintel.ScopedDNSRecorder); ok {
			for _, obs := range shared.PendingDNSObservations {
				scoped.RecordDNSObservation(obs)
			}
		} else {
			for _, obs := range shared.PendingDNSObservations {
				w.intel.RecordDNS(obs.Domain, obs.IPs, obs.TTL)
			}
		}
	}
	shared.PendingDNSObservations = shared.PendingDNSObservations[:0]
}

func (w *worker) applyAutoList(meta protocol.FlowMeta, autoList string, ttl time.Duration, ruleName string, enforced bool) string {
	if autoList == "" || autoList == "none" || w.intel == nil {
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
	w.runEnforceGuard(func(curMode protocol.Mode) {
		if curMode == protocol.ModeAudit {
			return
		}
		if !w.intel.AddAutoAccessIP(kind, scope, targetIP, "L3:"+ruleName, ttl) {
			return
		}
		added = true
		if kind == "blacklist" && scope == "dst" && w.onBlockIP != nil {
			kernTTL := ttl
			if kernTTL <= 0 {
				kernTTL = 24 * time.Hour
			}
			w.onBlockIP(targetIP, kernTTL)
		}
	})
	if !added {
		return ""
	}
	return "auto_list=" + autoList
}

func appendDetailTag(base, tag string) string {
	if tag == "" {
		return base
	}
	if base == "" {
		return tag
	}
	return base + " " + tag
}

func (w *worker) recordLogMatches(meta protocol.FlowMeta, matches []pkgpolicy.LogMatch, logged map[string]struct{}, mode protocol.Mode) {
	if len(matches) == 0 {
		return
	}
	enforced := mode != protocol.ModeAudit
	for _, m := range matches {
		if logged != nil {
			if _, seen := logged[m.RuleName]; seen {
				continue
			}
			logged[m.RuleName] = struct{}{}
		}
		autoTag := w.applyAutoList(meta, m.AutoList, m.AutoListTTL, m.RuleName, enforced)
		if w.audit == nil {
			continue
		}
		geoCountry, geoTags := w.enrichGeo(meta.DstIP)
		w.audit.Record(pkgaudit.Event{
			Timestamp:        time.Now(),
			Transport:        meta.Proto.String(),
			SrcIP:            meta.SrcIP.String(),
			SrcPort:          meta.SrcPort,
			DstIP:            meta.DstIP.String(),
			DstPort:          meta.DstPort,
			DetectedProtocol: m.DetectedProtocol,
			Category:         m.Category,
			GeoCountry:       geoCountry,
			GeoTags:          geoTags,
			RuleName:         m.RuleName,
			Action:           "audit",
			Enforced:         false,
			Detail:           appendDetailTag(m.Detail, autoTag),
			Mode:             mode,
		})
		w.audit.IncDisposition(protocol.ActionBlock, m.DetectedProtocol, "", false)
		w.audit.IncCategory(m.Category)
	}
}

func (w *worker) resolveDisposition(meta protocol.FlowMeta, dec pkgpolicy.Decision, mode protocol.Mode) (protocol.VerdictDecision, bool) {
	// Uniform global mode gate: Audit mode NEVER drops, reroutes, or mutates access lists.
	enforced := mode != protocol.ModeAudit
	outcome := "enforced_ok"
	if !enforced {
		outcome = "audit_only"
	}

	var vd protocol.VerdictDecision
	var final bool

	if !enforced && (dec.Action == protocol.ActionBlock || dec.Action == protocol.ActionDrop || dec.Action == protocol.ActionRoute) {
		vd = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
		final = true
	} else {
		caps := w.capabilities()
		switch dec.Action {
		case protocol.ActionAllow:
			vd = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
			final = true
		case protocol.ActionBlock:
			canFlow5Tuple := caps.Flow5TupleBlock && (meta.Proto == protocol.ProtoTCP || meta.Proto == protocol.ProtoUDP)
			if !canFlow5Tuple && !caps.StreamConntrack {
				enforced = false
				outcome = "unsupported_scope"
				vd = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
				final = true
			} else {
				vd = protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}
				final = true
			}
		case protocol.ActionDrop:
			if meta.Proto == protocol.ProtoTCP {
				if !caps.Flow5TupleBlock && !caps.StreamConntrack {
					enforced = false
					outcome = "unsupported_scope"
					vd = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
					final = true
				} else {
					vd = protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}
					final = true
				}
			} else if !caps.InlinePacketDrop {
				// Copy-only backends (e.g. AF_PACKET) cannot drop a single UDP packet without
				// widening blast radius; downgrade honestly to audit-only instead of claiming Enforced=true.
				enforced = false
				outcome = "unsupported_scope"
				vd = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
				final = false
			} else {
				vd = protocol.VerdictDecision{Verdict: protocol.VerdictDrop}
				final = false
			}
		case protocol.ActionRoute:
			if w.router == nil || dec.RouteTarget == "" {
				w.logger.Warn("route action matched without configured router/target; allowing flow",
					slog.String("rule", dec.RuleName), slog.String("target", dec.RouteTarget))
				enforced = false
				outcome = "enforcement_failed"
				vd = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
				final = true
			} else if meta.SrcPort == 53 || meta.DstPort == 53 ||
				dataplane.IsPrivateOrSpecialIP(meta.DstIP) ||
				(w.intel != nil && w.intel.IsPrivateOrLocal(meta.DstIP)) {
				// Never steer port-53 DNS flows (router/LAN replies or public resolver queries)
				// or private/local destination IPs into WAN PBR sets; preRouteFromDNS handles
				// steering resolved public IPs cleanly. Return immediately without falsely
				// reporting Enforced=true, incrementing RoutedTotal, firing webhooks, or mutating auto-lists.
				return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}, false
			} else {
				var (
					mark     uint32
					resetTCP bool
					err      error
					aborted  bool
				)
				w.runEnforceGuard(func(curMode protocol.Mode) {
					if curMode == protocol.ModeAudit {
						aborted = true
						return
					}
					mark, resetTCP, err = w.router.RouteFlow(dec.RouteTarget, meta, dec.RuleName)
				})
				if aborted {
					enforced = false
					outcome = "audit_only"
					vd = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
					final = true
				} else if err != nil {
					w.logger.Error("multi-WAN route action failed; failing open",
						slog.String("rule", dec.RuleName),
						slog.String("target", dec.RouteTarget),
						slog.Any("err", err))
					enforced = false
					outcome = "enforcement_failed"
					vd = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
					final = true
				} else {
					vd = protocol.VerdictDecision{
						Verdict:   protocol.VerdictRouteStream,
						RouteMark: mark,
						ResetTCP:  resetTCP,
					}
					final = true
				}
			}
		default:
			vd = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
			final = false
		}
	}

	// Defer sync audit & BlockedTotal accounting until wp.setVerdict(vd) confirms execution
	// in the kernel dataplane so failed verdicts never inflate Enforced=true / BlockedTotal.
	if enforced && w.deferSyncAudit && isEnforcingVerdict(vd.Verdict) {
		logEvent := dec.Log || dec.AutoList != "" || dec.Action == protocol.ActionBlock || dec.Action == protocol.ActionDrop || dec.Action == protocol.ActionRoute || dec.Action == protocol.ActionModify
		w.pendingSync = &pendingAuditCommit{
			meta:          meta,
			action:        dec.Action,
			detectedProto: dec.DetectedProtocol,
			category:      dec.Category,
			routeTarget:   dec.RouteTarget,
			ruleName:      dec.RuleName,
			detail:        dec.Detail,
			autoList:      dec.AutoList,
			autoListTTL:   dec.AutoListTTL,
			mode:          mode,
			logEvent:      logEvent,
		}
		return vd, final
	}

	autoTag := w.applyAutoList(meta, dec.AutoList, dec.AutoListTTL, dec.RuleName, enforced)
	detail := appendDetailTag(dec.Detail, autoTag)

	if dec.Log || dec.Action != protocol.ActionAllow || autoTag != "" {
		if dec.Log || autoTag != "" || dec.Action == protocol.ActionBlock || dec.Action == protocol.ActionDrop || dec.Action == protocol.ActionRoute || dec.Action == protocol.ActionModify {
			geoCountry, geoTags := w.enrichGeo(meta.DstIP)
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
				Detail:           detail,
				Mode:             mode,
			}
			if w.audit != nil {
				w.audit.Record(ev)
			}
			if w.notifier != nil && enforced {
				w.notifier.Emit(ev)
			}
		}
	}

	if w.audit != nil {
		w.audit.IncDisposition(dec.Action, dec.DetectedProtocol, dec.RouteTarget, enforced)
		w.audit.IncCategory(dec.Category)
	}
	return vd, final
}

func applyPropUpdate(bag protocol.PropertyBag, name string, upd *protocol.PropUpdate) bool {
	if upd == nil || upd.Op == protocol.UpdateNone {
		return false
	}
	switch upd.Op {
	case protocol.UpdateDelete:
		if _, ok := bag[name]; ok {
			delete(bag, name)
			return true
		}
		return false
	case protocol.UpdateReplace:
		bag[name] = upd.Props
		return true
	case protocol.UpdateMerge:
		dst, ok := bag[name]
		if !ok || dst == nil {
			dst = make(protocol.Props, len(upd.Props))
			bag[name] = dst
		}
		for k, v := range upd.Props {
			dst[k] = v
		}
		return true
	default:
		return false
	}
}
