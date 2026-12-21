// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"net"
	"time"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/reassembly"
)

type tcpContext struct {
	*gopacket.PacketMetadata
	decision protocol.VerdictDecision
}

func (c *tcpContext) GetCaptureInfo() gopacket.CaptureInfo {
	if c.PacketMetadata == nil || c.CaptureInfo.Timestamp.IsZero() {
		return gopacket.CaptureInfo{Timestamp: time.Now()}
	}
	return c.CaptureInfo
}

type tcpStreamFactory struct {
	worker     *worker
	nextStream func() int64
}

func (f *tcpStreamFactory) New(ipFlow, _ gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	srcIP := append(net.IP(nil), ipFlow.Src().Raw()...)
	dstIP := append(net.IP(nil), ipFlow.Dst().Raw()...)
	firstSeen := time.Now()
	if ac != nil {
		if ts := ac.GetCaptureInfo().Timestamp; !ts.IsZero() {
			firstSeen = ts
		}
	}
	meta := protocol.FlowMeta{
		StreamID:  f.nextStream(),
		Proto:     protocol.ProtoTCP,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcPort:   uint16(tcp.SrcPort),
		DstPort:   uint16(tcp.DstPort),
		SrcMAC:    f.worker.curSrcMAC,
		DstMAC:    f.worker.curDstMAC,
		HasMAC:    f.worker.curHasMAC,
		FirstSeen: firstSeen,
	}
	if f.worker.audit != nil {
		f.worker.audit.IncStream()
	}

	// Hard SYN-flood memory guard: never call FlushCloseOlderThan synchronously inside New()
	// (avoids O(N^2) CPU freeze and cross-flow pendingSync corruption under SYN bursts).
	// Return a lightweight finalized pass-through stream when overloaded.
	if len(f.worker.activeTCP) >= maxActiveTCPPerWorker*2 {
		return &tcpStream{
			worker:    f.worker,
			meta:      meta,
			finalized: true,
			finalDec:  protocol.VerdictDecision{Verdict: protocol.VerdictAccept},
		}
	}

	shared := &pkganalyzer.SharedFlowState{}
	shared.SetLastPacketTime(firstSeen)

	// Mid-stream TCP guard: if the first packet we observe for a TCP flow does NOT carry
	// the SYN flag (e.g. an already-established long-lived BGP/HTTP/TLS connection picked up
	// after daemon restart or the 2-minute idle stream sweep), defer first-packet DPI/FET
	// analyzers so arbitrary mid-stream ciphertext is never misclassified. However, track
	// midStream=true so that if a forged pre-SYN packet preceded a real TCP SYN, the stream
	// immediately upgrades to full DPI upon seeing SYN and never prematurely offloads on empty ACKs.
	midStream := tcp != nil && !tcp.SYN

	// Defer allocating ~15-20 TCP analyzer instances until the first application payload byte
	// arrives so bare SYN floods never multiply per-flow heap footprint before 3-way handshake.
	st := &tcpStream{
		worker:           f.worker,
		meta:             meta,
		shared:           shared,
		bag:              make(protocol.PropertyBag),
		virgin:           true,
		midStream:        midStream,
		pendingAnalyzers: !midStream,
		finalDec:         protocol.VerdictDecision{Verdict: protocol.VerdictAccept},
	}
	f.worker.registerActiveTCP(st)
	if f.worker.trackFlow != nil {
		f.worker.trackFlow(f.worker.id, meta, shared)
	}
	return st
}

type tcpAnalyzerEntry struct {
	name     string
	stream   pkganalyzer.TCPStream
	hasLimit bool
	quota    int
}

type tcpStream struct {
	worker              *worker
	meta                protocol.FlowMeta
	shared              *pkganalyzer.SharedFlowState
	bag                 protocol.PropertyBag
	active              []*tcpAnalyzerEntry
	loggedRule          map[string]struct{}
	virgin              bool
	midStream           bool
	pendingAnalyzers    bool
	midStreamDataPkts   int
	finalized           bool
	finalDec            protocol.VerdictDecision
	pendingAsyncReceipt *pendingAuditCommit
}

func (s *tcpStream) effectiveFinalDecision() protocol.VerdictDecision {
	pol := s.worker.getPolicy()
	if pol != nil && pol.Mode() == protocol.ModeAudit && isEnforcingVerdict(s.finalDec.Verdict) {
		s.pendingAsyncReceipt = nil
		return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
	}
	if s.pendingAsyncReceipt != nil && s.worker != nil && s.worker.deferSyncAudit {
		s.worker.pendingSync = s.pendingAsyncReceipt
		s.pendingAsyncReceipt = nil
	}
	return s.finalDec
}

func (s *tcpStream) ensureAnalyzers() {
	if !s.pendingAnalyzers || s.midStream {
		return
	}
	s.pendingAnalyzers = false
	pol := s.worker.getPolicy()
	if pol == nil {
		return
	}
	ctx := pkganalyzer.Context{
		Flow:   s.meta,
		Logger: s.worker.logger,
		Intel:  s.worker.intel,
		Shared: s.shared,
	}
	entries := make([]*tcpAnalyzerEntry, 0, len(pol.ActiveAnalyzers()))
	for _, a := range pol.ActiveAnalyzers() {
		ta, ok := a.(pkganalyzer.TCPAnalyzer)
		if !ok {
			continue
		}
		entries = append(entries, &tcpAnalyzerEntry{
			name:     ta.Name(),
			stream:   ta.NewTCPStream(ctx),
			hasLimit: ta.ByteLimit() > 0,
			quota:    ta.ByteLimit(),
		})
	}
	s.active = entries
}

// upgradeFromMidStream activates the full TCP analyzer pipeline when a real SYN arrives on
// a flow previously created by a pre-SYN/out-of-order segment (closes pre-SYN DPI bypass).
func (s *tcpStream) upgradeFromMidStream() {
	s.midStream = false
	s.midStreamDataPkts = 0
	s.finalized = false
	s.virgin = true
	s.pendingAnalyzers = true
	s.finalDec = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
	s.active = nil
}

func (s *tcpStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, _ reassembly.Sequence, _ *bool, ac reassembly.AssemblerContext) bool {
	// Record capture-point monotonic timestamps for TCP 3-way handshake RTT (T_RTT)
	// so ML cross-layer RTT delta (A_RTT - T_RTT) uses the exact capture-point clock.
	if tcp != nil && s.shared != nil {
		ts := ci.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		s.shared.SetLastPacketTime(ts)
		if tcp.SYN && !tcp.ACK && s.shared.Timing.SYNTime.IsZero() {
			s.shared.Timing.SYNTime = ts
		} else if tcp.SYN && tcp.ACK && s.shared.Timing.SYNACKTime.IsZero() {
			s.shared.Timing.SYNACKTime = ts
			if !s.shared.Timing.SYNTime.IsZero() && ts.After(s.shared.Timing.SYNTime) {
				s.shared.Timing.TCPRTT = ts.Sub(s.shared.Timing.SYNTime)
			}
		} else if !tcp.SYN && tcp.ACK && dir == reassembly.TCPDirClientToServer && s.shared.Timing.ClientACKTime.IsZero() && !s.shared.Timing.SYNACKTime.IsZero() {
			s.shared.Timing.ClientACKTime = ts
			if s.shared.Timing.TCPRTT == 0 && !s.shared.Timing.SYNTime.IsZero() && ts.After(s.shared.Timing.SYNTime) {
				s.shared.Timing.TCPRTT = ts.Sub(s.shared.Timing.SYNTime)
			}
		}
	}

	// If a genuine SYN arrives after a pre-SYN chaff/ACK packet created a midStream entry,
	// upgrade immediately to full DPI (unless the stream was already explicitly dropped/routed).
	if s.midStream && tcp != nil && tcp.SYN && !isEnforcingVerdict(s.finalDec.Verdict) {
		s.upgradeFromMidStream()
	}

	pol := s.worker.getPolicy()
	if s.virgin && pol != nil {
		if vd, final := s.worker.checkDynamicBlock(s.meta, pol.Mode()); final {
			s.virgin = false
			s.finalized = true
			s.finalDec = vd
			s.closeRemaining()
			if ctx, ok := ac.(*tcpContext); ok && ctx != nil {
				ctx.decision = vd
			}
			return false
		}
	}
	if !s.finalized && s.midStream {
		// Never return true from Accept() for non-SYN midStream packets:
		// 1) Prevents pre-SYN decoy payloads from being buffered in gopacket's half.first
		//    and later hijacking the sequence window after upgradeFromMidStream() on real SYN.
		// 2) Prevents pre-existing established connections from buffering 48 pages each and
		//    exhausting MaxBufferedPagesTotal.
		if tcp != nil && len(tcp.Payload) > 0 {
			s.midStreamDataPkts++
			if s.midStreamDataPkts >= 4 {
				s.finalized = true
				s.finalDec = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
				if ctx, ok := ac.(*tcpContext); ok && ctx != nil {
					ctx.decision = s.finalDec
				}
				if s.worker.audit != nil {
					s.worker.audit.IncDisposition(protocol.ActionAllow, "", "", true)
				}
				return false
			}
		}
		if ctx, ok := ac.(*tcpContext); ok && ctx != nil {
			ctx.decision = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
		}
		return false
	}
	if !s.finalized && (len(s.active) > 0 || s.pendingAnalyzers || s.virgin) {
		return true
	}
	if ctx, ok := ac.(*tcpContext); ok && ctx != nil {
		ctx.decision = s.effectiveFinalDecision()
	}
	return false
}

func (s *tcpStream) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	dir, start, end, skip := sg.Info()
	aDir := pkganalyzer.DirClientToServer
	if dir == reassembly.TCPDirServerToClient {
		aDir = pkganalyzer.DirServerToClient
	}
	avail, _ := sg.Lengths()
	data := sg.Fetch(avail)

	ctx, _ := ac.(*tcpContext)
	if s.shared != nil && ctx != nil {
		if ts := ctx.GetCaptureInfo().Timestamp; !ts.IsZero() {
			s.shared.SetLastPacketTime(ts)
		}
	}
	if s.finalized {
		if ctx != nil {
			ctx.decision = s.effectiveFinalDecision()
		}
		return
	}
	pol := s.worker.getPolicy()
	if s.virgin && pol != nil {
		if vd, final := s.worker.checkDynamicBlock(s.meta, pol.Mode()); final {
			s.virgin = false
			if ctx != nil {
				ctx.decision = vd
			}
			s.finalized = true
			s.finalDec = vd
			s.closeRemaining()
			return
		}
	}

	if s.midStream && len(data) > 0 {
		s.midStreamDataPkts++
	}
	if len(data) > 0 || skip > 0 {
		s.ensureAnalyzers()
	}

	updated := false
	dnsUpdated := false
	// Forward iteration preserves deterministic Stage-1 -> Stage-2 ordering so shared parsers
	// (dns, tls, http) populate s.shared BEFORE Stage-2 detectors (vless, reality, trojan, anytls, etc.) run.
	kept := s.active[:0]
	for _, entry := range s.active {
		upd, closeUpd, done := s.feedEntry(entry, aDir, start, end, skip, data)
		if applyPropUpdate(s.bag, entry.name, upd) {
			updated = true
			if entry.name == "dns" {
				dnsUpdated = true
			}
		}
		if applyPropUpdate(s.bag, entry.name, closeUpd) {
			updated = true
			if entry.name == "dns" {
				dnsUpdated = true
			}
		}
		if !done {
			kept = append(kept, entry)
		}
	}
	s.active = kept
	if s.shared != nil {
		s.shared.PublishSNISnapshot(s.shared.TLS.SNI, s.shared.QUIC.SNI)
		publishAsyncSafetySnapshots(s.shared, s.bag)
	}

	if (updated || s.virgin) && pol != nil {
		s.virgin = false
		if updated {
			if cls := s.worker.getClassifier().Evaluate(s.meta, s.bag, s.worker.intel); cls.Detected {
				s.bag["classify"] = cls.ToProps()
			} else {
				delete(s.bag, "classify")
			}
		}
		res := pol.Evaluate(s.meta, s.bag)
		dnsAllowed := res.Action != protocol.ActionBlock && res.Action != protocol.ActionDrop && res.Action != protocol.ActionModify
		s.worker.flushDNSObservations(s.shared, dnsAllowed)
		if dnsUpdated && dnsAllowed {
			s.worker.preRouteFromDNS(s.meta, s.bag, pol)
		}
		evalMode := pol.Mode()
		// During periodic idle FlushCloseOlderThan, there is no live packet verdict to execute;
		// force audit-only semantics so idle flushes never record false Enforced=true, never
		// mutate auto-lists, and never clobber pendingSync.
		if s.worker.inIdleFlush {
			evalMode = protocol.ModeAudit
		}
		if len(res.LogMatches) > 0 {
			if s.loggedRule == nil {
				s.loggedRule = make(map[string]struct{}, len(res.LogMatches))
			}
			s.worker.recordLogMatches(s.meta, res.LogMatches, s.loggedRule, evalMode)
		}
		// UDP-only modifiers (e.g. dns_rewrite sinkhole) cannot rewrite TCP streams in-place;
		// fail closed to ActionBlock on TCP (e.g. TCP/53 fallback) so sinkhole rules cannot be bypassed.
		if res.Action == protocol.ActionModify {
			res.Action = protocol.ActionBlock
			res.Detail = appendDetailTag(res.Detail, "tcp_modify_fallback=block")
		}
		if res.Action != protocol.ActionMaybe {
			vd, final := s.worker.resolveDisposition(s.meta, res, evalMode)
			if ctx != nil && !s.worker.inIdleFlush {
				ctx.decision = vd
			}
			if final {
				s.finalized = true
				s.finalDec = vd
				s.closeRemaining()
				return
			}
		}
	} else if dnsUpdated {
		s.worker.flushDNSObservations(s.shared, true)
		s.worker.preRouteFromDNS(s.meta, s.bag, pol)
	} else {
		s.worker.flushDNSObservations(s.shared, true)
	}

	if !s.pendingAnalyzers && len(s.active) == 0 && !s.finalized {
		// Mid-stream flows never fast-path offload on empty/early pre-SYN packets so a genuine
		// SYN arriving next still gets full DPI; genuine long-lived pre-existing flows offload
		// after carrying >=4 real payload chunks without a SYN.
		if s.midStream && s.midStreamDataPkts < 4 {
			if ctx != nil {
				ctx.decision = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
			}
			return
		}
		s.finalized = true
		s.finalDec = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
		if ctx != nil {
			ctx.decision = s.finalDec
		}
		if s.worker.audit != nil {
			s.worker.audit.IncDisposition(protocol.ActionAllow, "", "", true)
		}
	}
}

func (s *tcpStream) ReassemblyComplete(_ reassembly.AssemblerContext) bool {
	if s.pendingAsyncReceipt != nil {
		s.pendingAsyncReceipt = nil
		s.worker.incMLOutcome("flow_ended")
	}
	s.worker.unregisterActiveTCP(uint64(s.meta.StreamID), s)
	s.closeRemaining()
	return true
}

func (s *tcpStream) closeRemaining() {
	updated := false
	for _, entry := range s.active {
		if upd := entry.stream.Close(false); upd != nil {
			if applyPropUpdate(s.bag, entry.name, upd) {
				updated = true
			}
		}
	}
	s.active = nil
	pol := s.worker.getPolicy()
	if updated && !s.finalized && pol != nil {
		if cls := s.worker.getClassifier().Evaluate(s.meta, s.bag, s.worker.intel); cls.Detected {
			s.bag["classify"] = cls.ToProps()
		}
		res := pol.Evaluate(s.meta, s.bag)
		if len(res.LogMatches) > 0 {
			if s.loggedRule == nil {
				s.loggedRule = make(map[string]struct{}, len(res.LogMatches))
			}
			s.worker.recordLogMatches(s.meta, res.LogMatches, s.loggedRule, protocol.ModeAudit)
		}
		// closeRemaining has no active packet verdict handle (called on stream teardown/idle flush),
		// so late-close matches are strictly recorded as non-enforced audit observations.
		if res.Action != protocol.ActionMaybe && res.Action != protocol.ActionModify {
			_, _ = s.worker.resolveDisposition(s.meta, res, protocol.ModeAudit)
		}
	}
}

func (s *tcpStream) feedEntry(entry *tcpAnalyzerEntry, dir pkganalyzer.Direction, start, end bool, skip int, data []byte) (*protocol.PropUpdate, *protocol.PropUpdate, bool) {
	if !entry.hasLimit {
		u, done := entry.stream.Feed(dir, start, end, skip, data)
		return u, nil, done
	}
	n := len(data)
	if n > entry.quota {
		n = entry.quota
	}
	u, done := entry.stream.Feed(dir, start, end, skip, data[:n])
	entry.quota -= n
	if !done && entry.quota <= 0 {
		return u, entry.stream.Close(true), true
	}
	return u, nil, done
}

func (w *worker) handleTCP(ipFlow gopacket.Flow, meta *gopacket.PacketMetadata, tcp *layers.TCP) protocol.VerdictDecision {
	ctx := &tcpContext{
		PacketMetadata: meta,
		decision:       protocol.VerdictDecision{Verdict: protocol.VerdictAccept},
	}
	w.tcpAssembler.AssembleWithContext(ipFlow, tcp, ctx)
	return ctx.decision
}
