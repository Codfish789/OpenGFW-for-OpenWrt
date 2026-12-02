// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"net"
	"time"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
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
		FirstSeen: firstSeen,
	}
	if f.worker.audit != nil {
		f.worker.audit.IncStream()
	}

	pol := f.worker.getPolicy()
	shared := &pkganalyzer.SharedFlowState{}
	shared.Timing.LastPacketTime = firstSeen
	ctx := pkganalyzer.Context{
		Flow:   meta,
		Logger: f.worker.logger,
		Intel:  f.worker.intel,
		Shared: shared,
	}

	// Mid-stream TCP guard: if the first packet we observe for a TCP flow does NOT carry
	// the SYN flag (e.g. an already-established long-lived BGP/HTTP/TLS connection picked up
	// after daemon restart or the 2-minute idle stream sweep), skip first-packet DPI/FET
	// analyzers so arbitrary mid-stream ciphertext is never misclassified as Shadowsocks,
	// Mieru, or SOCKS5. Global Whitelist/Blacklist and IP/port policy rules still run via virgin.
	midStream := tcp != nil && !tcp.SYN

	var entries []*tcpAnalyzerEntry
	if !midStream {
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
	}

	st := &tcpStream{
		worker:   f.worker,
		policy:   pol,
		meta:     meta,
		shared:   shared,
		bag:      make(protocol.PropertyBag),
		active:   entries,
		virgin:   true,
		finalDec: protocol.VerdictDecision{Verdict: protocol.VerdictAccept},
	}
	if f.worker.trackFlow != nil {
		f.worker.trackFlow(meta, shared)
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
	worker     *worker
	policy     pkgpolicy.Engine
	meta       protocol.FlowMeta
	shared     *pkganalyzer.SharedFlowState
	bag        protocol.PropertyBag
	active     []*tcpAnalyzerEntry
	loggedRule map[string]struct{}
	virgin     bool
	finalized  bool
	finalDec   protocol.VerdictDecision
}

func (s *tcpStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, _ reassembly.Sequence, _ *bool, ac reassembly.AssemblerContext) bool {
	// Record capture-point monotonic timestamps for TCP 3-way handshake RTT (T_RTT)
	// so ML cross-layer RTT delta (A_RTT - T_RTT) uses the exact capture-point clock.
	if tcp != nil && s.shared != nil {
		ts := ci.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		s.shared.Timing.LastPacketTime = ts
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

	if s.virgin {
		if vd, final := s.worker.checkDynamicBlock(s.meta, s.policy.Mode()); final {
			s.virgin = false
			s.finalized = true
			s.finalDec = vd
			s.closeRemaining()
			ctx := ac.(*tcpContext)
			ctx.decision = vd
			return false
		}
	}
	if !s.finalized && (len(s.active) > 0 || s.virgin) {
		return true
	}
	ctx := ac.(*tcpContext)
	ctx.decision = s.finalDec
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

	ctx := ac.(*tcpContext)
	if s.shared != nil {
		if ts := ctx.GetCaptureInfo().Timestamp; !ts.IsZero() {
			s.shared.Timing.LastPacketTime = ts
		}
	}
	if s.virgin {
		if vd, final := s.worker.checkDynamicBlock(s.meta, s.policy.Mode()); final {
			s.virgin = false
			ctx.decision = vd
			s.finalized = true
			s.finalDec = vd
			s.closeRemaining()
			return
		}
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

	if dnsUpdated {
		s.worker.preRouteFromDNS(s.meta, s.bag, s.policy)
	}

	if updated || s.virgin {
		s.virgin = false
		if updated {
			if cls := s.worker.getClassifier().Evaluate(s.meta, s.bag, s.worker.intel); cls.Detected {
				s.bag["classify"] = cls.ToProps()
			} else {
				delete(s.bag, "classify")
			}
		}
		res := s.policy.Evaluate(s.meta, s.bag)
		if len(res.LogMatches) > 0 {
			if s.loggedRule == nil {
				s.loggedRule = make(map[string]struct{}, len(res.LogMatches))
			}
			s.worker.recordLogMatches(s.meta, res.LogMatches, s.loggedRule, s.policy.Mode())
		}
		if res.Action != protocol.ActionMaybe && res.Action != protocol.ActionModify {
			vd, final := s.worker.resolveDisposition(s.meta, res, s.policy.Mode())
			ctx.decision = vd
			if final {
				s.finalized = true
				s.finalDec = vd
				s.closeRemaining()
				return
			}
		}
	}

	if len(s.active) == 0 && !s.finalized {
		s.finalized = true
		s.finalDec = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
		ctx.decision = s.finalDec
		if s.worker.audit != nil {
			s.worker.audit.IncDisposition(protocol.ActionAllow, "", "", true)
		}
	}
}

func (s *tcpStream) ReassemblyComplete(_ reassembly.AssemblerContext) bool {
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
	if updated && !s.finalized && s.policy != nil {
		if cls := s.worker.getClassifier().Evaluate(s.meta, s.bag, s.worker.intel); cls.Detected {
			s.bag["classify"] = cls.ToProps()
		}
		res := s.policy.Evaluate(s.meta, s.bag)
		if len(res.LogMatches) > 0 {
			if s.loggedRule == nil {
				s.loggedRule = make(map[string]struct{}, len(res.LogMatches))
			}
			s.worker.recordLogMatches(s.meta, res.LogMatches, s.loggedRule, s.policy.Mode())
		}
		if res.Action != protocol.ActionMaybe && res.Action != protocol.ActionModify {
			_, _ = s.worker.resolveDisposition(s.meta, res, s.policy.Mode())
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
