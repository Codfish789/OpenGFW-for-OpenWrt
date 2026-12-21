// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"bytes"
	"container/list"
	"net"
	"time"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type udpAnalyzerEntry struct {
	name     string
	stream   pkganalyzer.UDPStream
	hasLimit bool
	quota    int
}

// udpFlowKey is a zero-allocation canonical bidirectional 5-tuple key for UDP streams.
// Using the exact 5-tuple instead of 32-bit StreamID prevents hash collisions and prevents
// catastrophic flow-thrashing when NFQUEUE lacks CTA_ID (ctMeta.ID == 0).
type udpFlowKey struct {
	aIP   [16]byte
	bIP   [16]byte
	aPort uint16
	bPort uint16
	isV6  bool
}

func makeUDPFlowKey(ipFlow, udpFlow gopacket.Flow) udpFlowKey {
	srcRaw := ipFlow.Src().Raw()
	dstRaw := ipFlow.Dst().Raw()
	sp := udpFlow.Src().Raw()
	dp := udpFlow.Dst().Raw()
	var sPort, dPort uint16
	if len(sp) >= 2 {
		sPort = uint16(sp[0])<<8 | uint16(sp[1])
	}
	if len(dp) >= 2 {
		dPort = uint16(dp[0])<<8 | uint16(dp[1])
	}
	var k udpFlowKey
	k.isV6 = len(srcRaw) == 16
	cmp := bytes.Compare(srcRaw, dstRaw)
	if cmp < 0 || (cmp == 0 && sPort <= dPort) {
		copy(k.aIP[:], srcRaw)
		copy(k.bIP[:], dstRaw)
		k.aPort = sPort
		k.bPort = dPort
	} else {
		copy(k.aIP[:], dstRaw)
		copy(k.bIP[:], srcRaw)
		k.aPort = dPort
		k.bPort = sPort
	}
	return k
}

type udpStream struct {
	worker              *worker
	meta                protocol.FlowMeta
	ipFlow              gopacket.Flow
	udpFlow             gopacket.Flow
	shared              *pkganalyzer.SharedFlowState
	bag                 protocol.PropertyBag
	active              []*udpAnalyzerEntry
	loggedRule          map[string]struct{}
	lastSeen            time.Time
	virgin              bool
	finalized           bool
	finalDec            protocol.VerdictDecision
	pendingAsyncReceipt *pendingAuditCommit
}

type udpLRUEntry struct {
	key    udpFlowKey
	stream *udpStream
}

// udpStreamManager maintains a bounded per-worker LRU map of active UDP streams
// without lock overhead (single-goroutine ownership per worker).
type udpStreamManager struct {
	worker     *worker
	nextStream func() int64
	capacity   int
	ll         *list.List
	items      map[udpFlowKey]*list.Element
}

func newUDPStreamManager(w *worker, nextStream func() int64, capacity int) *udpStreamManager {
	if capacity <= 0 {
		capacity = 4096
	}
	return &udpStreamManager{
		worker:     w,
		nextStream: nextStream,
		capacity:   capacity,
		ll:         list.New(),
		items:      make(map[udpFlowKey]*list.Element, 256),
	}
}

func (m *udpStreamManager) newStream(ipFlow, udpFlow gopacket.Flow, udp *layers.UDP) *udpStream {
	return m.newStreamAt(ipFlow, udpFlow, udp, time.Now())
}

func (m *udpStreamManager) newStreamAt(ipFlow, udpFlow gopacket.Flow, udp *layers.UDP, ts time.Time) *udpStream {
	if ts.IsZero() {
		ts = time.Now()
	}
	srcIP := append(net.IP(nil), ipFlow.Src().Raw()...)
	dstIP := append(net.IP(nil), ipFlow.Dst().Raw()...)
	meta := protocol.FlowMeta{
		StreamID:  m.nextStream(),
		Proto:     protocol.ProtoUDP,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcPort:   uint16(udp.SrcPort),
		DstPort:   uint16(udp.DstPort),
		SrcMAC:    m.worker.curSrcMAC,
		DstMAC:    m.worker.curDstMAC,
		HasMAC:    m.worker.curHasMAC,
		FirstSeen: ts,
	}
	if m.worker.audit != nil {
		m.worker.audit.IncStream()
	}
	if m.worker.intel != nil && meta.SrcPort > 1024 && meta.DstPort > 1024 {
		m.worker.intel.RecordUDPSocketPeer(meta.SrcIP, meta.SrcPort, meta.DstIP, meta.FirstSeen)
	}

	pol := m.worker.getPolicy()
	shared := &pkganalyzer.SharedFlowState{}
	shared.SetLastPacketTime(ts)
	ctx := pkganalyzer.Context{
		Flow:   meta,
		Logger: m.worker.logger,
		Intel:  m.worker.intel,
		Shared: shared,
	}

	var entries []*udpAnalyzerEntry
	for _, a := range pol.ActiveAnalyzers() {
		ua, ok := a.(pkganalyzer.UDPAnalyzer)
		if !ok {
			continue
		}
		entries = append(entries, &udpAnalyzerEntry{
			name:     ua.Name(),
			stream:   ua.NewUDPStream(ctx),
			hasLimit: ua.ByteLimit() > 0,
			quota:    ua.ByteLimit(),
		})
	}

	st := &udpStream{
		worker:   m.worker,
		meta:     meta,
		ipFlow:   ipFlow,
		udpFlow:  udpFlow,
		shared:   shared,
		bag:      make(protocol.PropertyBag),
		active:   entries,
		lastSeen: ts,
		virgin:   true,
		finalDec: protocol.VerdictDecision{Verdict: protocol.VerdictAccept},
	}
	m.worker.registerActiveUDP(st)
	if m.worker.trackFlow != nil {
		m.worker.trackFlow(m.worker.id, meta, shared)
	}
	return st
}

const udpStreamIdleTTL = 3 * time.Minute

func (m *udpStreamManager) evictIdle(now time.Time, maxIdle time.Duration) {
	if maxIdle <= 0 {
		maxIdle = udpStreamIdleTTL
	}
	// LRU tail holds the least-recently-used streams; walk from Back() and stop at first fresh entry.
	for elem := m.ll.Back(); elem != nil; {
		prev := elem.Prev()
		entry := elem.Value.(*udpLRUEntry)
		if !entry.stream.lastSeen.IsZero() && now.Sub(entry.stream.lastSeen) <= maxIdle {
			break
		}
		if entry.stream.pendingAsyncReceipt != nil {
			entry.stream.pendingAsyncReceipt = nil
			m.worker.incMLOutcome("flow_ended")
		}
		m.worker.unregisterActiveUDP(uint64(entry.stream.meta.StreamID), entry.stream)
		entry.stream.closeRemaining()
		delete(m.items, entry.key)
		m.ll.Remove(elem)
		elem = prev
	}
}

func (m *udpStreamManager) matchAndFeed(_ uint32, ipFlow gopacket.Flow, udp *layers.UDP, ts time.Time) protocol.VerdictDecision {
	if ts.IsZero() {
		ts = time.Now()
	}
	udpFlow := udp.TransportFlow()
	fkey := makeUDPFlowKey(ipFlow, udpFlow)
	var st *udpStream
	dir := pkganalyzer.DirClientToServer

	if elem, ok := m.items[fkey]; ok {
		entry := elem.Value.(*udpLRUEntry)
		stale := !entry.stream.lastSeen.IsZero() && ts.Sub(entry.stream.lastSeen) > udpStreamIdleTTL
		fwd := !stale && entry.stream.ipFlow == ipFlow && entry.stream.udpFlow == udpFlow
		rev := !stale && entry.stream.ipFlow == ipFlow.Reverse() && entry.stream.udpFlow == udpFlow.Reverse()
		if fwd || rev {
			m.ll.MoveToFront(elem)
			st = entry.stream
			if rev {
				dir = pkganalyzer.DirServerToClient
			}
		} else {
			if entry.stream.pendingAsyncReceipt != nil {
				entry.stream.pendingAsyncReceipt = nil
				m.worker.incMLOutcome("flow_ended")
			}
			m.worker.unregisterActiveUDP(uint64(entry.stream.meta.StreamID), entry.stream)
			entry.stream.closeRemaining()
			entry.stream = m.newStreamAt(ipFlow, udpFlow, udp, ts)
			m.ll.MoveToFront(elem)
			st = entry.stream
		}
	} else {
		st = m.newStreamAt(ipFlow, udpFlow, udp, ts)
		elem := m.ll.PushFront(&udpLRUEntry{key: fkey, stream: st})
		m.items[fkey] = elem
		if m.ll.Len() > m.capacity {
			oldest := m.ll.Back()
			if oldest != nil {
				oldEntry := oldest.Value.(*udpLRUEntry)
				if oldEntry.stream.pendingAsyncReceipt != nil {
					oldEntry.stream.pendingAsyncReceipt = nil
					m.worker.incMLOutcome("flow_ended")
				}
				m.worker.unregisterActiveUDP(uint64(oldEntry.stream.meta.StreamID), oldEntry.stream)
				oldEntry.stream.closeRemaining()
				delete(m.items, oldEntry.key)
				m.ll.Remove(oldest)
			}
		}
	}

	return st.feed(dir, udp.Payload, ts)
}

func (s *udpStream) feed(dir pkganalyzer.Direction, payload []byte, ts time.Time) protocol.VerdictDecision {
	if !ts.IsZero() {
		s.lastSeen = ts
		if s.shared != nil {
			s.shared.SetLastPacketTime(ts)
		}
	}
	pol := s.worker.getPolicy()
	if s.finalized {
		// Never continue enforcing stale Drop/Route verdicts after hot-switching into audit mode.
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

	if s.virgin && pol != nil {
		if vd, final := s.worker.checkDynamicBlock(s.meta, pol.Mode()); final {
			s.virgin = false
			s.finalized = true
			s.finalDec = vd
			s.closeRemaining()
			return vd
		}
	}

	updated := false
	dnsUpdated := false
	// Forward iteration preserves deterministic Stage-1 -> Stage-2 ordering so shared parsers
	// (dns, quic) populate s.shared BEFORE Stage-2 detectors (hysteria2, tuic, vless, etc.) run.
	kept := s.active[:0]
	for _, entry := range s.active {
		upd, done := entry.stream.Feed(dir, payload)
		var closeUpd *protocol.PropUpdate
		if entry.hasLimit {
			entry.quota -= len(payload)
			if !done && entry.quota <= 0 {
				closeUpd = entry.stream.Close(true)
				done = true
			}
		}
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
		if len(res.LogMatches) > 0 {
			if s.loggedRule == nil {
				s.loggedRule = make(map[string]struct{}, len(res.LogMatches))
			}
			s.worker.recordLogMatches(s.meta, res.LogMatches, s.loggedRule, pol.Mode())
		}
		if res.Action == protocol.ActionModify {
			mode := pol.Mode()
			enforced := mode != protocol.ModeAudit
			outcome := "audit_only"
			var rewritten []byte
			failClosedDrop := false
			if enforced {
				if !s.worker.capabilities().InlinePacketModify {
					enforced = false
					outcome = "unsupported_scope"
				} else if res.Modifier == nil {
					enforced = false
					outcome = "enforcement_failed"
					failClosedDrop = s.worker.capabilities().InlinePacketDrop
				} else if rw, err := res.Modifier.Rewrite(payload); err != nil || len(rw) == 0 {
					// Fail closed on inline NFQUEUE when a matched sinkhole/rewrite fails on
					// malformed/oversized DNS packets so attackers cannot bypass DNS sinkholes.
					enforced = s.worker.capabilities().InlinePacketDrop
					if enforced {
						outcome = "enforced_drop_fallback"
						failClosedDrop = true
					} else {
						outcome = "enforcement_failed"
					}
				} else {
					rewritten = rw
					outcome = "enforced_ok"
				}
			}
			if enforced && (len(rewritten) > 0 || failClosedDrop) && s.worker.deferSyncAudit {
				s.worker.pendingSync = &pendingAuditCommit{
					meta:          s.meta,
					action:        protocol.ActionModify,
					detectedProto: res.DetectedProtocol,
					category:      res.Category,
					ruleName:      res.RuleName,
					detail:        res.Detail,
					autoList:      res.AutoList,
					autoListTTL:   res.AutoListTTL,
					mode:          mode,
					logEvent:      true,
				}
				if failClosedDrop {
					return protocol.VerdictDecision{Verdict: protocol.VerdictDrop}
				}
				return protocol.VerdictDecision{
					Verdict:         protocol.VerdictAcceptModify,
					ModifiedPayload: rewritten,
				}
			}
			autoTag := s.worker.applyAutoList(s.meta, res.AutoList, res.AutoListTTL, res.RuleName, enforced)
			detail := appendDetailTag(res.Detail, autoTag)
			if s.worker.audit != nil || s.worker.notifier != nil {
				geoCountry, geoTags := s.worker.enrichGeo(s.meta.DstIP)
				ev := pkgaudit.Event{
					Timestamp:        time.Now(),
					Transport:        s.meta.Proto.String(),
					SrcIP:            s.meta.SrcIP.String(),
					SrcPort:          s.meta.SrcPort,
					DstIP:            s.meta.DstIP.String(),
					DstPort:          s.meta.DstPort,
					DetectedProtocol: res.DetectedProtocol,
					Category:         res.Category,
					GeoCountry:       geoCountry,
					GeoTags:          geoTags,
					RuleName:         res.RuleName,
					Action:           protocol.ActionModify.String(),
					Enforced:         enforced,
					Outcome:          outcome,
					Detail:           detail,
					Mode:             mode,
				}
				if s.worker.audit != nil {
					s.worker.audit.Record(ev)
					s.worker.audit.IncDisposition(protocol.ActionModify, res.DetectedProtocol, "", enforced)
					s.worker.audit.IncCategory(res.Category)
				}
				if s.worker.notifier != nil && enforced {
					s.worker.notifier.Emit(ev)
				}
			}
			if enforced && failClosedDrop {
				return protocol.VerdictDecision{Verdict: protocol.VerdictDrop}
			}
			if enforced && len(rewritten) > 0 {
				return protocol.VerdictDecision{
					Verdict:         protocol.VerdictAcceptModify,
					ModifiedPayload: rewritten,
				}
			}
			return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
		} else if res.Action != protocol.ActionMaybe {
			vd, final := s.worker.resolveDisposition(s.meta, res, pol.Mode())
			if final {
				s.finalized = true
				s.finalDec = vd
				s.closeRemaining()
			}
			return vd
		}
	} else if dnsUpdated {
		s.worker.flushDNSObservations(s.shared, true)
		s.worker.preRouteFromDNS(s.meta, s.bag, pol)
	} else {
		s.worker.flushDNSObservations(s.shared, true)
	}

	if len(s.active) == 0 && !s.finalized {
		s.finalized = true
		s.finalDec = protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}
		if s.worker.audit != nil {
			s.worker.audit.IncDisposition(protocol.ActionAllow, "", "", true)
		}
		return s.finalDec
	}
	return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
}

func (s *udpStream) closeRemaining() {
	for _, entry := range s.active {
		if upd := entry.stream.Close(false); upd != nil {
			applyPropUpdate(s.bag, entry.name, upd)
		}
	}
	s.active = nil
}

func (w *worker) handleUDP(streamID uint32, ipFlow gopacket.Flow, udp *layers.UDP) protocol.VerdictDecision {
	return w.udpManager.matchAndFeed(streamID, ipFlow, udp, time.Now())
}

func (w *worker) handleUDPAt(streamID uint32, ipFlow gopacket.Flow, udp *layers.UDP, ts time.Time) protocol.VerdictDecision {
	return w.udpManager.matchAndFeed(streamID, ipFlow, udp, ts)
}
