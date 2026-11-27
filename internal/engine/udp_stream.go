// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"container/list"
	"net"
	"time"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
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

type udpStream struct {
	worker     *worker
	policy     pkgpolicy.Engine
	meta       protocol.FlowMeta
	ipFlow     gopacket.Flow
	udpFlow    gopacket.Flow
	bag        protocol.PropertyBag
	active     []*udpAnalyzerEntry
	loggedRule map[string]struct{}
	virgin     bool
	finalized  bool
	finalDec   protocol.VerdictDecision
}

type udpLRUEntry struct {
	key    uint32
	stream *udpStream
}

// udpStreamManager maintains a bounded per-worker LRU map of active UDP streams
// without lock overhead (single-goroutine ownership per worker).
type udpStreamManager struct {
	worker     *worker
	nextStream func() int64
	capacity   int
	ll         *list.List
	items      map[uint32]*list.Element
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
		items:      make(map[uint32]*list.Element, 256),
	}
}

func (m *udpStreamManager) newStream(ipFlow, udpFlow gopacket.Flow, udp *layers.UDP) *udpStream {
	srcIP := append(net.IP(nil), ipFlow.Src().Raw()...)
	dstIP := append(net.IP(nil), ipFlow.Dst().Raw()...)
	meta := protocol.FlowMeta{
		StreamID:  m.nextStream(),
		Proto:     protocol.ProtoUDP,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		SrcPort:   uint16(udp.SrcPort),
		DstPort:   uint16(udp.DstPort),
		FirstSeen: time.Now(),
	}
	if m.worker.audit != nil {
		m.worker.audit.IncStream()
	}
	if m.worker.intel != nil && meta.SrcPort > 1024 && meta.DstPort > 1024 {
		m.worker.intel.RecordUDPSocketPeer(meta.SrcIP, meta.SrcPort, meta.DstIP, meta.FirstSeen)
	}

	pol := m.worker.getPolicy()
	ctx := pkganalyzer.Context{
		Flow:   meta,
		Logger: m.worker.logger,
		Intel:  m.worker.intel,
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

	return &udpStream{
		worker:   m.worker,
		policy:   pol,
		meta:     meta,
		ipFlow:   ipFlow,
		udpFlow:  udpFlow,
		bag:      make(protocol.PropertyBag),
		active:   entries,
		virgin:   true,
		finalDec: protocol.VerdictDecision{Verdict: protocol.VerdictAccept},
	}
}

func (m *udpStreamManager) matchAndFeed(streamID uint32, ipFlow gopacket.Flow, udp *layers.UDP) protocol.VerdictDecision {
	udpFlow := udp.TransportFlow()
	var st *udpStream
	dir := pkganalyzer.DirClientToServer

	if elem, ok := m.items[streamID]; ok {
		entry := elem.Value.(*udpLRUEntry)
		fwd := entry.stream.ipFlow == ipFlow && entry.stream.udpFlow == udpFlow
		rev := entry.stream.ipFlow == ipFlow.Reverse() && entry.stream.udpFlow == udpFlow.Reverse()
		if fwd || rev {
			m.ll.MoveToFront(elem)
			st = entry.stream
			if rev {
				dir = pkganalyzer.DirServerToClient
			}
		} else {
			entry.stream.closeRemaining()
			entry.stream = m.newStream(ipFlow, udpFlow, udp)
			m.ll.MoveToFront(elem)
			st = entry.stream
		}
	} else {
		st = m.newStream(ipFlow, udpFlow, udp)
		elem := m.ll.PushFront(&udpLRUEntry{key: streamID, stream: st})
		m.items[streamID] = elem
		if m.ll.Len() > m.capacity {
			oldest := m.ll.Back()
			if oldest != nil {
				oldEntry := oldest.Value.(*udpLRUEntry)
				oldEntry.stream.closeRemaining()
				delete(m.items, oldEntry.key)
				m.ll.Remove(oldest)
			}
		}
	}

	return st.feed(dir, udp.Payload)
}

func (s *udpStream) feed(dir pkganalyzer.Direction, payload []byte) protocol.VerdictDecision {
	if s.finalized {
		return s.finalDec
	}

	if s.virgin {
		if vd, final := s.worker.checkDynamicBlock(s.meta, s.policy.Mode()); final {
			s.virgin = false
			s.finalized = true
			s.finalDec = vd
			s.closeRemaining()
			return vd
		}
	}

	updated := false
	dnsUpdated := false
	for i := len(s.active) - 1; i >= 0; i-- {
		entry := s.active[i]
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
		if done {
			s.active = append(s.active[:i], s.active[i+1:]...)
		}
	}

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
		if res.Action == protocol.ActionModify {
			mode := s.policy.Mode()
			enforced := mode != protocol.ModeAudit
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
					Detail:           detail,
					Mode:             mode,
				}
				if s.worker.audit != nil {
					s.worker.audit.Record(ev)
					s.worker.audit.IncDisposition(protocol.ActionModify, res.DetectedProtocol, "", enforced)
					s.worker.audit.IncCategory(res.Category)
				}
				if s.worker.notifier != nil {
					s.worker.notifier.Emit(ev)
				}
			}
			if !enforced {
				return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
			}
			if res.Modifier != nil {
				rewritten, err := res.Modifier.Rewrite(payload)
				if err == nil && len(rewritten) > 0 {
					return protocol.VerdictDecision{
						Verdict:         protocol.VerdictAcceptModify,
						ModifiedPayload: rewritten,
					}
				}
			}
		} else if res.Action != protocol.ActionMaybe {
			vd, final := s.worker.resolveDisposition(s.meta, res, s.policy.Mode())
			if final {
				s.finalized = true
				s.finalDec = vd
				s.closeRemaining()
			}
			return vd
		}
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
	return w.udpManager.matchAndFeed(streamID, ipFlow, udp)
}
