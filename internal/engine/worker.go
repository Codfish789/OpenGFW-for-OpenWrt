// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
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
	streamID   uint32
	packet     gopacket.Packet
	setVerdict func(protocol.VerdictDecision) error
}

type workerOptions struct {
	id         int
	cfg        config.WorkersConfig
	policy     pkgpolicy.Engine
	classifier *classifier.Engine
	intel      pkgintel.Hub
	router     pkgrouting.PolicyRouter
	audit      pkgaudit.Recorder
	notifier   EventSink
	onBlockIP  func(net.IP, time.Duration)
	trackFlow  func(protocol.FlowMeta, *pkganalyzer.SharedFlowState)
	logger     *slog.Logger
	nextStream func() int64
}

type policyHolder struct {
	engine pkgpolicy.Engine
}

type worker struct {
	id     int
	ch     chan *workerPacket
	logger *slog.Logger

	policy     atomic.Pointer[policyHolder]
	classifier atomic.Pointer[classifier.Engine]
	intel      pkgintel.Hub
	router     pkgrouting.PolicyRouter
	audit      pkgaudit.Recorder
	notifier   EventSink
	onBlockIP  func(net.IP, time.Duration)
	trackFlow  func(protocol.FlowMeta, *pkganalyzer.SharedFlowState)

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

	w := &worker{
		id:        opts.id,
		ch:        make(chan *workerPacket, qSize),
		logger:    opts.logger,
		intel:     opts.intel,
		router:    opts.router,
		audit:     opts.audit,
		notifier:  opts.notifier,
		onBlockIP: opts.onBlockIP,
		trackFlow: opts.trackFlow,
		serBuf:    gopacket.NewSerializeBuffer(),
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
			w.tcpAssembler.FlushCloseOlderThan(time.Now().Add(-2 * time.Minute))
		case wp := <-w.ch:
			if wp == nil {
				return
			}
			dec := w.safeProcess(wp.streamID, wp.packet)
			_ = wp.setVerdict(dec)
		}
	}
}

func (w *worker) safeProcess(streamID uint32, p gopacket.Packet) (dec protocol.VerdictDecision) {
	dec = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
	defer func() {
		if r := recover(); r != nil {
			w.logger.Error("recovered panic in dpi worker; failing open",
				slog.Int("worker_id", w.id),
				slog.Any("panic", r))
			dec = protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
		}
	}()
	return w.process(streamID, p)
}

func (w *worker) process(streamID uint32, p gopacket.Packet) protocol.VerdictDecision {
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
		return w.handleTCP(ipFlow, p.Metadata(), tr)
	case *layers.UDP:
		var ts time.Time
		if md := p.Metadata(); md != nil {
			ts = md.CaptureInfo.Timestamp
		}
		dec := w.handleUDPAt(streamID, ipFlow, tr, ts)
		if dec.Verdict == protocol.VerdictAcceptModify && len(dec.ModifiedPayload) > 0 {
			tr.Payload = dec.ModifiedPayload
			_ = tr.SetNetworkLayerForChecksum(netLayer)
			_ = w.serBuf.Clear()
			err := gopacket.SerializePacket(w.serBuf, gopacket.SerializeOptions{
				FixLengths:       true,
				ComputeChecksums: true,
			}, p)
			if err != nil {
				return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}
			}
			cp := make([]byte, len(w.serBuf.Bytes()))
			copy(cp, w.serBuf.Bytes())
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
		ipProto = nl.NextHeader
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

func (w *worker) checkDynamicBlock(meta protocol.FlowMeta, mode protocol.Mode) (protocol.VerdictDecision, bool) {
	if w.intel == nil {
		return protocol.VerdictDecision{}, false
	}
	// 1. Global Whitelist ALWAYS takes highest priority (overrides blacklist, dynamic blocklist, and all DPI shields).
	// Keep port-53 DNS traffic flowing through DNSAnalyzer so local DNS-SNI cache stays warm.
	if w.intel.IsWhitelistedIP(meta.SrcIP, meta.DstIP) {
		if meta.SrcPort == 53 || meta.DstPort == 53 {
			return protocol.VerdictDecision{}, false
		}
		dec := pkgpolicy.Decision{
			Action:           protocol.ActionAllow,
			RuleName:         "global-whitelist-ip",
			DetectedProtocol: "whitelist",
			Log:              false,
		}
		return w.resolveDisposition(meta, dec, mode)
	}
	// 2. Global Persistent Blacklist blocks immediately on first packet.
	if w.intel.IsBlacklistedIP(meta.SrcIP, meta.DstIP) {
		dec := pkgpolicy.Decision{
			Action:           protocol.ActionBlock,
			RuleName:         "global-blacklist-ip",
			DetectedProtocol: "blacklist",
			Detail:           "src=" + meta.SrcIP.String() + " dst=" + meta.DstIP.String(),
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

// preRouteFromDNS inspects decoded DNS responses and pre-populates kernel multi-WAN
// PBR sets before the client sends TCP SYN #1, eliminating first-connection RST latency.
func (w *worker) preRouteFromDNS(meta protocol.FlowMeta, bag protocol.PropertyBag, pol pkgpolicy.Engine) {
	if w.router == nil || pol == nil {
		return
	}
	dnsProps := bag["dns"]
	if dnsProps == nil || !dnsProps.Bool("qr") {
		return
	}
	qname := dnsProps.String("qname")
	rawIPs, ok := dnsProps["resolved_ips"].([]string)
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
		if enforced {
			if _, _, err := w.router.RouteFlow(dec.RouteTarget, probeMeta, dec.RuleName+":dns-preroute"); err != nil {
				w.logger.Warn("dns pre-route failed",
					slog.String("qname", qname),
					slog.String("ip", ipStr),
					slog.String("target", dec.RouteTarget),
					slog.Any("err", err))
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
	if !w.intel.AddAutoAccessIP(kind, scope, targetIP, "L3:"+ruleName, ttl) {
		return ""
	}
	if kind == "blacklist" && scope == "dst" && w.onBlockIP != nil {
		kernTTL := ttl
		if kernTTL <= 0 {
			kernTTL = 24 * time.Hour
		}
		w.onBlockIP(targetIP, kernTTL)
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
	// Audit mode records every detection without dropping, rerouting, or mutating access lists.
	enforced := mode != protocol.ModeAudit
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
				RouteTarget:      dec.RouteTarget,
				Detail:           detail,
				Mode:             mode,
			}
			if w.audit != nil {
				w.audit.Record(ev)
			}
			if w.notifier != nil {
				w.notifier.Emit(ev)
			}
		}
	}

	if w.audit != nil {
		w.audit.IncDisposition(dec.Action, dec.DetectedProtocol, dec.RouteTarget, enforced)
		w.audit.IncCategory(dec.Category)
	}

	if !enforced && (dec.Action == protocol.ActionBlock || dec.Action == protocol.ActionDrop || dec.Action == protocol.ActionRoute) {
		return protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}, true
	}

	switch dec.Action {
	case protocol.ActionAllow:
		return protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}, true
	case protocol.ActionBlock:
		return protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}, true
	case protocol.ActionDrop:
		if meta.Proto == protocol.ProtoTCP {
			return protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}, true
		}
		return protocol.VerdictDecision{Verdict: protocol.VerdictDrop}, false
	case protocol.ActionRoute:
		if w.router == nil || dec.RouteTarget == "" {
			w.logger.Warn("route action matched without configured router/target; allowing flow",
				slog.String("rule", dec.RuleName), slog.String("target", dec.RouteTarget))
			return protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}, true
		}
		// Never steer a local LAN DNS resolver IP into a WAN PBR set on a dns.qname rule;
		// preRouteFromDNS already steers the resolved public IPs cleanly.
		if dec.DetectedProtocol == "dns" && meta.DstPort == 53 && w.intel != nil && w.intel.IsPrivateOrLocal(meta.DstIP) {
			return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}, false
		}
		mark, resetTCP, err := w.router.RouteFlow(dec.RouteTarget, meta, dec.RuleName)
		if err != nil {
			w.logger.Error("multi-WAN route action failed; failing open",
				slog.String("rule", dec.RuleName),
				slog.String("target", dec.RouteTarget),
				slog.Any("err", err))
			return protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream}, true
		}
		return protocol.VerdictDecision{
			Verdict:   protocol.VerdictRouteStream,
			RouteMark: mark,
			ResetTCP:  resetTCP,
		}, true
	default:
		return protocol.VerdictDecision{Verdict: protocol.VerdictAccept}, false
	}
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
