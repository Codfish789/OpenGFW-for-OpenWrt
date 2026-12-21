// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/routing"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestLayer0DomainAccessListsWithDefaultClassifier(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	if err := hub.ReloadAccessLists(
		[]string{"domain:*.allowed-corp.example"},
		[]string{"domain:*.blocked-bad.example", "dst:203.0.113.99"},
		"", "",
	); err != nil {
		t.Fatalf("ReloadAccessLists failed: %v", err)
	}
	cls := classifier.DefaultEngine()
	// Compile ONLY Layer-2 category rules (NO explicit `tls` rule!) — Layer-0 domain lists MUST still activate `tls` & `quic`!
	pol, err := policy.CompileWithClassifier([]policy.RuleSpec{
		{
			Name:   "category-circumvention",
			Action: "block",
			Log:    true,
			Expr:   `classify.detected == true && classify.category == "circumvention"`,
		},
	}, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("CompileWithClassifier failed: %v", err)
	}

	hasTLS, hasQUIC := false, false
	for _, a := range pol.ActiveAnalyzers() {
		if a.Name() == "tls" {
			hasTLS = true
		}
		if a.Name() == "quic" {
			hasQUIC = true
		}
	}
	if !hasTLS || !hasQUIC {
		t.Fatalf("Stage-1 tls/quic must be active when Layer-0 domain lists are configured (hasTLS=%v hasQUIC=%v)", hasTLS, hasQUIC)
	}

	meta := protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("198.51.100.77"), DstPort: 443, Proto: protocol.ProtoTCP}

	// 1. Unbound spoofed SNI MUST NOT trigger global-whitelist-domain (prevents REALITY/proxy bypass)!
	decSpoof := pol.Evaluate(meta, protocol.PropertyBag{
		"tls":      protocol.Props{"sni": "api.allowed-corp.example"},
		"reality":  protocol.Props{"detected": true},
		"classify": protocol.Props{"detected": true, "category": "circumvention", "protocol": "reality"},
	})
	if decSpoof.Action != protocol.ActionBlock || decSpoof.RuleName != "category-circumvention" {
		t.Fatalf("unbound spoofed whitelisted SNI must NOT bypass circumvention block: %+v", decSpoof)
	}

	// 2. Explicit IP blacklist MUST take precedence even if the attacker spoofs a DNS-bound whitelisted domain!
	metaBlackIP := protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("203.0.113.99"), DstPort: 443, Proto: protocol.ProtoTCP}
	hub.RecordDNS("api.allowed-corp.example", []net.IP{metaBlackIP.DstIP}, 5*time.Minute)
	decBlackIP := pol.Evaluate(metaBlackIP, protocol.PropertyBag{
		"tls": protocol.Props{"sni": "api.allowed-corp.example"},
	})
	if decBlackIP.Action != protocol.ActionBlock || decBlackIP.RuleName != "global-blacklist-ip" {
		t.Fatalf("explicit IP blacklist must override whitelisted domain: %+v", decBlackIP)
	}

	// 3. Genuine DNS-bound whitelisted domain (non-blacklisted IP resolved to api.allowed-corp.example) allows cleanly!
	hub.RecordDNS("api.allowed-corp.example", []net.IP{meta.DstIP}, 5*time.Minute)
	decWL := pol.Evaluate(meta, protocol.PropertyBag{
		"tls":     protocol.Props{"sni": "api.allowed-corp.example"},
		"reality": protocol.Props{"detected": true},
	})
	if decWL.Action != protocol.ActionAllow || decWL.RuleName != "global-whitelist-domain" {
		t.Fatalf("DNS-bound Layer 0 domain whitelist failed: %+v", decWL)
	}

	// 4. Domain blacklist must block immediately via tls.sni even without DNS binding!
	decBL := pol.Evaluate(meta, protocol.PropertyBag{
		"tls": protocol.Props{"sni": "sub.blocked-bad.example"},
	})
	if decBL.Action != protocol.ActionBlock || decBL.RuleName != "global-blacklist-domain" {
		t.Fatalf("Layer 0 domain blacklist failed: %+v", decBL)
	}
}

func TestL3TunnelESPAndGREDetection(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	rec := audit.NewRingRecorder(16)
	pol, err := policy.Compile([]policy.RuleSpec{
		{
			Name:   "block-ipsec",
			Action: "block",
			Log:    true,
			Expr:   `ipsec.detected == true`,
		},
	}, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	w := newWorker(workerOptions{id: 0, policy: pol, intel: hub, audit: rec})

	// 1. Raw IPv4 ESP packet (proto=50, SPI=0x11223344, Seq=1).
	espPayload := make([]byte, 24)
	espPayload[0], espPayload[1], espPayload[2], espPayload[3] = 0x11, 0x22, 0x33, 0x44
	espPayload[7] = 0x01
	buf := gopacket.NewSerializeBuffer()
	ip4 := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolESP,
		SrcIP:    net.ParseIP("192.168.1.50"),
		DstIP:    net.ParseIP("198.51.100.77"),
	}
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip4, gopacket.Payload(espPayload)); err != nil {
		t.Fatalf("serialize ESP failed: %v", err)
	}
	pktESP := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	vdESP := w.process(9001, pktESP)
	if vdESP.Verdict != protocol.VerdictDrop && vdESP.Verdict != protocol.VerdictDropStream {
		t.Fatalf("IPsec ESP packet should have been dropped by ipsec rule, got verdict=%v", vdESP.Verdict)
	}

	// 2. Raw IPv4 GRE packet (proto=47, version=0, protocol=0x0800).
	grePayload := []byte{0x00, 0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x14}
	bufGRE := gopacket.NewSerializeBuffer()
	ip4GRE := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolGRE,
		SrcIP:    net.ParseIP("192.168.1.50"),
		DstIP:    net.ParseIP("198.51.100.78"),
	}
	if err := gopacket.SerializeLayers(bufGRE, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip4GRE, gopacket.Payload(grePayload)); err != nil {
		t.Fatalf("serialize GRE failed: %v", err)
	}
	pktGRE := gopacket.NewPacket(bufGRE.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	vdGRE := w.process(9002, pktGRE)
	if vdGRE.Verdict != protocol.VerdictDrop && vdGRE.Verdict != protocol.VerdictDropStream {
		t.Fatalf("GRE tunnel packet should have been dropped by ipsec rule, got verdict=%v", vdGRE.Verdict)
	}
}

func TestUDPZeroStreamIDDoesNotCollide(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	pol, err := policy.Compile([]policy.RuleSpec{
		{Name: "block-wg", Action: "block", Expr: `wireguard.detected == true`},
	}, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorker(workerOptions{id: 0, policy: pol, intel: hub})
	var seq int64
	mgr := newUDPStreamManager(w, func() int64 { seq++; return seq }, 128)

	ip1 := layers.IPv4{SrcIP: net.ParseIP("192.168.1.10"), DstIP: net.ParseIP("198.51.100.1")}
	u1 := layers.UDP{SrcPort: 40001, DstPort: 51820}
	ip2 := layers.IPv4{SrcIP: net.ParseIP("192.168.1.11"), DstIP: net.ParseIP("198.51.100.2")}
	u2 := layers.UDP{SrcPort: 40002, DstPort: 51820}
	ip1Rev := layers.IPv4{SrcIP: net.ParseIP("198.51.100.1"), DstIP: net.ParseIP("192.168.1.10")}
	u1Rev := layers.UDP{SrcPort: 51820, DstPort: 40001}

	k1 := makeUDPFlowKey(ip1.NetworkFlow(), u1.TransportFlow())
	k2 := makeUDPFlowKey(ip2.NetworkFlow(), u2.TransportFlow())
	k1Rev := makeUDPFlowKey(ip1Rev.NetworkFlow(), u1Rev.TransportFlow())

	if k1 == k2 {
		t.Fatalf("two distinct UDP flows produced colliding canonical keys!")
	}
	if k1 != k1Rev {
		t.Fatalf("reverse direction of UDP flow did not produce identical canonical key!")
	}
	// Verify feeding two StreamID=0 UDP packets creates 2 isolated entries in udpStreamManager!
	s1 := mgr.newStream(ip1.NetworkFlow(), u1.TransportFlow(), &u1)
	s2 := mgr.newStream(ip2.NetworkFlow(), u2.TransportFlow(), &u2)
	if s1 == s2 || s1.meta.StreamID == s2.meta.StreamID {
		t.Fatalf("expected isolated UDP streams with distinct IDs")
	}
}

func TestAsyncVerifySNINonBlockingAndAFPacketReverseDrop(t *testing.T) {
	// 1. VerifySNIConsistency MUST return immediately (< 100ms) even with an unreachable upstream DNS!
	hub := intel.NewHub(config.IntelConfig{
		EnableUpstreamVerify: true,
		UpstreamDNS:          "192.0.2.1:53", // RFC 5737 TEST-NET-1 blackhole
		VerifyTimeout:        800 * time.Millisecond,
	}, nil)
	start := time.Now()
	_, _ = hub.VerifySNIConsistency("nonexistent.example", net.ParseIP("198.51.100.222"))
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("VerifySNIConsistency blocked DPI worker thread for %v (must be async non-blocking!)", elapsed)
	}

	// 2. AF_PACKET nftables block enforcer must drop BOTH forward and reverse directions strictly by 5-tuple
	//    (and MUST NOT widen single-flow drops to 2-tuple @blocked_pair_v4/v6).
	script := dataplane.BuildNFTBlockEnforcerScript(true)
	if !strings.Contains(script, "ip daddr . ip saddr . meta l4proto . th dport . th sport @blocked_flow_v4") ||
		!strings.Contains(script, "ip6 daddr . ip6 saddr . meta l4proto . th dport . th sport @blocked_flow_v6") {
		t.Fatalf("BuildNFTBlockEnforcerScript missing reverse-direction 5-tuple flow drop rules:\n%s", script)
	}
	if strings.Contains(script, "blocked_pair_v4") || strings.Contains(script, "blocked_pair_v6") {
		t.Fatalf("BuildNFTBlockEnforcerScript must not contain blast-radius-widening blocked_pair sets:\n%s", script)
	}
}

func TestSyncActionRouteSkipsPrivateAndDNSPort53WithoutFalseEnforced(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	pol, err := policy.Compile(nil, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := audit.NewRingRecorder(64)
	w := newWorker(workerOptions{
		id:     0,
		policy: pol,
		intel:  hub,
		router: &routing.Manager{},
		audit:  rec,
	})

	dec := pkgpolicy.Decision{
		Action:           protocol.ActionRoute,
		RuleName:         "route-wan2",
		RouteTarget:      "wan2",
		DetectedProtocol: "domain",
		Log:              true,
	}

	for _, meta := range []protocol.FlowMeta{
		{StreamID: 1, Proto: protocol.ProtoTCP, SrcIP: net.ParseIP("192.168.1.10"), DstIP: net.ParseIP("10.0.0.5"), SrcPort: 50000, DstPort: 443},
		{StreamID: 2, Proto: protocol.ProtoUDP, SrcIP: net.ParseIP("192.168.1.10"), DstIP: net.ParseIP("8.8.8.8"), SrcPort: 50001, DstPort: 53},
	} {
		vd, final := w.resolveDisposition(meta, dec, protocol.ModeSmart)
		if vd.Verdict != protocol.VerdictAccept || final {
			t.Fatalf("expected non-final VerdictAccept on skipped route meta=%+v, got verdict=%v final=%v", meta, vd.Verdict, final)
		}
	}

	stats := rec.Stats()
	if stats.RoutedTotal != 0 {
		t.Fatalf("skipped ActionRoute must NOT increment RoutedTotal, got %d", stats.RoutedTotal)
	}
	if events := rec.Recent(10, pkgaudit.Filter{}); len(events) != 0 {
		t.Fatalf("skipped ActionRoute must NOT emit false Enforced=true audit events, got %+v", events)
	}
}
