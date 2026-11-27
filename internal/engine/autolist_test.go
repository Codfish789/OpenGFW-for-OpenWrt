// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/modifiers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	pkgmod "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestLayer3AutoAccessListEnforcementAndGuards(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	if err := hub.ReloadAccessLists([]string{"dst:198.51.100.99"}, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	rec := audit.NewRingRecorder(16)
	pol, err := policy.Compile([]policy.RuleSpec{
		{
			Name:        "cat-circumvention",
			Action:      "block",
			AutoList:    "blacklist_dst",
			AutoListTTL: "2h",
			Log:         true,
			Expr:        `classify.detected == true && classify.category == "circumvention"`,
		},
		{
			Name:        "cat-accel",
			Action:      "allow",
			AutoList:    "whitelist_dst",
			AutoListTTL: "0",
			Log:         false,
			Expr:        `classify.detected == true && classify.category == "accelerator"`,
		},
	}, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	var kernBlocked []string
	w := newWorker(workerOptions{
		id:     0,
		policy: pol,
		intel:  hub,
		audit:  rec,
		onBlockIP: func(ip net.IP, _ time.Duration) {
			kernBlocked = append(kernBlocked, ip.String())
		},
	})

	src := net.ParseIP("192.168.1.50")
	vps := net.ParseIP("198.51.100.77")
	wlIP := net.ParseIP("198.51.100.99")
	lanDst := net.ParseIP("192.168.1.2")
	accelIP := net.ParseIP("203.0.113.44")

	// 1. Audit mode MUST NOT mutate Layer 0 whitelist/blacklist (preview only).
	dec := pol.Evaluate(protocol.FlowMeta{SrcIP: src, DstIP: vps, DstPort: 443, Proto: protocol.ProtoTCP}, protocol.PropertyBag{
		"classify": protocol.Props{"detected": true, "category": "circumvention", "protocol": "reality"},
	})
	if dec.AutoList != "blacklist_dst" || dec.AutoListTTL != 2*time.Hour {
		t.Fatalf("expected AutoList=blacklist_dst TTL=2h, got %q %v", dec.AutoList, dec.AutoListTTL)
	}
	w.resolveDisposition(protocol.FlowMeta{SrcIP: src, DstIP: vps, DstPort: 443, Proto: protocol.ProtoTCP}, dec, protocol.ModeAudit)
	if hub.IsBlacklistedIP(src, vps) || len(kernBlocked) != 0 {
		t.Fatalf("audit mode must NOT mutate runtime blacklist or kernel block set")
	}

	// 2. Smart mode adds overseas VPS dstIP to Layer 0 runtime blacklist + triggers kernel block.
	w.resolveDisposition(protocol.FlowMeta{SrcIP: src, DstIP: vps, DstPort: 443, Proto: protocol.ProtoTCP}, dec, protocol.ModeSmart)
	if !hub.IsBlacklistedIP(src, vps) {
		t.Fatalf("expected %s in Layer 0 runtime blacklist", vps)
	}
	if len(kernBlocked) != 1 || kernBlocked[0] != vps.String() {
		t.Fatalf("expected kernel onBlockIP for %s, got %v", vps, kernBlocked)
	}

	// 3. Safety guard: NEVER auto-blacklist a private LAN destination or an already-whitelisted IP!
	w.resolveDisposition(protocol.FlowMeta{SrcIP: src, DstIP: lanDst, DstPort: 443, Proto: protocol.ProtoTCP}, dec, protocol.ModeSmart)
	if hub.IsBlacklistedIP(src, lanDst) {
		t.Fatalf("safety violation: private LAN destination %s was auto-blacklisted", lanDst)
	}
	w.resolveDisposition(protocol.FlowMeta{SrcIP: src, DstIP: wlIP, DstPort: 443, Proto: protocol.ProtoTCP}, dec, protocol.ModeSmart)
	if hub.IsBlacklistedIP(src, wlIP) {
		t.Fatalf("safety violation: whitelisted IP %s was auto-blacklisted", wlIP)
	}

	// 4. Smart mode whitelist_dst adds accelerator IP into Layer 0 runtime whitelist with zero expiry.
	decWL := pol.Evaluate(protocol.FlowMeta{SrcIP: src, DstIP: accelIP, DstPort: 7694, Proto: protocol.ProtoUDP}, protocol.PropertyBag{
		"classify": protocol.Props{"detected": true, "category": "accelerator", "protocol": "game_accel"},
	})
	w.resolveDisposition(protocol.FlowMeta{SrcIP: src, DstIP: accelIP, DstPort: 7694, Proto: protocol.ProtoUDP}, decWL, protocol.ModeSmart)
	if !hub.IsWhitelistedIP(src, accelIP) {
		t.Fatalf("expected %s in Layer 0 runtime whitelist", accelIP)
	}
	entries := hub.ListAutoAccessIPs("all")
	if len(entries) != 2 {
		t.Fatalf("expected 2 auto-list entries (1 blacklist + 1 whitelist), got %d: %+v", len(entries), entries)
	}
	if !hub.RemoveAutoAccessIP("blacklist", "dst", vps) || hub.IsBlacklistedIP(src, vps) {
		t.Fatalf("RemoveAutoAccessIP failed for %s", vps)
	}
	// Safety guard M-6: loopback / router-local source IP must NEVER be auto-blacklisted.
	if hub.AddAutoAccessIP("blacklist", "src", net.ParseIP("127.0.0.1"), "test-guard", time.Hour) {
		t.Fatalf("safety violation: loopback 127.0.0.1 was allowed in blacklist_src")
	}
	if hub.AddAutoAccessIP("blacklist", "src", net.ParseIP("::1"), "test-guard", time.Hour) {
		t.Fatalf("safety violation: loopback ::1 was allowed in blacklist_src")
	}
}

func TestAuditModeNeverModifiesDNSAndRecordsAuditOnly(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	rec := audit.NewRingRecorder(16)
	specs := []policy.RuleSpec{
		{
			Name:        "sinkhole-blocked-dns",
			ProtocolTag: "dns",
			Action:      "modify",
			Log:         true,
			Modifier: &policy.ModifierSpec{
				Name: "dns_rewrite",
				Args: map[string]any{"a": "0.0.0.0", "ttl": 60},
			},
			Expr: `dns != nil && domain_match(dns.qname, "bad.example")`,
		},
	}
	pol, err := policy.Compile(specs, analyzers.DefaultRegistry(), []pkgmod.Modifier{&modifiers.DNSRewriteModifier{}}, hub, protocol.ModeAudit, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	w := newWorker(workerOptions{id: 0, policy: pol, intel: hub, audit: rec, nextStream: func() int64 { return 1 }})

	// Build a minimal valid DNS A query for "bad.example".
	dnsQuery := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		3, 'b', 'a', 'd', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	ipFlow, _ := gopacket.FlowFromEndpoints(layers.NewIPEndpoint(net.ParseIP("192.168.1.50").To4()), layers.NewIPEndpoint(net.ParseIP("192.168.1.1").To4()))
	udp := &layers.UDP{SrcPort: 54321, DstPort: 53}
	udp.Payload = dnsQuery

	// In audit mode: Verdict must remain Accept (no payload modification), and audit_only_total must increment!
	decAudit := w.handleUDP(1001, ipFlow, udp)
	if decAudit.Verdict == protocol.VerdictAcceptModify || len(decAudit.ModifiedPayload) > 0 {
		t.Fatalf("audit mode MUST NOT rewrite DNS payload, got verdict=%v len=%d", decAudit.Verdict, len(decAudit.ModifiedPayload))
	}
	st := rec.Stats()
	if st.AuditOnlyTotal != 1 || st.ModifiedTotal != 0 {
		t.Fatalf("expected audit_only_total=1 modified_total=0, got %+v", st)
	}

	// Switch to smart mode: DNS query MUST now be rewritten with VerdictAcceptModify.
	if err := pol.SetMode(protocol.ModeSmart); err != nil {
		t.Fatal(err)
	}
	decSmart := w.handleUDP(1002, ipFlow, udp)
	if decSmart.Verdict != protocol.VerdictAcceptModify || len(decSmart.ModifiedPayload) == 0 {
		t.Fatalf("expected smart mode DNS sinkhole VerdictAcceptModify, got verdict=%v", decSmart.Verdict)
	}
	st2 := rec.Stats()
	if st2.ModifiedTotal != 1 {
		t.Fatalf("expected modified_total=1 in smart mode, got %+v", st2)
	}
}
