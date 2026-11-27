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
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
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
}
