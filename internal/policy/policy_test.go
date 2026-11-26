// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"net"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/modifiers"
	pkgmod "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestExprEngineCompilationAndMultiWANRouting(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{}, nil)
	specs := []RuleSpec{
		{
			Name:        "route-reality-wan2",
			ProtocolTag: "reality",
			Action:      "route",
			RouteTarget: "wan2",
			Log:         true,
			Expr:        "reality.detected == true",
		},
		{
			Name:       "strict-hysteria2-suspect",
			Action:     "block",
			StrictOnly: true,
			Log:        true,
			Expr:       "hysteria2.suspect == true",
		},
		{
			Name:   "domain-block",
			Action: "block",
			Log:    true,
			Expr:   `tls != nil && domain_match(tls.sni, "*.blocked.example")`,
		},
	}

	eng, err := Compile(
		specs,
		analyzers.DefaultRegistry(),
		[]pkgmod.Modifier{&modifiers.DNSRewriteModifier{}},
		hub,
		protocol.ModeSmart,
		nil,
	)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// Verify DNS analyzer was automatically enabled because reality/hysteria2 are active!
	hasDNS := false
	for _, a := range eng.ActiveAnalyzers() {
		if a.Name() == "dns" {
			hasDNS = true
		}
	}
	if !hasDNS {
		t.Fatalf("expected dns analyzer to be auto-activated when reality/hysteria2 rules are present")
	}

	meta := protocol.FlowMeta{
		StreamID: 1,
		Proto:    protocol.ProtoTCP,
		SrcIP:    net.ParseIP("192.168.1.10"),
		DstIP:    net.ParseIP("198.51.100.5"),
		SrcPort:  50000,
		DstPort:  443,
	}

	// 1. REALITY match -> ActionRoute to wan2
	dec := eng.Evaluate(meta, protocol.PropertyBag{
		"reality": protocol.Props{"detected": true, "sni": "www.microsoft.com", "reason": "sni_ip_mismatch"},
	})
	if dec.Action != protocol.ActionRoute || dec.RouteTarget != "wan2" {
		t.Fatalf("expected ActionRoute -> wan2, got action=%s target=%s", dec.Action, dec.RouteTarget)
	}

	// 2. Strict-only rule must NOT fire in Smart mode, MUST fire in Strict mode.
	h2Bag := protocol.PropertyBag{"hysteria2": protocol.Props{"suspect": true}}
	decSmart := eng.Evaluate(meta, h2Bag)
	if decSmart.Action != protocol.ActionMaybe {
		t.Fatalf("expected ActionMaybe in smart mode for strict_only rule, got %s", decSmart.Action)
	}
	if err := eng.SetMode(protocol.ModeStrict); err != nil {
		t.Fatalf("SetMode strict failed: %v", err)
	}
	decStrict := eng.Evaluate(meta, h2Bag)
	if decStrict.Action != protocol.ActionBlock {
		t.Fatalf("expected ActionBlock in strict mode, got %s", decStrict.Action)
	}

	// 3. Wildcard domain match check.
	decDom := eng.Evaluate(meta, protocol.PropertyBag{
		"tls": protocol.Props{"sni": "sub.blocked.example"},
	})
	if decDom.Action != protocol.ActionBlock {
		t.Fatalf("expected wildcard domain block, got %s", decDom.Action)
	}
}

// Regression test for FUNC-01: log-only (audit) rules must emit LogMatches without blocking.
func TestLogOnlyAuditShieldRule(t *testing.T) {
	eng, err := Compile(
		[]RuleSpec{{Name: "audit-ssh", ProtocolTag: "ssh", Action: "", Log: true, Expr: "ssh.detected == true"}},
		analyzers.DefaultRegistry(), nil, nil, protocol.ModeSmart, nil,
	)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	dec := eng.Evaluate(protocol.FlowMeta{
		Proto: protocol.ProtoTCP, SrcIP: net.ParseIP("192.168.1.5"), DstIP: net.ParseIP("198.51.100.5"),
	}, protocol.PropertyBag{"ssh": protocol.Props{"detected": true}})
	if dec.Action != protocol.ActionMaybe || len(dec.LogMatches) != 1 || dec.LogMatches[0].RuleName != "audit-ssh" {
		t.Fatalf("expected ActionMaybe + 1 LogMatch for audit-ssh, got %+v", dec)
	}
}
