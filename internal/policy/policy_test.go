// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package policy

import (
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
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

func TestGeoPortInLookupAndPreRouteDomain(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	geoIP, err := intel.ParseGeoIPData([]byte{
		// GeoIPList{entry: GeoIP{country_code:"US", cidr: CIDR{ip: 8.8.8.0, prefix: 24}}}
		0x0A, 0x0E,
		0x0A, 0x02, 'U', 'S',
		0x12, 0x08, 0x0A, 0x04, 8, 8, 8, 0, 0x10, 24,
	})
	if err != nil {
		t.Fatalf("ParseGeoIPData: %v", err)
	}
	geoSite, err := intel.ParseGeoSiteData([]byte{
		// GeoSiteList{entry: GeoSite{country_code:"ai", domain: Domain{type:2(Root), value:"openai.com"}}}
		0x0A, 0x14,
		0x0A, 0x02, 'a', 'i',
		0x12, 0x0E, 0x08, 0x02, 0x12, 0x0A, 'o', 'p', 'e', 'n', 'a', 'i', '.', 'c', 'o', 'm',
	})
	if err != nil {
		t.Fatalf("ParseGeoSiteData: %v", err)
	}
	hub.SetGeoIP(geoIP)
	hub.SetGeoSite(geoSite)

	specs := []RuleSpec{
		{
			Name:   "bypass-port-range",
			Action: "allow",
			Expr:   `port_in(port.dst, "80,443,20000-30000") && ip.src == "192.168.1.99"`,
		},
		{
			Name:   "allow-direct-openai",
			Action: "allow",
			Expr:   `tls != nil && domain_match(tls.sni, "direct.openai.com")`,
		},
		{
			Name:        "route-ai-wan2",
			Action:      "route",
			RouteTarget: "wan2",
			Log:         true,
			Expr:        `tls != nil && geosite(tls.req.sni, "ai")`,
		},
		{
			Name:        "route-us-wan3",
			Action:      "route",
			RouteTarget: "wan3",
			Expr:        `geoip(ip.dst, "us")`,
		},
		{
			Name:   "lookup-compile-check",
			Action: "allow",
			Expr:   `len(lookup("nonexistent.invalid")) > 100 && len(lookup("nonexistent.invalid", "127.0.0.1:53")) > 100`,
		},
	}

	eng, err := Compile(specs, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// DNS analyzer must auto-activate because Pre-Route DNS-to-PBR rules exist.
	hasDNS := false
	for _, a := range eng.ActiveAnalyzers() {
		if a.Name() == "dns" {
			hasDNS = true
		}
	}
	if !hasDNS {
		t.Fatalf("expected dns analyzer auto-activated for pre-route rules")
	}

	// 1. port_in() range matching.
	decPort := eng.Evaluate(protocol.FlowMeta{
		Proto: protocol.ProtoUDP, SrcIP: net.ParseIP("192.168.1.99"), DstIP: net.ParseIP("198.51.100.1"), DstPort: 25000,
	}, protocol.PropertyBag{})
	if decPort.Action != protocol.ActionAllow || decPort.RuleName != "bypass-port-range" {
		t.Fatalf("expected port_in range allow, got %+v", decPort)
	}
	decPortMiss := eng.Evaluate(protocol.FlowMeta{
		Proto: protocol.ProtoUDP, SrcIP: net.ParseIP("192.168.1.99"), DstIP: net.ParseIP("198.51.100.1"), DstPort: 30001,
	}, protocol.PropertyBag{})
	if decPortMiss.Action != protocol.ActionMaybe {
		t.Fatalf("port 30001 must not match 20000-30000, got %+v", decPortMiss)
	}

	// 2. Pre-Route DNS-to-PBR matches geosite("ai") -> wan2, and respects earlier allow rule!
	baseMeta := protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.10")}
	preRoute := eng.EvaluatePreRouteDomain(baseMeta, "api.openai.com", net.ParseIP("104.18.7.192"))
	if preRoute.Action != protocol.ActionRoute || preRoute.RouteTarget != "wan2" {
		t.Fatalf("expected pre-route -> wan2 for api.openai.com, got %+v", preRoute)
	}
	preAllow := eng.EvaluatePreRouteDomain(baseMeta, "direct.openai.com", net.ParseIP("104.18.7.192"))
	if preAllow.Action != protocol.ActionAllow {
		t.Fatalf("expected earlier allow rule to exempt direct.openai.com from pre-route, got %+v", preAllow)
	}
	preGeoIP := eng.EvaluatePreRouteDomain(baseMeta, "dns.google", net.ParseIP("8.8.8.8"))
	if preGeoIP.Action != protocol.ActionRoute || preGeoIP.RouteTarget != "wan3" {
		t.Fatalf("expected geoip pre-route -> wan3 for 8.8.8.8, got %+v", preGeoIP)
	}
}

func TestTimeBetweenAndWeekdayScheduling(t *testing.T) {
	specs := []RuleSpec{
		{
			Name:   "curfew-block-overnight",
			Action: "block",
			Expr:   `time_between("22:00", "07:00") && weekday_in("sun-thu")`,
		},
		{
			Name:   "work-hours-allow",
			Action: "allow",
			Expr:   `time_between("09:00", "18:00") && weekday() >= 1 && weekday() <= 5`,
		},
	}
	eng, err := Compile(specs, analyzers.DefaultRegistry(), nil, nil, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	meta := protocol.FlowMeta{Proto: protocol.ProtoTCP, SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("198.51.100.1"), DstPort: 443}

	// Wednesday 23:30 -> matches overnight curfew (22:00-07:00, sun-thu).
	eng.SetNowFunc(func() time.Time { return time.Date(2026, 11, 25, 23, 30, 0, 0, time.UTC) })
	if dec := eng.Evaluate(meta, protocol.PropertyBag{}); dec.Action != protocol.ActionBlock || dec.RuleName != "curfew-block-overnight" {
		t.Fatalf("expected overnight curfew block at Wed 23:30, got %+v", dec)
	}

	// Thursday 02:15 -> still inside overnight curfew.
	eng.SetNowFunc(func() time.Time { return time.Date(2026, 11, 26, 2, 15, 0, 0, time.UTC) })
	if dec := eng.Evaluate(meta, protocol.PropertyBag{}); dec.Action != protocol.ActionBlock {
		t.Fatalf("expected overnight curfew block at Thu 02:15, got %+v", dec)
	}

	// Thursday 14:00 -> matches work-hours allow.
	eng.SetNowFunc(func() time.Time { return time.Date(2026, 11, 26, 14, 0, 0, 0, time.UTC) })
	if dec := eng.Evaluate(meta, protocol.PropertyBag{}); dec.Action != protocol.ActionAllow || dec.RuleName != "work-hours-allow" {
		t.Fatalf("expected work-hours allow at Thu 14:00, got %+v", dec)
	}

	// Saturday 14:00 -> neither matches.
	eng.SetNowFunc(func() time.Time { return time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC) })
	if dec := eng.Evaluate(meta, protocol.PropertyBag{}); dec.Action != protocol.ActionMaybe {
		t.Fatalf("expected ActionMaybe on Saturday afternoon, got %+v", dec)
	}
}

func TestCompileWithClassifierPrunesUnusedAnalyzers(t *testing.T) {
	cls, err := classifier.NewEngine(config.ClassifierConfig{
		Configured: true,
		Rules: []config.ClassifierRuleConfig{
			{
				Name:      "circumvention-only",
				Enabled:   true,
				Category:  "circumvention",
				Protocols: []string{"reality", "hysteria2"},
			},
			{
				Name:      "disabled-legacy",
				Enabled:   false,
				Category:  "other",
				Protocols: []string{"openvpn", "ipsec", "socks", "ssh"},
			},
		},
	})
	if err != nil {
		t.Fatalf("classifier.NewEngine: %v", err)
	}
	eng, err := CompileWithClassifier(
		[]RuleSpec{{Name: "cat-circ", Action: "block", Expr: `classify.detected == true && classify.category == "circumvention"`}},
		analyzers.DefaultRegistry(), nil, nil, cls, protocol.ModeSmart, nil,
	)
	if err != nil {
		t.Fatalf("CompileWithClassifier: %v", err)
	}
	active := make(map[string]bool)
	for _, a := range eng.ActiveAnalyzers() {
		active[a.Name()] = true
	}
	for _, want := range []string{"reality", "hysteria2", "dns", "game_accel"} {
		if !active[want] {
			t.Fatalf("expected analyzer %q to be active, got %v", want, active)
		}
	}
	for _, unwanted := range []string{"openvpn", "ipsec", "socks", "ssh", "trojan"} {
		if active[unwanted] {
			t.Fatalf("unused analyzer %q should have been pruned by CompileWithClassifier, got %v", unwanted, active)
		}
	}
}

func TestPreRouteBlockedDomainStoppedByHigherPriorityBlockRule(t *testing.T) {
	specs := []RuleSpec{
		{
			Name:   "block-bad-sub",
			Action: "block",
			Expr:   `tls != nil && domain_match(tls.sni, "blocked.openai.com")`,
		},
		{
			Name:        "route-openai",
			Action:      "route",
			RouteTarget: "wan2",
			Expr:        `tls != nil && domain_match(tls.sni, "*.openai.com")`,
		},
	}
	eng, err := Compile(specs, analyzers.DefaultRegistry(), nil, nil, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	meta := protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.50"), DstPort: 443, Proto: protocol.ProtoTCP}
	dstIP := net.ParseIP("198.51.100.10")
	if dec := eng.EvaluatePreRouteDomain(meta, "blocked.openai.com", dstIP); dec.Action != protocol.ActionBlock || dec.RouteTarget != "" {
		t.Fatalf("higher-priority block rule must prevent DNS pre-routing, got %+v", dec)
	}
	if dec := eng.EvaluatePreRouteDomain(meta, "api.openai.com", dstIP); dec.Action != protocol.ActionRoute || dec.RouteTarget != "wan2" {
		t.Fatalf("allowed subdomain should still pre-route to wan2, got %+v", dec)
	}
}
