// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package classifier_test

import (
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestLayer2ClassificationTaxonomy(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	src := net.ParseIP("192.168.1.50")
	overseasVPS := net.ParseIP("198.51.100.77")
	cnDomesticIP := net.ParseIP("113.252.32.203")

	// 1. Game accelerator -> accelerator
	res := classifier.Classify(
		protocol.FlowMeta{SrcIP: src, DstIP: cnDomesticIP, DstPort: 7694},
		protocol.PropertyBag{"game_accel": protocol.Props{"detected": true, "vendor": "leigod_relay", "reason": "active_accel_cn_relay_leigod_relay"}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryAccelerator || res.Protocol != "game_accel" {
		t.Fatalf("expected accelerator classification, got %+v", res)
	}

	// 2. VLESS+REALITY -> circumvention (even if user has active accelerator session!)
	hub.RecordClientAccelerator(src, "leigod", time.Now())
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: src, DstIP: overseasVPS, DstPort: 443},
		protocol.PropertyBag{"reality": protocol.Props{"detected": true, "sni": "fastcdn.hoyoverse.com", "reason": "sni_ip_mismatch_upstream"}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryCircumvention || res.Protocol != "reality" {
		t.Fatalf("expected circumvention for VLESS+REALITY, got %+v", res)
	}

	// 3a. Standard Overseas WireGuard -> independent vpn category (NEVER auto-blocked as circumvention!)
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: src, DstIP: overseasVPS, DstPort: 51820},
		protocol.PropertyBag{"wireguard": protocol.Props{"detected": true}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryVPN || res.Protocol != "wireguard" {
		t.Fatalf("expected vpn category for standard WireGuard, got %+v", res)
	}
	// 3b. Obfuscated AmneziaWG -> circumvention
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: src, DstIP: overseasVPS, DstPort: 51820},
		protocol.PropertyBag{"wireguard": protocol.Props{"detected": true, "variant": "amneziawg"}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryCircumvention || res.Protocol != "amneziawg" {
		t.Fatalf("expected circumvention for obfuscated AmneziaWG, got %+v", res)
	}

	// 4. Domestic China non-accelerator encrypted TCP (FET) -> excluded from circumvention
	//    AND denoised out of default "other" so domestic high-entropy apps/IoT do not spam audit logs.
	otherClient := net.ParseIP("192.168.1.99")
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: otherClient, DstIP: cnDomesticIP, DstPort: 80},
		protocol.PropertyBag{"fet": protocol.Props{"yes": true}},
		hub,
	)
	if res.Detected {
		t.Fatalf("expected domestic CN heuristic FET to be denoised (not circumvention/other), got %+v", res)
	}

	// 5. Overseas Shadowsocks / FET -> circumvention
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: otherClient, DstIP: overseasVPS, DstPort: 10808},
		protocol.PropertyBag{"fet": protocol.Props{"yes": true}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryCircumvention || res.Protocol != "fet" {
		t.Fatalf("expected circumvention for overseas FET, got %+v", res)
	}

	// 6. Enterprise VPNs -> vpn category; legacy utility tunnels -> other (NONE match circumvention!)
	for _, tc := range []struct {
		name string
		want protocol.TrafficCategory
		bag  protocol.PropertyBag
	}{
		{"openvpn", protocol.CategoryVPN, protocol.PropertyBag{"openvpn": protocol.Props{"detected": true}}},
		{"ipsec", protocol.CategoryVPN, protocol.PropertyBag{"ipsec": protocol.Props{"detected": true, "subtype": "ikev2"}}},
		{"socks", protocol.CategoryOther, protocol.PropertyBag{"socks": protocol.Props{"detected": true}}},
		{"http_connect", protocol.CategoryOther, protocol.PropertyBag{"http": protocol.Props{"is_connect": true}}},
		{"ssh", protocol.CategoryOther, protocol.PropertyBag{"ssh": protocol.Props{"detected": true}}},
	} {
		res = classifier.Classify(
			protocol.FlowMeta{SrcIP: otherClient, DstIP: overseasVPS, DstPort: 1194},
			tc.bag,
			hub,
		)
		if !res.Detected || res.Category != tc.want {
			t.Fatalf("expected %s to classify as %s (not circumvention), got %+v", tc.name, tc.want, res)
		}
	}
}

func TestLayer2CircumventionOnlyAndCustomRules(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	src := net.ParseIP("192.168.1.50")
	overseasVPS := net.ParseIP("198.51.100.77")
	cnDomesticIP := net.ParseIP("113.252.32.203")

	// Router config with ONLY circumvention enabled (accelerator, vpn & other disabled).
	rules := classifier.DefaultRules()
	for i := 1; i < len(rules); i++ {
		rules[i].Enabled = false
	}

	eng, err := classifier.NewEngine(config.ClassifierConfig{
		Configured: true,
		Rules:      rules,
	})
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// Domestic CN VLESS/FET MUST be whitelisted (Detected == false).
	res := eng.Evaluate(
		protocol.FlowMeta{SrcIP: src, DstIP: cnDomesticIP, DstPort: 443},
		protocol.PropertyBag{"reality": protocol.Props{"detected": true}},
		hub,
	)
	if res.Detected {
		t.Fatalf("domestic CN IP must be whitelisted by circumvention geoip_exclude=cn, got %+v", res)
	}

	// Legacy OpenVPN / SOCKS / IPsec / SSH MUST NOT match when only circumvention is enabled.
	for _, bag := range []protocol.PropertyBag{
		{"openvpn": protocol.Props{"detected": true}},
		{"socks": protocol.Props{"detected": true}},
		{"http": protocol.Props{"is_connect": true}},
		{"ipsec": protocol.Props{"detected": true}},
		{"ssh": protocol.Props{"detected": true}},
		{"game_accel": protocol.Props{"detected": true, "vendor": "leigod"}},
	} {
		if r := eng.Evaluate(protocol.FlowMeta{SrcIP: src, DstIP: overseasVPS, DstPort: 443}, bag, hub); r.Detected {
			t.Fatalf("expected non-circumvention flow to remain undetected, got %+v", r)
		}
	}

	// Overseas mainstream circumvention protocol (Hysteria 2) MUST match circumvention!
	res = eng.Evaluate(
		protocol.FlowMeta{SrcIP: src, DstIP: overseasVPS, DstPort: 8443},
		protocol.PropertyBag{"hysteria2": protocol.Props{"detected": true, "reason": "hysteria2_quic_sni"}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryCircumvention || res.Protocol != "hysteria2" || res.RuleName != "circumvention" {
		t.Fatalf("expected circumvention hit for overseas Hysteria 2, got %+v", res)
	}

	// Custom user-defined Layer-2 category using CIDR + Domain matching!
	customEng, err := classifier.NewEngine(config.ClassifierConfig{
		Configured: true,
		Rules: []config.ClassifierRuleConfig{
			{
				Name:     "streaming_custom",
				Enabled:  true,
				Category: "streaming",
				Domains:  []string{"*.netflix.com"},
				CIDRs:    []string{"198.51.100.0/24"},
			},
		},
	})
	if err != nil {
		t.Fatalf("custom NewEngine failed: %v", err)
	}
	res = customEng.Evaluate(
		protocol.FlowMeta{SrcIP: src, DstIP: overseasVPS, DstPort: 443},
		protocol.PropertyBag{"tls": protocol.Props{"sni": "video.netflix.com"}},
		hub,
	)
	if !res.Detected || string(res.Category) != "streaming" || res.RuleName != "streaming_custom" {
		t.Fatalf("expected custom streaming category hit, got %+v", res)
	}
}
