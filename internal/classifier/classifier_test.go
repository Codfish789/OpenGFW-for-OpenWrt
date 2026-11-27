// SPDX-License-Identifier: GPL-3.0-or-later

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

	// 3. Overseas WireGuard -> circumvention
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: src, DstIP: overseasVPS, DstPort: 51820},
		protocol.PropertyBag{"wireguard": protocol.Props{"detected": true}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryCircumvention || res.Protocol != "wireguard" {
		t.Fatalf("expected circumvention for overseas WireGuard, got %+v", res)
	}

	// 4. Domestic China non-accelerator encrypted TCP (FET) -> other
	otherClient := net.ParseIP("192.168.1.99")
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: otherClient, DstIP: cnDomesticIP, DstPort: 80},
		protocol.PropertyBag{"fet": protocol.Props{"yes": true}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryOther || res.Protocol != "fet" {
		t.Fatalf("expected other for domestic CN non-accelerator FET, got %+v", res)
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

	// 6. IPsec / SSH -> other
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: otherClient, DstIP: overseasVPS, DstPort: 500},
		protocol.PropertyBag{"ipsec": protocol.Props{"detected": true, "subtype": "ikev2"}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryOther || res.Protocol != "ipsec" {
		t.Fatalf("expected other for IPsec, got %+v", res)
	}
	res = classifier.Classify(
		protocol.FlowMeta{SrcIP: otherClient, DstIP: overseasVPS, DstPort: 22},
		protocol.PropertyBag{"ssh": protocol.Props{"detected": true}},
		hub,
	)
	if !res.Detected || res.Category != protocol.CategoryOther || res.Protocol != "ssh" {
		t.Fatalf("expected other for SSH, got %+v", res)
	}
}
