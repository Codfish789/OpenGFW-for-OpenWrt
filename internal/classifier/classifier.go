// SPDX-License-Identifier: GPL-3.0-or-later

package classifier

import (
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Result captures the Layer-2 traffic classification produced from Layer-1 protocol
// detection results plus cross-layer intelligence (accelerator sessions, domestic CN
// vs overseas geography, and protocol semantics).
type Result struct {
	Detected   bool
	Category   protocol.TrafficCategory
	Protocol   string
	Vendor     string
	Confidence string
	Reason     string
}

// ToProps converts the classification result into a PropertyBag entry exposed as
// `classify.*` in Layer-3 policy expressions (e.g. `classify.category == "circumvention"`).
func (r Result) ToProps() protocol.Props {
	return protocol.Props{
		"detected":   r.Detected,
		"category":   string(r.Category),
		"protocol":   r.Protocol,
		"vendor":     r.Vendor,
		"confidence": r.Confidence,
		"reason":     r.Reason,
	}
}

// Classify executes Layer-2 classification on top of Layer-1 analyzer outputs.
//
// Canonical 3-category taxonomy:
//   - accelerator:   Commercial game accelerators (UU/Leigod/Qiyou/XunYou/Biubiu/Tencent/
//                    GearUP/ExitLag/Mudfish + active domestic relay tunnels) & game protocols.
//   - circumvention: Overseas circumvention proxies and VPN tunnels (VLESS+REALITY,
//                    Hysteria 2, TUIC, AnyTLS/ShadowTLS, XHTTP/NaiveProxy, Trojan, Mieru,
//                    plus overseas Shadowsocks/VMess/FET, WireGuard/AmneziaWG, OpenVPN,
//                    SOCKS, and HTTP CONNECT).
//   - other:         Standard/enterprise tunnels (IPsec/L2TP/PPTP, outbound SSH) and
//                    domestic Mainland China non-accelerator VPN/encrypted binary flows.
func Classify(meta protocol.FlowMeta, bag protocol.PropertyBag, hub pkgintel.Hub) Result {
	if bag == nil {
		return Result{}
	}

	// 1. Layer-2 Accelerator priority: explicit game_accel detection or verified active
	//    commercial game accelerator relay always classifies cleanly as "accelerator".
	if ga := bag["game_accel"]; ga != nil && ga.Bool("detected") {
		vendor := ga.String("vendor")
		reason := ga.String("reason")
		if reason == "" {
			reason = "game_accelerator_detected"
		}
		return Result{
			Detected:   true,
			Category:   protocol.CategoryAccelerator,
			Protocol:   "game_accel",
			Vendor:     vendor,
			Confidence: "high",
			Reason:     reason,
		}
	}

	// 2. Identify the highest-confidence Layer-1 detected proxy/VPN protocol.
	proto, protoReason, alwaysCircumvention, isEnterpriseOther := detectPrimaryProtocol(bag)
	if proto == "" {
		return Result{}
	}

	// Cross-check commercial game accelerator correlation in case game_accel analyzer
	// didn't emit yet for this flow (never overrides explicit SNI-spoofed REALITY).
	if hub != nil && proto != "reality" {
		sni := extractSNI(bag)
		if ok, vendor := hub.ClassifyGameAccelerator(meta.DstIP, sni); ok {
			return Result{
				Detected:   true,
				Category:   protocol.CategoryAccelerator,
				Protocol:   proto,
				Vendor:     vendor,
				Confidence: "high",
				Reason:     "accel_vendor_" + vendor,
			}
		}
		if ok, vendor := hub.ClassifyClientAcceleratorRelay(meta.SrcIP, meta.DstIP, meta.DstPort); ok {
			return Result{
				Detected:   true,
				Category:   protocol.CategoryAccelerator,
				Protocol:   proto,
				Vendor:     vendor,
				Confidence: "high",
				Reason:     "accel_relay_" + vendor,
			}
		}
	}

	// 3. Dedicated circumvention / obfuscation protocols always classify as "circumvention".
	if alwaysCircumvention {
		reason := protoReason
		if reason == "" {
			reason = "circumvention_protocol_" + proto
		}
		return Result{
			Detected:   true,
			Category:   protocol.CategoryCircumvention,
			Protocol:   proto,
			Confidence: "high",
			Reason:     reason,
		}
	}

	// 4. Enterprise / remote-access tunnels (IPsec/L2TP/PPTP, SSH) classify as "other".
	if isEnterpriseOther {
		reason := protoReason
		if reason == "" {
			reason = "enterprise_tunnel_" + proto
		}
		return Result{
			Detected:   true,
			Category:   protocol.CategoryOther,
			Protocol:   proto,
			Confidence: "high",
			Reason:     reason,
		}
	}

	// 5. Context-aware tunnels (WireGuard/AmneziaWG, OpenVPN, TCP/UDP FET, SOCKS, HTTP CONNECT):
	//    - Overseas destination -> "circumvention" (cross-border proxy/VPN).
	//    - Domestic Mainland China destination -> "other" (domestic corporate VPN / PCDN / custom encrypted app).
	if hub != nil && meta.DstIP != nil && hub.IsDomesticCN(meta.DstIP) {
		return Result{
			Detected:   true,
			Category:   protocol.CategoryOther,
			Protocol:   proto,
			Confidence: "medium",
			Reason:     "domestic_tunnel_" + proto,
		}
	}

	reason := protoReason
	if reason == "" {
		reason = "overseas_tunnel_" + proto
	}
	return Result{
		Detected:   true,
		Category:   protocol.CategoryCircumvention,
		Protocol:   proto,
		Confidence: "high",
		Reason:     reason,
	}
}

func detectPrimaryProtocol(bag protocol.PropertyBag) (proto, reason string, alwaysCircumvention, isEnterpriseOther bool) {
	// Highest-specificity dedicated circumvention / obfuscation protocols first.
	if p := bag["reality"]; p != nil && p.Bool("detected") {
		return "reality", p.String("reason"), true, false
	}
	if p := bag["hysteria2"]; p != nil && p.Bool("detected") {
		return "hysteria2", p.String("reason"), true, false
	}
	if p := bag["tuic"]; p != nil && p.Bool("detected") {
		return "tuic", p.String("reason"), true, false
	}
	if p := bag["anytls"]; p != nil && p.Bool("detected") {
		return "anytls", p.String("reason"), true, false
	}
	if p := bag["http"]; p != nil && (p.Bool("is_xhttp") || p.Bool("is_naive_proxy")) {
		if p.Bool("is_naive_proxy") {
			return "xhttp", "naive_proxy_padding", true, false
		}
		return "xhttp", "xhttp_split_stream", true, false
	}
	if p := bag["trojan"]; p != nil && p.Bool("detected") {
		return "trojan", p.String("reason"), true, false
	}
	if p := bag["mieru"]; p != nil && p.Bool("detected") {
		return "mieru", p.String("reason"), true, false
	}

	// General VPN / Proxy / Encrypted tunnel protocols (geo-aware: overseas -> circumvention, domestic CN -> other).
	if p := bag["wireguard"]; p != nil && p.Bool("detected") {
		if p.String("variant") == "amneziawg" {
			return "wireguard", "amneziawg_obfuscated", true, false
		}
		return "wireguard", "wireguard_handshake", false, false
	}
	if p := bag["openvpn"]; p != nil && p.Bool("detected") {
		return "openvpn", "openvpn_handshake", false, false
	}
	if p := bag["socks"]; p != nil && p.Bool("detected") {
		return "socks", "socks_proxy", false, false
	}
	if p := bag["http"]; p != nil && p.Bool("is_connect") {
		return "http_connect", "http_connect_tunnel", false, false
	}
	if p := bag["fet"]; p != nil && p.Bool("yes") {
		return "fet", p.String("reason"), false, false
	}
	if p := bag["udp_fet"]; p != nil && p.Bool("yes") {
		return "udp_fet", p.String("reason"), false, false
	}

	// Standard enterprise / remote-access tunnels -> "other".
	if p := bag["ipsec"]; p != nil && p.Bool("detected") {
		return "ipsec", p.String("subtype"), false, true
	}
	if p := bag["ssh"]; p != nil && p.Bool("detected") {
		return "ssh", "ssh_banner", false, true
	}

	return "", "", false, false
}

func extractSNI(bag protocol.PropertyBag) string {
	for _, key := range []string{"tls", "quic", "reality", "hysteria2", "tuic", "anytls"} {
		if p := bag[key]; p != nil {
			if s := p.String("sni"); s != "" {
				return s
			}
		}
	}
	if p := bag["http"]; p != nil {
		if h := p.String("host"); h != "" {
			return h
		}
	}
	return ""
}
