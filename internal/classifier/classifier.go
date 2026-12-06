// SPDX-License-Identifier: GPL-3.0-or-later

package classifier

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// MainstreamCircumventionProtocols lists modern, actively used circumvention proxy
// protocols. Standard enterprise/mesh VPNs (wireguard, openvpn, ipsec, softether, sstp,
// anyconnect, tailscale, zerotier, ml_vpn) belong to the independent "vpn" category (default audit)
// so legitimate corporate/personal VPNs are never auto-blocked as circumvention proxies.
var MainstreamCircumventionProtocols = []string{
	"vless", "reality", "hysteria2", "tuic", "anytls", "xhttp",
	"mieru", "trojan", "obfs", "tor", "mtproto", "dns_tunnel",
	"fet", "udp_fet", "amneziawg",
}

// DefaultRules returns the canonical built-in Layer-2 classification ruleset:
//  1. circumvention (翻墙代理): Mainstream modern circumvention proxies ONLY, with domestic CN IPs whitelisted!
//  2. accelerator   (游戏加速器): Commercial game boosters, domestic accelerator relays & KCP/RakNet.
//  3. vpn           (企业/组网 VPN): Standard WireGuard, OpenVPN, IPsec/IKE/ESP/GRE, SoftEther,
//     SSTP, AnyConnect, Tailscale, ZeroTier, and ML-classified VPN families (default audit, never auto-blocked!).
//  4. other         (其他隧道): Legacy/utility protocols (SSH, SOCKS, HTTP CONNECT) and domestic encrypted flows.
func DefaultRules() []config.ClassifierRuleConfig {
	return []config.ClassifierRuleConfig{
		{
			Name:         "circumvention",
			Enabled:      true,
			Category:     string(protocol.CategoryCircumvention),
			Protocols:    append([]string(nil), MainstreamCircumventionProtocols...),
			GeoIPExclude: []string{"cn"},
		},
		{
			Name:             "accelerator",
			Enabled:          true,
			Category:         string(protocol.CategoryAccelerator),
			Protocols:        []string{"game_accel"},
			MatchAccelVendor: true,
		},
		{
			Name:     "vpn",
			Enabled:  true,
			Category: string(protocol.CategoryVPN),
			Protocols: []string{
				"wireguard", "openvpn", "ipsec", "softether", "sstp",
				"anyconnect", "tailscale", "zerotier", "ml_vpn",
			},
		},
		{
			Name:     "other",
			Enabled:  true,
			Category: string(protocol.CategoryOther),
			Protocols: []string{
				"ssh", "socks", "http_connect", "fet", "udp_fet",
			},
		},
	}
}

// Result captures the Layer-2 traffic classification produced from Layer-1 protocol
// detection results plus cross-layer intelligence (GeoIP region/category, GeoSite,
// commercial accelerator sessions, and custom domain/CIDR matchers).
type Result struct {
	Detected   bool
	Category   protocol.TrafficCategory
	RuleName   string
	Protocol   string
	Vendor     string
	GeoCountry string
	GeoTags    []string
	Confidence string
	Reason     string
}

// ToProps converts the classification result into a PropertyBag entry exposed as
// `classify.*` in Layer-3 policy expressions (e.g. `classify.category == "circumvention"`).
func (r Result) ToProps() protocol.Props {
	return protocol.Props{
		"detected":    r.Detected,
		"category":    string(r.Category),
		"rule":        r.RuleName,
		"protocol":    r.Protocol,
		"vendor":      r.Vendor,
		"geo_country": r.GeoCountry,
		"geo_tags":    r.GeoTags,
		"confidence":  r.Confidence,
		"reason":      r.Reason,
	}
}

type compiledRule struct {
	name             string
	category         string
	protocols        map[string]struct{}
	protoOrder       []string
	geoIPExclude     []string
	geoIPInclude     []string
	geoSiteInclude   []string
	geoSiteExclude   []string
	domains          *intel.DomainTrie
	cidrs            *intel.IPSet
	matchAccelVendor bool
}

// Engine evaluates ordered, user-configurable Layer-2 classification rules against
// Layer-1 protocol detections and GeoIP/GeoSite intelligence.
type Engine struct {
	rules []compiledRule
	raw   []config.ClassifierRuleConfig
}

var defaultEngine = mustBuildDefaultEngine()

func mustBuildDefaultEngine() *Engine {
	eng, err := NewEngine(config.ClassifierConfig{Configured: false})
	if err != nil {
		panic(err)
	}
	return eng
}

// DefaultEngine returns the default 3-category Layer-2 classifier engine.
func DefaultEngine() *Engine {
	return defaultEngine
}

// NewEngine compiles a user-configured Layer-2 ClassifierConfig into an immutable Engine.
// When cfg.Configured is false and cfg.Rules is empty, DefaultRules() are used.
func NewEngine(cfg config.ClassifierConfig) (*Engine, error) {
	specs := cfg.Rules
	if !cfg.Configured && len(specs) == 0 {
		specs = DefaultRules()
	}
	compiled := make([]compiledRule, 0, len(specs))
	for i, sp := range specs {
		if !sp.Enabled {
			continue
		}
		cat := strings.ToLower(strings.TrimSpace(sp.Category))
		if cat == "" {
			return nil, fmt.Errorf("classifier.rules[%d]: category must not be empty", i)
		}
		name := strings.TrimSpace(sp.Name)
		if name == "" {
			name = cat
		}
		cr := compiledRule{
			name:             name,
			category:         cat,
			protocols:        make(map[string]struct{}, len(sp.Protocols)),
			matchAccelVendor: sp.MatchAccelVendor,
		}
		for _, p := range sp.Protocols {
			p = strings.ToLower(strings.TrimSpace(p))
			if p == "" || p == "all" {
				continue
			}
			if _, dup := cr.protocols[p]; !dup {
				cr.protocols[p] = struct{}{}
				cr.protoOrder = append(cr.protoOrder, p)
			}
		}
		for _, c := range sp.GeoIPExclude {
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" {
				cr.geoIPExclude = append(cr.geoIPExclude, c)
			}
		}
		for _, c := range sp.GeoIPInclude {
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" {
				cr.geoIPInclude = append(cr.geoIPInclude, c)
			}
		}
		for _, t := range sp.GeoSiteInclude {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				cr.geoSiteInclude = append(cr.geoSiteInclude, t)
			}
		}
		for _, t := range sp.GeoSiteExclude {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				cr.geoSiteExclude = append(cr.geoSiteExclude, t)
			}
		}
		if len(sp.Domains) > 0 {
			cr.domains = intel.NewDomainTrie(sp.Domains)
		}
		if len(sp.CIDRs) > 0 {
			set, err := intel.NewIPSet(sp.CIDRs)
			if err != nil {
				return nil, fmt.Errorf("classifier rule %q: invalid cidrs: %w", name, err)
			}
			cr.cidrs = set
		}
		compiled = append(compiled, cr)
	}
	return &Engine{
		rules: compiled,
		raw:   append([]config.ClassifierRuleConfig(nil), specs...),
	}, nil
}

// Rules returns a copy of the configured Layer-2 classifier rules (for status/API inspection).
func (e *Engine) Rules() []config.ClassifierRuleConfig {
	if e == nil {
		return nil
	}
	return append([]config.ClassifierRuleConfig(nil), e.raw...)
}

// RequiredAnalyzers returns the set of Layer-1 analyzer names needed by enabled Layer-2 rules.
func (e *Engine) RequiredAnalyzers() []string {
	if e == nil {
		return nil
	}
	seen := make(map[string]struct{}, 16)
	var out []string
	add := func(name string) {
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	for _, r := range e.rules {
		if r.matchAccelVendor {
			add("game_accel")
			add("dns")
		}
		if len(r.geoSiteInclude) > 0 || len(r.geoSiteExclude) > 0 || r.domains != nil {
			add("tls")
			add("quic")
			add("http")
			add("dns")
		}
		for p := range r.protocols {
			switch p {
			case "xhttp", "http_connect", "softether", "sstp", "anyconnect":
				add("http")
			case "obfs":
				add("obfs")
				add("http")
			case "dns_tunnel":
				add("dns")
			case "amneziawg":
				add("wireguard")
			case "tailscale":
				add("wireguard")
				add("http")
			case "zerotier":
				add("ipsec")
			case "ml_proxy", "ml_vpn", "ml_novel":
				add("ml")
			default:
				add(p)
			}
		}
	}
	// Always keep Stage-1 parsers (dns, tls, quic) + game_accel active when any Layer-2 rule runs
	// for shared zero-copy TLS/QUIC parsing, Layer-0 domain filtering, and anti-FP correlation.
	if len(e.rules) > 0 {
		add("dns")
		add("tls")
		add("quic")
		add("game_accel")
	}
	return out
}

// Classify executes Layer-2 classification using the default 3-category ruleset.
func Classify(meta protocol.FlowMeta, bag protocol.PropertyBag, hub pkgintel.Hub) Result {
	return defaultEngine.Evaluate(meta, bag, hub)
}

// Evaluate runs all enabled Layer-2 classification rules in priority order.
func (e *Engine) Evaluate(meta protocol.FlowMeta, bag protocol.PropertyBag, hub pkgintel.Hub) Result {
	if e == nil || len(e.rules) == 0 || bag == nil {
		return Result{}
	}

	detected := collectDetectedProtocols(bag)
	sni := extractSNI(bag)

	var geoInfo pkgintel.IPGeoInfo
	geoLoaded := false
	getGeo := func() pkgintel.IPGeoInfo {
		if !geoLoaded && hub != nil && meta.DstIP != nil {
			geoInfo = hub.LookupGeoIP(meta.DstIP)
			geoLoaded = true
		}
		return geoInfo
	}

	// Never let circumvention steal a verified commercial game accelerator flow
	// (e.g. KCP / active domestic relay), while still preserving SNI-spoofed REALITY detection!
	isGameAccelFlow := false
	gameAccelVendor := ""
	if ga := bag["game_accel"]; ga != nil && ga.Bool("detected") {
		isGameAccelFlow = true
		gameAccelVendor = ga.String("vendor")
	}
	// Protect positively identified enterprise/mesh VPNs (WireGuard/WARP, OpenVPN, IPsec,
	// ZeroTier, Tailscale, SoftEther, SSTP, AnyConnect) from being overridden by generic
	// statistical/heuristic circumvention detectors (FET, UDP-FET, Mieru, Salamander).
	isConfirmedVPN := hasConfirmedEnterpriseVPN(detected)

	for _, r := range e.rules {
		matchedProto := ""
		matchedReason := ""
		matchedVendor := ""
		matchedConfidence := ""

		// 1. Check Layer-1 protocol / accelerator vendor match.
		hasProtoFilter := len(r.protocols) > 0
		if hasProtoFilter || r.matchAccelVendor {
			if r.matchAccelVendor && isGameAccelFlow {
				matchedProto = "game_accel"
				matchedVendor = gameAccelVendor
				matchedReason = bag["game_accel"].String("reason")
				matchedConfidence = "high"
			}
			if matchedProto == "" && hasProtoFilter {
				for _, p := range r.protoOrder {
					if info, ok := detected[p]; ok {
						if r.category == string(protocol.CategoryCircumvention) && isConfirmedVPN && isHeuristicCircumventionProto(p, info.reason) {
							continue
						}
						matchedProto = p
						matchedReason = info.reason
						matchedConfidence = info.confidence
						break
					}
				}
			}
			if matchedProto == "" && r.matchAccelVendor && hub != nil {
				if ok, v := hub.ClassifyGameAccelerator(meta.DstIP, sni); ok {
					matchedProto = "game_accel"
					matchedVendor = v
					matchedReason = "accel_vendor_" + v
					matchedConfidence = "high"
				} else if ok, v := hub.ClassifyClientAcceleratorRelay(meta.SrcIP, meta.DstIP, meta.DstPort); ok {
					matchedProto = "game_accel"
					matchedVendor = v
					matchedReason = "accel_relay_" + v
					matchedConfidence = "high"
				}
			}
			if matchedProto == "" {
				continue
			}
		} else if len(detected) > 0 {
			// Rule matches purely by GeoIP / GeoSite / Domain / CIDR; attach detected protocol deterministically.
			names := make([]string, 0, len(detected))
			for p := range detected {
				names = append(names, p)
			}
			sort.Strings(names)
			matchedProto = names[0]
			matchedReason = detected[matchedProto].reason
			matchedConfidence = detected[matchedProto].confidence
		}

		// Prevent circumvention rule from matching verified game_accel flows (unless REALITY SNI spoof or deterministic VLESS).
		if r.category == string(protocol.CategoryCircumvention) && isGameAccelFlow && matchedProto != "reality" && matchedProto != "vless" {
			continue
		}

		// 2. Check GeoIP Exclusions (e.g. geoip_exclude: ["cn"] whitelists all domestic China IPs!).
		if len(r.geoIPExclude) > 0 && hub != nil && meta.DstIP != nil {
			excluded := false
			for _, code := range r.geoIPExclude {
				if matchGeoCode(hub, meta.DstIP, code) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
		}

		// 3. Check GeoIP Inclusions (if configured, dstIP must match at least one code/category).
		if len(r.geoIPInclude) > 0 {
			if hub == nil || meta.DstIP == nil {
				continue
			}
			ok := false
			for _, code := range r.geoIPInclude {
				if matchGeoCode(hub, meta.DstIP, code) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}

		// 4. Check GeoSite Exclusions / Inclusions.
		if len(r.geoSiteExclude) > 0 && hub != nil && sni != "" {
			excluded := false
			for _, tag := range r.geoSiteExclude {
				if hub.MatchGeoSite(sni, tag) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
		}
		if len(r.geoSiteInclude) > 0 {
			if hub == nil || sni == "" {
				continue
			}
			ok := false
			for _, tag := range r.geoSiteInclude {
				if hub.MatchGeoSite(sni, tag) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}

		// 5. Check custom Domain & CIDR matchers.
		if r.domains != nil {
			if sni == "" || !r.domains.Matches(sni) {
				continue
			}
		}
		if r.cidrs != nil {
			if meta.DstIP == nil || !r.cidrs.Contains(meta.DstIP) {
				continue
			}
		}

		gi := getGeo()
		if matchedReason == "" {
			matchedReason = "rule_" + r.name
		}
		if matchedProto == "" {
			matchedProto = r.category
		}
		if matchedConfidence == "" {
			matchedConfidence = "high"
		}
		return Result{
			Detected:   true,
			Category:   protocol.TrafficCategory(r.category),
			RuleName:   r.name,
			Protocol:   matchedProto,
			Vendor:     matchedVendor,
			GeoCountry: gi.Country,
			GeoTags:    gi.Categories,
			Confidence: matchedConfidence,
			Reason:     matchedReason,
		}
	}

	return Result{}
}

func matchGeoCode(hub pkgintel.Hub, ip []byte, code string) bool {
	if code == "cn" {
		return hub.IsDomesticCN(ip)
	}
	if code == "private" {
		return hub.IsPrivateOrLocal(ip)
	}
	return hub.MatchGeoIP(ip, code)
}

type detectedProtoInfo struct {
	reason     string
	confidence string
}

func propConfidence(p protocol.Props) string {
	if c := p.String("confidence"); c != "" && c != "none" {
		return c
	}
	return "high"
}

func collectDetectedProtocols(bag protocol.PropertyBag) map[string]detectedProtoInfo {
	out := make(map[string]detectedProtoInfo, 6)
	if p := bag["game_accel"]; p != nil && p.Bool("detected") {
		out["game_accel"] = detectedProtoInfo{reason: p.String("reason"), confidence: propConfidence(p)}
	}
	if p := bag["vless"]; p != nil && p.Bool("detected") {
		reason := p.String("reason")
		if reason == "" {
			reason = p.String("variant")
		}
		out["vless"] = detectedProtoInfo{reason: reason, confidence: propConfidence(p)}
	}
	if p := bag["reality"]; p != nil && p.Bool("detected") {
		out["reality"] = detectedProtoInfo{reason: p.String("reason"), confidence: propConfidence(p)}
	}
	if p := bag["hysteria2"]; p != nil && p.Bool("detected") {
		out["hysteria2"] = detectedProtoInfo{reason: p.String("reason"), confidence: propConfidence(p)}
	}
	if p := bag["tuic"]; p != nil && p.Bool("detected") {
		out["tuic"] = detectedProtoInfo{reason: p.String("reason"), confidence: propConfidence(p)}
	}
	if p := bag["anytls"]; p != nil && p.Bool("detected") {
		out["anytls"] = detectedProtoInfo{reason: p.String("reason"), confidence: propConfidence(p)}
	}
	if p := bag["obfs"]; p != nil && p.Bool("detected") {
		out["obfs"] = detectedProtoInfo{reason: p.String("variant"), confidence: propConfidence(p)}
	}
	if p := bag["tor"]; p != nil && p.Bool("detected") {
		out["tor"] = detectedProtoInfo{reason: p.String("variant"), confidence: propConfidence(p)}
	}
	if p := bag["mtproto"]; p != nil && p.Bool("detected") {
		out["mtproto"] = detectedProtoInfo{reason: p.String("variant"), confidence: propConfidence(p)}
	}
	if p := bag["dns"]; p != nil && p.Bool("tunnel_detected") {
		out["dns_tunnel"] = detectedProtoInfo{reason: "dns_tunnel_" + p.String("tunnel_zone"), confidence: "high"}
	}
	if p := bag["http"]; p != nil {
		if p.Bool("is_xhttp") || p.Bool("is_naive_proxy") {
			if p.Bool("is_naive_proxy") {
				out["xhttp"] = detectedProtoInfo{reason: "naive_proxy_padding", confidence: "high"}
			} else {
				out["xhttp"] = detectedProtoInfo{reason: "xhttp_split_stream", confidence: "high"}
			}
		}
		if p.Bool("is_obfs_http") {
			out["obfs"] = detectedProtoInfo{reason: "simple_obfs_http", confidence: "high"}
		}
		if p.Bool("is_softether") {
			out["softether"] = detectedProtoInfo{reason: "softether_vpn_http", confidence: "high"}
		}
		if p.Bool("is_sstp") {
			out["sstp"] = detectedProtoInfo{reason: "sstp_vpn_duplex", confidence: "high"}
		}
		if p.Bool("is_anyconnect") {
			out["anyconnect"] = detectedProtoInfo{reason: "anyconnect_cstp", confidence: "high"}
		}
		if p.Bool("is_tailscale_derp") {
			out["tailscale"] = detectedProtoInfo{reason: "tailscale_derp", confidence: "high"}
		}
		if p.Bool("is_connect") {
			out["http_connect"] = detectedProtoInfo{reason: "http_connect_tunnel", confidence: "high"}
		}
	}
	if p := bag["trojan"]; p != nil && p.Bool("detected") {
		out["trojan"] = detectedProtoInfo{reason: p.String("reason"), confidence: propConfidence(p)}
	}
	if p := bag["mieru"]; p != nil && p.Bool("detected") {
		out["mieru"] = detectedProtoInfo{reason: p.String("reason"), confidence: propConfidence(p)}
	}
	if p := bag["wireguard"]; p != nil && p.Bool("detected") {
		v := p.String("variant")
		if v == "tailscale_disco" {
			out["tailscale"] = detectedProtoInfo{reason: "tailscale_disco", confidence: "high"}
		} else if v == "amneziawg" {
			out["amneziawg"] = detectedProtoInfo{reason: "amneziawg", confidence: "high"}
		} else if p.Bool("confirmed") || p.Bool("index_matched") || p.String("stage") == "" {
			// Require bidirectional server confirmation (index_matched/confirmed) before
			// classifying into category-vpn (which grants allow fast-path and suppresses
			// heuristic circumvention detectors), preventing unilateral client decoy bypasses.
			if v == "" {
				v = "wireguard_handshake"
			}
			out["wireguard"] = detectedProtoInfo{reason: v, confidence: "high"}
		}
	}
	if p := bag["openvpn"]; p != nil && p.Bool("detected") {
		reason := "openvpn_handshake"
		if p.Bool("tls_crypt_v2") {
			reason = "openvpn_tls_crypt_v2"
		}
		out["openvpn"] = detectedProtoInfo{reason: reason, confidence: "high"}
	}
	if p := bag["socks"]; p != nil && p.Bool("detected") {
		out["socks"] = detectedProtoInfo{reason: "socks_proxy", confidence: "high"}
	}
	if p := bag["fet"]; p != nil && p.Bool("yes") {
		out["fet"] = detectedProtoInfo{reason: p.String("reason"), confidence: "high"}
	}
	if p := bag["udp_fet"]; p != nil && p.Bool("yes") {
		out["udp_fet"] = detectedProtoInfo{reason: p.String("reason"), confidence: "high"}
	}
	if p := bag["ipsec"]; p != nil && p.Bool("detected") {
		sub := p.String("subtype")
		if sub == "zerotier" {
			out["zerotier"] = detectedProtoInfo{reason: "zerotier_vl1", confidence: "high"}
		} else {
			out["ipsec"] = detectedProtoInfo{reason: sub, confidence: "high"}
		}
	}
	if p := bag["ssh"]; p != nil && p.Bool("detected") {
		out["ssh"] = detectedProtoInfo{reason: "ssh_banner", confidence: "high"}
	}
	// Stage-2.5 ML pure recognition mapping (strict recognition vs disposition separation):
	//  - shadow==true or status=="abstain" NEVER emits a classification.
	//  - status=="novel" emits "ml_novel" (audit-only; never in circumvention by default).
	//  - is_proxy_family emits "ml_proxy" (opt-in policy enforcement).
	//  - is_vpn_family emits "ml_vpn" (enterprise/mesh VPN -> "other" by default, allowed by enterprise policy).
	if p := bag["ml"]; p != nil && !p.Bool("shadow") && !p.Bool("degraded") {
		status := p.String("status")
		fam := p.String("family")
		switch status {
		case "classified":
			reason := fmt.Sprintf("ml_%s_p%.2f_m%.2f", fam, p.Float64("prob"), p.Float64("margin"))
			if p.Bool("is_proxy_family") {
				out["ml_proxy"] = detectedProtoInfo{reason: reason, confidence: "high"}
			} else if p.Bool("is_vpn_family") {
				out["ml_vpn"] = detectedProtoInfo{reason: reason, confidence: "high"}
			}
		case "novel":
			out["ml_novel"] = detectedProtoInfo{
				reason:     fmt.Sprintf("ml_novel_osr%.2f", p.Float64("osr_distance")),
				confidence: "low",
			}
		}
	}
	return out
}

func hasConfirmedEnterpriseVPN(detected map[string]detectedProtoInfo) bool {
	for _, p := range []string{"wireguard", "openvpn", "ipsec", "zerotier", "tailscale", "softether", "sstp", "anyconnect"} {
		if _, ok := detected[p]; ok {
			return true
		}
	}
	return false
}

func isHeuristicCircumventionProto(proto, reason string) bool {
	switch proto {
	case "fet", "udp_fet", "mieru":
		return true
	case "hysteria2":
		return reason == "udp_salamander_fet" || strings.Contains(reason, "salamander")
	default:
		return false
	}
}

func extractSNI(bag protocol.PropertyBag) string {
	for _, key := range []string{"tls", "quic", "vless", "reality", "hysteria2", "tuic", "anytls", "obfs", "mtproto"} {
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
