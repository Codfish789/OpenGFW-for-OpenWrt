// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

func TestAntiFPCrossProviderAndIPFamilyGuards(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: true}, nil)
	now := time.Now()

	// 1. CloudFront expanded ranges (3.160.0.0/12 & 108.138.0.0/15 — e.g. ops-gx.nvidia.com).
	if p := ipCloudProvider(net.ParseIP("3.168.10.10")); p != "cloudfront" {
		t.Fatalf("expected 3.168.10.10 to classify as cloudfront, got %q", p)
	}
	if p := ipCloudProvider(net.ParseIP("108.138.7.6")); p != "cloudfront" {
		t.Fatalf("expected 108.138.7.6 to classify as cloudfront, got %q", p)
	}
	hub.storeVerifyEntry("ops-gx.nvidia.com", &verifyEntry{
		ips:       map[string]struct{}{"108.138.7.6": {}},
		prefixes:  map[string]struct{}{"108.138.0.0/16": {}},
		providers: map[string]struct{}{"cloudfront": {}},
		hasV4:     true,
		expiresAt: now.Add(5 * time.Minute),
	}, now)
	if cons, detail := hub.VerifySNIConsistency("ops-gx.nvidia.com", net.ParseIP("3.168.10.10")); cons != pkgintel.SNIConsistent {
		t.Fatalf("CloudFront GeoDNS rotation must be SNIConsistent, got %s (%s)", cons, detail)
	}

	// 2. Dedicated Microsoft first-party edge ranges (13.104.0.0/14, 150.171.0.0/16,
	//    204.79.197.0/24, 216.220.208.0/20) classify as "microsoft", while broad Azure public
	//    customer VM pools (20.0.0.0/8, 4.144.0.0/12, 48.192.0.0/10) are EXCLUDED so rented
	//    Azure proxy VMs cannot spoof Microsoft SNIs.
	if p := ipCloudProvider(net.ParseIP("13.107.42.14")); p != "microsoft" {
		t.Fatalf("expected 13.107.42.14 (Microsoft edge) to classify as microsoft, got %q", p)
	}
	if p := ipCloudProvider(net.ParseIP("216.220.211.10")); p != "microsoft" {
		t.Fatalf("expected 216.220.211.10 (Xbox Live edge) to classify as microsoft, got %q", p)
	}
	for _, azureVM := range []string{"20.201.10.10", "4.145.79.81", "48.211.4.16"} {
		if p := ipCloudProvider(net.ParseIP(azureVM)); p != "" {
			t.Fatalf("Azure public VM pool IP %s must NOT classify as first-party microsoft, got %q", azureVM, p)
		}
	}
	hub.storeVerifyEntry("device.auth.xboxlive.com", &verifyEntry{
		ips:       map[string]struct{}{"150.171.22.16": {}},
		prefixes:  map[string]struct{}{"150.171.22.0/24": {}},
		providers: map[string]struct{}{"microsoft": {}},
		hasV4:     true,
		expiresAt: now.Add(5 * time.Minute),
	}, now)
	for _, msIP := range []string{"13.107.42.14", "150.171.22.16", "204.79.197.200", "216.220.211.10"} {
		if cons, detail := hub.VerifySNIConsistency("device.auth.xboxlive.com", net.ParseIP(msIP)); cons != pkgintel.SNIConsistent {
			t.Fatalf("Microsoft edge %s must be SNIConsistent, got %s (%s)", msIP, cons, detail)
		}
	}
	if cons, detail := hub.VerifySNIConsistency("device.auth.xboxlive.com", net.ParseIP("20.201.10.10")); cons == pkgintel.SNIConsistent {
		t.Fatalf("Azure public VM 20.201.10.10 must NOT match first-party microsoft SNI, got %s (%s)", cons, detail)
	}
	// Newly added Mainland China ISP prefixes (Unicom 42.0/11, 60.0/11, 123.192/10, 221.192/11, 1.56/13, 153.0/14)
	for _, cnIP := range []string{"42.4.56.57", "60.18.197.14", "123.247.86.147", "221.204.56.95", "153.3.238.28", "1.56.81.134", "110.242.70.57"} {
		if !hub.IsDomesticCN(net.ParseIP(cnIP)) {
			t.Fatalf("expected %s to classify as IsDomesticCN", cnIP)
		}
	}
	if !hub.IsPublicDNSResolver(net.ParseIP("223.5.5.5")) || !hub.IsPublicDNSResolver(net.ParseIP("1.1.1.1")) {
		t.Fatalf("expected well-known DoH resolvers to be recognized by IsPublicDNSResolver")
	}

	// 3. IPv6-only upstream DNS vs IPv4 client (e.g. Akamai IPv6-only upstream answer):
	//    MUST NOT falsely emit SNIMismatch; falls back to SNIBareIP while recording Akamai PoP zone.
	akamaiEmbeddedIP := net.ParseIP("203.0.113.55")
	hub.storeVerifyEntry("catalog.gamepass.com", &verifyEntry{
		ips:       map[string]struct{}{"2a02:26f0:6c00:1::1": {}},
		prefixes:  map[string]struct{}{"2a02:26f0:6c00::/48": {}},
		providers: map[string]struct{}{"akamai": {}},
		hasV4:     false,
		hasV6:     true,
		expiresAt: now.Add(5 * time.Minute),
	}, now)
	if cons, detail := hub.VerifySNIConsistency("catalog.gamepass.com", akamaiEmbeddedIP); cons == pkgintel.SNIMismatch {
		t.Fatalf("IPv4 flow against IPv6-only upstream answer must NOT declare SNIMismatch: %s (%s)", cons, detail)
	}

	// 4. Security invariant: sending 2 spoofed Akamai SNIs to an unverified VPS IP WITHOUT
	//    trusted DNS or Akamai PTR must NEVER bypass SNIMismatch (prevents REALITY PoP poisoning).
	//    When the destination IP has a verified Akamai PTR (genuine ISP-embedded Akamai PoP),
	//    or trusted DNS CNAME (*.akamaiedge.net), it cleanly resolves as SNIConsistent.
	hub.storeVerifyEntry("dsadata.intel.com", &verifyEntry{
		ips:       map[string]struct{}{"23.205.211.100": {}},
		prefixes:  map[string]struct{}{"23.205.0.0/16": {}},
		providers: map[string]struct{}{"akamai": {}},
		hasV4:     true,
		expiresAt: now.Add(5 * time.Minute),
	}, now)
	// On a cold PTR cache miss for a CDN-backed SNI, first lookup defers as SNIBareIP while
	// async PTR resolves (preventing first-connection FPs on newly allocated edge PoPs).
	if cons, detail := hub.VerifySNIConsistency("dsadata.intel.com", akamaiEmbeddedIP); cons != pkgintel.SNIBareIP {
		t.Fatalf("Cold PTR cache miss for CDN-backed SNI should defer as SNIBareIP, got %s (%s)", cons, detail)
	}
	// Once PTR completes negative (no CDN PTR), unverified IP MUST be SNIMismatch.
	hub.ptrMu.Lock()
	hub.ptrCache[akamaiEmbeddedIP.String()] = &ptrEntry{provider: "", expiresAt: now.Add(5 * time.Minute)}
	hub.ptrMu.Unlock()
	if cons, detail := hub.VerifySNIConsistency("dsadata.intel.com", akamaiEmbeddedIP); cons != pkgintel.SNIMismatch {
		t.Fatalf("Unverified IP with negative PTR sending spoofed Akamai SNI must stay SNIMismatch, got %s (%s)", cons, detail)
	}
	// Genuine Akamai ISP-embedded PoP confirmed via unforgeable PTR becomes SNIConsistent.
	hub.ptrMu.Lock()
	hub.ptrCache[akamaiEmbeddedIP.String()] = &ptrEntry{provider: "akamai", expiresAt: now.Add(5 * time.Minute)}
	hub.ptrMu.Unlock()
	if cons, detail := hub.VerifySNIConsistency("dsadata.intel.com", akamaiEmbeddedIP); cons != pkgintel.SNIConsistent {
		t.Fatalf("PTR-verified Akamai embedded PoP should be SNIConsistent, got %s (%s)", cons, detail)
	}
	// Trusted local DNS CNAME (*.akamaiedge.net) teaches the /24 edge prefix for sibling PoP IPs.
	hub.RecordDNS("e1234.dsca.akamaiedge.net", []net.IP{akamaiEmbeddedIP}, 5*time.Minute)
	if cons, detail := hub.VerifySNIConsistency("dsadata.intel.com", net.ParseIP("203.0.113.66")); cons != pkgintel.SNIConsistent {
		t.Fatalf("Sibling IP in trusted-DNS-learned Akamai /24 cache must be SNIConsistent, got %s (%s)", cons, detail)
	}

	// 5. Security invariant: REALITY VPS borrowing CloudFront SNI (e.g. fastcdn.hoyoverse.com)
	//    or China domestic SNI (e.g. broadcast.chat.bilibili.com) MUST ALWAYS stay SNIMismatch,
	//    while legitimate China multi-CDN GSLB rotation (e.g. Baidu Cloud CN <-> China Telecom CN) is SNIConsistent!
	vpsIP := net.ParseIP("198.51.100.77")
	hub.ptrMu.Lock()
	hub.ptrCache[vpsIP.String()] = &ptrEntry{provider: "", expiresAt: now.Add(5 * time.Minute)}
	hub.ptrMu.Unlock()
	hub.storeVerifyEntry("fastcdn.hoyoverse.com", &verifyEntry{
		ips:       map[string]struct{}{"108.138.7.6": {}},
		prefixes:  map[string]struct{}{"108.138.0.0/16": {}},
		providers: map[string]struct{}{"cloudfront": {}},
		hasV4:     true,
		expiresAt: now.Add(5 * time.Minute),
	}, now)
	if cons, detail := hub.VerifySNIConsistency("fastcdn.hoyoverse.com", vpsIP); cons != pkgintel.SNIMismatch || detail != "sni_ip_mismatch_upstream(upstream=108.138.7.6)" {
		t.Fatalf("Security regression: spoofed CloudFront SNI on VPS IP got %s (%s), want SNIMismatch with upstream IP detail", cons, detail)
	}
	hub.storeVerifyEntry("broadcast.chat.bilibili.com", &verifyEntry{
		ips:       map[string]struct{}{"119.3.10.10": {}},
		prefixes:  map[string]struct{}{"119.3.0.0/16": {}},
		providers: map[string]struct{}{"china_domestic": {}},
		hasV4:     true,
		expiresAt: now.Add(5 * time.Minute),
	}, now)
	if cons, detail := hub.VerifySNIConsistency("broadcast.chat.bilibili.com", net.ParseIP("106.13.246.55")); cons != pkgintel.SNIConsistent {
		t.Fatalf("China multi-CDN GSLB rotation (Baidu Cloud CN) must be SNIConsistent, got %s (%s)", cons, detail)
	}
	if cons, detail := hub.VerifySNIConsistency("broadcast.chat.bilibili.com", vpsIP); cons != pkgintel.SNIMismatch {
		t.Fatalf("Security regression: overseas VPS spoofing China SNI must stay SNIMismatch, got %s (%s)", cons, detail)
	}

	// 6. PTR provider parser check.
	if got := ptrCloudProvider("server-3-168-10-10.icn57.r.cloudfront.net."); got != "cloudfront" {
		t.Fatalf("ptrCloudProvider CloudFront mismatch: got %q", got)
	}
	if got := ptrCloudProvider("a23-205-211-100.deploy.static.akamaitechnologies.com."); got != "akamai" {
		t.Fatalf("ptrCloudProvider Akamai mismatch: got %q", got)
	}
	if got := ptrCloudProvider("vps-198-51-100-77.hosting.example."); got != "" {
		t.Fatalf("ptrCloudProvider should ignore generic VPS PTR, got %q", got)
	}
}

func TestP2PFanout24AndCommercialRelayIsolation(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	now := time.Now()

	// 5 distinct /24 peers inside the SAME /16 (common provincial ISP P2P burst) should trigger P2P fan-out.
	client := net.ParseIP("192.168.1.70")
	peers := []string{"114.234.10.1", "114.234.20.2", "114.234.30.3", "114.234.40.4", "114.234.50.5"}
	tripped := false
	for _, p := range peers {
		if hub.RecordP2PFanout(client, net.ParseIP(p), 28888, now) {
			tripped = true
		}
	}
	if !tripped {
		t.Fatalf("expected 5 distinct /24 P2P peers within 20s to trip RecordP2PFanout")
	}

	// Commercial game accelerator relay session: ONLY commercial boosters activate relay correlation,
	// ONLY domestic CN relay IPs match, and overseas VPS IPs are NEVER matched.
	hub.RecordClientAccelerator(client, "hoyoverse", now) // publisher, NOT commercial accelerator
	if ok, _ := hub.ClassifyClientAcceleratorRelay(client, net.ParseIP("157.148.10.10"), 7694); ok {
		t.Fatalf("game publisher domain must NOT activate commercial accelerator relay correlation")
	}
	hub.RecordClientAccelerator(client, "netease_uu", now)
	if ok, v := hub.ClassifyClientAcceleratorRelay(client, net.ParseIP("182.50.10.10"), 8081); !ok || v != "netease_uu_relay" {
		t.Fatalf("expected netease_uu_relay match for domestic CN IP, got ok=%v vendor=%q", ok, v)
	}
	if ok, _ := hub.ClassifyClientAcceleratorRelay(client, net.ParseIP("198.51.100.77"), 8081); ok {
		t.Fatalf("Security regression: overseas VPS IP must NEVER match domestic accelerator relay")
	}
	if ok, _ := hub.ClassifyClientAcceleratorRelay(client, net.ParseIP("182.50.10.10"), 443); ok {
		t.Fatalf("standard port <= 1024 must NOT match raw accelerator relay")
	}

	// Single-socket UDP multi-peer fan-out (BitTorrent uTP / PCDN listening port talking to >=3 remote IPs):
	// triggers cleanly while a single-VPS proxy (1 dstIP) never trips it.
	if hub.RecordUDPSocketPeer(client, 57854, net.ParseIP("198.51.100.1"), now) {
		t.Fatalf("single remote VPS IP must NOT trip RecordUDPSocketPeer")
	}
	if hub.RecordUDPSocketPeer(client, 57854, net.ParseIP("198.51.100.1"), now) {
		t.Fatalf("repeated flows to same VPS IP must NOT trip RecordUDPSocketPeer")
	}
	if hub.RecordUDPSocketPeer(client, 57854, net.ParseIP("198.51.100.2"), now) {
		t.Fatalf("2 peers should not yet trip threshold=3")
	}
	if !hub.RecordUDPSocketPeer(client, 57854, net.ParseIP("198.51.100.3"), now) {
		t.Fatalf("3 distinct public peer IPs on same UDP src_port must trip RecordUDPSocketPeer")
	}
}
