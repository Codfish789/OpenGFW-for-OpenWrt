// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

func TestDNSCacheAndSNIConsistency(t *testing.T) {
	cfg := config.IntelConfig{
		DNSCacheMaxEntries:   128,
		DNSMinTTL:            time.Minute,
		DNSMaxTTL:            time.Hour,
		EnableUpstreamVerify: false, // Deterministic offline test
		PortHopWindow:        60 * time.Second,
		PortHopThreshold:     4,
	}
	hub := NewHub(cfg, nil)

	// 1. Legitimate DNS resolution matches SNI.
	msIP := net.ParseIP("20.112.52.29")
	hub.RecordDNS("www.microsoft.com", []net.IP{msIP}, 5*time.Minute)

	cons, reason := hub.VerifySNIConsistency("www.microsoft.com", msIP)
	if cons != pkgintel.SNIConsistent {
		t.Fatalf("expected consistent for legitimate DNS match, got %s (%s)", cons, reason)
	}
	// Subdomain / same registrable zone also consistent.
	cons, _ = hub.VerifySNIConsistency("cdn.microsoft.com", msIP)
	if cons != pkgintel.SNIConsistent {
		t.Fatalf("expected consistent for same base zone, got %s", cons)
	}

	// 2. VLESS+REALITY scenario: client resolved node.myvps.example -> 198.51.100.77,
	//    then opened TLS with borrowed SNI = www.microsoft.com!
	vpsIP := net.ParseIP("198.51.100.77")
	hub.RecordDNS("node.myvps.example", []net.IP{vpsIP}, 5*time.Minute)

	cons, reason = hub.VerifySNIConsistency("www.microsoft.com", vpsIP)
	if cons != pkgintel.SNIMismatch {
		t.Fatalf("expected SNIMismatch for REALITY spoofed SNI, got %s (%s)", cons, reason)
	}

	// 3. Bare-IP scenario: no DNS record at all for 203.0.113.55.
	bareIP := net.ParseIP("203.0.113.55")
	cons, _ = hub.VerifySNIConsistency("swdist.apple.com", bareIP)
	if cons != pkgintel.SNIBareIP {
		t.Fatalf("expected SNIBareIP, got %s", cons)
	}

	// 4. Shared CDN IP (Cloudflare) must NOT trigger mismatch false positive.
	cfIP := net.ParseIP("104.18.24.55")
	cons, _ = hub.VerifySNIConsistency("any-cloudflare-site.example", cfIP)
	if cons != pkgintel.SNIConsistent {
		t.Fatalf("expected consistent for known shared CDN IP, got %s", cons)
	}

	// 5. Private LAN IP must always be exempt.
	lanIP := net.ParseIP("192.168.1.10")
	cons, _ = hub.VerifySNIConsistency("nas.internal", lanIP)
	if cons != pkgintel.SNIConsistent {
		t.Fatalf("expected consistent for private LAN IP, got %s", cons)
	}

	// 6. Dynamically learned multi-tenant CDN IP (e.g. Alikunlun / multi-zone CDN) must NOT false-positive.
	cdnEdgeIP := net.ParseIP("42.56.93.23")
	hub.RecordDNS("browserplat.vivo.com.cn.m.alikunlun.com", []net.IP{cdnEdgeIP}, 5*time.Minute)
	if !hub.IsKnownCDN(cdnEdgeIP) {
		t.Fatalf("expected dynamic Alikunlun CDN IP to be recognized as shared CDN")
	}
	cons, reason = hub.VerifySNIConsistency("lf3-reading.fqnovelpic.com", cdnEdgeIP)
	if cons != pkgintel.SNIConsistent {
		t.Fatalf("expected SNIConsistent for multi-tenant CDN edge IP, got %s (%s)", cons, reason)
	}

	// 7. P2P / PCDN high-port fan-out across >= 5 distinct /16 peer prefixes within 15s.
	p2pClient := net.ParseIP("192.168.1.221")
	now := time.Now()
	peers := []string{"36.134.29.77", "223.88.1.253", "36.212.15.181", "111.16.83.160", "182.207.232.24"}
	for i, p := range peers {
		fanout := hub.RecordP2PFanout(p2pClient, net.ParseIP(p), uint16(20000+i), now)
		if i < 4 && fanout {
			t.Fatalf("unexpected P2P fan-out trigger at peer %d", i+1)
		}
		if i == 4 && !fanout {
			t.Fatalf("expected P2P fan-out trigger on 5th distinct /16 peer subnet")
		}
	}

	// 8. Anti-bypass: VLESS+REALITY borrowing a game CDN SNI (e.g. fastcdn.hoyoverse.com / uu.163.com)
	//    on a non-game VPS IP must NEVER be exempted by ClassifyGameAccelerator!
	spoofVPS := net.ParseIP("198.51.100.77")
	if matched, vendor := hub.ClassifyGameAccelerator(spoofVPS, "fastcdn.hoyoverse.com"); matched {
		t.Fatalf("SECURITY BYPASS: spoofed game SNI on VPS IP was falsely exempted as %s", vendor)
	}
	// Legitimate game CDN IP (DNS-resolved) MUST still be exempted.
	realGameIP := net.ParseIP("13.35.58.97")
	hub.RecordDNS("fastcdn.hoyoverse.com", []net.IP{realGameIP}, 5*time.Minute)
	if matched, vendor := hub.ClassifyGameAccelerator(realGameIP, "fastcdn.hoyoverse.com"); !matched || vendor != "hoyoverse" {
		t.Fatalf("expected DNS-verified hoyoverse IP to be exempted, got matched=%v vendor=%q", matched, vendor)
	}

	// 9. Same-provider Cloud/CDN GeoDNS correlation (dedicated first-party Microsoft edge vs Azure VM / VPS).
	msEntry := &verifyEntry{
		ips:       map[string]struct{}{"13.107.42.14": {}},
		prefixes:  map[string]struct{}{"13.107.42.0/24": {}},
		providers: map[string]struct{}{"microsoft": {}},
	}
	if !matchVerifyEntry(msEntry, net.ParseIP("52.123.128.14")) {
		t.Fatalf("expected dedicated Microsoft FrontDoor edge IP 52.123.128.14 to match microsoft entry")
	}
	// Public Azure customer VM pool (20.0.0.0/8, 172.208.0.0/13) must NOT match first-party Microsoft SNIs.
	if matchVerifyEntry(msEntry, net.ParseIP("172.215.188.225")) || matchVerifyEntry(msEntry, net.ParseIP("20.184.175.6")) {
		t.Fatalf("public Azure customer VM IP must NOT match first-party Microsoft provider equivalence")
	}
	cfEntry := &verifyEntry{
		ips:       map[string]struct{}{"13.35.58.97": {}},
		prefixes:  map[string]struct{}{"13.35.58.0/24": {}},
		providers: map[string]struct{}{"cloudfront": {}},
	}
	if !matchVerifyEntry(cfEntry, net.ParseIP("18.154.10.20")) {
		t.Fatalf("expected sibling CloudFront IP to match CloudFront entry")
	}
	if matchVerifyEntry(cfEntry, net.ParseIP("198.51.100.77")) {
		t.Fatalf("VPS IP must NEVER match CloudFront provider entry")
	}
}

func TestPortHoppingSlidingWindow(t *testing.T) {
	cfg := config.IntelConfig{
		PortHopWindow:    30 * time.Second,
		PortHopThreshold: 4,
	}
	hub := NewHub(cfg, nil)

	src := net.ParseIP("192.168.1.100")
	dst := net.ParseIP("198.51.100.88")
	base := time.Now()

	for i, port := range []uint16{20001, 20002, 20003} {
		n, hopping := hub.RecordUDPPort(src, dst, port, base.Add(time.Duration(i)*time.Second))
		if hopping || n != i+1 {
			t.Fatalf("port %d: expected n=%d hopping=false, got n=%d hopping=%v", port, i+1, n, hopping)
		}
	}

	// 4th distinct port within window triggers Hysteria 2 port-hopping alert.
	n, hopping := hub.RecordUDPPort(src, dst, 20004, base.Add(10*time.Second))
	if !hopping || n != 4 {
		t.Fatalf("expected hopping=true n=4, got hopping=%v n=%d", hopping, n)
	}

	// After window expires, counter resets cleanly.
	n, hopping = hub.RecordUDPPort(src, dst, 20005, base.Add(60*time.Second))
	if hopping || n != 1 {
		t.Fatalf("expected expired window reset to n=1 hopping=false, got n=%d hopping=%v", n, hopping)
	}
}

func TestDynamicBlocklistAndGeoIntegration(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	geoIP, err := ParseGeoIPData(buildTestGeoIPDat())
	if err != nil {
		t.Fatal(err)
	}
	geoSite, err := ParseGeoSiteData(buildTestGeoSiteDat())
	if err != nil {
		t.Fatal(err)
	}
	hub.SetGeoIP(geoIP)
	hub.SetGeoSite(geoSite)

	if !hub.MatchGeoIP(net.ParseIP("1.2.4.55"), "cn") {
		t.Fatalf("expected hub.MatchGeoIP cn hit")
	}
	if !hub.MatchGeoSite("dl.google.cn", "google@cn") {
		t.Fatalf("expected hub.MatchGeoSite google@cn hit")
	}

	targetIP := net.ParseIP("203.0.113.77")
	if blocked, _ := hub.IsBlockedIP(targetIP); blocked {
		t.Fatalf("IP should not be blocked initially")
	}
	if err := hub.BlockIP(targetIP, "audit-1click", time.Hour); err != nil {
		t.Fatalf("BlockIP failed: %v", err)
	}
	if blocked, reason := hub.IsBlockedIP(targetIP); !blocked || reason != "audit-1click" {
		t.Fatalf("expected IP to be blocked with reason audit-1click, got blocked=%v reason=%q", blocked, reason)
	}
	if len(hub.ListBlockedIPs()) != 1 {
		t.Fatalf("expected 1 entry in ListBlockedIPs")
	}
	if !hub.UnblockIP(targetIP) {
		t.Fatalf("expected UnblockIP to return true")
	}
	if blocked, _ := hub.IsBlockedIP(targetIP); blocked {
		t.Fatalf("IP should no longer be blocked after UnblockIP")
	}
}

func TestGlobalWhitelistAndBlacklistAccessLists(t *testing.T) {
	hub := NewHub(config.IntelConfig{
		WhitelistEntries: []string{
			"src:192.168.1.55",
			"dst:1.1.1.1",
			"10.20.30.0/24",
			"*.trusted.example.com",
			"full:exact.allow.org",
		},
		BlacklistEntries: []string{
			"203.0.113.0/24",
			"dst:198.51.100.99",
			"*.blocked.example",
		},
	}, nil)

	st := hub.GeoStats()
	if st.WhitelistIPs != 3 || st.WhitelistDomains != 2 || st.BlacklistIPs != 2 || st.BlacklistDomains != 1 {
		t.Fatalf("unexpected access list stats: %+v", st)
	}
	if !hub.IsWhitelistedIP(net.ParseIP("192.168.1.55"), net.ParseIP("8.8.8.8")) {
		t.Fatalf("expected src:192.168.1.55 to match whitelist")
	}
	if hub.IsWhitelistedIP(net.ParseIP("8.8.8.8"), net.ParseIP("192.168.1.55")) {
		t.Fatalf("src-only whitelist entry should not match dst")
	}
	if !hub.IsWhitelistedIP(net.ParseIP("192.168.1.50"), net.ParseIP("1.1.1.1")) {
		t.Fatalf("expected dst:1.1.1.1 to match whitelist")
	}
	if !hub.IsWhitelistedDomain("sub.trusted.example.com") || !hub.IsWhitelistedDomain("exact.allow.org") {
		t.Fatalf("expected whitelisted domains to match")
	}
	if hub.IsWhitelistedDomain("sub.exact.allow.org") {
		t.Fatalf("full: whitelist domain must not match subdomain")
	}
	if !hub.IsBlacklistedIP(net.ParseIP("192.168.1.50"), net.ParseIP("203.0.113.42")) {
		t.Fatalf("expected CIDR blacklist to match")
	}
	if !hub.IsBlacklistedDomain("evil.blocked.example") {
		t.Fatalf("expected wildcard blacklist domain to match")
	}
	if !hub.IPInList(net.ParseIP("203.0.113.42"), "blacklist") || !hub.DomainInList("a.trusted.example.com", "whitelist") {
		t.Fatalf("expected named list lookup compatibility for whitelist/blacklist")
	}
}

func TestBlockIPProtectsRouterAndLocalAddresses(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	hub.ifaceMu.Lock()
	hub.localIfaceIPs["192.168.1.1"] = struct{}{}
	hub.ifaceMu.Unlock()

	for _, protected := range []string{"127.0.0.1", "::1", "192.168.1.1", "169.254.1.1"} {
		if err := hub.BlockIP(net.ParseIP(protected), "test", time.Minute); err == nil {
			t.Fatalf("expected BlockIP to reject router/local IP %s", protected)
		}
	}
	if err := hub.BlockIP(net.ParseIP("198.51.100.77"), "test", time.Minute); err != nil {
		t.Fatalf("expected BlockIP to accept public IP, got err=%v", err)
	}
}

func TestRecordDNSTunnelQueryUniqueDeduplicatesIdenticalFQDN(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	src := net.ParseIP("192.168.1.50")
	now := time.Now()

	for i := 0; i < 15; i++ {
		cnt, det := hub.RecordDNSTunnelQueryUnique(src, "example.org", "same-high-entropy-token-abcdef0123456789.example.org", 1, now.Add(time.Duration(i)*time.Millisecond))
		if cnt != 1 || det {
			t.Fatalf("expected identical qname to stay at distinct count 1 without detection, got cnt=%d det=%v", cnt, det)
		}
	}
	for i := 0; i < 6; i++ {
		qname := "tok" + string(rune('a'+i)) + "9k3m8q2z7x4p1w6v5n0b8c3f9h2j4l7.evil.example"
		cnt, det := hub.RecordDNSTunnelQueryUnique(src, "evil.example", qname, 16, now.Add(time.Duration(i)*time.Millisecond))
		if i < 5 && det {
			t.Fatalf("unexpected early detection at distinct=%d", cnt)
		}
		if i == 5 && (cnt != 6 || !det) {
			t.Fatalf("expected detection on 6th distinct TXT query, got cnt=%d det=%v", cnt, det)
		}
	}
}
