// SPDX-License-Identifier: GPL-3.0-or-later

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
