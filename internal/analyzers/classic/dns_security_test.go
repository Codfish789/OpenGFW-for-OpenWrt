// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package classic

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func buildDNSPkt(t *testing.T, msg layers.DNS) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := msg.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatalf("serialize dns: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func TestDNSSpoofingTrustScopeCNAMEAndCaps(t *testing.T) {
	cfg := config.IntelConfig{UpstreamDNS: "127.0.0.1:53"}
	hub := intel.NewHub(cfg, nil)
	a := &DNSAnalyzer{}

	vpsIP := net.ParseIP("198.51.100.99")
	spoofIP := net.ParseIP("203.0.113.55")
	clientA := net.ParseIP("192.168.1.10")
	clientB := net.ParseIP("192.168.1.20")
	untrustedSrv := net.ParseIP("198.51.100.53")
	trustedSrv := net.ParseIP("127.0.0.1")

	// 1. QR=0 (query carrying injected Answer RR) must NEVER write into DNS cache!
	s1 := a.NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{Proto: protocol.ProtoUDP, SrcIP: clientA, DstIP: trustedSrv, SrcPort: 50001, DstPort: 53},
		Intel: hub,
	})
	qr0 := buildDNSPkt(t, layers.DNS{
		ID: 0x1111, QR: false,
		Questions: []layers.DNSQuestion{{Name: []byte("fake.example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers:   []layers.DNSResourceRecord{{Name: []byte("fake.example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 300, IP: vpsIP}},
	})
	_, _ = s1.Feed(pkganalyzer.DirClientToServer, qr0)
	if hub.HasAnyDNSRecord(vpsIP) {
		t.Fatalf("QR=0 DNS query must NEVER populate intel DNS cache")
	}

	// 2. Non-port-53 DNS response must NEVER populate intel DNS cache or set trusted/query_matched!
	sNon53 := a.NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{Proto: protocol.ProtoUDP, SrcIP: clientA, DstIP: trustedSrv, SrcPort: 50002, DstPort: 5353},
		Intel: hub,
	})
	resp := buildDNSPkt(t, layers.DNS{
		ID: 0x2222, QR: true,
		Questions: []layers.DNSQuestion{{Name: []byte("evil.alikunlun.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers:   []layers.DNSResourceRecord{{Name: []byte("evil.alikunlun.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 300, IP: vpsIP}},
	})
	upd, _ := sNon53.Feed(pkganalyzer.DirServerToClient, resp)
	if hub.HasAnyDNSRecord(vpsIP) || hub.IsKnownCDN(vpsIP) {
		t.Fatalf("non-port-53 packet must NEVER poison DNS cache or CDN exemption")
	}
	if upd != nil && (upd.Props.Bool("trusted_resolver") || upd.Props.Bool("query_matched")) {
		t.Fatalf("non-port-53 response must not set trusted_resolver/query_matched")
	}

	// 3. Unmatched QR=1 response from untrusted resolver must be rejected completely.
	sUntrusted := a.NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{Proto: protocol.ProtoUDP, SrcIP: clientA, DstIP: untrustedSrv, SrcPort: 50003, DstPort: 53},
		Intel: hub,
	})
	_, _ = sUntrusted.Feed(pkganalyzer.DirServerToClient, resp)
	if hub.HasAnyDNSRecord(vpsIP) || hub.IsKnownCDN(vpsIP) {
		t.Fatalf("unsolicited response from untrusted resolver must NEVER update DNS cache or CDN")
	}

	// 4. Query-matched response from untrusted resolver:
	//    - CNAME chain validation blocks unrelated A records (hijack.google.com -> spoofIP)
	//    - Validated A record is strictly client-scoped to clientA (NOT visible to clientB)
	//    - Untrusted resolver NEVER grants global CDN exemption even for *.alikunlun.com!
	q := buildDNSPkt(t, layers.DNS{
		ID: 0x3333, QR: false,
		Questions: []layers.DNSQuestion{{Name: []byte("app.example.net"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	})
	_, _ = sUntrusted.Feed(pkganalyzer.DirClientToServer, q)
	cnameResp := buildDNSPkt(t, layers.DNS{
		ID: 0x3333, QR: true,
		Questions: []layers.DNSQuestion{{Name: []byte("app.example.net"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("app.example.net"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, TTL: 300, CNAME: []byte("edge.alikunlun.com")},
			{Name: []byte("edge.alikunlun.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 300, IP: vpsIP},
			// Unrelated injected A record NOT reachable via CNAME chain from app.example.net!
			{Name: []byte("unrelated.victim.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 300, IP: spoofIP},
		},
	})
	upd, _ = sUntrusted.Feed(pkganalyzer.DirServerToClient, cnameResp)
	if upd == nil || !upd.Props.Bool("query_matched") || upd.Props.Bool("trusted_resolver") {
		t.Fatalf("expected query_matched=true trusted_resolver=false, got %+v", upd)
	}
	if hub.HasAnyDNSRecord(spoofIP) || len(hub.LookupIPDomainsForClient(spoofIP, clientA)) != 0 {
		t.Fatalf("out-of-chain injected A record must NEVER be cached")
	}
	if !hub.MatchesDNSForClient("app.example.net", vpsIP, clientA) {
		t.Fatalf("clientA should see its own query-matched CNAME result")
	}
	if hub.MatchesDNSForClient("app.example.net", vpsIP, clientB) {
		t.Fatalf("clientB must NOT inherit clientA's untrusted DNS observation")
	}
	if hub.IsKnownCDN(vpsIP) {
		t.Fatalf("untrusted resolver must NEVER poison global CDN exemption")
	}

	// 5. Two arbitrary domains on the same IP must NEVER trigger IsKnownCDN bypass,
	//    and per-IP domain associations must be capped at 32.
	multiIP := net.ParseIP("198.51.101.10")
	for i := 0; i < 50; i++ {
		hub.RecordDNS(fmt.Sprintf("site-%d.example%d.org", i, i), []net.IP{multiIP}, 5*time.Minute)
	}
	if hub.IsKnownCDN(multiIP) {
		t.Fatalf("arbitrary multi-domain IP must NOT be misclassified as shared CDN")
	}
	if got := len(hub.LookupIPDomains(multiIP)); got > 32 {
		t.Fatalf("per-IP domain count exceeded cap 32: got %d", got)
	}

	// 6. Trusted resolver answering a verified CDN CNAME DOES grant global CDN learning.
	cdnIP := net.ParseIP("203.0.113.88")
	hub.RecordDNSObservation(pkgintel.DNSObservation{
		Domain:     "cdn.example.m.alikunlun.com",
		IPs:        []net.IP{cdnIP},
		TTL:        5 * time.Minute,
		ResolverIP: trustedSrv,
		Trusted:    true,
	})
	if !hub.IsKnownCDN(cdnIP) {
		t.Fatalf("trusted local resolver CDN suffix answer should be recognized as CDN")
	}
}

func TestDNSTunnelAntiFPAndDistinctSubdomainDetection(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	an := &DNSAnalyzer{}
	clientIP := net.ParseIP("192.168.1.50")
	localDNS := net.ParseIP("192.168.1.1")

	// 1. Tencent Cloud CDN (*.cdntips.net) long high-entropy CNAME/scheduling queries
	//    must NEVER trigger tunnel_suspect or tunnel_detected, even on bursty queries.
	for i := 0; i < 20; i++ {
		qname := fmt.Sprintf("a9k3m8q2z7x4p1w6v5n0b8c3f9h2j4l7r5t1y6u%02d.sched.cdntips.net", i)
		q := buildDNSPkt(t, layers.DNS{
			ID:        uint16(1000 + i),
			QR:        false,
			OpCode:    layers.DNSOpCodeQuery,
			Questions: []layers.DNSQuestion{{Name: []byte(qname), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		})
		s := an.NewUDPStream(pkganalyzer.Context{
			Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: localDNS, SrcPort: uint16(50000 + i), DstPort: 53, Proto: protocol.ProtoUDP},
			Intel: hub,
		})
		if upd, _ := s.Feed(pkganalyzer.DirClientToServer, q); upd != nil && (upd.Props.Bool("tunnel_suspect") || upd.Props.Bool("tunnel_detected")) {
			t.Fatalf("Tencent Cloud CDN query %q falsely triggered DNS tunnel: %+v", qname, upd.Props)
		}
	}

	// 2. Repeating the EXACT same high-entropy FQDN (e.g. concurrent A/AAAA/HTTPS or client retries)
	//    must NOT trigger tunnel_detected because real DNS tunnels vary subdomain payloads.
	repeatedQ := "a9k3m8q2z7x4p1w6v5n0b8c3f9h2j4l7r5t1y6u3e8d2g9s0.edge.unknown-cdn.example"
	for i := 0; i < 20; i++ {
		q := buildDNSPkt(t, layers.DNS{
			ID:        uint16(2000 + i),
			QR:        false,
			OpCode:    layers.DNSOpCodeQuery,
			Questions: []layers.DNSQuestion{{Name: []byte(repeatedQ), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		})
		s := an.NewUDPStream(pkganalyzer.Context{
			Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: localDNS, SrcPort: uint16(51000 + i), DstPort: 53, Proto: protocol.ProtoUDP},
			Intel: hub,
		})
		if upd, _ := s.Feed(pkganalyzer.DirClientToServer, q); upd != nil && upd.Props.Bool("tunnel_detected") {
			t.Fatalf("repeated identical qname must NOT trigger tunnel_detected: %+v", upd.Props)
		}
	}

	// 3. Genuine DNS tunnel (6 distinct high-entropy TXT labels to a non-CDN zone) MUST still trigger.
	var hit bool
	distinctLabels := []string{
		"a9k3m8q2z7x4p1w6v5n0b8c3f9h2j4l7r5t1y6u3e8d2g9s0",
		"k7p2w9n4b1v6c8x3z5m0q2a9s4d7f1g8h3j6l0r2t5y9u4e1",
		"m3z8x1c6v9b2n7q4w0p5a8s3d6f1g9h2j7k4l0r8t3y6u1e5",
		"q5w1e8r3t6y9u2i4o7p0a3s6d9f2g5h8j1k4l7z0x3c6v9b2",
		"z8x3c6v1b4n9m2q7w0e5r8t3y6u1i4o9p2a7s0d5f8g3h6j1",
		"f4g9h2j7k0l5z8x3c6v1b4n9m2q7w0e5r8t3y6u1i4o9p2a7",
	}
	for i, lbl := range distinctLabels {
		q := buildDNSPkt(t, layers.DNS{
			ID:        uint16(3000 + i),
			QR:        false,
			OpCode:    layers.DNSOpCodeQuery,
			Questions: []layers.DNSQuestion{{Name: []byte(lbl + ".tun.evil-c2.example"), Type: layers.DNSTypeTXT, Class: layers.DNSClassIN}},
		})
		s := an.NewUDPStream(pkganalyzer.Context{
			Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: localDNS, SrcPort: uint16(52000 + i), DstPort: 53, Proto: protocol.ProtoUDP},
			Intel: hub,
		})
		if upd, _ := s.Feed(pkganalyzer.DirClientToServer, q); upd != nil && upd.Props.Bool("tunnel_detected") {
			hit = true
			break
		}
	}
	if !hit {
		t.Fatalf("expected 6 distinct high-entropy TXT queries to trigger tunnel_detected")
	}
}
