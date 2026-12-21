// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package analyzers_test

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestAuditV4AntiBypassHRRAndHTTPSRR(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	clientIP := net.ParseIP("192.168.1.50")
	vpsIP := net.ParseIP("198.51.100.77")

	// 1. Single forged C2S Discord Voice / RakNet / KCP packet MUST NOT trigger game_accel.detected=true!
	ga := &gameaccel.Analyzer{}
	discord := make([]byte, 74)
	discord[0], discord[1], discord[2], discord[3] = 0x00, 0x01, 0x00, 0x46
	gaD := ga.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 50000}, Intel: hub})
	if u, _ := gaD.Feed(pkganalyzer.DirClientToServer, discord); u != nil && u.Props.Bool("detected") {
		t.Fatalf("1-packet forged Discord IP Discovery must NOT emit game_accel.detected=true")
	}
	if u, _ := gaD.Feed(pkganalyzer.DirServerToClient, discord); u == nil || !u.Props.Bool("detected") {
		t.Fatalf("bidirectional Discord IP Discovery must detect game_accel")
	}

	rak := append([]byte{0x05, 0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}, make([]byte, 64)...)
	gaR := ga.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 19132}, Intel: hub})
	if u, _ := gaR.Feed(pkganalyzer.DirClientToServer, rak); u != nil && u.Props.Bool("detected") {
		t.Fatalf("1-packet forged RakNet must NOT emit game_accel.detected=true")
	}
	if u, _ := gaR.Feed(pkganalyzer.DirServerToClient, rak); u == nil || !u.Props.Bool("detected") {
		t.Fatalf("bidirectional RakNet must detect game_accel")
	}

	// 2. Non-BGP ciphertext on TCP:179 and non-NTP/IKE ciphertext on UDP:123/4500 must NOT get blind infra exemption.
	randBuf := make([]byte, 128)
	_, _ = rand.Read(randBuf)
	randBuf[0] = 0xAA // invalid NTP/IKE/BGP marker
	if fet.IsBGPHeader(randBuf) {
		t.Fatalf("random ciphertext misclassified as BGP header")
	}
	bgpOpen := make([]byte, 29)
	for i := 0; i < 16; i++ {
		bgpOpen[i] = 0xFF
	}
	binary.BigEndian.PutUint16(bgpOpen[16:18], 29)
	bgpOpen[18] = 1 // BGP OPEN
	if !fet.IsBGPHeader(bgpOpen) {
		t.Fatalf("valid BGP OPEN header rejected")
	}
	if fet.IsLikelyInfraUDP(123, randBuf) || fet.IsLikelyInfraUDP(4500, randBuf) {
		t.Fatalf("random ciphertext on UDP 123/4500 must NOT pass IsLikelyInfraUDP")
	}
	ntpReq := make([]byte, 48)
	ntpReq[0] = (4 << 3) | 3 // NTPv4 client
	if !fet.IsLikelyInfraUDP(123, ntpReq) {
		t.Fatalf("valid 48B NTPv4 client packet rejected")
	}

	// 3. TLS 1.3 HelloRetryRequest magic random MUST NOT be treated as final ServerHello.
	hrrMagic := []byte{
		0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
		0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
		0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
		0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
	}
	var shBody []byte
	shBody = append(shBody, 0x03, 0x03) // legacy version TLS 1.2
	shBody = append(shBody, hrrMagic...)
	shBody = append(shBody, 0x00)       // sid len 0
	shBody = append(shBody, 0x13, 0x01) // cipher
	shBody = append(shBody, 0x00)       // compression
	shBody = append(shBody, 0x00, 0x00) // empty extensions
	shInfo, ok := tlsanalyzer.ParseServerHello(shBody)
	if !ok || !shInfo.IsHelloRetryRequest {
		t.Fatalf("expected ParseServerHello to flag HelloRetryRequest, got ok=%v info=%+v", ok, shInfo)
	}

	// 4. DNS Type 65 (HTTPS) RR with ipv4hint (SvcParam key=4) must populate Intel DNS cache.
	// Build minimal DNS response for "apple-test.example" Type=65 with ipv4hint=17.253.144.10.
	qnameWire := []byte{10, 'a', 'p', 'p', 'l', 'e', '-', 't', 'e', 's', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}
	var dnsResp []byte
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 0x4242) // ID
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 0x8180) // QR=1, RD=1, RA=1
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 1)      // QDCOUNT=1
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 1)      // ANCOUNT=1
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 0)
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 0)
	dnsResp = append(dnsResp, qnameWire...)
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 65) // QTYPE=HTTPS
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 1)  // QCLASS=IN
	// Answer: pointer to offset 12 (0xC00C), Type=65, Class=1, TTL=300
	dnsResp = append(dnsResp, 0xC0, 0x0C)
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 65)
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, 1)
	dnsResp = binary.BigEndian.AppendUint32(dnsResp, 300)
	// RDATA: SvcPriority=1 (2B), TargetName="." (1B: 0x00), SvcParam key=4 (2B), len=4 (2B), IP=17.253.144.10 (4B)
	rdata := []byte{0x00, 0x01, 0x00, 0x00, 0x04, 0x00, 0x04, 17, 253, 144, 10}
	dnsResp = binary.BigEndian.AppendUint16(dnsResp, uint16(len(rdata)))
	dnsResp = append(dnsResp, rdata...)

	dnsAn := &classic.DNSAnalyzer{}
	ds := dnsAn.NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: net.ParseIP("127.0.0.1"), SrcPort: 53000, DstPort: 53},
		Intel: hub,
	})
	_, _ = ds.Feed(pkganalyzer.DirServerToClient, dnsResp)
	doms := hub.LookupIPDomains(net.ParseIP("17.253.144.10"))
	found := false
	for _, d := range doms {
		if d == "apple-test.example" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("DNS Type 65 HTTPS ipv4hint failed to bind 17.253.144.10 -> apple-test.example; got %v", doms)
	}
}
