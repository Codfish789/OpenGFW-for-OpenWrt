// SPDX-License-Identifier: GPL-3.0-or-later

package analyzers_test

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/anytls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/hysteria2"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/reality"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tuic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vpn"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestRealityECHNonCDNMustNotBypassAndStage2NoPrematureScore(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.50")
	vpsIP := net.ParseIP("198.51.100.201")
	cfIP := net.ParseIP("104.18.20.30") // Built-in Cloudflare CDN range

	// Bind VPS IP to a real host so spoofing cloudflare-ech.com creates a confirmed SNI conflict.
	hub.RecordDNS("my-vps.example", []net.IP{vpsIP}, 5*time.Minute)

	chECH := buildTLS13ClientHelloWithECH("cloudflare-ech.com", true, false)

	// 1. REALITY on a non-CDN VPS pretending to use cloudflare-ech.com + ECH MUST NOT bypass!
	stVPS := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 443},
		Intel: hub,
	})
	updVPS, doneVPS := stVPS.Feed(pkganalyzer.DirClientToServer, true, false, 0, chECH)
	if !doneVPS || updVPS == nil || !updVPS.Props.Bool("detected") {
		t.Fatalf("REALITY on non-CDN VPS with ECH outer SNI bypassed detection: done=%v upd=%+v", doneVPS, updVPS)
	}

	// 2. Genuine Cloudflare CDN IP with cloudflare-ech.com + ECH MUST remain exempted!
	stCF := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: cfIP, DstPort: 443},
		Intel: hub,
	})
	updCF, doneCF := stCF.Feed(pkganalyzer.DirClientToServer, true, false, 0, chECH)
	if !doneCF || updCF == nil || updCF.Props.Bool("detected") || !updCF.Props.Bool("ech") {
		t.Fatalf("genuine CDN ECH should not be detected: done=%v upd=%+v", doneCF, updCF)
	}

	// 3. Split TLS 1.3 ServerHello + EncryptedExtensions (pkt 1) + Certificate (pkt 2):
	//    Stage 2 MUST NOT prematurely finalize on pkt 1 before pkt 2 arrives!
	directIP := net.ParseIP("203.0.113.55")
	chSplit := buildTLS13ClientHello("split-cert.example", []string{"h2"}, true)
	sid := chSplit[5+4+2+32+1 : 5+4+2+32+1+32]
	stSplit := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: directIP, DstPort: 443},
		Intel: hub,
	})
	_, doneCH := stSplit.Feed(pkganalyzer.DirClientToServer, true, false, 0, chSplit)
	if doneCH {
		t.Fatalf("expected Stage 2 wait on unobserved direct IP")
	}
	// Server packet 1: ServerHello + small EncryptedExtensions (300B) — NO Certificate yet!
	pkt1 := append(buildTLS13ServerHelloRecord(sid), makeTLSAppData(300)...)
	upd1, done1 := stSplit.Feed(pkganalyzer.DirServerToClient, false, false, 0, pkt1)
	if done1 || (upd1 != nil && upd1.Props.Bool("detected")) {
		t.Fatalf("REALITY prematurely scored on split ServerHello pkt1 before Certificate pkt2: done=%v upd=%+v", done1, upd1)
	}
	// Server packet 2: full Certificate flight (2600B)
	pkt2 := makeTLSAppData(2600)
	_, _ = stSplit.Feed(pkganalyzer.DirServerToClient, false, false, 0, pkt2)
	// Client Stage 3 Finished triggers final evaluation with total serverAppBytes=2900B (normal!)
	upd3, done3 := stSplit.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
	if !done3 || upd3 == nil || upd3.Props.Bool("detected") {
		t.Fatalf("legitimate split TLS 1.3 cert flight falsely flagged as REALITY: done=%v upd=%+v", done3, upd3)
	}
}

func TestGameAccel5ByteBypassBlocked(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.50")
	vpsIP := net.ParseIP("198.51.100.202")
	ga := &gameaccel.Analyzer{}

	// 1. Forged 5-byte 0xFFFFFFFF 0x00 packet MUST NOT trigger game_accel.detected!
	s1 := ga.NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 27015, Proto: protocol.ProtoUDP},
		Intel: hub,
	})
	if u, _ := s1.Feed(pkganalyzer.DirClientToServer, []byte{0xff, 0xff, 0xff, 0xff, 0x00}); u != nil && u.Props.Bool("detected") {
		t.Fatalf("forged 5-byte 0xFFFFFFFF 0x00 packet bypassed via game_accel: %+v", u)
	}

	// 2. Single-direction valid Source A2S_INFO query without server response MUST NOT emit detected!
	s2 := ga.NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 27015, Proto: protocol.ProtoUDP},
		Intel: hub,
	})
	a2sQuery := append([]byte{0xff, 0xff, 0xff, 0xff, 'T'}, []byte("Source Engine Query\x00")...)
	if u, _ := s2.Feed(pkganalyzer.DirClientToServer, a2sQuery); u != nil && u.Props.Bool("detected") {
		t.Fatalf("unidirectional Source A2S packet must not emit game_accel.detected: %+v", u)
	}
	// Once server replies with a valid 0xFFFFFFFF Source response, bidirectional confirmation succeeds.
	a2sResp := append([]byte{0xff, 0xff, 0xff, 0xff, 'I'}, make([]byte, 20)...)
	u2, done2 := s2.Feed(pkganalyzer.DirServerToClient, a2sResp)
	if !done2 || u2 == nil || !u2.Props.Bool("detected") || u2.Props.String("vendor") != "steam_valve" {
		t.Fatalf("bidirectional Source A2S should be confirmed: done=%v upd=%+v", done2, u2)
	}
}

func TestEndpointSignalStreamDedupAndAnyTLSNewSessionTicketExclusion(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.50")
	vpsIP := net.ParseIP("198.51.100.203")
	now := time.Now()

	// Same streamID across two analyzers MUST count as 1 flow, not 2!
	_, dist1, flows1 := pkgintel.RecordEndpointSignalForFlow(hub, 42, srcIP, vpsIP, 443, "anytls_padded_burst", 40, now)
	_, dist2, flows2 := pkgintel.RecordEndpointSignalForFlow(hub, 42, srcIP, vpsIP, 443, "xtls_vision_padding", 40, now)
	if flows1 != 1 || flows2 != 1 || dist1 != 1 || dist2 != 2 {
		t.Fatalf("expected same-stream dedup flows=1, got flows1=%d flows2=%d dist1=%d dist2=%d", flows1, flows2, dist1, dist2)
	}
	// A distinct streamID increments flows to 2.
	_, _, flows3 := pkgintel.RecordEndpointSignalForFlow(hub, 43, srcIP, vpsIP, 443, "anytls_padded_burst", 40, now)
	if flows3 != 2 {
		t.Fatalf("expected distinct streamID to increment flows to 2, got %d", flows3)
	}

	// AnyTLS MUST NOT count TLS 1.3 server handshake cert flight or post-Finished NewSessionTicket
	// as post-burst serverAppSizes!
	hub.RecordDNS("normal-https.example", []net.IP{vpsIP}, 5*time.Minute)
	anySt := (&anytls.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{StreamID: 99, SrcIP: srcIP, DstIP: vpsIP, DstPort: 443},
		Intel: hub,
	})
	ch := buildTLS13ClientHello("normal-https.example", []string{"h2"}, true)
	sid := ch[5+4+2+32+1 : 5+4+2+32+1+32]
	anySt.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	// Server handshake cert flight (1200B)
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(buildTLS13ServerHelloRecord(sid), makeTLSAppData(1200)...))
	// Client Finished (53B)
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
	// Server sends 2 NewSessionTicket records BEFORE client sends HTTP requests!
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(220))
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(220))
	// Client sends 2 normal HTTP requests (NOT a 3-record same-flight padded burst)
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(320))
	u, done := anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(410))
	if done || (u != nil && u.Props.Bool("detected")) {
		t.Fatalf("TLS 1.3 handshake/NewSessionTicket leaked into AnyTLS serverAppSizes: done=%v upd=%+v", done, u)
	}
}

func TestClassifierEnterpriseVPNProtectionAndDegradedMLGuard(t *testing.T) {
	eng := classifier.DefaultEngine()
	meta := protocol.FlowMeta{
		SrcIP:   net.ParseIP("192.168.1.50"),
		DstIP:   net.ParseIP("198.51.100.204"),
		DstPort: 1194,
		Proto:   protocol.ProtoUDP,
	}

	// 1. Confirmed OpenVPN + heuristic udp_fet MUST NOT be stolen by circumvention!
	bagVPN := protocol.PropertyBag{
		"openvpn": protocol.Props{"detected": true, "tls_crypt_v2": true},
		"udp_fet": protocol.Props{"yes": true, "reason": "high_entropy_udp"},
		"hysteria2": protocol.Props{
			"detected": true,
			"reason":   "udp_salamander_fet",
		},
	}
	res := eng.Evaluate(meta, bagVPN, nil)
	if res.Category == protocol.CategoryCircumvention {
		t.Fatalf("confirmed OpenVPN was hijacked into circumvention: %+v", res)
	}
	if !res.Detected || res.Category != protocol.CategoryVPN || res.Protocol != "openvpn" {
		t.Fatalf("expected confirmed openvpn vpn classification, got %+v", res)
	}

	// 2. Degraded ML prediction MUST NOT trigger ml_proxy classification!
	bagML := protocol.PropertyBag{
		"ml": protocol.Props{
			"shadow":          false,
			"degraded":        true,
			"status":          "classified",
			"family":          "vless_reality",
			"is_proxy_family": true,
			"prob":            0.99,
			"margin":          0.95,
		},
	}
	resML := eng.Evaluate(meta, bagML, nil)
	if resML.Detected {
		t.Fatalf("degraded ML prediction must not classify flow: %+v", resML)
	}
}

func TestVPNEntropyAndOpenVPNTCPHardening(t *testing.T) {
	// 1. Low-entropy UDP packets with accidental offset match MUST NOT trigger AmneziaWG.
	wgSt := (&vpn.WireGuardAnalyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow: protocol.FlowMeta{DstIP: net.ParseIP("198.51.100.205"), DstPort: 51821},
	})
	lowInit := make([]byte, 160) // all zeros except index -> entropy ~0.3
	binary.LittleEndian.PutUint32(lowInit[16:20], 0x12345678)
	wgSt.Feed(pkganalyzer.DirClientToServer, lowInit)
	lowResp := make([]byte, 100)
	binary.LittleEndian.PutUint32(lowResp[16:20], 0x12345678)
	if u, _ := wgSt.Feed(pkganalyzer.DirServerToClient, lowResp); u != nil && u.Props.Bool("detected") {
		t.Fatalf("low-entropy UDP falsely triggered amneziawg: %+v", u)
	}

	// 2. Truncated 3-byte TCP OpenVPN frames MUST NOT emit detected=true.
	ovSt := (&vpn.OpenVPNAnalyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow: protocol.FlowMeta{DstIP: net.ParseIP("198.51.100.205"), DstPort: 1194},
	})
	ovSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte{0x00, 0x20, 7 << 3})
	if u, _ := ovSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte{0x00, 0x20, 8 << 3}); u != nil && u.Props.Bool("detected") {
		t.Fatalf("truncated 3-byte TCP OpenVPN should not trigger detected: %+v", u)
	}
}

type mockUpstreamMismatchHub struct {
	*intel.Hub
	detail string
}

func (m *mockUpstreamMismatchHub) VerifySNIConsistency(_ string, _ net.IP) (pkgintel.SNIConsistency, string) {
	return pkgintel.SNIMismatch, m.detail
}

func (m *mockUpstreamMismatchHub) VerifySNIConsistencyForClient(_ string, _, _ net.IP) (pkgintel.SNIConsistency, string) {
	return pkgintel.SNIMismatch, m.detail
}

func TestUpstreamSNIMismatchDNSPoisoningZeroFP(t *testing.T) {
	baseHub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	mockHub := &mockUpstreamMismatchHub{
		Hub:    baseHub,
		detail: "sni_ip_mismatch_upstream(upstream=142.250.190.4,172.217.24.4)",
	}
	clientIP := net.ParseIP("192.168.1.206")
	poisonedFBIP := net.ParseIP("69.171.235.22")
	vpsIP := net.ParseIP("198.51.100.77")

	ch := buildTLS13ClientHello("www.google.com", []string{"h2", "http/1.1"}, true)
	sid := ch[5+4+2+32+1 : 5+4+2+32+1+32]

	// 1. China DNS-poisoned direct TLS on TCP:443 (SNI=www.google.com -> 69.171.235.22):
	//    ClientHello alone MUST stay suspect-only (detected=false) and record upstream IPs.
	rSt := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: poisonedFBIP, DstPort: 443},
		Intel: mockHub,
	})
	u1, done1 := rSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	if done1 || u1 == nil || u1.Props.Bool("detected") || !u1.Props.Bool("suspect") {
		t.Fatalf("DNS-poisoned TLS ClientHello must stay suspect-only (no smart-mode FP): done=%v upd=%+v", done1, u1)
	}
	if !strings.Contains(u1.Props.String("reason"), "upstream=142.250.190.4,172.217.24.4") {
		t.Fatalf("expected upstream IPs in reality reason, got %q", u1.Props.String("reason"))
	}
	// Poisoned IP returns TLS 1.3 ServerHello + normal 2800B cert flight, then client rejects with TLS Alert (0x15).
	shWithFullCert := append(buildTLS13ServerHelloRecord(sid), makeTLSAppData(2800)...)
	u2, done2 := rSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, shWithFullCert)
	if done2 || (u2 != nil && u2.Props.Bool("detected")) {
		t.Fatalf("DNS-poisoned TLS ServerHello with normal cert must not be detected: done=%v upd=%+v", done2, u2)
	}
	tlsAlert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2a} // fatal bad_certificate
	u3, done3 := rSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, tlsAlert)
	if !done3 || u3 == nil || u3.Props.Bool("detected") || !u3.Props.Bool("suspect") {
		t.Fatalf("TLS Alert after mismatched cert must finish as suspect-only, not detected: done=%v upd=%+v", done3, u3)
	}

	// 2. Real VLESS+REALITY on TCP:443 with upstream SNI mismatch + forged 420B Ed25519 cert flight -> detected=true!
	realSt := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 443},
		Intel: mockHub,
	})
	realSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	shForged := append(buildTLS13ServerHelloRecord(sid), makeTLSAppData(420)...)
	realSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, shForged)
	uReal, doneReal := realSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(180))
	if !doneReal || uReal == nil || !uReal.Props.Bool("detected") {
		t.Fatalf("corroborated REALITY forged cert flight must detect: done=%v upd=%+v", doneReal, uReal)
	}
	if !strings.Contains(uReal.Props.String("sni_consistency_detail"), "upstream=142.250.190.4,172.217.24.4") {
		t.Fatalf("expected upstream IPs in sni_consistency_detail, got %q", uReal.Props.String("sni_consistency_detail"))
	}

	// 3. Real VLESS+REALITY on non-standard port 24433 with upstream mismatch + ServerHello SessionID echo -> detected=true!
	realNonStd := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 24433},
		Intel: mockHub,
	})
	if uPre, donePre := realNonStd.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch); donePre || (uPre != nil && uPre.Props.Bool("detected")) {
		t.Fatalf("upstream-only mismatch should wait for ServerHello before detected: done=%v upd=%+v", donePre, uPre)
	}
	uEcho, doneEcho := realNonStd.Feed(pkganalyzer.DirServerToClient, false, false, 0, buildTLS13ServerHelloRecord(sid))
	if !doneEcho || uEcho == nil || !uEcho.Props.Bool("detected") {
		t.Fatalf("non-standard port TLS 1.3 ServerHello echo + upstream mismatch must detect: done=%v upd=%+v", doneEcho, uEcho)
	}

	// 4. China DNS-poisoned HTTP/3 QUIC on UDP:443 -> hysteria2 & tuic MUST stay suspect-only (detected=false)!
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	quicPkt := buildQUICv1Initial(dcid, "www.google.com", []string{"h3"})
	h2Poison := (&hysteria2.Analyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: poisonedFBIP, DstPort: 443},
		Intel: mockHub,
	})
	uH2, _ := h2Poison.Feed(pkganalyzer.DirClientToServer, quicPkt)
	if uH2 == nil || uH2.Props.Bool("detected") || !uH2.Props.Bool("suspect") {
		t.Fatalf("DNS-poisoned QUIC UDP:443 must not trigger hysteria2 detected (smart-mode FP): %+v", uH2)
	}
	if !strings.Contains(uH2.Props.String("reason"), "upstream=142.250.190.4,172.217.24.4") {
		t.Fatalf("expected upstream IPs in hysteria2 reason, got %q", uH2.Props.String("reason"))
	}

	tuicPoison := (&tuic.Analyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: poisonedFBIP, DstPort: 443},
		Intel: mockHub,
	})
	uT, _ := tuicPoison.Feed(pkganalyzer.DirClientToServer, quicPkt)
	if uT == nil || uT.Props.Bool("detected") || !uT.Props.Bool("suspect") {
		t.Fatalf("DNS-poisoned QUIC UDP:443 must not trigger tuic detected: %+v", uT)
	}

	// 5. Real Hysteria 2 on non-443 port (8443) with upstream mismatch + h3 ALPN -> detected=true!
	h2Real := (&hysteria2.Analyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 8443},
		Intel: mockHub,
	})
	uH2Real, _ := h2Real.Feed(pkganalyzer.DirClientToServer, quicPkt)
	if uH2Real == nil || !uH2Real.Props.Bool("detected") {
		t.Fatalf("Hysteria 2 on UDP:8443 with upstream mismatch must still detect: %+v", uH2Real)
	}
}
