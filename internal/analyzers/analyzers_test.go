// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package analyzers_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/anytls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/hysteria2"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/reality"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/trojan"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tuic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vpn"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// buildTLS13ClientHello constructs a standards-compliant TLS 1.3 ClientHello
// (either wrapped in a TLS Handshake record or raw handshake message for QUIC).
func buildTLS13ClientHello(sni string, alpn []string, wrapRecord bool) []byte {
	var body []byte
	body = append(body, 0x03, 0x03) // Legacy version TLS 1.2
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body = append(body, random...)

	// 32-byte high-entropy SessionID (used by browsers and VLESS+REALITY).
	sid := make([]byte, 32)
	for i := range sid {
		sid[i] = byte((i*37 + 19) ^ (i * 11))
	}
	body = append(body, 32)
	body = append(body, sid...)

	// Cipher suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0x13, 0x03)
	// Compression methods: null
	body = append(body, 0x01, 0x00)

	var exts []byte
	// SNI extension (0x0000)
	if sni != "" {
		sniBytes := []byte(sni)
		entryLen := 1 + 2 + len(sniBytes)
		exts = binary.BigEndian.AppendUint16(exts, 0x0000)
		exts = binary.BigEndian.AppendUint16(exts, uint16(2+entryLen))
		exts = binary.BigEndian.AppendUint16(exts, uint16(entryLen))
		exts = append(exts, 0x00)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniBytes)))
		exts = append(exts, sniBytes...)
	}
	// ALPN extension (0x0010)
	if len(alpn) > 0 {
		var list []byte
		for _, a := range alpn {
			list = append(list, byte(len(a)))
			list = append(list, []byte(a)...)
		}
		exts = binary.BigEndian.AppendUint16(exts, 0x0010)
		exts = binary.BigEndian.AppendUint16(exts, uint16(2+len(list)))
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(list)))
		exts = append(exts, list...)
	}
	// Supported versions extension (0x002b): TLS 1.3 (0x0304)
	exts = binary.BigEndian.AppendUint16(exts, 0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 3)
	exts = append(exts, 2, 0x03, 0x04)

	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// Handshake header: ClientHello (0x01) + 24-bit length
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	if !wrapRecord {
		return hs
	}
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

// buildQUICv1Initial encrypts a TLS ClientHello inside a valid RFC 9001 QUIC v1 Initial packet.
func buildQUICv1Initial(dcid []byte, sni string, alpn []string) []byte {
	ch := buildTLS13ClientHello(sni, alpn, false)
	// Build CRYPTO frame (type 0x06, offset 0, len(ch), ch) + padding to >= 1200 bytes.
	plain := []byte{0x06, 0x00}
	if len(ch) < 64 {
		plain = append(plain, byte(len(ch)))
	} else {
		plain = append(plain, byte(0x40|(len(ch)>>8)), byte(len(ch)))
	}
	plain = append(plain, ch...)
	for len(plain) < 1100 {
		plain = append(plain, 0x00)
	}

	// Derive RFC 9001 v1 Initial keys.
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	hkdfExtract := func(s, ikm []byte) []byte {
		m := hmac.New(sha256.New, s)
		m.Write(ikm)
		return m.Sum(nil)
	}
	hkdfExpandLabel := func(sec []byte, lbl string, l int) []byte {
		fl := "tls13 " + lbl
		info := append([]byte{byte(l >> 8), byte(l), byte(len(fl))}, []byte(fl)...)
		info = append(info, 0)
		m := hmac.New(sha256.New, sec)
		m.Write(info)
		m.Write([]byte{1})
		return m.Sum(nil)[:l]
	}

	initSec := hkdfExtract(salt, dcid)
	cliSec := hkdfExpandLabel(initSec, "client in", 32)
	key := hkdfExpandLabel(cliSec, "quic key", 16)
	iv := hkdfExpandLabel(cliSec, "quic iv", 12)
	hpKey := hkdfExpandLabel(cliSec, "quic hp", 16)

	// Unprotected header with 2-byte packet number = 1.
	pnBytes := []byte{0x00, 0x01}
	payloadLen := len(pnBytes) + len(plain) + 16 // +16 GCM tag
	var hdr []byte
	hdr = append(hdr, 0xC1) // Long header + Fixed bit + Initial(00) + pnLen-1 (01 => 2 bytes)
	hdr = binary.BigEndian.AppendUint32(hdr, quic.VersionV1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // SCID len 0
	hdr = append(hdr, 0x00) // Token len 0
	hdr = append(hdr, byte(0x40|(payloadLen>>8)), byte(payloadLen))
	pnOffset := len(hdr)
	hdr = append(hdr, pnBytes...)

	var nonce [12]byte
	copy(nonce[:], iv)
	nonce[10] ^= pnBytes[0]
	nonce[11] ^= pnBytes[1]

	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	ct := gcm.Seal(nil, nonce[:], plain, hdr)

	pkt := append(append([]byte(nil), hdr...), ct...)
	// Apply header protection.
	hpBlk, _ := aes.NewCipher(hpKey)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0F
	pkt[pnOffset] ^= mask[1]
	pkt[pnOffset+1] ^= mask[2]
	return pkt
}

func TestTLSAndVLESSRealityDetection(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	msIP := net.ParseIP("20.112.52.29")
	vpsIP := net.ParseIP("198.51.100.42")

	// Simulate snooped DNS answers.
	hub.RecordDNS("www.microsoft.com", []net.IP{msIP}, 5*time.Minute)
	hub.RecordDNS("edge.my-vps.example", []net.IP{vpsIP}, 5*time.Minute)

	ch := buildTLS13ClientHello("www.microsoft.com", []string{"h2", "http/1.1"}, true)

	// 1. TLS analyzer extracts SNI, ALPN, JA3, JA4, TLS 1.3 and then ServerHello JA4S!
	tlsAn := &tlsanalyzer.Analyzer{}
	ts := tlsAn.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: msIP, DstPort: 443}, Intel: hub})
	upd, done := ts.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	if done || upd == nil || upd.Props.String("sni") != "www.microsoft.com" || !upd.Props.Bool("tls13") || upd.Props.String("ja4") == "" {
		t.Fatalf("TLS ClientHello parse failed: done=%v upd=%+v", done, upd)
	}
	shRec := buildTLS13ServerHelloRecord(ch[5+4+2+32+1 : 5+4+2+32+1+32])
	updS, doneS := ts.Feed(pkganalyzer.DirServerToClient, false, false, 0, shRec)
	if !doneS || updS == nil || !updS.Props.Bool("server_tls13") || !updS.Props.Bool("server_session_echo") || updS.Props.String("ja4s") == "" {
		t.Fatalf("TLS ServerHello JA4S parse failed: done=%v upd=%+v", doneS, updS)
	}

	// 2. Legitimate connection to Microsoft IP -> REALITY must NOT trigger.
	realAn := &reality.Analyzer{}
	legit := realAn.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: msIP, DstPort: 443}, Intel: hub})
	updLegit, done := legit.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	if !done || updLegit == nil || updLegit.Props.Bool("detected") {
		t.Fatalf("false positive on legitimate Microsoft TLS: %+v", updLegit)
	}

	// 3. VLESS+REALITY connection: spoofed www.microsoft.com SNI sent to VPS IP -> MUST detect!
	fake := realAn.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: vpsIP, DstPort: 443}, Intel: hub})
	updReal, done := fake.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	if !done || updReal == nil || !updReal.Props.Bool("detected") || !updReal.Props.Bool("sni_mismatch") {
		t.Fatalf("failed to detect VLESS+REALITY spoofed SNI: %+v", updReal)
	}
}

func TestQUICInitialAndHysteria2Detection(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{
		EnableUpstreamVerify: false,
		PortHopWindow:        60 * time.Second,
		PortHopThreshold:     3,
	}, nil)
	vpsIP := net.ParseIP("198.51.100.99")
	clientIP := net.ParseIP("192.168.1.25")
	hub.RecordDNS("hy2.vps.example", []net.IP{vpsIP}, 5*time.Minute)

	// 1. QUIC v1 Initial decryption extracts SNI & ALPN.
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	quicPkt := buildQUICv1Initial(dcid, "www.apple.com", []string{"h3"})
	qAn := &quic.Analyzer{}
	qs := qAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 8443}, Intel: hub})
	qUpd, done := qs.Feed(pkganalyzer.DirClientToServer, quicPkt)
	if !done || qUpd == nil || qUpd.Props.String("sni") != "www.apple.com" {
		t.Fatalf("QUIC Initial decryption failed: done=%v upd=%+v", done, qUpd)
	}

	// 2. Hysteria 2 QUIC masquerade with mismatched SNI on non-443 port -> detected=true!
	h2An := &hysteria2.Analyzer{}
	h2s := h2An.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 8443}, Intel: hub})
	h2Upd, done := h2s.Feed(pkganalyzer.DirClientToServer, quicPkt)
	if !done || h2Upd == nil || !h2Upd.Props.Bool("detected") {
		t.Fatalf("Hysteria 2 QUIC SNI mismatch not detected: %+v", h2Upd)
	}

	// 3. Hysteria 2 Salamander obfuscation (3 uniform high-entropy non-QUIC UDP packets).
	salIP := net.ParseIP("203.0.113.88")
	salStream := h2An.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: salIP, DstPort: 23456}, Intel: hub})
	var salUpd *protocol.PropUpdate
	for i := 0; i < 4; i++ {
		pkt := make([]byte, 1250)
		_, _ = rand.Read(pkt)
		pkt[0] = 0x55 // Ensure non-QUIC, non-DTLS, non-WG header
		var d bool
		salUpd, d = salStream.Feed(pkganalyzer.DirClientToServer, pkt)
		if d {
			break
		}
	}
	if salUpd == nil || !salUpd.Props.Bool("detected") || !salUpd.Props.Bool("salamander") {
		t.Fatalf("Hysteria 2 Salamander UDP-FET not detected: %+v", salUpd)
	}
}

func TestFETTrojanVPNAndClassicAnalyzers(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{}, nil)
	pubIP := net.ParseIP("198.51.100.12")

	// TCP FET: random Shadowsocks-like payload vs HTTP GET.
	randPayload := make([]byte, 256)
	_, _ = rand.Read(randPayload)
	randPayload[0] = 0xAA // Non-TLS
	if !fet.AnalyzeTCP(randPayload).IsFullyEncrypted {
		t.Fatalf("expected random payload to match TCP FET")
	}
	if fet.AnalyzeTCP([]byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")).IsFullyEncrypted {
		t.Fatalf("HTTP must be exempted from TCP FET")
	}

	// Trojan TLS-in-TLS burst sequence.
	trAn := &trojan.Analyzer{}
	ts := trAn.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: pubIP, DstPort: 443}, Intel: hub})
	ch := buildTLS13ClientHello("trojan.example.com", []string{"h2"}, true)
	ts.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	// Outer CCS + Server AppData
	ts.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(120))
	ts.Feed(pkganalyzer.DirClientToServer, false, false, 0, append([]byte{20, 3, 3, 0, 1, 1}, makeTLSAppData(580)...))
	ts.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(3400))
	ts.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(120))
	trUpd, done := ts.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(600))
	if !done || trUpd == nil || !trUpd.Props.Bool("detected") {
		t.Fatalf("Trojan TLS-in-TLS turns not detected: done=%v upd=%+v", done, trUpd)
	}

	// WireGuard initiation + response correlation.
	wgAn := &vpn.WireGuardAnalyzer{}
	wgs := wgAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: pubIP, DstPort: 51820}})
	wgInit := make([]byte, 148)
	wgInit[0] = 1
	binary.LittleEndian.PutUint32(wgInit[4:8], 0x11223344)
	u1, _ := wgs.Feed(pkganalyzer.DirClientToServer, wgInit)
	if u1 == nil || !u1.Props.Bool("detected") {
		t.Fatalf("WireGuard initiation not detected")
	}
	wgResp := make([]byte, 92)
	wgResp[0] = 2
	binary.LittleEndian.PutUint32(wgResp[4:8], 0x55667788)
	binary.LittleEndian.PutUint32(wgResp[8:12], 0x11223344)
	u2, _ := wgs.Feed(pkganalyzer.DirServerToClient, wgResp)
	if u2 == nil || !u2.Props.Bool("index_matched") {
		t.Fatalf("WireGuard handshake index match failed: %+v", u2)
	}

	// OpenVPN UDP handshake.
	ovAn := &vpn.OpenVPNAnalyzer{}
	ovs := ovAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: pubIP, DstPort: 1194}})
	ovC := make([]byte, 42)
	ovC[0] = 7 << 3 // P_CONTROL_HARD_RESET_CLIENT_V2
	ovs.Feed(pkganalyzer.DirClientToServer, ovC)
	ovS := make([]byte, 42)
	ovS[0] = 8 << 3 // P_CONTROL_HARD_RESET_SERVER_V2
	ovUpd, done := ovs.Feed(pkganalyzer.DirServerToClient, ovS)
	if !done || ovUpd == nil || !ovUpd.Props.Bool("detected") {
		t.Fatalf("OpenVPN UDP not detected: %+v", ovUpd)
	}

	// IPsec IKEv2 over NAT-T 4500: unilateral client init must NOT confirm on its own;
	// bidirectional server response echoing Initiator SPI + non-zero Responder SPI confirms.
	ipsecAn := &vpn.IPsecAnalyzer{}
	is := ipsecAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: pubIP, DstPort: 4500}})
	ike := make([]byte, 4+28)
	binary.BigEndian.PutUint64(ike[4:12], 0xDEADBEEFCAFEBABE)
	ike[4+17] = 0x20 // IKEv2.0
	ike[4+18] = 34   // IKE_SA_INIT
	binary.BigEndian.PutUint32(ike[4+24:4+28], 28)
	if uUni, dUni := is.Feed(pkganalyzer.DirClientToServer, ike); dUni || (uUni != nil && uUni.Props.Bool("detected")) {
		t.Fatalf("unilateral client IKEv2 packet must not emit detected=true: done=%v upd=%+v", dUni, uUni)
	}
	ikeResp := make([]byte, 4+28)
	binary.BigEndian.PutUint64(ikeResp[4:12], 0xDEADBEEFCAFEBABE)
	binary.BigEndian.PutUint64(ikeResp[12:20], 0x0102030405060708)
	ikeResp[4+17] = 0x20
	ikeResp[4+18] = 34
	binary.BigEndian.PutUint32(ikeResp[4+24:4+28], 28)
	ipUpd, doneIKE := is.Feed(pkganalyzer.DirServerToClient, ikeResp)
	if !doneIKE || ipUpd == nil || !ipUpd.Props.Bool("detected") || !ipUpd.Props.Bool("nat_t") {
		t.Fatalf("bidirectional IPsec IKEv2 NAT-T not detected: done=%v upd=%+v", doneIKE, ipUpd)
	}

	// DNS analyzer live-populates intel.Hub on matched port-53 query + response
	// (trusted local resolver -> global visibility; external matched resolver -> client-scoped only).
	dnsQuery := layers.DNS{
		ID: 0x4242, QR: false, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.service.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	}
	qBuf := gopacket.NewSerializeBuffer()
	_ = dnsQuery.SerializeTo(qBuf, gopacket.SerializeOptions{FixLengths: true})

	dnsMsg := layers.DNS{
		ID: 0x4242, QR: true, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.service.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers:   []layers.DNSResourceRecord{{Name: []byte("api.service.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP("198.51.100.200")}},
	}
	sb := gopacket.NewSerializeBuffer()
	_ = dnsMsg.SerializeTo(sb, gopacket.SerializeOptions{FixLengths: true})
	dnsAn := &classic.DNSAnalyzer{}
	ds := dnsAn.NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("127.0.0.1"), SrcPort: 53001, DstPort: 53, Proto: protocol.ProtoUDP},
		Intel: hub,
	})
	ds.Feed(pkganalyzer.DirClientToServer, qBuf.Bytes())
	ds.Feed(pkganalyzer.DirServerToClient, sb.Bytes())
	if !hub.MatchesDNS("api.service.example", net.ParseIP("198.51.100.200")) {
		t.Fatalf("DNS analyzer did not populate intel.Hub DNS cache")
	}

	// SOCKS5 full state machine (greeting -> server method reply -> user/pass auth -> domain connect -> reply).
	socksStream := (&classic.SOCKSAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	socksGreetUpd, done := socksStream.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte{0x05, 0x02, 0x00, 0x02})
	if done || socksGreetUpd != nil {
		t.Fatalf("SOCKS5 should wait for 2-byte server method reply before emitting detected: done=%v upd=%+v", done, socksGreetUpd)
	}
	socksUpd, done := socksStream.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte{0x05, 0x02})
	if done || socksUpd == nil || !socksUpd.Props.Bool("detected") || socksUpd.Props.Int("version") != 5 {
		t.Fatalf("SOCKS5 server method confirmation not detected: done=%v upd=%+v", done, socksUpd)
	}
	_, _ = socksStream.Feed(pkganalyzer.DirClientToServer, false, false, 0, []byte{0x01, 0x05, 'a', 'l', 'i', 'c', 'e', 0x06, 's', 'e', 'c', 'r', 'e', 't'})
	_, _ = socksStream.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte{0x01, 0x00})
	reqPkt := append([]byte{0x05, 0x01, 0x00, 0x03, 0x0b}, []byte("example.com")...)
	reqPkt = append(reqPkt, 0x01, 0xBB) // port 443
	socksReqUpd, done := socksStream.Feed(pkganalyzer.DirClientToServer, false, false, 0, reqPkt)
	if done || socksReqUpd == nil {
		t.Fatalf("SOCKS5 connect request not parsed: done=%v upd=%+v", done, socksReqUpd)
	}
	reqMap := socksReqUpd.Props["req"].(protocol.Props)
	if reqMap.String("addr") != "example.com" || reqMap.Int("port") != 443 || reqMap.String("username") != "alice" || reqMap.String("cmd") != "connect" {
		t.Fatalf("unexpected SOCKS5 req props: %+v", reqMap)
	}
	socksRespUpd, done := socksStream.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	if !done || socksRespUpd == nil || socksRespUpd.Props["resp"].(protocol.Props).Int("rep") != 0 {
		t.Fatalf("SOCKS5 reply not parsed: done=%v upd=%+v", done, socksRespUpd)
	}

	// SOCKS4a domain resolution request (waits for 8-byte server reply to avoid binary protocol FPs).
	s4 := (&classic.SOCKSAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	s4Req := append([]byte{0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1}, []byte("bob\x00proxy.example.net\x00")...)
	if s4Pre, _ := s4.Feed(pkganalyzer.DirClientToServer, true, false, 0, s4Req); s4Pre != nil && s4Pre.Props.Bool("detected") {
		t.Fatalf("SOCKS4a must wait for server reply before declaring detected")
	}
	s4Upd, _ := s4.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte{0x00, 0x5a, 0x00, 0x50, 198, 51, 100, 1})
	if s4Upd == nil || !s4Upd.Props.Bool("detected") || s4Upd.Props["req"].(protocol.Props).String("addr") != "proxy.example.net" {
		t.Fatalf("SOCKS4a domain parse failed: %+v", s4Upd)
	}

	// Bidirectional SSH client & server RFC 4253 version exchange.
	sshSt := (&classic.SSHAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	sshUpd, done := sshSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte("SSH-2.0-OpenSSH_9.6 Ubuntu-1\r\n"))
	if done || sshUpd == nil || !sshUpd.Props.Bool("detected") || sshUpd.Props["client"].(protocol.Props).String("software") != "OpenSSH_9.6" {
		t.Fatalf("SSH client banner parse failed: done=%v upd=%+v", done, sshUpd)
	}
	sshSrv, done := sshSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte("Welcome\r\nSSH-2.0-dropbear_2024.85\r\n"))
	if !done || sshSrv == nil || sshSrv.Props["server"].(protocol.Props).String("software") != "dropbear_2024.85" {
		t.Fatalf("SSH server banner parse failed: done=%v upd=%+v", done, sshSrv)
	}

	// Bidirectional HTTP request & response parsing.
	httpSt := (&classic.HTTPAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	httpUpd, done := httpSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	if done || httpUpd == nil || !httpUpd.Props.Bool("is_connect") {
		t.Fatalf("HTTP CONNECT not detected: done=%v upd=%+v", done, httpUpd)
	}
	httpResp, done := httpSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte("HTTP/1.1 200 Connection Established\r\nServer: proxy/1.0\r\n\r\n"))
	if !done || httpResp == nil || httpResp.Props["resp"].(protocol.Props).Int("status") != 200 {
		t.Fatalf("HTTP response parse failed: done=%v upd=%+v", done, httpResp)
	}
}

func makeTLSAppData(payloadLen int) []byte {
	b := make([]byte, 5+payloadLen)
	b[0] = 0x17
	b[1] = 0x03
	b[2] = 0x03
	binary.BigEndian.PutUint16(b[3:5], uint16(payloadLen))
	return b
}

func buildTLS13ServerHelloRecord(echoSID []byte) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...) // server random
	body = append(body, byte(len(echoSID)))
	body = append(body, echoSID...)
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)       // compression null
	// supported_versions = 0x0304 (TLS 1.3)
	var exts []byte
	exts = binary.BigEndian.AppendUint16(exts, 0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 2)
	exts = append(exts, 0x03, 0x04)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x02 // ServerHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestGameAcceleratorVsProxyZeroFalsePositives(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	uuIP := net.ParseIP("114.114.200.55")
	leigodIP := net.ParseIP("119.29.200.88")
	vpsIP := net.ParseIP("198.51.100.77")
	cfIP := net.ParseIP("104.18.20.30")
	clientIP := net.ParseIP("192.168.1.42")

	// Simulate snooped DNS answers for UU Accelerator, Leigod, and a proxy VPS.
	hub.RecordDNS("node01.uu.163.com", []net.IP{uuIP}, 5*time.Minute)
	hub.RecordDNS("relay.leigod.com", []net.IP{leigodIP}, 5*time.Minute)
	hub.RecordDNS("my-node.vps.example", []net.IP{vpsIP}, 5*time.Minute)

	// 1. UU Accelerator high-entropy UDP flow -> game_accel MUST detect "netease_uu",
	//    while udp_fet AND hysteria2 MUST NOT false-positive!
	randBig := make([]byte, 1200)
	_, _ = rand.Read(randBig)
	randBig[0] = 0x55

	ga := &gameaccel.Analyzer{}
	gaUU := ga.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: uuIP, DstPort: 18080}, Intel: hub})
	uGA, _ := gaUU.Feed(pkganalyzer.DirClientToServer, randBig)
	if uGA == nil || !uGA.Props.Bool("detected") || uGA.Props.String("vendor") != "netease_uu" {
		t.Fatalf("expected game_accel to detect netease_uu, got %+v", uGA)
	}

	uf := (&fet.UDPAnalyzer{}).NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: uuIP, DstPort: 18080}, Intel: hub})
	uFET, done := uf.Feed(pkganalyzer.DirClientToServer, randBig)
	if !done || uFET == nil || uFET.Props.Bool("yes") {
		t.Fatalf("udp_fet FALSE POSITIVE on NetEase UU accelerator: done=%v upd=%+v", done, uFET)
	}

	h2UU := (&hysteria2.Analyzer{}).NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: uuIP, DstPort: 18080}, Intel: hub})
	uH2, done := h2UU.Feed(pkganalyzer.DirClientToServer, randBig)
	if !done || uH2 == nil || uH2.Props.Bool("detected") {
		t.Fatalf("hysteria2 FALSE POSITIVE on NetEase UU accelerator: done=%v upd=%+v", done, uH2)
	}

	// 2. Raw KCP & RakNet game protocols -> game_accel detected, udp_fet exempted!
	kcpPkt := make([]byte, 24+60)
	kcpPkt[4] = 81 // IKCP_CMD_PUSH
	kcpPkt[5] = 0
	binary.LittleEndian.PutUint32(kcpPkt[20:24], 60)
	_, _ = rand.Read(kcpPkt[24:])
	if fet.AnalyzeUDP(kcpPkt).IsFullyEncrypted {
		t.Fatalf("Raw KCP packet must be exempted from UDP FET")
	}
	gaKCP := ga.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 22101}, Intel: hub})
	// Single C2S packet alone must NOT immediately exempt (anti-1-packet-spoof hardening).
	if u, _ := gaKCP.Feed(pkganalyzer.DirClientToServer, kcpPkt); u != nil && u.Props.Bool("detected") {
		t.Fatalf("single C2S KCP packet must require bidirectional confirmation, got %+v", u)
	}
	if u, _ := gaKCP.Feed(pkganalyzer.DirServerToClient, kcpPkt); u == nil || u.Props.String("vendor") != "kcp_game" {
		t.Fatalf("expected kcp_game detection on bidirectional KCP exchange, got %+v", u)
	}

	rakPkt := append([]byte{0x05}, []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}...)
	rakPkt = append(rakPkt, make([]byte, 80)...)
	if fet.AnalyzeUDP(rakPkt).IsFullyEncrypted {
		t.Fatalf("RakNet packet must be exempted from UDP FET")
	}

	// 3. Unknown encrypted small game tick packets (90B) must NOT hard-trigger udp_fet.yes or hysteria2.detected!
	smallRand := make([]byte, 90)
	for i := range smallRand {
		smallRand[i] = byte((i*73 + 29) ^ (i * 19))
	}
	smallRand[0] = 0x55
	ufSmall := (&fet.UDPAnalyzer{}).NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 27015}, Intel: hub})
	var lastSmall *protocol.PropUpdate
	for i := 0; i < 4; i++ {
		if u, d := ufSmall.Feed(pkganalyzer.DirClientToServer, smallRand); d {
			lastSmall = u
			break
		}
	}
	if lastSmall == nil || lastSmall.Props.Bool("yes") || !lastSmall.Props.Bool("game_like") {
		t.Fatalf("small encrypted game UDP ticks should be marked game_like=true yes=false, got %+v", lastSmall)
	}

	// 4. TUIC v5 explicit ALPN detection -> tuic.detected == true!
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	tuicPkt := buildQUICv1Initial(dcid, "tuic.vps.example", []string{"tuic"})
	tAn := &tuic.Analyzer{}
	ts := tAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 20443}, Intel: hub})
	tUpd, done := ts.Feed(pkganalyzer.DirClientToServer, tuicPkt)
	if !done || tUpd == nil || !tUpd.Props.Bool("detected") {
		t.Fatalf("TUIC v5 not detected: done=%v upd=%+v", done, tUpd)
	}

	// 5. AnyTLS padded multi-record TLS 1.3 burst with SNI mismatch -> anytls.detected == true,
	//    while legitimate Cloudflare CDN HTTPS -> anytls.detected == false!
	aAn := &anytls.Analyzer{}
	as := aAn.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: vpsIP, DstPort: 8443}, Intel: hub})
	as.Feed(pkganalyzer.DirClientToServer, true, false, 0, buildTLS13ClientHello("www.microsoft.com", []string{"h2"}, true))
	as.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(makeTLSAppData(120), makeTLSAppData(900)...))
	cBurst := append(makeTLSAppData(64), makeTLSAppData(350)...)
	cBurst = append(cBurst, makeTLSAppData(520)...)
	aUpd, done := as.Feed(pkganalyzer.DirClientToServer, false, false, 0, cBurst)
	if !done || aUpd == nil || !aUpd.Props.Bool("detected") {
		t.Fatalf("AnyTLS padded burst + SNI mismatch not detected: done=%v upd=%+v", done, aUpd)
	}

	asCF := aAn.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: clientIP, DstIP: cfIP, DstPort: 443}, Intel: hub})
	asCF.Feed(pkganalyzer.DirClientToServer, true, false, 0, buildTLS13ClientHello("cloudflare-site.example", []string{"h2"}, true))
	asCF.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(makeTLSAppData(120), makeTLSAppData(900)...))
	aUpdCF, _ := asCF.Feed(pkganalyzer.DirClientToServer, false, false, 0, cBurst)
	if aUpdCF != nil && aUpdCF.Props.Bool("detected") {
		t.Fatalf("AnyTLS FALSE POSITIVE on Cloudflare CDN: %+v", aUpdCF)
	}

	// 6. XHTTP (query x_padding, Xray 26 Referer x_padding + response X-Padding) & NaiveProxy (CONNECT + Padding) detection.
	xh := (&classic.HTTPAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	xhUpd, _ := xh.Feed(pkganalyzer.DirClientToServer, true, false, 0,
		[]byte("POST /xhttp/550e8400-e29b-41d4-a716-446655440000?x_padding=XXXX HTTP/1.1\r\nHost: node.example.com\r\nContent-Type: application/octet-stream\r\n\r\n"))
	if xhUpd == nil || !xhUpd.Props.Bool("is_xhttp") {
		t.Fatalf("XHTTP transport not detected: %+v", xhUpd)
	}
	// Xray 26.2.6 real XHTTP wire format: Referer queryInHeader + server X-Padding response header.
	xh26 := (&classic.HTTPAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	xh26Req, _ := xh26.Feed(pkganalyzer.DirClientToServer, true, false, 0,
		[]byte("GET /xhttp-lab/ac06c75f-8aaa-4b3c-80b9-e086efcda893 HTTP/1.1\r\nHost: node.example.com\r\nReferer: http://node.example.com/xhttp-lab/ac06c75f-8aaa-4b3c-80b9-e086efcda893?x_padding=XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\r\n\r\n"))
	if xh26Req == nil || !xh26Req.Props.Bool("is_xhttp") {
		t.Fatalf("Xray 26 XHTTP Referer x_padding not detected: %+v", xh26Req)
	}
	xh26RespOnly := (&classic.HTTPAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	_, _ = xh26RespOnly.Feed(pkganalyzer.DirClientToServer, true, false, 0,
		[]byte("GET /stream/ac06c75f-8aaa-4b3c-80b9-e086efcda893 HTTP/1.1\r\nHost: node.example.com\r\n\r\n"))
	xh26Resp, _ := xh26RespOnly.Feed(pkganalyzer.DirServerToClient, false, false, 0,
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Accel-Buffering: no\r\nX-Padding: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\r\n\r\n"))
	if xh26Resp == nil || !xh26Resp.Props.Bool("is_xhttp") {
		t.Fatalf("Xray 26 XHTTP response X-Padding not detected: %+v", xh26Resp)
	}
	np := (&classic.HTTPAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	npUpd, _ := np.Feed(pkganalyzer.DirClientToServer, true, false, 0,
		[]byte("CONNECT target.example.com:443 HTTP/1.1\r\nHost: target.example.com:443\r\nPadding: ~~~~123456\r\n\r\n"))
	if npUpd == nil || !npUpd.Props.Bool("is_naive_proxy") {
		t.Fatalf("NaiveProxy CONNECT padding not detected: %+v", npUpd)
	}

	// 7. Segmented Trojan TLS-in-TLS (MTU-split S1 & two-record S2 like real Xray 26.2.6).
	trSeg := (&trojan.Analyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: vpsIP, DstPort: 443}, Intel: hub})
	trSeg.Feed(pkganalyzer.DirClientToServer, true, false, 0, nil) // TCP SYN
	trSeg.Feed(pkganalyzer.DirClientToServer, false, false, 0, buildTLS13ClientHello("trojan.vps.example", []string{"h2"}, true))
	trSeg.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(120))
	trSeg.Feed(pkganalyzer.DirClientToServer, false, false, 0, append([]byte{20, 3, 3, 0, 1, 1}, makeTLSAppData(53)...))
	trSeg.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(602))
	s1Full := makeTLSAppData(2800)
	trSeg.Feed(pkganalyzer.DirServerToClient, false, false, 0, s1Full[:1448]) // Split across 2 MTU segments!
	trSeg.Feed(pkganalyzer.DirServerToClient, false, false, 0, s1Full[1448:])
	trSeg.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(81))
	trSeg.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(123))
	uFirst, doneFirst := trSeg.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(89))
	if doneFirst || uFirst != nil {
		t.Fatalf("Trojan should wait for remaining Turn-3 S2 records when first S2 record is 89B, got done=%v upd=%+v", doneFirst, uFirst)
	}
	uSecond, doneSecond := trSeg.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(41))
	if !doneSecond || uSecond == nil || !uSecond.Props.Bool("detected") {
		t.Fatalf("Segmented Trojan TLS-in-TLS not detected on second S2 record: done=%v upd=%+v", doneSecond, uSecond)
	}

	// 8. PPTP Control Connection after empty TCP SYN packet (bidirectional confirmation).
	pptpSt := (&vpn.IPsecAnalyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: vpsIP, DstPort: 1723}})
	if _, d := pptpSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, nil); d {
		t.Fatalf("PPTP analyzer terminated prematurely on empty TCP SYN")
	}
	pptpPkt := make([]byte, 24)
	binary.BigEndian.PutUint16(pptpPkt[0:2], 24)
	binary.BigEndian.PutUint32(pptpPkt[4:8], 0x1a2b3c4d)
	if uUni, dUni := pptpSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, pptpPkt); dUni || (uUni != nil && uUni.Props.Bool("detected")) {
		t.Fatalf("unilateral client PPTP packet must not emit detected=true: done=%v upd=%+v", dUni, uUni)
	}
	pptpResp := make([]byte, 24)
	binary.BigEndian.PutUint16(pptpResp[0:2], 24)
	binary.BigEndian.PutUint32(pptpResp[4:8], 0x1a2b3c4d)
	pptpUpd, donePPTP := pptpSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, pptpResp)
	if !donePPTP || pptpUpd == nil || !pptpUpd.Props.Bool("detected") || pptpUpd.Props.String("subtype") != "pptp" {
		t.Fatalf("bidirectional PPTP not detected after SYN: done=%v upd=%+v", donePPTP, pptpUpd)
	}

	// 9. Trojan TLS-in-TLS dual-record C2 (browser with large Cookie: 81B Finished + 480B HTTP GET).
	trBrowser := (&trojan.Analyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: vpsIP, DstPort: 443}, Intel: hub})
	trBrowser.Feed(pkganalyzer.DirClientToServer, true, false, 0, buildTLS13ClientHello("trojan.vps.example", []string{"h2"}, true))
	trBrowser.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(120))
	trBrowser.Feed(pkganalyzer.DirClientToServer, false, false, 0, append([]byte{20, 3, 3, 0, 1, 1}, makeTLSAppData(53)...))
	trBrowser.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(580))
	trBrowser.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(2900))
	trBrowser.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(81))  // Inner TLS 1.3 Finished
	trBrowser.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(480)) // Large browser HTTP GET
	uBr, doneBr := trBrowser.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(500))
	if !doneBr || uBr == nil || !uBr.Props.Bool("detected") || uBr.Props.String("reason") != "tls_in_tls_dual_record_c2" {
		t.Fatalf("Trojan dual-record browser C2 not detected: done=%v upd=%+v", doneBr, uBr)
	}

	// 10. AmneziaWG obfuscated WireGuard handshake (Junk packets + custom H1/H2 + sender_index echo).
	awg := (&vpn.WireGuardAnalyzer{}).NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: vpsIP, DstPort: 51821}, Intel: hub})
	for i := 0; i < 3; i++ {
		junk := make([]byte, 120)
		_, _ = rand.Read(junk)
		_, _ = awg.Feed(pkganalyzer.DirClientToServer, junk)
	}
	awgInit := make([]byte, 196) // 148 + 48B S1 padding
	_, _ = rand.Read(awgInit)
	binary.LittleEndian.PutUint32(awgInit[0:4], 0x12345678) // Custom H1
	binary.LittleEndian.PutUint32(awgInit[4:8], 0xAABBCCDD) // sender_index
	_, _ = awg.Feed(pkganalyzer.DirClientToServer, awgInit)
	awgResp := make([]byte, 128) // 92 + 36B S2 padding
	_, _ = rand.Read(awgResp)
	binary.LittleEndian.PutUint32(awgResp[0:4], 0x87654321) // Custom H2
	binary.LittleEndian.PutUint32(awgResp[8:12], 0xAABBCCDD) // echoed receiver_index
	awgUpd, doneAWG := awg.Feed(pkganalyzer.DirServerToClient, awgResp)
	if !doneAWG || awgUpd == nil || !awgUpd.Props.Bool("detected") || awgUpd.Props.String("variant") != "amneziawg" {
		t.Fatalf("AmneziaWG handshake not detected: done=%v upd=%+v", doneAWG, awgUpd)
	}

	// 11. Anti-FP: Binary game accelerator / P2P packet starting with 0x05 0x01 0x00 must NOT trip SOCKS5.
	fakeSocks := (&classic.SOCKSAnalyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow: protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("120.46.10.10"), DstPort: 5438},
	})
	if u, d := fakeSocks.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte{0x05, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef}); !d || u != nil {
		t.Fatalf("Binary payload with trailing junk falsely tripped SOCKS5: done=%v upd=%+v", d, u)
	}
	fakeSocks2 := (&classic.SOCKSAnalyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow: protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("120.46.10.10"), DstPort: 5438},
	})
	_, _ = fakeSocks2.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte{0x05, 0x01, 0x00})
	if u, d := fakeSocks2.Feed(pkganalyzer.DirServerToClient, false, false, 0, []byte{0x05, 0x02, 0x99, 0x88}); !d || u != nil {
		t.Fatalf("Non-RFC1928 server reply falsely tripped SOCKS5: done=%v upd=%+v", d, u)
	}

	// 12. Anti-FP: 2-factor commercial game accelerator domestic relay correlation (Leigod/UU)
	//     exempts domestic CN relays while keeping overseas REALITY VPS 100% detected!
	gamerIP := net.ParseIP("192.168.1.60")
	hub.RecordClientAccelerator(gamerIP, "leigod", time.Now())
	cnRelayIP := net.ParseIP("157.148.10.10")
	gaRelay := (&gameaccel.Analyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: gamerIP, DstIP: cnRelayIP, DstPort: 7694},
		Intel: hub,
	})
	salPkt := make([]byte, 1250)
	_, _ = rand.Read(salPkt)
	salPkt[0] = 0xAA
	if u, _ := gaRelay.Feed(pkganalyzer.DirClientToServer, salPkt); u == nil || !u.Props.Bool("detected") || u.Props.String("vendor") != "leigod_relay" {
		t.Fatalf("Expected leigod_relay classification in game_accel, got %+v", u)
	}
	hyRelay := (&hysteria2.Analyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: gamerIP, DstIP: cnRelayIP, DstPort: 7694},
		Intel: hub,
	})
	if u, d := hyRelay.Feed(pkganalyzer.DirClientToServer, salPkt); !d || u == nil || u.Props.Bool("detected") {
		t.Fatalf("Leigod domestic CN relay falsely triggered Hysteria2: done=%v upd=%+v", d, u)
	}
	ufetRelay := (&fet.UDPAnalyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: gamerIP, DstIP: net.ParseIP("182.50.10.10"), DstPort: 8081},
		Intel: hub,
	})
	if u, d := ufetRelay.Feed(pkganalyzer.DirClientToServer, salPkt); !d || u == nil || u.Props.Bool("yes") {
		t.Fatalf("UU domestic CN relay falsely triggered UDP-FET: done=%v upd=%+v", d, u)
	}
	// Security invariant: overseas VPS REALITY MUST remain 100% detected even during active Leigod/UU session!
	realSt := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: gamerIP, DstIP: vpsIP, DstPort: 443},
		Intel: hub,
	})
	if u, _ := realSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, buildTLS13ClientHello("fastcdn.hoyoverse.com", []string{"h2"}, true)); u == nil || !u.Props.Bool("detected") {
		t.Fatalf("Security regression: REALITY on overseas VPS bypassed while game accelerator active: %+v", u)
	}

	// 13. Anti-FP: BGP (:179 & 16x 0xFF), BitTorrent TCP, BEP-15 UDP tracker, and BitTorrent DHT.
	bgpPkt := append(bytes.Repeat([]byte{0xff}, 16), make([]byte, 64)...)
	if m := fet.AnalyzeTCP(bgpPkt); m.IsFullyEncrypted {
		t.Fatalf("BGP marker falsely flagged as TCP FET: %+v", m)
	}
	btTCP := append([]byte{19}, []byte("BitTorrent protocol")...)
	btTCP = append(btTCP, make([]byte, 48)...)
	if m := fet.AnalyzeTCP(btTCP); m.IsFullyEncrypted {
		t.Fatalf("BitTorrent TCP handshake falsely flagged as TCP FET: %+v", m)
	}
	bep15 := append([]byte{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80}, make([]byte, 48)...)
	if m := fet.AnalyzeUDP(bep15); m.IsFullyEncrypted {
		t.Fatalf("BitTorrent BEP-15 UDP tracker falsely flagged as UDP FET: %+v", m)
	}
	dht := append([]byte("d1:ad2:id20:"), make([]byte, 48)...)
	if m := fet.AnalyzeUDP(dht); m.IsFullyEncrypted {
		t.Fatalf("BitTorrent DHT KRPC falsely flagged as UDP FET: %+v", m)
	}

	// 14. Anti-FP: Standard RFC 9000 QUIC Handshake + 1-RTT mixed on UDP:443 (Fixed Bit 0x40 set)
	//     must NEVER trigger Hysteria 2 Salamander!
	hyQuic443 := (&hysteria2.Analyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: gamerIP, DstIP: net.ParseIP("218.60.57.200"), DstPort: 443},
		Intel: hub,
	})
	qHs, q1rttA, q1rttB := make([]byte, 1250), make([]byte, 1250), make([]byte, 1250)
	_, _ = rand.Read(qHs)
	_, _ = rand.Read(q1rttA)
	_, _ = rand.Read(q1rttB)
	qHs[0] = 0xE0 | (qHs[0] & 0x0F)    // QUIC Long Header Handshake (Fixed Bit 0x40 set)
	binary.BigEndian.PutUint32(qHs[1:5], 0x00000001)
	q1rttA[0] = 0x40 | (q1rttA[0] & 0x3F) // QUIC 1-RTT Short Header (Fixed Bit 0x40 set)
	q1rttB[0] = 0x40 | (q1rttB[0] & 0x3F)
	var hyUpd *protocol.PropUpdate
	var hyDone bool
	for _, p := range []struct {
		dir pkganalyzer.Direction
		b   []byte
	}{
		{pkganalyzer.DirServerToClient, qHs},
		{pkganalyzer.DirClientToServer, q1rttA},
		{pkganalyzer.DirServerToClient, q1rttB},
		{pkganalyzer.DirClientToServer, q1rttA},
		{pkganalyzer.DirServerToClient, q1rttB},
		{pkganalyzer.DirClientToServer, q1rttA},
	} {
		hyUpd, hyDone = hyQuic443.Feed(p.dir, p.b)
		if hyDone {
			break
		}
	}
	if !hyDone || hyUpd == nil || hyUpd.Props.Bool("detected") {
		t.Fatalf("RFC 9000 QUIC Handshake+1RTT on UDP:443 falsely triggered Hysteria2 Salamander: done=%v upd=%+v", hyDone, hyUpd)
	}

	// 15. Anti-FP: Public DoH resolver (223.5.5.5:443) must NOT trigger Trojan TLS-in-TLS.
	trDoH := (&trojan.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: gamerIP, DstIP: net.ParseIP("223.5.5.5"), DstPort: 443},
		Intel: hub,
	})
	if u, d := trDoH.Feed(pkganalyzer.DirClientToServer, true, false, 0, buildTLS13ClientHello("dns.alidns.com", []string{"h2"}, true)); !d || u != nil {
		t.Fatalf("Public DoH resolver 223.5.5.5 must be exempted from Trojan: done=%v upd=%+v", d, u)
	}
}

func TestAntiEvasionSplitTrojanAnyTLSAndBoundedWireGuard(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	vpsIP := net.ParseIP("198.51.100.77")

	// 1. Trojan 2-byte split TCP ClientHello evasion must still detect TLS-in-TLS!
	ch := buildTLS13ClientHello("trojan.vps.example", []string{"h2"}, true)
	trSplit := (&trojan.Analyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: vpsIP, DstPort: 443}, Intel: hub})
	if _, d := trSplit.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch[:2]); d {
		t.Fatalf("Trojan gave up prematurely on 2-byte split ClientHello")
	}
	if _, d := trSplit.Feed(pkganalyzer.DirClientToServer, false, false, 0, ch[2:5]); d {
		t.Fatalf("Trojan gave up prematurely on remaining ClientHello header")
	}
	trSplit.Feed(pkganalyzer.DirClientToServer, false, false, 0, ch[5:])
	trSplit.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(120))
	trSplit.Feed(pkganalyzer.DirClientToServer, false, false, 0, append([]byte{20, 3, 3, 0, 1, 1}, makeTLSAppData(53)...))
	trSplit.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(600))
	trSplit.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(3000))
	trSplit.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(90))
	if u, d := trSplit.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(320)); !d || u == nil || !u.Props.Bool("detected") {
		t.Fatalf("Split ClientHello Trojan TLS-in-TLS was missed: done=%v upd=%+v", d, u)
	}

	// 2. AnyTLS ApplicationData records split across TCP segments must still detect padded burst!
	hub.RecordDNS("vps-origin.example", []net.IP{vpsIP}, 300)
	anySt := (&anytls.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.20"), DstIP: vpsIP, DstPort: 10443},
		Intel: hub,
	})
	anySt.Feed(pkganalyzer.DirClientToServer, true, false, 0, buildTLS13ClientHello("www.real-site.example", []string{"h2"}, true))
	sRec1 := makeTLSAppData(220)
	sRec2 := makeTLSAppData(410)
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, sRec1[:3])
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, sRec1[3:])
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, sRec2[:100])
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, sRec2[100:])
	cFin := makeTLSAppData(64)
	cPad1 := makeTLSAppData(480)
	cPad2 := makeTLSAppData(720)
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, cFin)
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, cPad1[:50])
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, cPad1[50:])
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, cPad2[:200])
	if u, d := anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, cPad2[200:]); !d || u == nil || !u.Props.Bool("detected") {
		t.Fatalf("Segmented AnyTLS padded burst was missed: done=%v upd=%+v", d, u)
	}

	// 3. WireGuard analyzer must have a bounded ByteLimit (<=32KB for AmneziaWG Jc junk tolerance) and return done=true on response/data.
	wgAn := &vpn.WireGuardAnalyzer{}
	if wgAn.ByteLimit() <= 0 || wgAn.ByteLimit() > 32768 {
		t.Fatalf("expected bounded WireGuard ByteLimit, got %d", wgAn.ByteLimit())
	}
	wgSt := wgAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{DstIP: vpsIP, DstPort: 51820}})
	initPkt := make([]byte, 148)
	initPkt[0] = 1
	binary.LittleEndian.PutUint32(initPkt[4:8], 0x11223344)
	uInit, doneInit := wgSt.Feed(pkganalyzer.DirClientToServer, initPkt)
	if uInit == nil || !uInit.Props.Bool("detected") || doneInit {
		t.Fatalf("expected WireGuard init detected with done=false (awaiting response index match), got done=%v upd=%+v", doneInit, uInit)
	}
	respPkt := make([]byte, 92)
	respPkt[0] = 2
	binary.LittleEndian.PutUint32(respPkt[4:8], 0x55667788)
	binary.LittleEndian.PutUint32(respPkt[8:12], 0x11223344)
	uResp, doneResp := wgSt.Feed(pkganalyzer.DirServerToClient, respPkt)
	if uResp == nil || !uResp.Props.Bool("detected") || !uResp.Props.Bool("index_matched") || !doneResp {
		t.Fatalf("expected WireGuard response detected + index_matched + done=true, got done=%v upd=%+v", doneResp, uResp)
	}
}
