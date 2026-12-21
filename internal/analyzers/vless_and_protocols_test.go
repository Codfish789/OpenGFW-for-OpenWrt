// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package analyzers_test

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/anytls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/hysteria2"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/proxyext"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/reality"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/trojan"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tuic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vless"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vpn"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func buildRawVLESSXUDPPacket(cmd byte, addrType byte, domain string, port uint16, addonFlow string) []byte {
	var b []byte
	b = append(b, 0x00) // VLESS version 0
	// Valid RFC 4122 UUIDv4 (version=4 at byte 6, variant=10 at byte 8).
	uuid := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	b = append(b, uuid...)
	if addonFlow != "" {
		// Protobuf field 1 (string Flow): tag=0x0a, len, string bytes.
		addon := append([]byte{0x0a, byte(len(addonFlow))}, []byte(addonFlow)...)
		b = append(b, byte(len(addon)))
		b = append(b, addon...)
	} else {
		b = append(b, 0x00)
	}
	b = append(b, cmd)
	if cmd != 0x03 {
		// Standard VLESS TCP/UDP target address right in header.
		b = binary.BigEndian.AppendUint16(b, port)
		b = append(b, addrType)
		if addrType == 0x01 {
			b = append(b, 1, 1, 1, 1)
		} else {
			b = append(b, byte(len(domain)))
			b = append(b, []byte(domain)...)
		}
		b = append(b, []byte("payload-bytes")...)
		return b
	}
	// VLESS XUDP Mux (cmd=0x03) per xray-core common/mux/frame.go:
	// [2B MetaLen] [2B SessionID] [1B StatusNew=0x01] [1B OptData=0x01] [1B NetUDP=0x02] [2B Port] [1B AddrType] [Addr]
	// followed by [2B PayloadLen] [Payload]
	var meta []byte
	meta = binary.BigEndian.AppendUint16(meta, 1) // Session ID 1
	meta = append(meta, 0x01)                      // StatusNew
	meta = append(meta, 0x01)                      // OptionData
	meta = append(meta, 0x02)                      // NetworkType UDP
	meta = binary.BigEndian.AppendUint16(meta, port)
	meta = append(meta, addrType)
	if addrType == 0x01 {
		meta = append(meta, 8, 8, 8, 8)
	} else {
		meta = append(meta, byte(len(domain)))
		meta = append(meta, []byte(domain)...)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(meta)))
	b = append(b, meta...)
	payload := []byte("xudp-dns-or-quic-datagram")
	b = binary.BigEndian.AppendUint16(b, uint16(len(payload)))
	b = append(b, payload...)
	return b
}

func buildTLS13ClientHelloWithECH(sni string, withECH bool, withPSK bool) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02) // TLS 1.3 ciphers
	body = append(body, 0x01, 0x00)

	var exts []byte
	// SNI
	sniB := []byte(sni)
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(5+len(sniB)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(3+len(sniB)))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniB)))
	exts = append(exts, sniB...)
	// supported_versions (TLS 1.3)
	exts = binary.BigEndian.AppendUint16(exts, 0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 3)
	exts = append(exts, 0x02, 0x03, 0x04)
	if withECH {
		exts = binary.BigEndian.AppendUint16(exts, 0xfe0d)
		exts = binary.BigEndian.AppendUint16(exts, 4)
		exts = append(exts, 0x00, 0x00, 0x00, 0x01)
	}
	if withPSK {
		exts = binary.BigEndian.AppendUint16(exts, 0x0029)
		exts = binary.BigEndian.AppendUint16(exts, 4)
		exts = append(exts, 0x00, 0x02, 0xaa, 0xbb)
	}

	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1], hs[2], hs[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(hs[4:], body)
	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildSimpleObfsTLSClientHello(sni string, ticketSize int) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, 0x00, 0x04, 0xc0, 0x2f, 0xc0, 0x30)
	body = append(body, 0x01, 0x00)

	var exts []byte
	// Extension 1: SNI
	sniB := []byte(sni)
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(5+len(sniB)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(3+len(sniB)))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniB)))
	exts = append(exts, sniB...)
	// Extension 2: SessionTicket carrying high-entropy Shadowsocks payload
	ticket := make([]byte, ticketSize)
	_, _ = rand.Read(ticket)
	exts = binary.BigEndian.AppendUint16(exts, 0x0023)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(ticket)))
	exts = append(exts, ticket...)
	// Extension 3: EC point formats (NO signature_algorithms, NO supported_versions, NO key_share)
	exts = binary.BigEndian.AppendUint16(exts, 0x000b)
	exts = binary.BigEndian.AppendUint16(exts, 2)
	exts = append(exts, 0x01, 0x00)

	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1], hs[2], hs[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(hs[4:], body)
	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildDNSQueryPacket(txID uint16, qname string, qtype uint16) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, txID)
	b = binary.BigEndian.AppendUint16(b, 0x0100) // Standard query, RD=1
	b = binary.BigEndian.AppendUint16(b, 1)      // QDCOUNT=1
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	start := 0
	for i := 0; i <= len(qname); i++ {
		if i == len(qname) || qname[i] == '.' {
			lbl := qname[start:i]
			if len(lbl) > 0 {
				b = append(b, byte(len(lbl)))
				b = append(b, []byte(lbl)...)
			}
			start = i + 1
		}
	}
	b = append(b, 0x00)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	return b
}

func TestVLESSXUDPAllTransports(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.50")
	vpsIP := net.ParseIP("198.51.100.88")

	// 1. Raw VLESS + XUDP (cmd=0x03) over TCP -> deterministic 0-FP detection!
	va := &vless.Analyzer{}
	rawXUDP := buildRawVLESSXUDPPacket(0x03, 0x02, "dns.google", 53, "")
	st := va.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 10086}, Intel: hub})
	upd, done := st.Feed(pkganalyzer.DirClientToServer, true, false, 0, rawXUDP)
	if !done || upd == nil || !upd.Props.Bool("detected") || !upd.Props.Bool("xudp") {
		t.Fatalf("raw VLESS+XUDP not detected: done=%v upd=%+v", done, upd)
	}

	// 2. Raw VLESS + TCP + Vision protobuf Addons (xtls-rprx-vision) -> detected!
	rawVision := buildRawVLESSXUDPPacket(0x01, 0x02, "www.google.com", 443, "xtls-rprx-vision")
	stV := va.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 8443}, Intel: hub})
	updV, doneV := stV.Feed(pkganalyzer.DirClientToServer, true, false, 0, rawVision)
	if !doneV || updV == nil || !updV.Props.Bool("detected") || updV.Props.String("flow") != "xtls-rprx-vision" {
		t.Fatalf("raw VLESS+Vision not detected: done=%v upd=%+v", doneV, updV)
	}

	// 3. Encrypted VLESS + TLS + XTLS-Vision padding transition (via SharedFlowState)!
	hub.RecordDNS("my-vps.example", []net.IP{vpsIP}, 300)
	shared := &pkganalyzer.SharedFlowState{}
	ctxTLS := pkganalyzer.Context{
		Flow:   protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, SrcPort: 50001, DstPort: 443},
		Intel:  hub,
		Shared: shared,
	}
	tlsSt := (&tlsanalyzer.Analyzer{}).NewTCPStream(ctxTLS)
	vSt := va.NewTCPStream(ctxTLS)
	ch := buildTLS13ClientHello("my-vps.example", []string{"h2"}, true)
	sid := ch[5+4+2+32+1 : 5+4+2+32+1+32]
	sh := append(buildTLS13ServerHelloRecord(sid), makeTLSAppData(1800)...)
	feedPair := func(dir pkganalyzer.Direction, data []byte) (*protocol.PropUpdate, bool) {
		_, _ = tlsSt.Feed(dir, false, false, 0, data)
		return vSt.Feed(dir, false, false, 0, data)
	}
	feedPair(pkganalyzer.DirClientToServer, ch)
	feedPair(pkganalyzer.DirServerToClient, sh)
	feedPair(pkganalyzer.DirClientToServer, makeTLSAppData(53))
	// Vision padded records (900..1500B), then abrupt transition to small inner TLS records + bidirectional flips
	var lastUpd *protocol.PropUpdate
	var lastDone bool
	visionSeq := []struct {
		dir pkganalyzer.Direction
		n   int
	}{
		{pkganalyzer.DirClientToServer, 1120},
		{pkganalyzer.DirClientToServer, 1280},
		{pkganalyzer.DirServerToClient, 1340},
		{pkganalyzer.DirClientToServer, 1060},
		{pkganalyzer.DirServerToClient, 1190},
		{pkganalyzer.DirClientToServer, 240},
		{pkganalyzer.DirServerToClient, 190},
		{pkganalyzer.DirClientToServer, 310},
		{pkganalyzer.DirServerToClient, 260},
	}
	for _, s := range visionSeq {
		if u, d := feedPair(s.dir, makeTLSAppData(s.n)); u != nil {
			lastUpd = u
			lastDone = d
			if d {
				break
			}
		}
	}
	if !lastDone || lastUpd == nil || !lastUpd.Props.Bool("detected") {
		t.Fatalf("VLESS+TLS+Vision not detected: done=%v upd=%+v", lastDone, lastUpd)
	}

	// 4. Encrypted VLESS + TLS + XUDP multiplexed datagram cluster on port 443 with own domain!
	//    Flow 1 establishes endpoint signal; Flow 2 fuses multi-flow XUDP signal to confirmed!
	xudpIP := net.ParseIP("198.51.100.89")
	hub.RecordDNS("xudp-node.example", []net.IP{xudpIP}, 300)
	var xudpDetected bool
	for flowIdx := 0; flowIdx < 2; flowIdx++ {
		shState := &pkganalyzer.SharedFlowState{}
		ctx := pkganalyzer.Context{
			Flow:   protocol.FlowMeta{SrcIP: srcIP, DstIP: xudpIP, SrcPort: uint16(51000 + flowIdx), DstPort: 443},
			Intel:  hub,
			Shared: shState,
		}
		tSt := (&tlsanalyzer.Analyzer{}).NewTCPStream(ctx)
		vlSt := va.NewTCPStream(ctx)
		chX := buildTLS13ClientHello("xudp-node.example", []string{"h2"}, true)
		sidX := chX[5+4+2+32+1 : 5+4+2+32+1+32]
		shX := append(buildTLS13ServerHelloRecord(sidX), makeTLSAppData(2200)...)
		tSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, chX)
		vlSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, chX)
		tSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, shX)
		vlSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, shX)
		tSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
		vlSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
		// Multiplexed UDP-in-TLS: small DNS/STUN (75..140B) + large QUIC/media datagrams (1240..1380B) with rapid flips!
		xudpSeq := []struct {
			dir pkganalyzer.Direction
			n   int
		}{
			{pkganalyzer.DirClientToServer, 82},
			{pkganalyzer.DirServerToClient, 118},
			{pkganalyzer.DirClientToServer, 1260},
			{pkganalyzer.DirServerToClient, 1310},
			{pkganalyzer.DirClientToServer, 96},
			{pkganalyzer.DirServerToClient, 128},
			{pkganalyzer.DirClientToServer, 1340},
			{pkganalyzer.DirServerToClient, 1290},
			{pkganalyzer.DirClientToServer, 110},
			{pkganalyzer.DirServerToClient, 145},
			{pkganalyzer.DirClientToServer, 1280},
			{pkganalyzer.DirServerToClient, 1320},
		}
		for _, rec := range xudpSeq {
			b := makeTLSAppData(rec.n)
			tSt.Feed(rec.dir, false, false, 0, b)
			if u, _ := vlSt.Feed(rec.dir, false, false, 0, b); u != nil && u.Props.Bool("detected") && u.Props.Bool("xudp") {
				xudpDetected = true
			}
		}
	}
	if !xudpDetected {
		t.Fatalf("Encrypted VLESS+TLS+XUDP multiplexed stream on port 443 was not detected")
	}

	// 5. VLESS + mKCP (large-MTU high-entropy raw KCP must NOT be whitelisted as game_accel and MUST trigger vless mKCP!)
	mkcpPkts := make([][]byte, 3)
	for i := range mkcpPkts {
		p := make([]byte, 1240)
		_, _ = rand.Read(p)
		binary.LittleEndian.PutUint32(p[0:4], 0x11223344) // conv
		p[4] = 81                                        // IKCP_CMD_PUSH
		p[5] = 0                                         // frg
		binary.LittleEndian.PutUint16(p[6:8], 128)       // wnd
		binary.LittleEndian.PutUint32(p[20:24], uint32(len(p)-24))
		mkcpPkts[i] = p
	}
	gaSt := (&gameaccel.Analyzer{}).NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 20001}, Intel: hub})
	if uGA, _ := gaSt.Feed(pkganalyzer.DirClientToServer, mkcpPkts[0]); uGA != nil && uGA.Props.Bool("detected") {
		t.Fatalf("large-MTU high-entropy overseas proxy mKCP must NOT be exempted as game_accel: %+v", uGA)
	}
	mkcpSt := va.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 20001}, Intel: hub})
	var mkcpHit bool
	for _, p := range mkcpPkts {
		if u, d := mkcpSt.Feed(pkganalyzer.DirClientToServer, p); d && u != nil && u.Props.Bool("detected") {
			mkcpHit = true
			break
		}
	}
	if !mkcpHit {
		t.Fatalf("VLESS+mKCP large-MTU encrypted KCP was not detected")
	}

	// 6. VLESS + mKCP wechat-video fake header (V2Ray fixed signature [0xa1 0x08] + [6:12]=00 10 11 18 30 22) -> detected,
	//    while plain real WeChat video packets without V2Ray's fixed bytes must NOT false-positive!
	realWxSt := va.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 20003}, Intel: hub})
	for i := 0; i < 3; i++ {
		p := make([]byte, 900)
		_, _ = rand.Read(p)
		p[0], p[1] = 0xa1, 0x08
		p[6] = 0xFF
		if u, _ := realWxSt.Feed(pkganalyzer.DirClientToServer, p); u != nil && u.Props.Bool("detected") {
			t.Fatalf("real WeChat video packet without V2Ray fixed bytes falsely triggered vless_mkcp_wechat: %+v", u)
		}
	}
	wxSt := va.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 20002}, Intel: hub})
	var wxHit bool
	for i := 0; i < 3; i++ {
		p := make([]byte, 900)
		_, _ = rand.Read(p)
		p[0], p[1] = 0xa1, 0x08
		copy(p[6:12], []byte{0x00, 0x10, 0x11, 0x18, 0x30, 0x22})
		if u, d := wxSt.Feed(pkganalyzer.DirClientToServer, p); d && u != nil && u.Props.Bool("detected") {
			wxHit = true
			break
		}
	}
	if !wxHit {
		t.Fatalf("VLESS+mKCP wechat-video header obfuscation was not detected")
	}
}

func TestREALITYForgedCertFlightAndECHAntiFP(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.50")

	// 1. VLESS+REALITY+XUDP on port 443 with SNIBareIP + forged 520B Ed25519 Server Cert Flight -> detected!
	vps443 := net.ParseIP("198.51.100.144")
	ch := buildTLS13ClientHello("www.microsoft.com", []string{"h2"}, true)
	sid := ch[5+4+2+32+1 : 5+4+2+32+1+32]
	shWithSmallCert := append(buildTLS13ServerHelloRecord(sid), makeTLSAppData(520)...)

	rSt := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: vps443, DstPort: 443},
		Intel: hub,
	})
	_, done1 := rSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	if done1 {
		t.Fatalf("REALITY port-443 bare-IP flow should stay open for ServerHello cert-flight check")
	}
	_, done2 := rSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, shWithSmallCert)
	if done2 {
		t.Fatalf("REALITY Stage 2 must defer scoring until Stage 3 client turn confirms complete server cert flight")
	}
	u3, done3 := rSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
	if !done3 || u3 == nil || !u3.Props.Bool("detected") || u3.Props.String("reason") != "reality_forged_small_cert_flight" {
		t.Fatalf("REALITY port-443 forged Ed25519 cert flight missed: done=%v upd=%+v", done3, u3)
	}

	// 2. Same-cloud Azure VPS (52.123.128.14) borrowing www.microsoft.com (resolved to 20.112.52.29):
	//    DNS matched cloud_provider_microsoft, yet forged 480B cert flight exposes REALITY!
	hub.RecordDNS("www.microsoft.com", []net.IP{net.ParseIP("20.112.52.29")}, 300)
	azureVPS := net.ParseIP("52.123.128.14")
	rAzure := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: azureVPS, DstPort: 443},
		Intel: hub,
	})
	_, _ = rAzure.Feed(pkganalyzer.DirClientToServer, true, false, 0, ch)
	_, _ = rAzure.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(buildTLS13ServerHelloRecord(sid), makeTLSAppData(480)...))
	uAz, dAz := rAzure.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
	if !dAz || uAz == nil || !uAz.Props.Bool("detected") {
		t.Fatalf("Same-cloud Azure VPS REALITY forged cert flight missed: done=%v upd=%+v", dAz, uAz)
	}

	// 3. Anti-FP: TLS 1.3 PSK session resumption (0x0029) with small Server AppData MUST NOT trigger REALITY!
	chPSK := buildTLS13ClientHelloWithECH("www.microsoft.com", false, true)
	sidPSK := chPSK[5+4+2+32+1 : 5+4+2+32+1+32]
	rPSK := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: azureVPS, DstPort: 443},
		Intel: hub,
	})
	_, _ = rPSK.Feed(pkganalyzer.DirClientToServer, true, false, 0, chPSK)
	_, _ = rPSK.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(buildTLS13ServerHelloRecord(sidPSK), makeTLSAppData(240)...))
	uPSK, _ := rPSK.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
	if uPSK != nil && uPSK.Props.Bool("detected") {
		t.Fatalf("TLS 1.3 PSK resumption falsely triggered REALITY: upd=%+v", uPSK)
	}

	// 4. Anti-FP: ECH (Encrypted Client Hello, ext 0xfe0d) outer SNI on a genuine CDN IP MUST NOT trigger REALITY!
	//    (Meanwhile, an arbitrary private VPS spoofing cloudflare-ech.com MUST NOT receive ECH exemption.)
	cfCDN := net.ParseIP("104.18.20.30")
	chECH := buildTLS13ClientHelloWithECH("cloudflare-ech.com", true, false)
	rECH := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: cfCDN, DstPort: 443},
		Intel: hub,
	})
	uECH, dECH := rECH.Feed(pkganalyzer.DirClientToServer, true, false, 0, chECH)
	if !dECH || uECH == nil || uECH.Props.Bool("detected") || !uECH.Props.Bool("ech") {
		t.Fatalf("ECH outer SNI on genuine CDN falsely triggered REALITY: done=%v upd=%+v", dECH, uECH)
	}

	// 5. Anti-FP (GPT audit 65/65 direct-HTTPS regression):
	//    Ordinary TLS 1.3 HTTPS server with compact 420B ECDSA/Ed25519 cert flight and NO observed DNS
	//    (SNIBareIP) MUST NOT be promoted to detected=true (audit/suspect only, never auto-blocked).
	directHTTPSIP := net.ParseIP("198.51.100.188")
	chDirect := buildTLS13ClientHello("portal.company.example", []string{"h2"}, true)
	sidDirect := chDirect[5+4+2+32+1 : 5+4+2+32+1+32]
	rDirect := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: directHTTPSIP, DstPort: 443},
		Intel: hub,
	})
	_, _ = rDirect.Feed(pkganalyzer.DirClientToServer, true, false, 0, chDirect)
	_, _ = rDirect.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(buildTLS13ServerHelloRecord(sidDirect), makeTLSAppData(420)...))
	uDir, _ := rDirect.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
	if uDir == nil {
		t.Fatalf("expected non-nil update for direct HTTPS flow")
	}
	if uDir.Props.Bool("detected") {
		t.Fatalf("direct HTTPS with unobserved DNS + compact cert flight falsely triggered REALITY detected=true: %+v", uDir.Props)
	}
	if !uDir.Props.Bool("no_dns_observed") || uDir.Props.Bool("sni_mismatch") {
		t.Fatalf("expected no_dns_observed=true and sni_mismatch=false, got %+v", uDir.Props)
	}

	// 6. Client-scoped DNS resolution (untrusted external resolver with matched query) MUST make
	//    REALITY recognize that client's SNI as SNIConsistent without leaking to another client!
	clientA := net.ParseIP("192.168.1.61")
	clientB := net.ParseIP("192.168.1.62")
	scopedIP := net.ParseIP("198.51.100.189")
	hub.RecordDNSObservation(pkgintel.DNSObservation{
		Domain:       "app.internal-partner.example",
		IPs:          []net.IP{scopedIP},
		TTL:          5 * time.Minute,
		ClientIP:     clientA,
		ResolverIP:   net.ParseIP("8.8.8.8"),
		Trusted:      false,
		QueryMatched: true,
	})
	chScoped := buildTLS13ClientHello("app.internal-partner.example", []string{"h2"}, true)
	rClientA := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientA, DstIP: scopedIP, DstPort: 443},
		Intel: hub,
	})
	uA, dA := rClientA.Feed(pkganalyzer.DirClientToServer, true, false, 0, chScoped)
	if !dA || uA == nil || uA.Props.Bool("detected") || uA.Props.String("sni_consistency") != string(pkgintel.SNIConsistent) {
		t.Fatalf("clientA with matched client-scoped DNS should be SNIConsistent: done=%v upd=%+v", dA, uA)
	}
	// clientB (who never resolved scopedIP) must NOT inherit clientA's untrusted DNS record.
	if consB, _ := hub.VerifySNIConsistencyForClient("app.internal-partner.example", scopedIP, clientB); consB == pkgintel.SNIConsistent {
		t.Fatalf("clientB leaked clientA's untrusted client-scoped DNS entry!")
	}
	// Confirmed domain conflict (clientA resolved scopedIP as app.internal-partner.example, then spoofed news.other.example) -> DETECTED!
	chSpoof := buildTLS13ClientHello("news.other.example", []string{"h2"}, true)
	rSpoof := (&reality.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: clientA, DstIP: scopedIP, DstPort: 443},
		Intel: hub,
	})
	uSp, dSp := rSpoof.Feed(pkganalyzer.DirClientToServer, true, false, 0, chSpoof)
	if !dSp || uSp == nil || !uSp.Props.Bool("detected") || !uSp.Props.Bool("sni_mismatch") {
		t.Fatalf("confirmed client-scoped SNI mismatch should trigger REALITY detected=true: done=%v upd=%+v", dSp, uSp)
	}
}

func TestPostQuantumFragmentedQUICAndTrojanSlidingWindow(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.50")
	vpsIP := net.ParseIP("198.51.100.90")

	// 1. Out-of-order QUIC CryptoReassembler hole tracking test:
	var cr quic.CryptoReassembler
	sampleCH := buildTLS13ClientHello("pq-quic.example", []string{"h3"}, true)[5:] // strip 5B TLS record hdr -> handshake msg
	cr.Insert(40, sampleCH[40:])
	if cr.ContiguousLen() != 0 {
		t.Fatalf("expected ContiguousLen=0 with hole at offset 0, got %d", cr.ContiguousLen())
	}
	if _, ok := cr.TryClientHello(); ok {
		t.Fatalf("TryClientHello must not succeed while offset 0..40 is missing")
	}
	cr.Insert(0, sampleCH[:40])
	if cr.ContiguousLen() != len(sampleCH) {
		t.Fatalf("expected ContiguousLen=%d after filling hole, got %d", len(sampleCH), cr.ContiguousLen())
	}
	if info, ok := cr.TryClientHello(); !ok || info.SNI != "pq-quic.example" {
		t.Fatalf("TryClientHello failed after out-of-order stitch: ok=%v sni=%q", ok, info.SNI)
	}

	// 2. Post-Quantum 2-packet fragmented QUIC Initial MUST NOT fall back to Salamander UDP-FET!
	//    Construct a valid QUIC v1 Initial whose CRYPTO frame is truncated (simulating PQ ML-KEM packet #1)
	//    and verify hysteria2 recognizes InitialDecrypted instead of false-flagging Salamander on a legitimate site!
	googleIP := net.ParseIP("142.250.190.46")
	hub.RecordDNS("www.google.com", []net.IP{googleIP}, 300)
	fullInit := buildQUICv1Initial([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}, "www.google.com", []string{"h3"})
	sharedQ := &pkganalyzer.SharedFlowState{}
	ctxQ := pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: googleIP, DstPort: 443}, Intel: hub, Shared: sharedQ}
	qSt := (&quic.Analyzer{}).NewUDPStream(ctxQ)
	hySt := (&hysteria2.Analyzer{}).NewUDPStream(ctxQ)
	_, _ = qSt.Feed(pkganalyzer.DirClientToServer, fullInit)
	uHy, _ := hySt.Feed(pkganalyzer.DirClientToServer, fullInit)
	if !sharedQ.QUIC.InitialDecrypted || !sharedQ.QUIC.ClientHelloParsed {
		t.Fatalf("Stage-1 QUIC failed to populate SharedQUICState: %+v", sharedQ.QUIC)
	}
	if uHy != nil && uHy.Props.Bool("detected") {
		t.Fatalf("Legitimate QUIC HTTP/3 to Google falsely triggered Hysteria 2: %+v", uHy)
	}

	// 3. Trojan with TLS 1.3 NewSessionTicket burst + delayed inner handshake across sliding window!
	trSt := (&trojan.Analyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 443}, Intel: hub})
	chT := buildTLS13ClientHello("trojan-nst.example", []string{"h2"}, true)
	sidT := chT[5+4+2+32+1 : 5+4+2+32+1+32]
	trSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, chT)
	trSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(buildTLS13ServerHelloRecord(sidT), makeTLSAppData(1200)...))
	trSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53)) // Finished
	// Server sends 2 TLS 1.3 NewSessionTicket records (must be skipped without corrupting turns!)
	trSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(210))
	trSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(210))
	// Pre-tunnel HTTP/WS upgrade turn before nested TLS-in-TLS starts!
	trSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(180))
	trSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(150))
	// Now nested TLS-in-TLS 4-turn signature inside Turns 2..5:
	trSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(620))
	trSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(3100))
	trSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(95))
	uTr, dTr := trSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(340))
	if !dTr || uTr == nil || !uTr.Props.Bool("detected") {
		t.Fatalf("Trojan with NST + delayed WS inner TLS handshake missed: done=%v upd=%+v", dTr, uTr)
	}

	// 4. AnyTLS on port 443 with own domain: same-flight 3 padded client records + server padded echo!
	anyIP := net.ParseIP("198.51.100.91")
	hub.RecordDNS("anytls-own.example", []net.IP{anyIP}, 300)
	anySt := (&anytls.Analyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: anyIP, DstPort: 443}, Intel: hub})
	chA := buildTLS13ClientHello("anytls-own.example", []string{"h2"}, true)
	sidA := chA[5+4+2+32+1 : 5+4+2+32+1+32]
	anySt.Feed(pkganalyzer.DirClientToServer, true, false, 0, chA)
	anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, append(buildTLS13ServerHelloRecord(sidA), makeTLSAppData(1200)...))
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, makeTLSAppData(53))
	// Same-flight 3 padded client records
	flight := append(makeTLSAppData(420), makeTLSAppData(580)...)
	flight = append(flight, makeTLSAppData(740)...)
	anySt.Feed(pkganalyzer.DirClientToServer, false, false, 0, flight)
	uAny, dAny := anySt.Feed(pkganalyzer.DirServerToClient, false, false, 0, makeTLSAppData(650))
	if !dAny || uAny == nil || !uAny.Props.Bool("detected") {
		t.Fatalf("AnyTLS port-443 own-domain same-flight padded burst missed: done=%v upd=%+v", dAny, uAny)
	}
}

func TestMainstreamVPNAndAntiCensorshipProtocols(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.50")
	vpsIP := net.ParseIP("198.51.100.95")

	// 1. AmneziaWG with Jc=5 junk packets + S1=37 + S2=23 padding!
	wgAn := &vpn.WireGuardAnalyzer{}
	awgSt := wgAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 51821}, Intel: hub})
	for i := 0; i < 5; i++ {
		junk := make([]byte, 64+i*12)
		_, _ = rand.Read(junk)
		junk[0] = 0x99
		awgSt.Feed(pkganalyzer.DirClientToServer, junk)
	}
	s1, s2 := 37, 23
	awgInit := make([]byte, s1+148)
	_, _ = rand.Read(awgInit)
	binary.LittleEndian.PutUint32(awgInit[s1:s1+4], 0xAABBCCDD)    // custom H1
	binary.LittleEndian.PutUint32(awgInit[s1+4:s1+8], 0x42429911)  // sender_index
	awgSt.Feed(pkganalyzer.DirClientToServer, awgInit)
	awgResp := make([]byte, s2+92)
	_, _ = rand.Read(awgResp)
	binary.LittleEndian.PutUint32(awgResp[s2:s2+4], 0x11223344)    // custom H2
	binary.LittleEndian.PutUint32(awgResp[s2+8:s2+12], 0x42429911) // echoed receiver_index
	uAWG, dAWG := awgSt.Feed(pkganalyzer.DirServerToClient, awgResp)
	if !dAWG || uAWG == nil || !uAWG.Props.Bool("detected") || uAWG.Props.String("variant") != "amneziawg" {
		t.Fatalf("AmneziaWG S1=%d S2=%d Jc=5 missed: done=%v upd=%+v", s1, s2, dAWG, uAWG)
	}

	// 2. Cloudflare WARP (non-zero 3-byte client ID in p[1:4] on UDP 2408)!
	warpSt := wgAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: net.ParseIP("162.159.192.1"), DstPort: 2408}, Intel: hub})
	wInit := make([]byte, 148)
	wInit[0], wInit[1], wInit[2], wInit[3] = 1, 0x0a, 0x1b, 0x2c
	binary.LittleEndian.PutUint32(wInit[4:8], 0x778899aa)
	warpSt.Feed(pkganalyzer.DirClientToServer, wInit)
	wResp := make([]byte, 92)
	wResp[0], wResp[1], wResp[2], wResp[3] = 2, 0x0a, 0x1b, 0x2c
	binary.LittleEndian.PutUint32(wResp[8:12], 0x778899aa)
	uWarp, dWarp := warpSt.Feed(pkganalyzer.DirServerToClient, wResp)
	if !dWarp || uWarp == nil || !uWarp.Props.Bool("detected") || uWarp.Props.String("variant") != "cloudflare_warp" {
		t.Fatalf("Cloudflare WARP missed: done=%v upd=%+v", dWarp, uWarp)
	}

	// 3. Tailscale Disco magic ("TS💬"): unilateral client packet must NOT trigger detected=true;
	//    bidirectional client+server Disco with distinct 32B node keys confirms!
	tsSt := wgAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 41641}, Intel: hub})
	discoC := append([]byte{0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac}, make([]byte, 48)...)
	discoC[6] = 0x11
	if uUni, dUni := tsSt.Feed(pkganalyzer.DirClientToServer, discoC); dUni || (uUni != nil && uUni.Props.Bool("detected")) {
		t.Fatalf("unilateral client Tailscale Disco must not emit detected=true: done=%v upd=%+v", dUni, uUni)
	}
	discoS := append([]byte{0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac}, make([]byte, 48)...)
	discoS[6] = 0x22
	uTS, dTS := tsSt.Feed(pkganalyzer.DirServerToClient, discoS)
	if !dTS || uTS == nil || !uTS.Props.Bool("detected") || uTS.Props.String("variant") != "tailscale_disco" {
		t.Fatalf("bidirectional Tailscale Disco missed: done=%v upd=%+v", dTS, uTS)
	}

	// 4. ZeroTier VL1 (80-bit bidirectional 40-bit node address swap on UDP 9993)!
	ipsecAn := &vpn.IPsecAnalyzer{}
	ztSt := ipsecAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 9993}, Intel: hub})
	ztC := make([]byte, 48)
	copy(ztC[8:13], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee})  // dst node
	copy(ztC[13:18], []byte{0x11, 0x22, 0x33, 0x44, 0x55}) // src node
	ztC[18] = 0x01                                         // hops=1
	ztSt.Feed(pkganalyzer.DirClientToServer, ztC)
	ztS := make([]byte, 48)
	copy(ztS[8:13], []byte{0x11, 0x22, 0x33, 0x44, 0x55})  // swapped
	copy(ztS[13:18], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee}) // swapped
	ztS[18] = 0x01
	uZT, dZT := ztSt.Feed(pkganalyzer.DirServerToClient, ztS)
	if !dZT || uZT == nil || !uZT.Props.Bool("detected") || uZT.Props.String("subtype") != "zerotier" {
		t.Fatalf("ZeroTier VL1 missed: done=%v upd=%+v", dZT, uZT)
	}

	// 5. OpenVPN tls-crypt-v2 (op=10, 260B WKC client packet + compact op=8 server reply)!
	ovSt := (&vpn.OpenVPNAnalyzer{}).NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 1194}, Intel: hub})
	ovC := make([]byte, 260)
	_, _ = rand.Read(ovC)
	ovC[0] = 10 << 3 // P_CONTROL_HARD_RESET_CLIENT_V3, key_id=0
	binary.BigEndian.PutUint16(ovC[len(ovC)-2:], 180)
	ovSt.Feed(pkganalyzer.DirClientToServer, ovC)
	ovS := make([]byte, 64)
	_, _ = rand.Read(ovS)
	ovS[0] = 8 << 3 // P_CONTROL_HARD_RESET_SERVER_V2, key_id=0
	uOV, dOV := ovSt.Feed(pkganalyzer.DirServerToClient, ovS)
	if !dOV || uOV == nil || !uOV.Props.Bool("detected") || !uOV.Props.Bool("tls_crypt_v2") {
		t.Fatalf("OpenVPN tls-crypt-v2 missed: done=%v upd=%+v", dOV, uOV)
	}

	// 6. Enterprise HTTP-wrapped VPNs & simple-obfs HTTP (SoftEther, SSTP, AnyConnect, Tailscale DERP, obfs-http)!
	httpCases := []struct {
		name string
		req  string
		key  string
	}{
		{"softether", "POST /vpnsvc/connect.cgi HTTP/1.1\r\nHost: vpn.example\r\nContent-Type: image/jpeg\r\n\r\n", "is_softether"},
		{"sstp", "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\nHost: vpn.example\r\n\r\n", "is_sstp"},
		{"anyconnect", "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: vpn.example\r\nX-CSTP-Version: 1\r\n\r\n", "is_anyconnect"},
		{"tailscale_derp", "GET /derp HTTP/1.1\r\nHost: derp1.tailscale.com\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n", "is_tailscale_derp"},
		{"obfs_http", "GET / HTTP/1.1\r\nHost: www.bing.com\r\nUser-Agent: curl/7.68.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 128\r\n\r\n", "is_obfs_http"},
	}
	httpAn := &classic.HTTPAnalyzer{}
	for _, tc := range httpCases {
		hs := httpAn.NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 443}})
		uH, _ := hs.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte(tc.req))
		if uH == nil || !uH.Props.Bool(tc.key) {
			t.Fatalf("HTTP VPN/obfs case %s failed (%s=false): %+v", tc.name, tc.key, uH)
		}
	}

	// 7. simple-obfs TLS (forged SessionTicket ClientHello + ServerHello+CCS+AppData without Cert)!
	obfsSt := (&proxyext.ObfsAnalyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 443}, Intel: hub})
	obfsSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, buildSimpleObfsTLSClientHello("www.bing.com", 96))
	obfsReply := append(buildTLS12ServerHelloRecord(), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	obfsReply = append(obfsReply, makeTLSAppData(80)...)
	uOb, dOb := obfsSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, obfsReply)
	if !dOb || uOb == nil || !uOb.Props.Bool("detected") {
		t.Fatalf("simple-obfs TLS missed: done=%v upd=%+v", dOb, uOb)
	}

	// 8. Tor 514-byte cell periodicity over TLS 1.3 (AEAD overhead 17B -> 531B, 1045B)!
	torSt := (&proxyext.TorAnalyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 9001}, Intel: hub})
	torCells := []struct {
		dir pkganalyzer.Direction
		n   int
	}{
		{pkganalyzer.DirClientToServer, 514 + 17},
		{pkganalyzer.DirServerToClient, 514 + 17},
		{pkganalyzer.DirClientToServer, 514*2 + 17},
		{pkganalyzer.DirServerToClient, 514 + 17},
		{pkganalyzer.DirClientToServer, 514 + 17},
		{pkganalyzer.DirServerToClient, 514*3 + 17},
	}
	var torHit bool
	for _, c := range torCells {
		if uT, dT := torSt.Feed(c.dir, false, false, 0, makeTLSAppData(c.n)); dT && uT != nil && uT.Props.Bool("detected") {
			torHit = true
			break
		}
	}
	if !torHit {
		t.Fatalf("Tor 514B cell periodicity was not detected")
	}

	// 9. Telegram MTProto Proxy FakeTLS (64-byte raw Obfuscated2 in TLS AppData)!
	mtSt := (&proxyext.MTProtoAnalyzer{}).NewTCPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 443}, Intel: hub})
	chMT := buildTLS13ClientHello("www.google.com", []string{"h2"}, true)
	sidMT := chMT[5+4+2+32+1 : 5+4+2+32+1+32]
	mtSt.Feed(pkganalyzer.DirClientToServer, true, false, 0, chMT)
	shMT := append(buildTLS13ServerHelloRecord(sidMT), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	shMT = append(shMT, makeTLSAppData(1400)...)
	mtSt.Feed(pkganalyzer.DirServerToClient, false, false, 0, shMT)
	cMT := append([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}, makeTLSAppData(64)...)
	uMT, dMT := mtSt.Feed(pkganalyzer.DirClientToServer, false, false, 0, cMT)
	if !dMT || uMT == nil || !uMT.Props.Bool("detected") {
		t.Fatalf("MTProto FakeTLS missed: done=%v upd=%+v", dMT, uMT)
	}

	// 10. DNS Tunneling (high-entropy long-label TXT burst to single tunnel zone)!
	dnsAn := &classic.DNSAnalyzer{}
	var dnsTunnelHit bool
	labels := []string{
		"a9k3m8q2z7x4p1w6v5n0b8c3f9h2j4l7r5t1y6u3e8d2g9s0",
		"k7p2w9n4b1v6c8x3z5m0q2a9s4d7f1g8h3j6l0r2t5y9u4e1",
		"m3z8x1c6v9b2n7q4w0p5a8s3d6f1g9h2j7k4l0r8t3y6u1e5",
		"q5w1e8r3t6y9u2i4o7p0a3s6d9f2g5h8j1k4l7z0x3c6v9b2",
		"z8x3c6v1b4n9m2q7w0e5r8t3y6u1i4o9p2a7s0d5f8g3h6j1",
		"f4g9h2j7k0l5z8x3c6v1b4n9m2q7w0e5r8t3y6u1i4o9p2a7",
	}
	for i, lbl := range labels {
		q := buildDNSQueryPacket(uint16(100+i), lbl+".tun.evil.example", 16) // TXT
		ds := dnsAn.NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: net.ParseIP("8.8.8.8"), DstPort: 53}, Intel: hub})
		if uD, _ := ds.Feed(pkganalyzer.DirClientToServer, q); uD != nil && uD.Props.Bool("tunnel_detected") {
			dnsTunnelHit = true
			break
		}
	}
	if !dnsTunnelHit {
		t.Fatalf("DNS tunneling (iodine/dnstt TXT burst) was not detected")
	}

	// 11. TUIC / Juicity ALPN detection!
	tuicSt := (&tuic.Analyzer{}).NewUDPStream(pkganalyzer.Context{Flow: protocol.FlowMeta{SrcIP: srcIP, DstIP: vpsIP, DstPort: 8443}, Intel: hub})
	juicInit := buildQUICv1Initial([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, "juicity.example", []string{"juicity"})
	uJ, dJ := tuicSt.Feed(pkganalyzer.DirClientToServer, juicInit)
	if !dJ || uJ == nil || !uJ.Props.Bool("detected") {
		t.Fatalf("Juicity QUIC ALPN missed: done=%v upd=%+v", dJ, uJ)
	}
}

func TestAntiFPSRTPEncryptedVideoAndUTP(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	srcIP := net.ParseIP("192.168.1.60")
	peerIP := net.ParseIP("198.51.100.120")

	// 1. 1200B high-entropy SRTP encrypted video stream (WebRTC / Zoom / Moonlight):
	//    constant 32-bit SSRC + monotonic 16-bit sequence -> MUST NOT trigger UDP FET!
	udpFet := (&fet.UDPAnalyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: peerIP, DstPort: 50004},
		Intel: hub,
	})
	var srtpBlocked bool
	for seq := uint16(1000); seq < 1005; seq++ {
		p := make([]byte, 1200)
		_, _ = rand.Read(p)
		p[0] = 0x80 // RTP v2
		p[1] = 96   // dynamic video PT
		binary.BigEndian.PutUint16(p[2:4], seq)
		binary.BigEndian.PutUint32(p[4:8], uint32(seq)*3000)
		binary.BigEndian.PutUint32(p[8:12], 0xDEADBEEF) // constant SSRC
		if u, d := udpFet.Feed(pkganalyzer.DirClientToServer, p); d && u != nil && u.Props.Bool("yes") {
			srtpBlocked = true
			break
		}
	}
	if srtpBlocked {
		t.Fatalf("High-entropy 1200B SRTP video stream falsely triggered UDP FET!")
	}

	// 2. BitTorrent uTP (BEP-29): SYN packet on packet #1 + stateful 3-packet ST_DATA stream -> MUST NOT trigger UDP FET!
	utpSyn := make([]byte, 20)
	utpSyn[0] = 0x41 // ST_SYN (4) | ver=1
	utpSyn[1] = 0x00 // ext=0
	if m := fet.AnalyzeUDP(utpSyn); m.IsFullyEncrypted {
		t.Fatalf("BitTorrent uTP SYN (BEP-29) falsely triggered UDP FET: %+v", m)
	}
	utpFet := (&fet.UDPAnalyzer{}).NewUDPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{SrcIP: srcIP, DstIP: peerIP, DstPort: 6881},
		Intel: hub,
	})
	for seq := uint16(10); seq < 14; seq++ {
		utp := make([]byte, 1200)
		_, _ = rand.Read(utp)
		utp[0] = 0x01 // ST_DATA (0) | ver=1
		utp[1] = 0x00 // ext=0
		binary.BigEndian.PutUint16(utp[2:4], 0x4321) // constant conn_id
		binary.BigEndian.PutUint16(utp[16:18], seq)  // monotonic seq_nr
		if u, d := utpFet.Feed(pkganalyzer.DirClientToServer, utp); d && u != nil && u.Props.Bool("yes") {
			t.Fatalf("Mid-stream BitTorrent uTP ST_DATA falsely triggered UDP FET: %+v", u)
		}
	}
}
