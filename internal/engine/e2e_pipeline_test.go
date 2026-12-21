// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func buildTestTCPPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, syn, ack bool, payload []byte) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
		SYN:     syn,
		ACK:     ack,
		Window:  65535,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize tcp: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func buildTLS13ClientHelloWithECH(sni string) []byte {
	var exts []byte
	// SNI extension (0x0000)
	sniB := []byte(sni)
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(5+len(sniB)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(3+len(sniB)))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniB)))
	exts = append(exts, sniB...)
	// supported_versions TLS 1.3 (0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 3)
	exts = append(exts, 2, 0x03, 0x04)
	// GREASE ECH extension (0xfe0d)
	exts = binary.BigEndian.AppendUint16(exts, 0xfe0d)
	exts = binary.BigEndian.AppendUint16(exts, 4)
	exts = append(exts, 0x00, 0x00, 0x00, 0x01)

	var body []byte
	body = append(body, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, 0x00, 0x02, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)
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

func buildCompactTLS13ServerFlight() []byte {
	// Compact ServerHello (TLS 1.3 supported_versions=0x0304) + CCS + 420B encrypted cert/Finished flight
	// mimicking modern ECDSA/X25519 direct HTTPS servers (e.g. nginx/Cloudflare/Caddy).
	var shBody []byte
	shBody = append(shBody, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	shBody = append(shBody, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	shBody = append(shBody, 32)
	shBody = append(shBody, sid...)
	shBody = append(shBody, 0x13, 0x01, 0x00) // TLS_AES_128_GCM_SHA256, comp=null
	exts := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	shBody = binary.BigEndian.AppendUint16(shBody, uint16(len(exts)))
	shBody = append(shBody, exts...)
	shHS := make([]byte, 4+len(shBody))
	shHS[0] = 0x02
	shHS[1], shHS[2], shHS[3] = byte(len(shBody)>>16), byte(len(shBody)>>8), byte(len(shBody))
	copy(shHS[4:], shBody)

	var out []byte
	out = append(out, 0x16, 0x03, 0x03)
	out = binary.BigEndian.AppendUint16(out, uint16(len(shHS)))
	out = append(out, shHS...)
	// ChangeCipherSpec
	out = append(out, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	// Encrypted Extensions + compact ECDSA Certificate + CertVerify + Finished (~420B)
	enc := make([]byte, 420)
	_, _ = rand.Read(enc)
	out = append(out, 0x17, 0x03, 0x03)
	out = binary.BigEndian.AppendUint16(out, uint16(len(enc)))
	out = append(out, enc...)
	return out
}

func makeHighEntropyUTP(pktType byte, connID, seq uint16, payloadLen int) []byte {
	b := make([]byte, 20+payloadLen)
	_, _ = rand.Read(b[20:])
	b[0] = (pktType << 4) | 0x01 // type + version=1
	b[1] = 0x00                  // ext=0
	binary.BigEndian.PutUint16(b[2:4], connID)
	binary.BigEndian.PutUint32(b[4:8], 123456)
	binary.BigEndian.PutUint32(b[8:12], 420)
	binary.BigEndian.PutUint32(b[12:16], 65536)
	binary.BigEndian.PutUint16(b[16:18], seq)
	binary.BigEndian.PutUint16(b[18:20], 100)
	return b
}

func makeHighEntropySRTP(pt byte, ssrc uint32, seq uint16, payloadLen int) []byte {
	b := make([]byte, 12+payloadLen)
	_, _ = rand.Read(b[12:])
	b[0] = 0x80 // V=2
	b[1] = pt
	binary.BigEndian.PutUint16(b[2:4], seq)
	binary.BigEndian.PutUint32(b[4:8], uint32(seq)*3000)
	binary.BigEndian.PutUint32(b[8:12], ssrc)
	return b
}

// TestE2EFullPipelineTraditionalAndBothBackends exercises the real Engine + default
// Layer-2 classifier + default Layer-3 category policy across BOTH NFQUEUE and AF_PACKET
// capability profiles, verifying:
//   - Bidirectional BitTorrent uTP -> NOT blocked (zero FP)
//   - Multi-SSRC WebRTC SRTP/SRTCP -> NOT blocked (zero FP, no WireGuard/AmneziaWG FP)
//   - Standard Enterprise WireGuard -> category=vpn, action=allow(audit), NEVER blocked
//   - Obfuscated AmneziaWG -> category=circumvention, action=block, enforced=true
//   - VLESS+REALITY borrowing "technology.com" with GREASE ECH -> category=circumvention, blocked
//   - Sibling benign connection to same destination IP -> 0 collateral impact!
func TestE2EFullPipelineTraditionalAndBothBackends(t *testing.T) {
	backends := []struct {
		name           string
		caps           dataplane.Capabilities
		onRegisterCaps *dataplane.Capabilities
	}{
		{
			name: "NFQUEUE(inline)",
			caps: dataplane.Capabilities{
				InlinePacketDrop:   true,
				InlinePacketModify: true,
				Flow5TupleBlock:    true,
				StreamConntrack:    true,
				RoutePacketMark:    true,
				RouteStreamReset:   true,
			},
		},
		{
			name: "AF_PACKET(5tuple)",
			caps: dataplane.Capabilities{
				Flow5TupleBlock:  true,
				RouteStreamReset: true,
				GlobalIPBlock:    true,
			},
		},
		{
			// Models real Linux AFPacketIO startup: nftables rules are installed inside Register(),
			// AFTER engine.New() has already constructed workers.
			name: "AF_PACKET(deferred-5tuple)",
			caps: dataplane.Capabilities{},
			onRegisterCaps: &dataplane.Capabilities{
				Flow5TupleBlock:  true,
				RouteStreamReset: true,
				GlobalIPBlock:    true,
			},
		},
	}

	// Default production Layer-3 category rules matching openwrt/opengfw/files/opengfw.config
	// as materialized by openwrt/opengfw/files/opengfw.init (audit -> action:allow, log:true).
	defaultPolicySpecs := []policy.RuleSpec{
		{Name: "category-circumvention", ProtocolTag: "classify", Action: "block", Log: true, Expr: `classify.detected == true && classify.category == "circumvention"`},
		{Name: "category-accelerator", ProtocolTag: "classify", Action: "allow", Log: false, Expr: `classify.detected == true && classify.category == "accelerator"`},
		{Name: "category-vpn", ProtocolTag: "classify", Action: "allow", Log: true, Expr: `classify.detected == true && classify.category == "vpn"`},
		{Name: "category-other", ProtocolTag: "classify", Action: "allow", Log: true, Expr: `classify.detected == true && classify.category == "other"`},
	}

	for _, bk := range backends {
		t.Run(bk.name, func(t *testing.T) {
			hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
			// Seed DNS record for a dedicated VPS so REALITY SNI spoof of "technology.com" is a confirmed mismatch.
			vpsIP := net.ParseIP("198.51.100.77")
			hub.RecordDNS("my-vps-node.example", []net.IP{vpsIP}, 10*time.Minute)

			aud := audit.NewRingRecorder(256)
			cls := classifier.DefaultEngine()
			pol, err := policy.CompileWithClassifier(defaultPolicySpecs, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
			if err != nil {
				t.Fatalf("compile default policy: %v", err)
			}

			ioMock := newTestFlowPacketIO(bk.caps)
			ioMock.onRegisterCaps = bk.onRegisterCaps
			eng, err := New(Options{
				WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 64},
				IO:         ioMock,
				Policy:     pol,
				Classifier: cls,
				Intel:      hub,
				Audit:      aud,
			})
			if err != nil {
				t.Fatalf("engine.New: %v", err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			doneCh := make(chan error, 1)
			go func() { doneCh <- eng.Run(ctx) }()
			stopped := false
			stopEngine := func() {
				if stopped {
					return
				}
				stopped = true
				cancel()
				<-doneCh
			}
			defer stopEngine()
			for i := 0; i < 100; i++ {
				ioMock.mu.Lock()
				ready := ioMock.cb != nil
				ioMock.mu.Unlock()
				if ready {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}

			sendAndRead := func(sid uint32, raw []byte, ts time.Time) protocol.VerdictDecision {
				ioMock.cb(&mockPkt{sid: sid, raw: raw, ts: ts}, nil)
				select {
				case dec := <-ioMock.verdictCh:
					return dec
				case <-time.After(2 * time.Second):
					t.Fatalf("timeout waiting for verdict on sid=%d", sid)
					return protocol.VerdictDecision{}
				}
			}

			baseTS := time.Now()

			// 1. Bidirectional BitTorrent uTP (independent C2S seq=100.. and S2C seq=9000.., high-entropy 1100B payload)
			utpBlocked := false
			for i := 0; i < 6; i++ {
				cPkt := buildTestUDPPacket(t, "192.168.1.10", "203.0.113.10", 51413, 51414, makeHighEntropyUTP(0, 4000, uint16(100+i), 1100))
				sPkt := buildTestUDPPacket(t, "203.0.113.10", "192.168.1.10", 51414, 51413, makeHighEntropyUTP(0, 4001, uint16(9000+i), 1100))
				d1 := sendAndRead(1001, cPkt, baseTS.Add(time.Duration(i*10)*time.Millisecond))
				d2 := sendAndRead(1001, sPkt, baseTS.Add(time.Duration(i*10+5)*time.Millisecond))
				if d1.Verdict == protocol.VerdictDrop || d1.Verdict == protocol.VerdictDropStream ||
					d2.Verdict == protocol.VerdictDrop || d2.Verdict == protocol.VerdictDropStream {
					utpBlocked = true
				}
			}
			if utpBlocked {
				t.Fatalf("[%s] regression: bidirectional BitTorrent uTP was falsely blocked!", bk.name)
			}

			// 2. Multi-SSRC WebRTC SRTP/SRTCP (6 distinct SSRCs, 200B..1200B encrypted video frames)
			srtpBlocked := false
			for i := 0; i < 12; i++ {
				ssrc := uint32(0x11223300 + (i % 6))
				seq := uint16(1000 + i/6)
				raw := buildTestUDPPacket(t, "192.168.1.11", "203.0.113.20", 55000, 3478, makeHighEntropySRTP(96, ssrc, seq, 220))
				d := sendAndRead(1002, raw, baseTS.Add(time.Duration(i*5)*time.Millisecond))
				if d.Verdict == protocol.VerdictDrop || d.Verdict == protocol.VerdictDropStream {
					srtpBlocked = true
				}
			}
			if srtpBlocked {
				t.Fatalf("[%s] regression: WebRTC SRTP media was falsely blocked!", bk.name)
			}

			// 3. Enterprise WireGuard VPN (standard 148B initiation + 92B response) -> MUST be category=vpn (audit), NOT blocked!
			wgInit := make([]byte, 148)
			_, _ = rand.Read(wgInit[4:])
			wgInit[0] = 1
			binary.LittleEndian.PutUint32(wgInit[4:8], 0xAABBCCDD)
			wgResp := make([]byte, 92)
			_, _ = rand.Read(wgResp[4:])
			wgResp[0] = 2
			binary.LittleEndian.PutUint32(wgResp[4:8], 0x11223344)
			binary.LittleEndian.PutUint32(wgResp[8:12], 0xAABBCCDD)
			dWG1 := sendAndRead(1003, buildTestUDPPacket(t, "192.168.1.12", "203.0.113.30", 51820, 51820, wgInit), baseTS)
			dWG2 := sendAndRead(1003, buildTestUDPPacket(t, "203.0.113.30", "192.168.1.12", 51820, 51820, wgResp), baseTS.Add(15*time.Millisecond))
			if dWG1.Verdict == protocol.VerdictDropStream || dWG2.Verdict == protocol.VerdictDropStream {
				t.Fatalf("[%s] regression: standard Enterprise WireGuard was auto-blocked instead of vpn/audit!", bk.name)
			}
			var vpnEvs []pkgaudit.Event
			waitForTestCondition(2*time.Second, func() bool {
				vpnEvs = aud.Recent(10, pkgaudit.Filter{Category: "vpn"})
				return len(vpnEvs) > 0
			})
			if len(vpnEvs) == 0 {
				t.Fatalf("[%s] expected WireGuard to be audited under category=vpn", bk.name)
			}

			// 4. Obfuscated AmneziaWG (S1=29, S2=19) -> MUST be category=circumvention & BLOCKED!
			awgInit := make([]byte, 29+148)
			_, _ = rand.Read(awgInit)
			binary.LittleEndian.PutUint32(awgInit[29+4:29+8], 0xDEADBEEF)
			awgResp := make([]byte, 19+92)
			_, _ = rand.Read(awgResp)
			binary.LittleEndian.PutUint32(awgResp[19+8:19+12], 0xDEADBEEF)
			t0AWG := baseTS
			_ = sendAndRead(1004, buildTestUDPPacket(t, "192.168.1.13", "203.0.113.40", 51821, 51821, awgInit), t0AWG)
			dAWG := sendAndRead(1004, buildTestUDPPacket(t, "203.0.113.40", "192.168.1.13", 51821, 51821, awgResp), t0AWG.Add(20*time.Millisecond))
			if dAWG.Verdict != protocol.VerdictDropStream {
				t.Fatalf("[%s] expected obfuscated AmneziaWG to be blocked (VerdictDropStream), got %v", bk.name, dAWG.Verdict)
			}

			// 5. VLESS+REALITY spoofing "www.technology.com" WITH GREASE ECH on non-CDN VPS -> MUST be blocked!
			//    (Previously bypassed by `strings.Contains(sni, "ech")`!)
			ch := buildTLS13ClientHelloWithECH("www.technology.com")
			_ = sendAndRead(1005, buildTestTCPPacket(t, "192.168.1.14", vpsIP.String(), 54001, 443, 1000, true, false, nil), baseTS)
			dReal := sendAndRead(1005, buildTestTCPPacket(t, "192.168.1.14", vpsIP.String(), 54001, 443, 1001, false, true, ch), baseTS.Add(12*time.Millisecond))
			if dReal.Verdict != protocol.VerdictDropStream {
				t.Fatalf("[%s] expected REALITY spoofing technology.com+GREASE-ECH to be blocked, got %v", bk.name, dReal.Verdict)
			}

			// 6. Sibling benign TLS connection to the SAME destination IP (matching DNS "my-vps-node.example") -> MUST be allowed (0 collateral)!
			benignCH := buildTLS13ClientHelloWithECH("my-vps-node.example")
			_ = sendAndRead(1006, buildTestTCPPacket(t, "192.168.1.15", vpsIP.String(), 54002, 443, 2000, true, false, nil), baseTS)
			dBen := sendAndRead(1006, buildTestTCPPacket(t, "192.168.1.15", vpsIP.String(), 54002, 443, 2001, false, true, benignCH), baseTS.Add(15*time.Millisecond))
			if dBen.Verdict == protocol.VerdictDrop || dBen.Verdict == protocol.VerdictDropStream {
				t.Fatalf("[%s] collateral impact: sibling benign connection to same dstIP was blocked!", bk.name)
			}

			// 7. Direct TLS 1.3 HTTPS with compact 420B ECDSA cert flight and NO prior DNS record
			//    (regression for bare_ip_small_cert_flight_tls13 false positive on benign_web_tls) -> MUST NEVER be blocked!
			directHTTPSIP := "198.51.100.88"
			directCH := buildTLS13ClientHelloWithECH("api.direct-https.example")
			directSH := buildCompactTLS13ServerFlight()
			_ = sendAndRead(1007, buildTestTCPPacket(t, "192.168.1.16", directHTTPSIP, 54003, 443, 3000, true, false, nil), baseTS)
			dHTTPS1 := sendAndRead(1007, buildTestTCPPacket(t, "192.168.1.16", directHTTPSIP, 54003, 443, 3001, false, true, directCH), baseTS.Add(10*time.Millisecond))
			dHTTPS2 := sendAndRead(1007, buildTestTCPPacket(t, directHTTPSIP, "192.168.1.16", 443, 54003, 4001, false, true, directSH), baseTS.Add(25*time.Millisecond))
			if dHTTPS1.Verdict == protocol.VerdictDrop || dHTTPS1.Verdict == protocol.VerdictDropStream ||
				dHTTPS2.Verdict == protocol.VerdictDrop || dHTTPS2.Verdict == protocol.VerdictDropStream {
				t.Fatalf("[%s] regression: direct TLS 1.3 HTTPS with unobserved DNS & compact cert flight was falsely blocked!", bk.name)
			}

			stopEngine()
			st := aud.Stats()
			t.Logf("[%s] E2E summary: blocked=%d allowed=%d vpn_audit=%d verdict_errors=%d (uTP_FP=0 SRTP_FP=0 WG_FP=0 DirectHTTPS_FP=0 AmneziaWG_TP=1 REALITY_ECH_TP=1 Collateral=0)",
				bk.name, st.BlockedTotal, st.AllowedTotal, len(vpnEvs), st.VerdictErrorsTotal)
		})
	}
}
