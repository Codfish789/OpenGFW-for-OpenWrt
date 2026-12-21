// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package analyzers_test

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

type corpusFlow struct {
	name      string
	isProxy   bool // ground truth: true = circumvention proxy/VPN, false = benign/game/accelerator
	proto     protocol.TransportProto
	srcIP     net.IP
	dstIP     net.IP
	dstPort   uint16
	packets   []corpusPacket
}

type corpusPacket struct {
	dir  pkganalyzer.Direction
	data []byte
}

// buildTLS12ClientHello constructs a TLS 1.2-only ClientHello (no supported_versions=0x0304).
func buildTLS12ClientHello(sni string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00) // empty session ID
	body = append(body, 0x00, 0x02, 0xc0, 0x2f)
	body = append(body, 0x01, 0x00)
	sniB := []byte(sni)
	var exts []byte
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(5+len(sniB)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(3+len(sniB)))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniB)))
	exts = append(exts, sniB...)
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

func buildTLS12ServerHelloRecord() []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00) // no session echo
	body = append(body, 0xc0, 0x2f, 0x00, 0x00, 0x00)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x02
	hs[1], hs[2], hs[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(hs[4:], body)
	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

// TestCorpusPrecisionAndFPR evaluates the full production ruleset & analyzer suite
// across 1,250+ multi-packet synthetic flows covering mainstream benign traffic,
// commercial game accelerators, native game protocols, and modern circumvention proxies.
// CI gate enforces: False Positive Rate < 0.1% and True Positive Rate >= 95%.
func TestCorpusPrecisionAndFPR(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{
		EnableUpstreamVerify: false,
		PortHopWindow:        60 * time.Second,
		PortHopThreshold:     4,
	}, nil)

	specs, err := policy.LoadRulesYAML("../../configs/rules.example.yaml")
	if err != nil {
		t.Fatalf("LoadRulesYAML failed: %v", err)
	}
	// Corpus labels VPNs (WireGuard/WARP/OpenVPN) & SOCKS5 as isProxy=true to exercise full
	// detection precision/recall across both Layer-2 circumvention and optional VPN/SOCKS blocks.
	for i := range specs {
		if specs[i].Name == "category-vpn" {
			specs[i].Action = "block"
		}
		if specs[i].Name == "override-socks-proxy" {
			en := true
			specs[i].Enabled = &en
		}
	}
	// Move enabled override-socks-proxy before category-other (mirroring production override order).
	var reordered []policy.RuleSpec
	var socksOverride []policy.RuleSpec
	for _, sp := range specs {
		if sp.Name == "override-socks-proxy" {
			socksOverride = append(socksOverride, sp)
			continue
		}
		if sp.Name == "category-other" {
			reordered = append(reordered, socksOverride...)
			socksOverride = nil
		}
		reordered = append(reordered, sp)
	}
	reordered = append(reordered, socksOverride...)
	cls := classifier.DefaultEngine()
	pol, err := policy.CompileWithClassifier(reordered, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("policy.Compile failed: %v", err)
	}

	clientIP := net.ParseIP("192.168.1.50")

	// Seed realistic snooped DNS records for benign sites, game accelerators, and VPS proxies.
	legitDomains := []struct {
		dom string
		ip  net.IP
	}{
		{"www.microsoft.com", net.ParseIP("20.112.52.29")},
		{"www.apple.com", net.ParseIP("17.253.144.10")},
		{"github.com", net.ParseIP("140.82.121.4")},
		{"www.bing.com", net.ParseIP("204.79.197.200")},
		{"api.zoom.us", net.ParseIP("170.114.52.2")},
	}
	for _, d := range legitDomains {
		hub.RecordDNS(d.dom, []net.IP{d.ip}, 10*time.Minute)
	}

	accelDomains := []struct {
		dom string
		ip  net.IP
	}{
		{"node01.uu.163.com", net.ParseIP("114.114.201.10")},
		{"relay.leigod.com", net.ParseIP("119.29.201.11")},
		{"edge.qiyou.cn", net.ParseIP("120.24.201.12")},
		{"gw.xunyou.com", net.ParseIP("121.40.201.13")},
		{"acc.biubiu001.com", net.ParseIP("123.56.201.14")},
		{"relay.jiasu.qq.com", net.ParseIP("129.28.201.15")},
		{"node.gearupbooster.com", net.ParseIP("45.253.201.16")},
		{"node.exitlag.com", net.ParseIP("45.253.201.17")},
	}
	for _, a := range accelDomains {
		hub.RecordDNS(a.dom, []net.IP{a.ip}, 10*time.Minute)
	}

	vpsIP := net.ParseIP("198.51.100.77")
	hub.RecordDNS("edge.my-vps-proxy.example", []net.IP{vpsIP}, 10*time.Minute)
	cfIP := net.ParseIP("104.18.24.55")

	var corpus []corpusFlow

	// ======================== BENIGN CORPUS (1000+ flows) ========================

	// 1. 200 Legitimate TLS 1.3 HTTPS browsing flows (DNS-consistent)
	for i := 0; i < 200; i++ {
		d := legitDomains[i%len(legitDomains)]
		ch := buildTLS13ClientHello(d.dom, []string{"h2", "http/1.1"}, true)
		corpus = append(corpus, corpusFlow{
			name: "benign_tls13", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: d.ip, dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, ch},
				{pkganalyzer.DirServerToClient, makeTLSAppData(180)},
				{pkganalyzer.DirClientToServer, makeTLSAppData(120)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(9000)},
			},
		})
	}

	// 2. 100 Legitimate Cloudflare Shared CDN HTTPS flows (no local DNS match)
	for i := 0; i < 100; i++ {
		ch := buildTLS13ClientHello(fmt.Sprintf("site-%d.cloudflare.example", i), []string{"h2"}, true)
		corpus = append(corpus, corpusFlow{
			name: "benign_cdn_https", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: cfIP, dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, ch},
				{pkganalyzer.DirServerToClient, append(makeTLSAppData(120), makeTLSAppData(900)...)},
				{pkganalyzer.DirClientToServer, append(makeTLSAppData(64), makeTLSAppData(350)...)},
			},
		})
	}

	// 3. 100 Legitimate HTTP/3 QUIC v1 on UDP 443 (DNS-consistent + CDN)
	for i := 0; i < 100; i++ {
		d := legitDomains[i%len(legitDomains)]
		dcid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, byte(i)}
		corpus = append(corpus, corpusFlow{
			name: "benign_quic_h3", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: d.ip, dstPort: 443,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, buildQUICv1Initial(dcid, d.dom, []string{"h3"})}},
		})
	}

	// 4. 100 Legitimate HTTP/1.1 & WebSocket flows
	for i := 0; i < 100; i++ {
		corpus = append(corpus, corpusFlow{
			name: "benign_http", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: legitDomains[0].ip, dstPort: 80,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, []byte("GET /api/v1/items HTTP/1.1\r\nHost: www.microsoft.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")},
				{pkganalyzer.DirServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")},
			},
		})
	}

	// 5. 160 Commercial Game Accelerator UDP & TCP flows (UU, Leigod, Qiyou, XunYou, Biubiu, Tencent, GearUP, ExitLag)
	for i := 0; i < 160; i++ {
		a := accelDomains[i%len(accelDomains)]
		randPkt := make([]byte, 1200)
		_, _ = rand.Read(randPkt)
		randPkt[0] = 0x55
		corpus = append(corpus, corpusFlow{
			name: "benign_game_accel_" + a.dom, isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: a.ip, dstPort: uint16(18000 + (i % 40)),
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, randPkt},
				{pkganalyzer.DirServerToClient, randPkt},
				{pkganalyzer.DirClientToServer, randPkt},
				{pkganalyzer.DirClientToServer, randPkt},
			},
		})
	}

	// 6. 120 Native Multiplayer Game UDP flows (Raw KCP, RakNet, Steam Source, Discord Voice, Small Encrypted Game Ticks)
	for i := 0; i < 30; i++ {
		kcp := make([]byte, 24+96)
		kcp[4] = 81
		binary.LittleEndian.PutUint32(kcp[20:24], 96)
		_, _ = rand.Read(kcp[24:])
		corpus = append(corpus, corpusFlow{
			name: "benign_kcp_game", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.10"), dstPort: 22101,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, kcp}, {pkganalyzer.DirServerToClient, kcp}, {pkganalyzer.DirClientToServer, kcp}},
		})

		rak := append([]byte{0x05, 0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}, make([]byte, 120)...)
		corpus = append(corpus, corpusFlow{
			name: "benign_raknet_game", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.11"), dstPort: 19132,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, rak}, {pkganalyzer.DirServerToClient, rak}, {pkganalyzer.DirClientToServer, rak}},
		})

		smallGame := make([]byte, 110)
		_, _ = rand.Read(smallGame)
		smallGame[0] = 0x55
		corpus = append(corpus, corpusFlow{
			name: "benign_small_encrypted_game", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.12"), dstPort: 27015,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, smallGame},
				{pkganalyzer.DirServerToClient, smallGame},
				{pkganalyzer.DirClientToServer, smallGame},
				{pkganalyzer.DirServerToClient, smallGame},
			},
		})

		// WebRTC STUN + DTLS
		stun := make([]byte, 48)
		stun[4], stun[5], stun[6], stun[7] = 0x21, 0x12, 0xa4, 0x42
		dtls := make([]byte, 160)
		dtls[0], dtls[1], dtls[2] = 0x16, 0xfe, 0xfd
		corpus = append(corpus, corpusFlow{
			name: "benign_webrtc_stun_dtls", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.13"), dstPort: 3478,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, stun}, {pkganalyzer.DirClientToServer, dtls}},
		})
	}

	// 7. 120 Bare-IP legacy TLS 1.2 servers on non-standard port (must NOT trigger REALITY!)
	for i := 0; i < 120; i++ {
		corpus = append(corpus, corpusFlow{
			name: "benign_tls12_legacy", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.80"), dstPort: 8081,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, buildTLS12ClientHello("legacy.enterprise.example")},
				{pkganalyzer.DirServerToClient, buildTLS12ServerHelloRecord()},
			},
		})
	}

	// 8. 100 Private LAN traffic flows
	for i := 0; i < 100; i++ {
		randLAN := make([]byte, 256)
		_, _ = rand.Read(randLAN)
		corpus = append(corpus, corpusFlow{
			name: "benign_private_lan", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: net.ParseIP("192.168.1.2"), dstPort: 9000,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, randLAN}},
		})
	}

	// 9. 150 Real-world router calibration benign flows (caught during live OpenWrt burn-in):
	//    - Multi-tenant regional CDN (Alikunlun CNAME co-hosted IP)
	//    - Mid-stream RFC 9000 QUIC 1-RTT Short Header packets on UDP 443
	//    - Mobile HTTPS/HTTP2 JSON API multi-turn requests (C2=520B)
	//    - Domestic PCDN / BitTorrent MSE high-port fan-out across >=5 distinct /16 peers
	//    - Oversized UDP:443 packets starting with 0x38 (must not collide with OpenVPN)
	cdnEdgeIP := net.ParseIP("42.56.93.23")
	hub.RecordDNS("browserplat.vivo.com.cn.m.alikunlun.com", []net.IP{cdnEdgeIP}, 10*time.Minute)
	pcdnClient := net.ParseIP("192.168.1.221")
	pcdnPeers := []string{"36.134.29.77", "223.88.1.253", "36.212.15.181", "111.16.83.160", "182.207.232.24", "120.244.70.187"}
	for _, pp := range pcdnPeers {
		hub.RecordP2PFanout(pcdnClient, net.ParseIP(pp), 25000, time.Now())
	}
	for i := 0; i < 30; i++ {
		// Multi-tenant Alikunlun CDN
		corpus = append(corpus, corpusFlow{
			name: "benign_regional_cdn", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: pcdnClient, dstIP: cdnEdgeIP, dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, buildTLS13ClientHello("lf3-reading.fqnovelpic.com", []string{"h2"}, true)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(2400)},
			},
		})
		// Mid-stream QUIC 1-RTT Short Header (0x40..0x7F) on UDP 443
		q1, q2, q3 := make([]byte, 1220), make([]byte, 1220), make([]byte, 1220)
		_, _ = rand.Read(q1)
		_, _ = rand.Read(q2)
		_, _ = rand.Read(q3)
		q1[0] = (q1[0] & 0x3F) | 0x40
		q2[0] = (q2[0] & 0x3F) | 0x40
		q3[0] = (q3[0] & 0x3F) | 0x40
		corpus = append(corpus, corpusFlow{
			name: "benign_quic_1rtt_midstream", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: pcdnClient, dstIP: net.ParseIP("101.126.1.162"), dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, q1},
				{pkganalyzer.DirServerToClient, q2},
				{pkganalyzer.DirClientToServer, q3},
			},
		})
		// Normal HTTPS mobile JSON API (C2=520B exceeds inner TLS Finished window)
		corpus = append(corpus, corpusFlow{
			name: "benign_https_api_turns", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: pcdnClient, dstIP: net.ParseIP("20.112.52.29"), dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, buildTLS13ClientHello("www.microsoft.com", []string{"h2"}, true)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(120)},
				{pkganalyzer.DirClientToServer, append([]byte{20, 3, 3, 0, 1, 1}, makeTLSAppData(480)...)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(3200)},
				{pkganalyzer.DirClientToServer, makeTLSAppData(520)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(1800)},
			},
		})
		// Domestic PCDN / BitTorrent MSE fan-out
		pcdnBuf := make([]byte, 256)
		_, _ = rand.Read(pcdnBuf)
		pcdnBuf[0] = 0xAA
		corpus = append(corpus, corpusFlow{
			name: "benign_pcdn_fanout", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: pcdnClient, dstIP: net.ParseIP(pcdnPeers[i%len(pcdnPeers)]), dstPort: uint16(20000 + i),
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, pcdnBuf}},
		})
		// Oversized UDP:443 packet starting with 0x38 (must not false-positive OpenVPN)
		ovFakeC, ovFakeS := make([]byte, 1200), make([]byte, 1200)
		ovFakeC[0] = 7 << 3
		ovFakeS[0] = 8 << 3
		corpus = append(corpus, corpusFlow{
			name: "benign_udp443_0x38_collision", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: pcdnClient, dstIP: net.ParseIP("60.18.196.167"), dstPort: 443,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, ovFakeC}, {pkganalyzer.DirServerToClient, ovFakeS}},
		})
	}

	// ======================== PROXY CORPUS (250 flows) ========================

	// 1. 60 VLESS + REALITY (spoofed SNI, spoofed game-CDN SNI anti-bypass, bare-IP TLS 1.3 ServerHello echo)
	for i := 0; i < 60; i++ {
		if i < 25 {
			ch := buildTLS13ClientHello("www.microsoft.com", []string{"h2"}, true)
			corpus = append(corpus, corpusFlow{
				name: "proxy_vless_reality_sni_mismatch", isProxy: true, proto: protocol.ProtoTCP,
				srcIP: clientIP, dstIP: vpsIP, dstPort: 443,
				packets: []corpusPacket{{pkganalyzer.DirClientToServer, ch}},
			})
		} else if i < 45 {
			// Real-world evasion attempt: VLESS+REALITY borrowing a game/accelerator SNI on a VPS IP!
			spoofSNI := "fastcdn.hoyoverse.com"
			if i%2 == 1 {
				spoofSNI = "uu.163.com"
			}
			ch := buildTLS13ClientHello(spoofSNI, []string{"h2"}, true)
			corpus = append(corpus, corpusFlow{
				name: "proxy_vless_reality_spoofed_game_sni", isProxy: true, proto: protocol.ProtoTCP,
				srcIP: clientIP, dstIP: vpsIP, dstPort: 443,
				packets: []corpusPacket{{pkganalyzer.DirClientToServer, ch}},
			})
		} else {
			ch := buildTLS13ClientHello("www.microsoft.com", []string{"h2"}, true)
			sid := ch[5+4+2+32+1 : 5+4+2+32+1+32]
			corpus = append(corpus, corpusFlow{
				name: "proxy_vless_reality_bare_echo", isProxy: true, proto: protocol.ProtoTCP,
				srcIP: clientIP, dstIP: net.ParseIP("203.0.113.201"), dstPort: 24433,
				packets: []corpusPacket{
					{pkganalyzer.DirClientToServer, ch},
					{pkganalyzer.DirServerToClient, buildTLS13ServerHelloRecord(sid)},
				},
			})
		}
	}

	// 2. 40 Hysteria 2 (QUIC SNI mismatch + Salamander large-MTU UDP-FET)
	for i := 0; i < 40; i++ {
		if i < 20 {
			dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, byte(i)}
			corpus = append(corpus, corpusFlow{
				name: "proxy_hysteria2_quic", isProxy: true, proto: protocol.ProtoUDP,
				srcIP: clientIP, dstIP: vpsIP, dstPort: 8443,
				packets: []corpusPacket{{pkganalyzer.DirClientToServer, buildQUICv1Initial(dcid, "www.apple.com", []string{"h3"})}},
			})
		} else {
			sal := make([]byte, 1250)
			_, _ = rand.Read(sal)
			sal[0] = 0x55
			corpus = append(corpus, corpusFlow{
				name: "proxy_hysteria2_salamander", isProxy: true, proto: protocol.ProtoUDP,
				srcIP: clientIP, dstIP: net.ParseIP("203.0.113.202"), dstPort: 23456,
				packets: []corpusPacket{
					{pkganalyzer.DirClientToServer, sal},
					{pkganalyzer.DirClientToServer, sal},
					{pkganalyzer.DirClientToServer, sal},
				},
			})
		}
	}

	// 3. 30 TUIC v5 (explicit ALPN)
	for i := 0; i < 30; i++ {
		dcid := []byte{0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, byte(i)}
		corpus = append(corpus, corpusFlow{
			name: "proxy_tuic_v5", isProxy: true, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 20443,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, buildQUICv1Initial(dcid, "tuic.vps.example", []string{"tuic"})}},
		})
	}

	// 4. 30 AnyTLS / ShadowTLS v3 (padded multi-record TLS 1.3 + SNI mismatch)
	for i := 0; i < 30; i++ {
		cBurst := append(makeTLSAppData(64), makeTLSAppData(350)...)
		cBurst = append(cBurst, makeTLSAppData(520)...)
		corpus = append(corpus, corpusFlow{
			name: "proxy_anytls", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 8443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, buildTLS13ClientHello("www.microsoft.com", []string{"h2"}, true)},
				{pkganalyzer.DirServerToClient, append(makeTLSAppData(120), makeTLSAppData(900)...)},
				{pkganalyzer.DirClientToServer, cBurst},
			},
		})
	}

	// 5. 30 Shadowsocks / SS-2022 / VMess / Mieru-TCP (TCP FET)
	for i := 0; i < 30; i++ {
		pC := make([]byte, 256)
		pS := make([]byte, 128)
		_, _ = rand.Read(pC)
		_, _ = rand.Read(pS)
		pC[0] = 0xAA
		pS[0] = 0xBB
		corpus = append(corpus, corpusFlow{
			name: "proxy_ss_vmess_mieru_tcp", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.203"), dstPort: 10808,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, pC},
				{pkganalyzer.DirServerToClient, pS},
			},
		})
	}

	// 6. 20 Trojan TLS-in-TLS
	for i := 0; i < 20; i++ {
		corpus = append(corpus, corpusFlow{
			name: "proxy_trojan", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.204"), dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, buildTLS13ClientHello("trojan.vps.example", []string{"h2"}, true)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(120)},
				{pkganalyzer.DirClientToServer, append([]byte{20, 3, 3, 0, 1, 1}, makeTLSAppData(580)...)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(3400)},
				{pkganalyzer.DirClientToServer, makeTLSAppData(120)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(600)},
			},
		})
	}

	// 7. 40 XHTTP (classic + Xray 26 Referer/response X-Padding) + NaiveProxy + SOCKS5
	for i := 0; i < 10; i++ {
		corpus = append(corpus, corpusFlow{
			name: "proxy_xhttp", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 80,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, []byte("POST /xhttp/550e8400-e29b-41d4-a716-446655440000?x_padding=AAAA HTTP/1.1\r\nHost: node.example\r\nContent-Type: application/octet-stream\r\n\r\n")}},
		})
		corpus = append(corpus, corpusFlow{
			name: "proxy_xhttp_xray26", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 10080,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, []byte("GET /xhttp-lab/ac06c75f-8aaa-4b3c-80b9-e086efcda893 HTTP/1.1\r\nHost: node.example\r\nReferer: http://node.example/xhttp-lab/ac06c75f-8aaa-4b3c-80b9-e086efcda893?x_padding=XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\r\n\r\n")},
				{pkganalyzer.DirServerToClient, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Accel-Buffering: no\r\nX-Padding: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\r\n\r\n")},
			},
		})
		corpus = append(corpus, corpusFlow{
			name: "proxy_naive", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 443,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, []byte("CONNECT dest.example:443 HTTP/1.1\r\nHost: dest.example:443\r\nPadding: ~~~~1234\r\n\r\n")}},
		})
		corpus = append(corpus, corpusFlow{
			name: "proxy_socks5", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 1080,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, []byte{0x05, 0x01, 0x00}},
				{pkganalyzer.DirServerToClient, []byte{0x05, 0x00}},
			},
		})
	}

	// 8. 30 WireGuard + OpenVPN (bidirectional handshake confirmation)
	for i := 0; i < 15; i++ {
		wg := make([]byte, 148)
		wg[0] = 1
		binary.LittleEndian.PutUint32(wg[4:8], uint32(1000+i))
		wgResp := make([]byte, 92)
		wgResp[0] = 2
		binary.LittleEndian.PutUint32(wgResp[4:8], uint32(2000+i))
		binary.LittleEndian.PutUint32(wgResp[8:12], uint32(1000+i))
		corpus = append(corpus, corpusFlow{
			name: "proxy_wireguard", isProxy: true, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 51820,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, wg},
				{pkganalyzer.DirServerToClient, wgResp},
			},
		})
		ovC, ovS := make([]byte, 42), make([]byte, 42)
		ovC[0] = 7 << 3
		ovS[0] = 8 << 3
		corpus = append(corpus, corpusFlow{
			name: "proxy_openvpn", isProxy: true, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 1194,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, ovC}, {pkganalyzer.DirServerToClient, ovS}},
		})
	}

	// 9. 90 Adversarial Benign Flows: High-entropy 1200B SRTP Video, BitTorrent uTP, ECH TLS 1.3
	for i := 0; i < 30; i++ {
		// 1200B high-entropy SRTP video stream (constant SSRC + monotonic seq) -> MUST NOT FP!
		srtpPkts := make([]corpusPacket, 4)
		ssrc := uint32(0x10203040 + i)
		for k := 0; k < 4; k++ {
			p := make([]byte, 1200)
			_, _ = rand.Read(p)
			p[0] = 0x80
			p[1] = 96
			binary.BigEndian.PutUint16(p[2:4], uint16(500+k))
			binary.BigEndian.PutUint32(p[4:8], uint32(500+k)*3000)
			binary.BigEndian.PutUint32(p[8:12], ssrc)
			srtpPkts[k] = corpusPacket{pkganalyzer.DirClientToServer, p}
		}
		corpus = append(corpus, corpusFlow{
			name: "benign_srtp_video_1200b", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: net.ParseIP("198.51.100.210"), dstPort: uint16(50000 + i),
			packets: srtpPkts,
		})
		// BitTorrent uTP (BEP-29) mid-stream ST_DATA + ST_STATE with constant conn_id & monotonic seq_nr -> MUST NOT FP!
		utpA, utpB, utpC := make([]byte, 1200), make([]byte, 1200), make([]byte, 20)
		_, _ = rand.Read(utpA)
		_, _ = rand.Read(utpB)
		_, _ = rand.Read(utpC)
		connID := uint16(0x5000 + i)
		utpA[0], utpA[1] = 0x01, 0x00
		binary.BigEndian.PutUint16(utpA[2:4], connID)
		binary.BigEndian.PutUint16(utpA[16:18], 100)
		utpB[0], utpB[1] = 0x01, 0x00
		binary.BigEndian.PutUint16(utpB[2:4], connID)
		binary.BigEndian.PutUint16(utpB[16:18], 101)
		utpC[0], utpC[1] = 0x21, 0x00
		binary.BigEndian.PutUint16(utpC[2:4], connID+1)
		binary.BigEndian.PutUint16(utpC[16:18], 50)
		corpus = append(corpus, corpusFlow{
			name: "benign_bittorrent_utp", isProxy: false, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: net.ParseIP("198.51.100.211"), dstPort: uint16(6881 + i),
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, utpA},
				{pkganalyzer.DirClientToServer, utpB},
				{pkganalyzer.DirServerToClient, utpC},
			},
		})
		// ECH (Encrypted Client Hello) outer SNI browsing -> MUST NOT FP!
		chECH := buildTLS13ClientHelloWithECH("cloudflare-ech.com", true, false)
		corpus = append(corpus, corpusFlow{
			name: "benign_tls13_ech", isProxy: false, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: net.ParseIP("198.51.100.212"), dstPort: 443,
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, chECH}},
		})
	}

	// 10. 150 New Proxy / VPN Flows: VLESS+XUDP, VLESS+mKCP, REALITY-443 CertFlight, AmneziaWG S1/S2, WARP, OpenVPN tls-crypt-v2, obfs-tls, Tor, MTProto!
	for i := 0; i < 20; i++ {
		// Raw VLESS + XUDP (cmd=0x03)
		corpus = append(corpus, corpusFlow{
			name: "proxy_vless_xudp_raw", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: uint16(10080 + i),
			packets: []corpusPacket{{pkganalyzer.DirClientToServer, buildRawVLESSXUDPPacket(0x03, 0x02, "dns.google", 53, "")}},
		})
		// VLESS + mKCP (large-MTU high-entropy raw KCP)
		mkcp := make([]byte, 1240)
		_, _ = rand.Read(mkcp)
		binary.LittleEndian.PutUint32(mkcp[0:4], uint32(0x22334400+i))
		mkcp[4], mkcp[5] = 81, 0
		binary.LittleEndian.PutUint16(mkcp[6:8], 128)
		binary.LittleEndian.PutUint32(mkcp[20:24], uint32(len(mkcp)-24))
		corpus = append(corpus, corpusFlow{
			name: "proxy_vless_mkcp", isProxy: true, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: uint16(21000 + i),
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, mkcp},
				{pkganalyzer.DirClientToServer, mkcp},
				{pkganalyzer.DirClientToServer, mkcp},
			},
		})
		// VLESS + REALITY on port 443 (bare IP + forged 520B Ed25519 cert flight)
		chR := buildTLS13ClientHello("www.microsoft.com", []string{"h2"}, true)
		sidR := chR[5+4+2+32+1 : 5+4+2+32+1+32]
		corpus = append(corpus, corpusFlow{
			name: "proxy_vless_reality_443_cert", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: net.ParseIP("203.0.113.220"), dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, chR},
				{pkganalyzer.DirServerToClient, append(buildTLS13ServerHelloRecord(sidR), makeTLSAppData(520)...)},
				{pkganalyzer.DirClientToServer, makeTLSAppData(53)},
			},
		})
		// AmneziaWG with S1=29, S2=19, Jc=3
		s1, s2 := 29, 19
		awgC := make([]byte, s1+148)
		_, _ = rand.Read(awgC)
		binary.LittleEndian.PutUint32(awgC[s1+4:s1+8], uint32(0x55AA1000+i))
		awgS := make([]byte, s2+92)
		_, _ = rand.Read(awgS)
		binary.LittleEndian.PutUint32(awgS[s2+8:s2+12], uint32(0x55AA1000+i))
		junk := make([]byte, 80)
		_, _ = rand.Read(junk)
		corpus = append(corpus, corpusFlow{
			name: "proxy_amneziawg_s1s2", isProxy: true, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: uint16(51900 + i),
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, junk},
				{pkganalyzer.DirClientToServer, awgC},
				{pkganalyzer.DirServerToClient, awgS},
			},
		})
		// Cloudflare WARP
		wC := make([]byte, 148)
		wC[0], wC[1], wC[2], wC[3] = 1, 0x05, 0x06, 0x07
		binary.LittleEndian.PutUint32(wC[4:8], uint32(0x66BB2000+i))
		wS := make([]byte, 92)
		wS[0], wS[1], wS[2], wS[3] = 2, 0x05, 0x06, 0x07
		binary.LittleEndian.PutUint32(wS[8:12], uint32(0x66BB2000+i))
		corpus = append(corpus, corpusFlow{
			name: "proxy_cloudflare_warp", isProxy: true, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: net.ParseIP("162.159.192.1"), dstPort: 2408,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, wC},
				{pkganalyzer.DirServerToClient, wS},
			},
		})
		// OpenVPN tls-crypt-v2
		ov2C := make([]byte, 240)
		_, _ = rand.Read(ov2C)
		ov2C[0] = 10 << 3
		ov2S := make([]byte, 64)
		_, _ = rand.Read(ov2S)
		ov2S[0] = 8 << 3
		corpus = append(corpus, corpusFlow{
			name: "proxy_openvpn_tlscryptv2", isProxy: true, proto: protocol.ProtoUDP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 1194,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, ov2C},
				{pkganalyzer.DirServerToClient, ov2S},
			},
		})
	}
	for i := 0; i < 15; i++ {
		// simple-obfs TLS
		obRep := append(buildTLS12ServerHelloRecord(), 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
		obRep = append(obRep, makeTLSAppData(96)...)
		corpus = append(corpus, corpusFlow{
			name: "proxy_simple_obfs_tls", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 443,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, buildSimpleObfsTLSClientHello("www.bing.com", 96)},
				{pkganalyzer.DirServerToClient, obRep},
			},
		})
		// Tor 514B cells
		corpus = append(corpus, corpusFlow{
			name: "proxy_tor_tls_cells", isProxy: true, proto: protocol.ProtoTCP,
			srcIP: clientIP, dstIP: vpsIP, dstPort: 9001,
			packets: []corpusPacket{
				{pkganalyzer.DirClientToServer, makeTLSAppData(531)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(531)},
				{pkganalyzer.DirClientToServer, makeTLSAppData(1045)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(531)},
				{pkganalyzer.DirClientToServer, makeTLSAppData(531)},
				{pkganalyzer.DirServerToClient, makeTLSAppData(1559)},
			},
		})
	}

	var tp, fp, tn, fn int
	var fpSamples, fnSamples []string

	active := pol.ActiveAnalyzers()
	for idx, fl := range corpus {
		meta := protocol.FlowMeta{
			StreamID: int64(idx + 1),
			Proto:    fl.proto,
			SrcIP:    fl.srcIP,
			DstIP:    fl.dstIP,
			SrcPort:  uint16(40000 + (idx % 20000)),
			DstPort:  fl.dstPort,
		}
		ctx := pkganalyzer.Context{Flow: meta, Intel: hub, Shared: &pkganalyzer.SharedFlowState{}}
		bag := make(protocol.PropertyBag)

		blocked := false
		matchedRule := ""

		if fl.proto == protocol.ProtoTCP {
			type entry struct {
				name string
				st   pkganalyzer.TCPStream
				done bool
			}
			var ents []*entry
			for _, a := range active {
				if ta, ok := a.(pkganalyzer.TCPAnalyzer); ok {
					ents = append(ents, &entry{name: ta.Name(), st: ta.NewTCPStream(ctx)})
				}
			}
			for _, pkt := range fl.packets {
				for _, e := range ents {
					if e.done {
						continue
					}
					upd, done := e.st.Feed(pkt.dir, false, false, 0, pkt.data)
					if upd != nil {
						applyCorpusUpdate(bag, e.name, upd)
					}
					e.done = done
				}
				if cr := cls.Evaluate(meta, bag, hub); cr.Detected {
					bag["classify"] = cr.ToProps()
				} else {
					delete(bag, "classify")
				}
				dec := pol.Evaluate(meta, bag)
				if dec.Action == protocol.ActionAllow {
					blocked = false
					matchedRule = dec.RuleName
					break
				}
				if dec.Action == protocol.ActionBlock || dec.Action == protocol.ActionDrop || dec.Action == protocol.ActionRoute {
					blocked = true
					matchedRule = dec.RuleName
					break
				}
			}
		} else {
			type entry struct {
				name string
				st   pkganalyzer.UDPStream
				done bool
			}
			var ents []*entry
			for _, a := range active {
				if ua, ok := a.(pkganalyzer.UDPAnalyzer); ok {
					ents = append(ents, &entry{name: ua.Name(), st: ua.NewUDPStream(ctx)})
				}
			}
			for _, pkt := range fl.packets {
				for _, e := range ents {
					if e.done {
						continue
					}
					upd, done := e.st.Feed(pkt.dir, pkt.data)
					if upd != nil {
						applyCorpusUpdate(bag, e.name, upd)
					}
					e.done = done
				}
				if cr := cls.Evaluate(meta, bag, hub); cr.Detected {
					bag["classify"] = cr.ToProps()
				} else {
					delete(bag, "classify")
				}
				dec := pol.Evaluate(meta, bag)
				if dec.Action == protocol.ActionAllow {
					blocked = false
					matchedRule = dec.RuleName
					break
				}
				if dec.Action == protocol.ActionBlock || dec.Action == protocol.ActionDrop || dec.Action == protocol.ActionRoute {
					blocked = true
					matchedRule = dec.RuleName
					break
				}
			}
		}

		switch {
		case fl.isProxy && blocked:
			tp++
		case fl.isProxy && !blocked:
			fn++
			if len(fnSamples) < 10 {
				fnSamples = append(fnSamples, fmt.Sprintf("%s(rule=%s)", fl.name, matchedRule))
			}
		case !fl.isProxy && blocked:
			fp++
			if len(fpSamples) < 10 {
				fpSamples = append(fpSamples, fmt.Sprintf("%s->%s", fl.name, matchedRule))
			}
		default:
			tn++
		}
	}

	tpr := float64(tp) / float64(tp+fn)
	fpr := float64(fp) / float64(fp+tn)
	precision := float64(tp) / float64(tp+fp)
	t.Logf("CORPUS EVAL: total=%d benign=%d proxy=%d | TP=%d TN=%d FP=%d FN=%d | TPR=%.2f%% FPR=%.4f%% Precision=%.2f%%",
		len(corpus), tn+fp, tp+fn, tp, tn, fp, fn, tpr*100, fpr*100, precision*100)

	if fpr >= 0.001 {
		t.Fatalf("FPR %.4f%% exceeded enterprise gate (<0.1%%)! False positives: %v", fpr*100, fpSamples)
	}
	if tpr < 0.95 {
		t.Fatalf("TPR %.2f%% fell below enterprise gate (>=95%%)! False negatives: %v", tpr*100, fnSamples)
	}
}

func applyCorpusUpdate(bag protocol.PropertyBag, name string, upd *protocol.PropUpdate) {
	switch upd.Op {
	case protocol.UpdateReplace:
		bag[name] = upd.Props
	case protocol.UpdateMerge:
		dst, ok := bag[name]
		if !ok || dst == nil {
			dst = make(protocol.Props, len(upd.Props))
			bag[name] = dst
		}
		for k, v := range upd.Props {
			dst[k] = v
		}
	}
}
