// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine_test

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/engine"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/modifiers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/routing"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgmod "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type mockPkt struct {
	sid  uint32
	data []byte
}

func (m *mockPkt) StreamID() uint32 { return m.sid }
func (m *mockPkt) Data() []byte     { return m.data }

type mockIO struct {
	mu       sync.Mutex
	cb       dataplane.PacketCallback
	verdicts chan protocol.VerdictDecision
	ready    chan struct{}
}

func newMockIO() *mockIO {
	return &mockIO{
		verdicts: make(chan protocol.VerdictDecision, 32),
		ready:    make(chan struct{}),
	}
}

func (m *mockIO) Register(_ context.Context, cb dataplane.PacketCallback) error {
	m.mu.Lock()
	m.cb = cb
	m.mu.Unlock()
	close(m.ready)
	return nil
}

func (m *mockIO) SetVerdict(_ protocol.Packet, dec protocol.VerdictDecision) error {
	m.verdicts <- dec
	return nil
}

func (m *mockIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func (m *mockIO) BackendName() string { return "mock-io" }
func (m *mockIO) Close() error        { return nil }

func (m *mockIO) inject(sid uint32, raw []byte) protocol.VerdictDecision {
	m.cb(&mockPkt{sid: sid, data: raw}, nil)
	return <-m.verdicts
}

type noopPBRBackend struct{}

func (noopPBRBackend) Name() string                                             { return "mock-pbr" }
func (noopPBRBackend) EnsureTarget(_ protocol.WANTarget, _ bool) error          { return nil }
func (noopPBRBackend) SyncTargetChain(_ []protocol.WANTarget) error             { return nil }
func (noopPBRBackend) AddDynamicEntry(_ protocol.WANTarget, _ string, _ bool, _ time.Duration) error {
	return nil
}
func (noopPBRBackend) RemoveDynamicEntry(_ protocol.WANTarget, _ string, _ bool) error { return nil }
func (noopPBRBackend) Cleanup(_ []protocol.WANTarget) error                            { return nil }

func serializeUDPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: srcIP, DstIP: dstIP}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(payload))
	out := make([]byte, len(buf.Bytes()))
	copy(out, buf.Bytes())
	return out
}

func buildMockTLS13Record(sni string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	sid := make([]byte, 32)
	for i := range sid {
		sid[i] = byte((i*41 + 17) ^ (i * 7))
	}
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)

	var exts []byte
	sniBytes := []byte(sni)
	entryLen := 1 + 2 + len(sniBytes)
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(2+entryLen))
	exts = binary.BigEndian.AppendUint16(exts, uint16(entryLen))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniBytes)))
	exts = append(exts, sniBytes...)
	exts = binary.BigEndian.AppendUint16(exts, 0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 3)
	exts = append(exts, 2, 0x03, 0x04)

	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func serializeTCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, syn bool, payload []byte) []byte {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), Seq: seq, SYN: syn, ACK: !syn, Window: 65535}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload))
	out := make([]byte, len(buf.Bytes()))
	copy(out, buf.Bytes())
	return out
}

func TestEndToEndWireGuardRouteToWAN2AndAuditMode(t *testing.T) {
	io := newMockIO()
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	rec := audit.NewRingRecorder(64)
	pbr := routing.NewManager(config.RoutingConfig{Enabled: true, MarkMask: 0x00FF0000, DefaultTTL: 5 * time.Minute}, nil, noopPBRBackend{})
	_ = pbr.ApplyTargets([]protocol.WANTarget{
		{Name: "wan2", Interface: "eth1", TableID: 201, Mark: 0x00030000, ResetTCPOnReroute: true},
	})

	specs := []policy.RuleSpec{
		{
			Name:        "route-reality-to-wan2",
			ProtocolTag: "reality",
			Action:      "route",
			RouteTarget: "wan2",
			Log:         true,
			Expr:        "reality.detected == true",
		},
		{
			Name:        "route-wireguard-to-wan2",
			ProtocolTag: "wireguard",
			Action:      "route",
			RouteTarget: "wan2",
			Log:         true,
			Expr:        "wireguard.detected == true",
		},
		{
			Name:        "sinkhole-bad-domain",
			ProtocolTag: "dns",
			Action:      "modify",
			Log:         true,
			Modifier:    &policy.ModifierSpec{Name: "dns_rewrite", Args: map[string]any{"a": "0.0.0.0"}},
			Expr:        `domain_match(dns.qname, "*.evil.example")`,
		},
	}
	pol, err := policy.Compile(specs, analyzers.DefaultRegistry(), []pkgmod.Modifier{&modifiers.DNSRewriteModifier{}}, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	eng, err := engine.New(engine.Options{
		WorkersCfg: config.WorkersConfig{Count: 2, QueueSize: 32},
		IO:         io,
		Policy:     pol,
		Intel:      hub,
		Router:     pbr,
		Audit:      rec,
	})
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()
	<-io.ready

	// 1. Send WireGuard handshake initiation -> expect VerdictRouteStream with mark 0x00030000!
	wgInit := make([]byte, 148)
	wgInit[0] = 1
	binary.LittleEndian.PutUint32(wgInit[4:8], 0xAABBCCDD)
	wgPkt := serializeUDPPacket(net.ParseIP("192.168.1.20"), net.ParseIP("198.51.100.33"), 55555, 51820, wgInit)
	dec := io.inject(101, wgPkt)
	if dec.Verdict != protocol.VerdictRouteStream || dec.RouteMark != 0x00030000 {
		t.Fatalf("expected VerdictRouteStream mark=0x30000, got %+v", dec)
	}
	if len(pbr.ActiveRoutes()) != 1 || pbr.ActiveRoutes()[0].Target != "wan2" {
		t.Fatalf("expected 1 active PBR route for wan2, got %+v", pbr.ActiveRoutes())
	}

	// 2. Switch to Audit mode -> next WireGuard flow must NOT route/block, only audit!
	_ = pol.SetMode(protocol.ModeAudit)
	wgPkt2 := serializeUDPPacket(net.ParseIP("192.168.1.21"), net.ParseIP("198.51.100.34"), 55556, 51820, wgInit)
	decAudit := io.inject(102, wgPkt2)
	if decAudit.Verdict != protocol.VerdictAcceptStream {
		t.Fatalf("expected VerdictAcceptStream in audit mode, got %+v", decAudit)
	}

	// 3. DNS rewrite modifier test.
	_ = pol.SetMode(protocol.ModeSmart)
	q := layers.DNS{
		ID: 0x1234, QR: false, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("tracker.evil.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	}
	sb := gopacket.NewSerializeBuffer()
	_ = q.SerializeTo(sb, gopacket.SerializeOptions{FixLengths: true})
	dnsPkt := serializeUDPPacket(net.ParseIP("192.168.1.20"), net.ParseIP("8.8.8.8"), 54321, 53, sb.Bytes())
	decMod := io.inject(103, dnsPkt)
	if decMod.Verdict != protocol.VerdictAcceptModify || len(decMod.ModifiedPayload) == 0 {
		t.Fatalf("expected VerdictAcceptModify for DNS rewrite, got %+v", decMod)
	}

	// 4. End-to-end TCP VLESS+REALITY: DNS snoop -> mismatched TLS 1.3 ClientHello -> Route to wan2 with TCP RST!
	vpsIP := net.ParseIP("198.51.100.77")
	hub.RecordDNS("my-vps-node.example", []net.IP{vpsIP}, 5*time.Minute)
	synPkt := serializeTCPPacket(net.ParseIP("192.168.1.30"), vpsIP, 45000, 443, 1000, true, nil)
	_ = io.inject(201, synPkt)
	chPkt := serializeTCPPacket(net.ParseIP("192.168.1.30"), vpsIP, 45000, 443, 1001, false, buildMockTLS13Record("www.microsoft.com"))
	decReal := io.inject(201, chPkt)
	if decReal.Verdict != protocol.VerdictRouteStream || decReal.RouteMark != 0x00030000 || !decReal.ResetTCP {
		t.Fatalf("expected REALITY TCP route to wan2 with ResetTCP=true, got %+v", decReal)
	}

	// Stop the engine first so all workers complete post-SetVerdict deferred audit commits cleanly.
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("engine shutdown returned error: %v", err)
	}

	// 5. Verify zero-flash audit ring buffer captured events.
	events := rec.Recent(10, pkgaudit.Filter{Protocol: "wireguard"})
	if len(events) < 2 {
		t.Fatalf("expected >=2 wireguard audit events, got %d", len(events))
	}
	realEvents := rec.Recent(10, pkgaudit.Filter{Protocol: "reality"})
	if len(realEvents) != 1 || realEvents[0].RouteTarget != "wan2" {
		t.Fatalf("expected 1 reality route audit event -> wan2, got %+v", realEvents)
	}
}

func TestDNSPreRouteToWAN2AndDynamicBlocklist(t *testing.T) {
	io := newMockIO()
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	rec := audit.NewRingRecorder(64)
	pbr := routing.NewManager(config.RoutingConfig{Enabled: true, MarkMask: 0x00FF0000, DefaultTTL: 5 * time.Minute}, nil, noopPBRBackend{})
	_ = pbr.ApplyTargets([]protocol.WANTarget{
		{Name: "wan2", Interface: "eth1", TableID: 201, Mark: 0x00030000, ResetTCPOnReroute: true},
	})

	specs := []policy.RuleSpec{
		{
			Name:        "route-ai-wan2",
			Action:      "route",
			RouteTarget: "wan2",
			Log:         true,
			Expr:        `tls != nil && domain_match(tls.req.sni, "*.openai.com")`,
		},
	}
	pol, err := policy.Compile(specs, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	eng, err := engine.New(engine.Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 32},
		IO:         io,
		Policy:     pol,
		Intel:      hub,
		Router:     pbr,
		Audit:      rec,
	})
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()
	<-io.ready

	// 1a. Rogue/out-of-chain A record (owner != qname and not in CNAME chain) MUST yield empty
	//     validated_ips and MUST NOT fall back to resolved_ips for pre-routing!
	dnsRogueReq := layers.DNS{
		ID: 0x2220, QR: false, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	}
	qRogueBuf := gopacket.NewSerializeBuffer()
	_ = dnsRogueReq.SerializeTo(qRogueBuf, gopacket.SerializeOptions{FixLengths: true})
	_ = io.inject(296, serializeUDPPacket(net.ParseIP("192.168.1.50"), net.ParseIP("127.0.0.1"), 53000, 53, qRogueBuf.Bytes()))
	dnsRogueResp := layers.DNS{
		ID: 0x2220, QR: true, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("unrelated.attacker.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP("198.51.100.149")},
		},
	}
	rRogueBuf := gopacket.NewSerializeBuffer()
	_ = dnsRogueResp.SerializeTo(rRogueBuf, gopacket.SerializeOptions{FixLengths: true})
	_ = io.inject(297, serializeUDPPacket(net.ParseIP("127.0.0.1"), net.ParseIP("192.168.1.50"), 53, 53000, rRogueBuf.Bytes()))
	if routes := pbr.ActiveRoutes(); len(routes) != 0 {
		t.Fatalf("unvalidated out-of-chain DNS answer must NOT pre-route: got %+v", routes)
	}

	// 1b. Untrusted external resolver (8.8.8.8) matched response MUST NOT pollute global dst_ip PBR target!
	dnsExtReq := layers.DNS{
		ID: 0x2221, QR: false, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	}
	qExtBuf := gopacket.NewSerializeBuffer()
	_ = dnsExtReq.SerializeTo(qExtBuf, gopacket.SerializeOptions{FixLengths: true})
	_ = io.inject(298, serializeUDPPacket(net.ParseIP("192.168.1.50"), net.ParseIP("8.8.8.8"), 53001, 53, qExtBuf.Bytes()))
	dnsExtResp := layers.DNS{
		ID: 0x2221, QR: true, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP("198.51.100.151")},
		},
	}
	rExtBuf := gopacket.NewSerializeBuffer()
	_ = dnsExtResp.SerializeTo(rExtBuf, gopacket.SerializeOptions{FixLengths: true})
	_ = io.inject(299, serializeUDPPacket(net.ParseIP("8.8.8.8"), net.ParseIP("192.168.1.50"), 53, 53001, rExtBuf.Bytes()))
	if routes := pbr.ActiveRoutes(); len(routes) != 0 {
		t.Fatalf("untrusted external DNS must NOT pre-route global dst_ip target: got %+v", routes)
	}

	// 1c. Trusted local resolver (127.0.0.1:53) validated response for api.openai.com -> 198.51.100.150
	//     MUST pre-populate wan2 PBR set BEFORE any TCP SYN!
	dnsReq := layers.DNS{
		ID: 0x2222, QR: false, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	}
	qBuf := gopacket.NewSerializeBuffer()
	_ = dnsReq.SerializeTo(qBuf, gopacket.SerializeOptions{FixLengths: true})
	dnsQueryPkt := serializeUDPPacket(net.ParseIP("192.168.1.50"), net.ParseIP("127.0.0.1"), 53002, 53, qBuf.Bytes())
	_ = io.inject(300, dnsQueryPkt)

	dnsResp := layers.DNS{
		ID: 0x2222, QR: true, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("api.openai.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP("198.51.100.150")},
		},
	}
	sb := gopacket.NewSerializeBuffer()
	_ = dnsResp.SerializeTo(sb, gopacket.SerializeOptions{FixLengths: true})
	dnsPkt := serializeUDPPacket(net.ParseIP("127.0.0.1"), net.ParseIP("192.168.1.50"), 53, 53002, sb.Bytes())
	_ = io.inject(301, dnsPkt)

	routes := pbr.ActiveRoutes()
	if len(routes) != 1 || routes[0].Target != "wan2" || routes[0].Key != "198.51.100.150" {
		t.Fatalf("expected DNS Pre-Route to pre-populate 198.51.100.150 -> wan2, got %+v", routes)
	}

	// 2. Dynamic 1-click IP blocklist must immediately drop TCP SYN #1!
	badIP := net.ParseIP("203.0.113.200")
	if err := hub.BlockIP(badIP, "manual-1click", time.Hour); err != nil {
		t.Fatalf("BlockIP failed: %v", err)
	}
	synBad := serializeTCPPacket(net.ParseIP("192.168.1.50"), badIP, 41000, 443, 100, true, nil)
	decBlk := io.inject(302, synBad)
	if decBlk.Verdict != protocol.VerdictDropStream {
		t.Fatalf("expected immediate VerdictDropStream on dynamically blocked IP TCP SYN, got %+v", decBlk)
	}

	// 3. Dynamic 1-click IP blocklist also drops UDP packets immediately!
	udpBad := serializeUDPPacket(net.ParseIP("192.168.1.50"), badIP, 41001, 443, []byte("hello"))
	decUDPBlk := io.inject(303, udpBad)
	if decUDPBlk.Verdict != protocol.VerdictDropStream {
		t.Fatalf("expected immediate VerdictDropStream on dynamically blocked IP UDP, got %+v", decUDPBlk)
	}

	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("engine shutdown returned error: %v", err)
	}
}

func TestGlobalWhitelistOverridesBlacklistAndStressNoLeak(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{
		WhitelistEntries: []string{"src:192.168.1.55", "*.allowed.example"},
		BlacklistEntries: []string{"203.0.113.0/24", "*.evil.example"},
	}, nil)
	pol, err := policy.Compile(nil, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatal(err)
	}
	io := newMockIO()
	eng, err := engine.New(engine.Options{
		WorkersCfg: config.WorkersConfig{Count: 2, QueueSize: 64, UDPMaxStreams: 512},
		IO:         io,
		Policy:     pol,
		Intel:      hub,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()
	<-io.ready

	blacklistedIP := net.ParseIP("203.0.113.55")
	_ = hub.BlockIP(blacklistedIP, "dynamic-test", time.Hour)

	// 1. Non-whitelisted client hitting blacklisted CIDR -> MUST drop immediately!
	decBlocked := io.inject(401, serializeTCPPacket(net.ParseIP("192.168.1.60"), blacklistedIP, 50001, 443, 1, true, nil))
	if decBlocked.Verdict != protocol.VerdictDropStream {
		t.Fatalf("expected VerdictDropStream for blacklisted CIDR, got %+v", decBlocked)
	}

	// 2. Whitelisted client (192.168.1.55) hitting the SAME blacklisted & dynamically blocked IP -> MUST allow!
	decAllowed := io.inject(402, serializeTCPPacket(net.ParseIP("192.168.1.55"), blacklistedIP, 50002, 443, 1, true, nil))
	if decAllowed.Verdict != protocol.VerdictAcceptStream {
		t.Fatalf("expected global whitelist to override blacklist & dynamic blocklist, got %+v", decAllowed)
	}

	// 3. High-churn concurrent flow stress check (1,000 UDP flows bounded cleanly with zero panic/hang).
	for i := 0; i < 1000; i++ {
		dst := net.IPv4(198, 51, byte(100+(i/250)), byte(1+(i%250)))
		pkt := serializeUDPPacket(net.ParseIP("192.168.1.80"), dst, uint16(30000+(i%20000)), 12345, []byte("ping-stress-payload"))
		_ = io.inject(uint32(1000+i), pkt)
	}

	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("engine shutdown returned error: %v", err)
	}
}
