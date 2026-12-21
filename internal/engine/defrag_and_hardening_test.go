// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func buildTestTLSClientHelloPayload(sni string) []byte {
	sniBytes := []byte(sni)
	// SNI extension (type 0x0000)
	var ext []byte
	listLen := 1 + 2 + len(sniBytes)
	ext = append(ext, 0x00, 0x00)
	ext = binary.BigEndian.AppendUint16(ext, uint16(listLen+2))
	ext = binary.BigEndian.AppendUint16(ext, uint16(listLen))
	ext = append(ext, 0x00) // host_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sniBytes)))
	ext = append(ext, sniBytes...)

	// ClientHello body: version(2) + random(32) + sidLen(1) + csLen(2)+cs(2) + compLen(1)+comp(1) + extLen(2) + ext
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session id len
	body = append(body, 0x00, 0x02) // cipher suites len
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00) // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	// Handshake header: type=1 (ClientHello) + 3-byte length
	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	// TLS record header: type=0x16 + version=0x0301 + 2-byte length
	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func makeRawIPv4TCPPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, syn, ack bool, payload []byte, corruptChecksum bool) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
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
		t.Fatalf("serialize ipv4 tcp: %v", err)
	}
	raw := append([]byte(nil), buf.Bytes()...)
	if corruptChecksum {
		// Flip bits in TCP checksum (bytes 20+16 .. 20+17).
		raw[36] ^= 0xFF
		raw[37] ^= 0xAA
	}
	return raw
}

func TestVerifyTCPChecksumAndDefragIPv4IPv6(t *testing.T) {
	// 1. Valid vs corrupted IPv4 TCP checksum (odd payload length tests odd-byte padding).
	validRaw := makeRawIPv4TCPPacket(t, "192.168.1.10", "198.51.100.1", 50000, 443, 100, false, true, []byte("hello"), false)
	validPkt := gopacket.NewPacket(validRaw, layers.LayerTypeIPv4, gopacket.Default)
	if !verifyTCPChecksum(validPkt.NetworkLayer(), validPkt.TransportLayer().(*layers.TCP)) {
		t.Fatalf("expected valid IPv4 TCP checksum to pass")
	}
	badRaw := makeRawIPv4TCPPacket(t, "192.168.1.10", "198.51.100.1", 50000, 443, 100, false, true, []byte("hello"), true)
	badPkt := gopacket.NewPacket(badRaw, layers.LayerTypeIPv4, gopacket.Default)
	if verifyTCPChecksum(badPkt.NetworkLayer(), badPkt.TransportLayer().(*layers.TCP)) {
		t.Fatalf("expected corrupted IPv4 TCP checksum to be rejected")
	}

	// 2. Valid vs corrupted IPv6 TCP checksum.
	ip6 := &layers.IPv6{
		Version:    6,
		HopLimit:   64,
		NextHeader: layers.IPProtocolTCP,
		SrcIP:      net.ParseIP("2001:db8::10"),
		DstIP:      net.ParseIP("2001:db8::99"),
	}
	tcp6 := &layers.TCP{SrcPort: 50001, DstPort: 443, Seq: 1, ACK: true, Window: 65535}
	_ = tcp6.SetNetworkLayerForChecksum(ip6)
	buf6 := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf6, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip6, tcp6, gopacket.Payload([]byte("abc"))); err != nil {
		t.Fatalf("serialize ipv6 tcp: %v", err)
	}
	raw6 := append([]byte(nil), buf6.Bytes()...)
	pkt6 := gopacket.NewPacket(raw6, layers.LayerTypeIPv6, gopacket.Default)
	if !verifyTCPChecksum(pkt6.NetworkLayer(), pkt6.TransportLayer().(*layers.TCP)) {
		t.Fatalf("expected valid IPv6 TCP checksum to pass")
	}
	raw6Bad := append([]byte(nil), raw6...)
	raw6Bad[40+16] ^= 0x55
	pkt6Bad := gopacket.NewPacket(raw6Bad, layers.LayerTypeIPv6, gopacket.Default)
	if verifyTCPChecksum(pkt6Bad.NetworkLayer(), pkt6Bad.TransportLayer().(*layers.TCP)) {
		t.Fatalf("expected corrupted IPv6 TCP checksum to be rejected")
	}

	// 3. IPv4 fragmentation reassembly + RFC 5722 overlap rejection.
	ch := buildTestTLSClientHelloPayload("blocked.example.com")
	fullIPv4 := makeRawIPv4TCPPacket(t, "192.168.1.10", "198.51.100.2", 51000, 443, 1001, false, true, ch, false)
	ipPayload := fullIPv4[20:]
	splitAt := 24 // multiple of 8 bytes
	frag1 := make([]byte, 20+splitAt)
	copy(frag1[:20], fullIPv4[:20])
	copy(frag1[20:], ipPayload[:splitAt])
	binary.BigEndian.PutUint16(frag1[2:4], uint16(len(frag1)))
	binary.BigEndian.PutUint16(frag1[4:6], 0x1234)
	binary.BigEndian.PutUint16(frag1[6:8], 0x2000) // MF=1, offset=0
	binary.BigEndian.PutUint16(frag1[10:12], computeIPv4HeaderChecksum(frag1[:20]))

	frag2 := make([]byte, 20+len(ipPayload)-splitAt)
	copy(frag2[:20], fullIPv4[:20])
	copy(frag2[20:], ipPayload[splitAt:])
	binary.BigEndian.PutUint16(frag2[2:4], uint16(len(frag2)))
	binary.BigEndian.PutUint16(frag2[4:6], 0x1234)
	binary.BigEndian.PutUint16(frag2[6:8], uint16(splitAt/8)) // MF=0, offset=3
	binary.BigEndian.PutUint16(frag2[10:12], computeIPv4HeaderChecksum(frag2[:20]))

	if !isIPFragmentRaw(frag1) || !isIPFragmentRaw(frag2) || isIPFragmentRaw(fullIPv4) {
		t.Fatalf("isIPFragmentRaw detection mismatch")
	}
	r := newIPFragReassembler()
	now := time.Now()
	if _, ready := r.ReassembleRaw(frag1, now); ready {
		t.Fatalf("first fragment alone must not be ready")
	}
	reass, ready := r.ReassembleRaw(frag2, now)
	if !ready {
		t.Fatalf("expected IPv4 reassembly to complete on second fragment")
	}
	rp := gopacket.NewPacket(reass, layers.LayerTypeIPv4, gopacket.Default)
	rtcp, ok := rp.TransportLayer().(*layers.TCP)
	if !ok || !verifyTCPChecksum(rp.NetworkLayer(), rtcp) {
		t.Fatalf("reassembled IPv4 TCP packet failed decode or checksum verification")
	}

	// Overlapping fragment (offset=16 overlaps [0..24]) must abort assembly cleanly.
	r.ReassembleRaw(frag1, now)
	overlap := make([]byte, 20+len(ipPayload)-16)
	copy(overlap[:20], fullIPv4[:20])
	copy(overlap[20:], ipPayload[16:])
	binary.BigEndian.PutUint16(overlap[2:4], uint16(len(overlap)))
	binary.BigEndian.PutUint16(overlap[4:6], 0x1234)
	binary.BigEndian.PutUint16(overlap[6:8], uint16(16/8))
	binary.BigEndian.PutUint16(overlap[10:12], computeIPv4HeaderChecksum(overlap[:20]))
	if _, ready := r.ReassembleRaw(overlap, now); ready {
		t.Fatalf("overlapping fragment must be rejected per RFC 5722")
	}
}

func TestPreSYNMidStreamBypassAndBadChecksumChaffDefense(t *testing.T) {
	specs := []policy.RuleSpec{
		{
			Name:   "block-evil-sni",
			Action: "block",
			Expr:   `tls?.sni == "evil.example.com"`,
		},
	}
	pol, err := policy.Compile(specs, analyzers.DefaultRegistry(), nil, nil, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	w := newWorker(workerOptions{
		id:         0,
		cfg:        config.Default().Workers,
		policy:     pol,
		nextStream: func() int64 { return 1 },
	})

	feed := func(raw []byte) protocol.VerdictDecision {
		p := gopacket.NewPacket(raw, layers.LayerTypeIPv4, gopacket.Default)
		return w.process(42, p)
	}

	// Step 1 (C4 attack): attacker injects forged empty pre-SYN ACK on the 5-tuple before SYN.
	// Engine MUST NOT emit VerdictAcceptStream fast-path offload!
	preAck := makeRawIPv4TCPPacket(t, "192.168.1.50", "198.51.100.5", 52000, 443, 999, false, true, nil, false)
	if dec := feed(preAck); dec.Verdict == protocol.VerdictAcceptStream {
		t.Fatalf("pre-SYN empty ACK must NEVER trigger VerdictAcceptStream fast-path offload!")
	}

	// Step 2: real TCP SYN arrives on the same 5-tuple -> stream must upgrade to full DPI!
	syn := makeRawIPv4TCPPacket(t, "192.168.1.50", "198.51.100.5", 52000, 443, 1000, true, false, nil, false)
	feed(syn)

	// Step 3 (C6 badsum chaff attack): inject fake benign ClientHello with corrupted TCP checksum at seq=1001.
	chaff := makeRawIPv4TCPPacket(t, "192.168.1.50", "198.51.100.5", 52000, 443, 1001, false, true, buildTestTLSClientHelloPayload("google.com"), true)
	feed(chaff)

	// Step 4: real TLS ClientHello with evil.example.com and valid checksum at seq=1001 MUST be blocked!
	realCH := makeRawIPv4TCPPacket(t, "192.168.1.50", "198.51.100.5", 52000, 443, 1001, false, true, buildTestTLSClientHelloPayload("evil.example.com"), false)
	dec := feed(realCH)
	if dec.Verdict != protocol.VerdictDropStream {
		t.Fatalf("expected VerdictDropStream after pre-SYN upgrade + badsum chaff rejection, got verdict=%d", dec.Verdict)
	}

	// Step 5 (C7 live policy hot-swap): replace policy object with a brand-new ModeAudit engine
	// and verify the already-finalized stream immediately honors ModeAudit!
	auditPol, err := policy.Compile(specs, analyzers.DefaultRegistry(), nil, nil, protocol.ModeAudit, nil)
	if err != nil {
		t.Fatalf("compile audit policy: %v", err)
	}
	w.setPolicy(auditPol)
	nextPkt := makeRawIPv4TCPPacket(t, "192.168.1.50", "198.51.100.5", 52000, 443, 1001+uint32(len(buildTestTLSClientHelloPayload("evil.example.com"))), false, true, []byte("more"), false)
	if decAfter := feed(nextPkt); decAfter.Verdict != protocol.VerdictAccept {
		t.Fatalf("expected hot-swapped audit policy to override finalized stream to VerdictAccept, got %d", decAfter.Verdict)
	}
}

func TestCancelledAsyncCommandAndO1BlastRadius(t *testing.T) {
	w := newWorker(workerOptions{
		id:         0,
		cfg:        config.Default().Workers,
		policy:     nil,
		nextStream: func() int64 { return 1 },
	})
	cancelled := &atomic.Bool{}
	cancelled.Store(true)
	res := w.handleAsyncCommand(asyncFlowCommand{
		streamID:  1,
		action:    protocol.ActionBlock,
		cancelled: cancelled,
	})
	if res.enforced || res.outcome != "enforcement_failed" {
		t.Fatalf("cancelled async command must abort without enforcing, got %+v", res)
	}

	eng := &Engine{
		flowCtx:      make(map[uint64]trackedFlowEntry),
		dstIPFlowCnt: make(map[string]int),
	}
	dst := net.ParseIP("198.51.100.77")
	eng.trackFlowMeta(0, protocol.FlowMeta{StreamID: 1, DstIP: dst}, nil)
	eng.trackFlowMeta(0, protocol.FlowMeta{StreamID: 2, DstIP: dst}, nil)
	eng.trackFlowMeta(0, protocol.FlowMeta{StreamID: 3, DstIP: dst}, nil)
	if got := eng.countDstIPBlastRadius(dst, 1, time.Now()); got != 2 {
		t.Fatalf("expected 2 other flows sharing dst IP, got %d", got)
	}
}
