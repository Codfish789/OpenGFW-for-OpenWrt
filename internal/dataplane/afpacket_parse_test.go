// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package dataplane

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func buildTestEthIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, vlan bool) []byte {
	var eth []byte
	// dst mac + src mac
	eth = append(eth, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
	if vlan {
		eth = append(eth, 0x81, 0x00, 0x00, 0x0a) // VLAN 10
	}
	eth = append(eth, 0x08, 0x00) // IPv4

	ip := make([]byte, 24) // 20B IPv4 + 4B TCP ports
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[9] = 6 // TCP
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(ip[20:22], srcPort)
	binary.BigEndian.PutUint16(ip[22:24], dstPort)

	return append(eth, ip...)
}

func TestParseEthernetToIPAndBidirectionalHash(t *testing.T) {
	fwd := buildTestEthIPv4TCP("192.168.1.50", "1.1.1.1", 51234, 443, false)
	rev := buildTestEthIPv4TCP("1.1.1.1", "192.168.1.50", 443, 51234, true)

	ipFwd, ok := ParseEthernetToIP(fwd)
	if !ok {
		t.Fatalf("failed to parse IPv4 Ethernet frame")
	}
	ipRev, ok := ParseEthernetToIP(rev)
	if !ok {
		t.Fatalf("failed to parse VLAN-tagged IPv4 frame")
	}

	mFwd, ok := ComputeCanonicalStreamID(ipFwd)
	if !ok {
		t.Fatalf("ComputeCanonicalStreamID failed on forward packet")
	}
	mRev, ok := ComputeCanonicalStreamID(ipRev)
	if !ok {
		t.Fatalf("ComputeCanonicalStreamID failed on reverse packet")
	}
	if mFwd.StreamID != mRev.StreamID {
		t.Fatalf("expected symmetric StreamID for bidirectional flow, got %d vs %d", mFwd.StreamID, mRev.StreamID)
	}
	if mFwd.DstIP.String() != "1.1.1.1" || mFwd.DstPort != 443 || mFwd.Proto != 6 {
		t.Fatalf("unexpected forward metadata: %+v", mFwd)
	}

	// Non-IP (ARP 0x0806) and truncated frames must be ignored cleanly.
	arp := make([]byte, 42)
	arp[12], arp[13] = 0x08, 0x06
	if _, ok := ParseEthernetToIP(arp); ok {
		t.Fatalf("ARP frame must not parse as IP")
	}
	if _, ok := ParseEthernetToIP([]byte{1, 2, 3}); ok {
		t.Fatalf("truncated frame must fail")
	}
}

func TestIsPrivateOrSpecialIPAndNFTBlockScript(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "192.168.1.1", "10.0.0.1", "172.16.5.2", "100.64.1.1", "224.0.0.251", "fe80::1"} {
		if !IsPrivateOrSpecialIP(net.ParseIP(s)) {
			t.Fatalf("expected %s to be protected private/special IP", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "198.51.100.1", "2606:4700:4700::1111"} {
		if IsPrivateOrSpecialIP(net.ParseIP(s)) {
			t.Fatalf("expected public IP %s to be eligible", s)
		}
	}

	script := BuildNFTBlockEnforcerScript(true)
	if !strings.Contains(script, "table inet opengfw_block") ||
		!strings.Contains(script, "set blocked_v4") ||
		!strings.Contains(script, "set blocked_flow_v4") ||
		!strings.Contains(script, "set blocked_flow_v6") ||
		!strings.Contains(script, "set reroute_rst_v4") ||
		!strings.Contains(script, "set reroute_rst_v6") ||
		!strings.Contains(script, "size 8192") ||
		!strings.Contains(script, "ip saddr @blocked_v4") ||
		!strings.Contains(script, "ip6 saddr @blocked_v6") ||
		!strings.Contains(script, "ip saddr . ip daddr . meta l4proto . th sport . th dport @blocked_flow_v4") ||
		!strings.Contains(script, "@reroute_rst_v4 counter reject with tcp reset") ||
		!strings.Contains(script, "ip daddr . ip saddr . tcp dport . tcp sport @reroute_rst_v4 counter reject with tcp reset") ||
		!strings.Contains(script, "reject with tcp reset") ||
		strings.Contains(script, "blocked_pair_v4") ||
		strings.Contains(script, "queue num") {
		t.Fatalf("unexpected zero-kmod nft block enforcer script:\n%s", script)
	}
}

func TestIPv6ExtensionHeaderStreamID(t *testing.T) {
	// IPv6 (40B) + Hop-by-Hop Ext Header (8B, next=44) + Fragment Header (8B, next=6 TCP) + 4B TCP ports.
	pkt := make([]byte, 40+8+8+4)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(8+8+4))
	pkt[6] = 0 // Hop-by-Hop
	copy(pkt[8:24], net.ParseIP("2001:db8::1").To16())
	copy(pkt[24:40], net.ParseIP("2606:4700::1111").To16())
	// Hop-by-Hop header: next=44 (Fragment), hdrExtLen=0 => (0+1)*8 = 8B
	pkt[40] = 44
	pkt[41] = 0
	// Fragment header: next=6 (TCP), 8B
	pkt[48] = 6
	// TCP ports: 54321 -> 443
	binary.BigEndian.PutUint16(pkt[56:58], 54321)
	binary.BigEndian.PutUint16(pkt[58:60], 443)

	meta, ok := ComputeCanonicalStreamID(pkt)
	if !ok || meta.Proto != 6 || meta.SrcPort != 54321 || meta.DstPort != 443 {
		t.Fatalf("failed to traverse IPv6 extension headers: ok=%v meta=%+v", ok, meta)
	}

	// Reverse packet without extension headers must hash to the exact same canonical StreamID.
	rev := make([]byte, 40+4)
	rev[0] = 0x60
	binary.BigEndian.PutUint16(rev[4:6], 4)
	rev[6] = 6
	copy(rev[8:24], net.ParseIP("2606:4700::1111").To16())
	copy(rev[24:40], net.ParseIP("2001:db8::1").To16())
	binary.BigEndian.PutUint16(rev[40:42], 443)
	binary.BigEndian.PutUint16(rev[42:44], 54321)
	revMeta, ok := ComputeCanonicalStreamID(rev)
	if !ok || revMeta.StreamID != meta.StreamID {
		t.Fatalf("IPv6 extension-header stream hash mismatch: %d vs %d", meta.StreamID, revMeta.StreamID)
	}
}

func TestEncodeNFTKeysForAFPacketNetlink(t *testing.T) {
	v4Cli := net.ParseIP("192.168.1.50")
	v4Rem := net.ParseIP("198.51.100.77")
	v6Cli := net.ParseIP("fd00::50")
	v6Rem := net.ParseIP("2001:db8::77")

	if k, isV6 := EncodeNFTIPKey(v4Rem); isV6 || len(k) != 4 {
		t.Fatalf("unexpected v4 IP key: len=%d isV6=%v", len(k), isV6)
	}
	if k, isV6 := EncodeNFTIPKey(v6Rem); !isV6 || len(k) != 16 {
		t.Fatalf("unexpected v6 IP key: len=%d isV6=%v", len(k), isV6)
	}
	if pk, isV6, ok := EncodeNFTPairKey(v4Cli, v4Rem); !ok || isV6 || len(pk) != 8 {
		t.Fatalf("unexpected v4 pair key: len=%d isV6=%v ok=%v", len(pk), isV6, ok)
	}
	if pk, isV6, ok := EncodeNFTPairKey(v6Cli, v6Rem); !ok || !isV6 || len(pk) != 32 {
		t.Fatalf("unexpected v6 pair key: len=%d isV6=%v ok=%v", len(pk), isV6, ok)
	}
	if _, _, ok := EncodeNFTPairKey(v4Cli, v6Rem); ok {
		t.Fatalf("mismatched v4/v6 pair must be rejected")
	}

	rk4, isV6, ok := EncodeNFTRerouteTupleKey(v4Cli, v4Rem, 54321, 443)
	if !ok || isV6 || len(rk4) != 16 {
		t.Fatalf("unexpected v4 reroute 4-tuple key: len=%d isV6=%v ok=%v", len(rk4), isV6, ok)
	}
	if binary.BigEndian.Uint16(rk4[8:10]) != 54321 || binary.BigEndian.Uint16(rk4[12:14]) != 443 {
		t.Fatalf("unexpected v4 reroute ports: %x", rk4)
	}

	rk6, isV6, ok := EncodeNFTRerouteTupleKey(v6Cli, v6Rem, 54321, 443)
	if !ok || !isV6 || len(rk6) != 40 {
		t.Fatalf("unexpected v6 reroute 4-tuple key: len=%d isV6=%v ok=%v", len(rk6), isV6, ok)
	}
	if binary.BigEndian.Uint16(rk6[32:34]) != 54321 || binary.BigEndian.Uint16(rk6[36:38]) != 443 {
		t.Fatalf("unexpected v6 reroute ports: %x", rk6)
	}

	fk4, isV6, ok := EncodeNFTFlow5TupleKey(v4Cli, v4Rem, 6, 54321, 443)
	if !ok || isV6 || len(fk4) != 20 || fk4[8] != 6 || binary.BigEndian.Uint16(fk4[12:14]) != 54321 || binary.BigEndian.Uint16(fk4[16:18]) != 443 {
		t.Fatalf("unexpected v4 5-tuple key: len=%d isV6=%v ok=%v bytes=%x", len(fk4), isV6, ok, fk4)
	}
	fk6, isV6, ok := EncodeNFTFlow5TupleKey(v6Cli, v6Rem, 17, 54321, 443)
	if !ok || !isV6 || len(fk6) != 44 || fk6[32] != 17 || binary.BigEndian.Uint16(fk6[36:38]) != 54321 || binary.BigEndian.Uint16(fk6[40:42]) != 443 {
		t.Fatalf("unexpected v6 5-tuple key: len=%d isV6=%v ok=%v bytes=%x", len(fk6), isV6, ok, fk6)
	}
}

type fakeNFTOperator struct {
	sets       map[string]map[string]bool
	failSets   map[string]error
	writeCalls int
}

func newFakeNFTOperator() *fakeNFTOperator {
	return &fakeNFTOperator{
		sets:     make(map[string]map[string]bool),
		failSets: make(map[string]error),
	}
}

func (f *fakeNFTOperator) MutateElement(setName string, keyBytes []byte, _ string, _ time.Duration, add bool) error {
	f.writeCalls++
	if err := f.failSets[setName]; err != nil {
		return err
	}
	if f.sets[setName] == nil {
		f.sets[setName] = make(map[string]bool)
	}
	k := string(keyBytes)
	if add {
		f.sets[setName][k] = true
	} else {
		delete(f.sets[setName], k)
	}
	return nil
}

// simulates the exact nftables forward_block ruleset against a packet 5-tuple.
func (f *fakeNFTOperator) packetBlocked(srcIP, dstIP net.IP, proto uint8, srcPort, dstPort uint16) bool {
	if fwdKey, isV6, ok := EncodeNFTFlow5TupleKey(srcIP, dstIP, proto, srcPort, dstPort); ok {
		setName := "blocked_flow_v4"
		if isV6 {
			setName = "blocked_flow_v6"
		}
		if f.sets[setName][string(fwdKey)] {
			return true
		}
	}
	if revKey, isV6, ok := EncodeNFTFlow5TupleKey(dstIP, srcIP, proto, dstPort, srcPort); ok {
		setName := "blocked_flow_v4"
		if isV6 {
			setName = "blocked_flow_v6"
		}
		if f.sets[setName][string(revKey)] {
			return true
		}
	}
	if dstKey, isV6 := EncodeNFTIPKey(dstIP); len(dstKey) > 0 {
		setName := "blocked_v4"
		if isV6 {
			setName = "blocked_v6"
		}
		if f.sets[setName][string(dstKey)] {
			return true
		}
	}
	return false
}

// Acceptance scenario: two LAN clients, same CDN IP, multiple connections.
// Verifies strict 5-tuple isolation, zero widening on single-packet drop,
// zero fallback to pair/dstIP on nft failure, and IPv6 GUA LAN client protection.
func TestAFPacketBlastRadiusTwoClientsSameCDNIP(t *testing.T) {
	_, v6LanNet, _ := net.ParseCIDR("2001:db8:cafe::/64")
	op := newFakeNFTOperator()
	enf := newAFFlowEnforcer(true, true, []*net.IPNet{v6LanNet}, op, nil)
	enf.SetRulesInstalled(true)

	caps := enf.Capabilities()
	if caps.InlinePacketDrop || caps.InlinePacketModify || !caps.Flow5TupleBlock || !caps.GlobalIPBlock {
		t.Fatalf("unexpected AF_PACKET capabilities: %+v", caps)
	}

	clientA := net.ParseIP("192.168.1.10")
	clientB := net.ParseIP("192.168.1.20")
	cdnIP := net.ParseIP("104.16.1.1")

	connA1 := ParsedPacketMeta{SrcIP: clientA, DstIP: cdnIP, SrcPort: 51001, DstPort: 443, Proto: 6}
	connA2 := ParsedPacketMeta{SrcIP: clientA, DstIP: cdnIP, SrcPort: 51002, DstPort: 443, Proto: 6}
	connB1 := ParsedPacketMeta{SrcIP: clientB, DstIP: cdnIP, SrcPort: 52001, DstPort: 443, Proto: 6}

	// 1. Blocking Conn A1 (VerdictDropStream) must block ONLY Conn A1 (both directions).
	if err := enf.EnforceVerdict(connA1, protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}); err != nil {
		t.Fatalf("expected 5-tuple drop stream to succeed, got %v", err)
	}
	if !op.packetBlocked(clientA, cdnIP, 6, 51001, 443) || !op.packetBlocked(cdnIP, clientA, 6, 443, 51001) {
		t.Fatalf("Conn A1 must be blocked in both directions")
	}
	if op.packetBlocked(clientA, cdnIP, 6, 51002, 443) || op.packetBlocked(cdnIP, clientA, 6, 443, 51002) {
		t.Fatalf("blast radius widened: Client A sibling Conn A2 to same CDN IP was blocked!")
	}
	if op.packetBlocked(clientB, cdnIP, 6, 52001, 443) || op.packetBlocked(cdnIP, clientB, 6, 443, 52001) {
		t.Fatalf("blast radius widened: Client B Conn B1 to same CDN IP was blocked!")
	}
	if len(op.sets["blocked_v4"]) != 0 {
		t.Fatalf("5-tuple block must never touch blocked_v4, got %d entries", len(op.sets["blocked_v4"]))
	}

	// 2. Single-packet drop (VerdictDrop) and inline modify must return ErrUnsupportedEnforcementScope
	// without widening into a 10-minute flow/pair/IP block.
	beforeWrites := op.writeCalls
	if err := enf.EnforceVerdict(connA2, protocol.VerdictDecision{Verdict: protocol.VerdictDrop}); !errors.Is(err, ErrUnsupportedEnforcementScope) {
		t.Fatalf("expected ErrUnsupportedEnforcementScope for single-packet drop, got %v", err)
	}
	if err := enf.EnforceVerdict(connA2, protocol.VerdictDecision{Verdict: protocol.VerdictAcceptModify}); !errors.Is(err, ErrUnsupportedEnforcementScope) {
		t.Fatalf("expected ErrUnsupportedEnforcementScope for inline modify, got %v", err)
	}
	if op.writeCalls != beforeWrites || op.packetBlocked(clientA, cdnIP, 6, 51002, 443) {
		t.Fatalf("unsupported verdict must not modify nft sets or block Conn A2")
	}

	// 3. Failure inserting into blocked_flow_v4 must return error and NEVER fall back to blocked_v4.
	op.failSets["blocked_flow_v4"] = errors.New("netlink EOPNOTSUPP")
	if err := enf.EnforceVerdict(connB1, protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}); err == nil {
		t.Fatalf("expected error when blocked_flow_v4 write fails")
	}
	if len(op.sets["blocked_v4"]) != 0 || op.packetBlocked(clientB, cdnIP, 6, 52001, 443) {
		t.Fatalf("failed 5-tuple insert must NEVER fall back to global dstIP block!")
	}
	delete(op.failSets, "blocked_flow_v4")

	// 4. UnblockIP must also clean up any active 5-tuple flow entries for that remote IP.
	if !enf.UnblockIP(cdnIP) {
		t.Fatalf("expected UnblockIP to report removed 5-tuple flow")
	}
	if op.packetBlocked(clientA, cdnIP, 6, 51001, 443) {
		t.Fatalf("Conn A1 should be unblocked after UnblockIP")
	}

	// 5. IPv6 GUA LAN client must be recognized as local and never globally blocked.
	v6Client := net.ParseIP("2001:db8:cafe::10")
	v6CDN := net.ParseIP("2606:4700:4700::1111")
	if err := enf.BlockIP(v6Client, time.Minute, false, true); !errors.Is(err, ErrUnsupportedEnforcementScope) {
		t.Fatalf("expected local IPv6 GUA client to be protected from BlockIP, got %v", err)
	}
	// Server->client packet on IPv6 GUA must still only block that exact 5-tuple.
	revV6 := ParsedPacketMeta{SrcIP: v6CDN, DstIP: v6Client, SrcPort: 443, DstPort: 55001, Proto: 17}
	if err := enf.EnforceVerdict(revV6, protocol.VerdictDecision{Verdict: protocol.VerdictDropStream}); err != nil {
		t.Fatalf("expected IPv6 5-tuple block to succeed, got %v", err)
	}
	if !op.packetBlocked(v6Client, v6CDN, 17, 55001, 443) || op.packetBlocked(v6Client, v6CDN, 17, 55002, 443) {
		t.Fatalf("IPv6 5-tuple isolation failed")
	}

	// 6. ResetTCP on non-TCP flow or with RST disabled must report ErrUnsupportedEnforcementScope.
	if err := enf.EnforceVerdict(revV6, protocol.VerdictDecision{Verdict: protocol.VerdictRouteStream, ResetTCP: true}); !errors.Is(err, ErrUnsupportedEnforcementScope) {
		t.Fatalf("expected ErrUnsupportedEnforcementScope for UDP ResetTCP, got %v", err)
	}
	enfNoRST := newAFFlowEnforcer(true, false, []*net.IPNet{v6LanNet}, op, nil)
	enfNoRST.SetRulesInstalled(true)
	if err := enfNoRST.EnforceVerdict(connA1, protocol.VerdictDecision{Verdict: protocol.VerdictRouteStream, ResetTCP: true}); !errors.Is(err, ErrUnsupportedEnforcementScope) {
		t.Fatalf("expected ErrUnsupportedEnforcementScope when RST disabled, got %v", err)
	}
}

func TestParsePPPoEQinQRawIPAndIPv6AH(t *testing.T) {
	// Build a minimal IPv4 TCP packet.
	ip4 := make([]byte, 24)
	ip4[0] = 0x45
	binary.BigEndian.PutUint16(ip4[2:4], uint16(len(ip4)))
	ip4[9] = 6
	copy(ip4[12:16], net.ParseIP("192.168.1.10").To4())
	copy(ip4[16:20], net.ParseIP("1.1.1.1").To4())
	binary.BigEndian.PutUint16(ip4[20:22], 40000)
	binary.BigEndian.PutUint16(ip4[22:24], 443)

	// 1. ParseRawIP on L3 tunnel packet (e.g. WireGuard/TUN).
	raw, ok := ParseRawIP(ip4)
	if !ok || len(raw) != len(ip4) {
		t.Fatalf("ParseRawIP failed on valid IPv4 packet")
	}

	// 2. QinQ (0x88A8 + 0x8100 + 0x9100) + PPPoE Session (0x8864) + PPP IPv4 (0x0021).
	frame := []byte{
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
		0x88, 0xa8, 0x00, 0x64,
		0x81, 0x00, 0x00, 0xc8,
		0x91, 0x00, 0x01, 0x2c,
		0x88, 0x64, // PPPoE Session
		0x11, 0x00, 0x00, 0x01, 0x00, byte(len(ip4) + 2), // ver/type, code, sid, len
		0x00, 0x21, // PPP IPv4
	}
	frame = append(frame, ip4...)
	parsed, ok := ParseEthernetToIP(frame)
	if !ok || len(parsed) != len(ip4) {
		t.Fatalf("ParseEthernetToIP failed on QinQ+PPPoE IPv4 frame: ok=%v len=%d", ok, len(parsed))
	}
	meta, ok := ComputeCanonicalStreamID(parsed)
	if !ok || meta.SrcPort != 40000 || meta.DstPort != 443 || meta.Proto != 6 {
		t.Fatalf("unexpected QinQ+PPPoE metadata: %+v", meta)
	}

	// 3. IPv6 with AH (next=51, len=(1+2)*4=12B) -> TCP (next=6).
	v6 := make([]byte, 40+12+4)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 16)
	v6[6] = 51 // AH
	copy(v6[8:24], net.ParseIP("2001:db8::10").To16())
	copy(v6[24:40], net.ParseIP("2606:4700::1111").To16())
	v6[40] = 6 // next header = TCP
	v6[41] = 1 // AH payload len = (1+2)*4 = 12 bytes
	binary.BigEndian.PutUint16(v6[52:54], 55555)
	binary.BigEndian.PutUint16(v6[54:56], 443)
	m6, ok := ComputeCanonicalStreamID(v6)
	if !ok || m6.Proto != 6 || m6.SrcPort != 55555 || m6.DstPort != 443 {
		t.Fatalf("IPv6 AH traversal failed: ok=%v meta=%+v", ok, m6)
	}

	// 4. ParseEthernetToIPWithMAC extracts exact outer L2 source & destination MACs.
	dstMACExp := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	srcMACExp := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	ethV6 := make([]byte, 14+len(v6))
	copy(ethV6[0:6], dstMACExp[:])
	copy(ethV6[6:12], srcMACExp[:])
	binary.BigEndian.PutUint16(ethV6[12:14], 0x86DD)
	copy(ethV6[14:], v6)
	payloadV6, gotSrc, gotDst, hasMAC, okMAC := ParseEthernetToIPWithMAC(ethV6)
	if !okMAC || !hasMAC || len(payloadV6) != len(v6) || gotSrc != srcMACExp || gotDst != dstMACExp {
		t.Fatalf("ParseEthernetToIPWithMAC mismatch: ok=%v has=%v src=%x dst=%x", okMAC, hasMAC, gotSrc, gotDst)
	}
}
