// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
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
		!strings.Contains(script, "set blocked_pair_v4") ||
		!strings.Contains(script, "set reroute_rst_v4") ||
		!strings.Contains(script, "set reroute_rst_v6") ||
		!strings.Contains(script, "ip saddr . ip daddr @blocked_pair_v4") ||
		!strings.Contains(script, "@reroute_rst_v4 counter reject with tcp reset") ||
		!strings.Contains(script, "reject with tcp reset") ||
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
}
