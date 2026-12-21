// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package dataplane

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"net"
	"strings"
)

const nftBlockTableName = "opengfw_block"

// ParsedPacketMeta holds L3/L4 (and optional L2 Ethernet) metadata extracted from a captured packet.
type ParsedPacketMeta struct {
	StreamID     uint32
	SrcIP        net.IP
	DstIP        net.IP
	SrcPort      uint16
	DstPort      uint16
	Proto        uint8
	L4Offset     int
	NonFirstFrag bool
	SrcMAC       [6]byte
	DstMAC       [6]byte
	HasMAC       bool
}

// CanonicalFlowKey uniquely identifies a bidirectional L3/L4 5-tuple without 32-bit hash collisions.
type CanonicalFlowKey struct {
	A     [16]byte
	B     [16]byte
	APort uint16
	BPort uint16
	Proto uint8
	IsV6  bool
}

// CanonicalFlowKeyFromEndpoints builds a canonical bidirectional 5-tuple key.
func CanonicalFlowKeyFromEndpoints(srcIP, dstIP net.IP, proto uint8, srcPort, dstPort uint16) (CanonicalFlowKey, bool) {
	if srcIP == nil || dstIP == nil {
		return CanonicalFlowKey{}, false
	}
	s4, d4 := srcIP.To4(), dstIP.To4()
	if (s4 == nil) != (d4 == nil) {
		return CanonicalFlowKey{}, false
	}
	var aSlice, bSlice []byte
	isV6 := s4 == nil
	if !isV6 {
		aSlice, bSlice = s4, d4
	} else {
		aSlice, bSlice = srcIP.To16(), dstIP.To16()
		if len(aSlice) != 16 || len(bSlice) != 16 {
			return CanonicalFlowKey{}, false
		}
	}
	aPort, bPort := srcPort, dstPort
	cmp := bytes.Compare(aSlice, bSlice)
	if cmp > 0 || (cmp == 0 && aPort > bPort) {
		aSlice, bSlice = bSlice, aSlice
		aPort, bPort = bPort, aPort
	}
	var k CanonicalFlowKey
	copy(k.A[:], aSlice)
	copy(k.B[:], bSlice)
	k.APort = aPort
	k.BPort = bPort
	k.Proto = proto
	k.IsV6 = isV6
	return k, true
}

// ParseRawIP validates and returns an owned copy of an unframed L3 IPv4/IPv6 packet
// (used on non-Ethernet AF_PACKET interfaces such as WireGuard, TUN, or PPPoE L3 devices).
func ParseRawIP(payload []byte) ([]byte, bool) {
	if len(payload) < 20 {
		return nil, false
	}
	switch payload[0] >> 4 {
	case 4:
		totalLen := int(binary.BigEndian.Uint16(payload[2:4]))
		if totalLen >= 20 && totalLen <= len(payload) {
			payload = payload[:totalLen]
		}
	case 6:
		if len(payload) < 40 {
			return nil, false
		}
		pLen := int(binary.BigEndian.Uint16(payload[4:6]))
		if pLen > 0 && 40+pLen <= len(payload) {
			payload = payload[:40+pLen]
		}
	default:
		return nil, false
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	// Repair Linux TX TSO/GSO IPv6 frames where payload_len is left 0 until NIC segmentation.
	if (cp[0]>>4) == 6 && binary.BigEndian.Uint16(cp[4:6]) == 0 && len(cp) > 40 && len(cp)-40 <= 65535 {
		binary.BigEndian.PutUint16(cp[4:6], uint16(len(cp)-40))
	}
	return cp, true
}

// ParseEthernetToIP strips the Ethernet header (including up to 4 802.1Q / 802.1ad /
// QinQ 0x9100 VLAN tags and optional PPPoE Session 0x8864 framing) and returns an
// owned copy of the enclosed IPv4 or IPv6 packet.
func ParseEthernetToIP(frame []byte) ([]byte, bool) {
	ipPayload, _, _, _, ok := ParseEthernetToIPWithMAC(frame)
	return ipPayload, ok
}

// ParseEthernetToIPWithMAC strips Ethernet/VLAN/PPPoE framing and returns the owned L3
// IPv4/IPv6 payload together with the outer Ethernet source and destination MAC addresses.
func ParseEthernetToIPWithMAC(frame []byte) ([]byte, [6]byte, [6]byte, bool, bool) {
	var zero [6]byte
	if len(frame) < 14 {
		return nil, zero, zero, false, false
	}
	var dstMAC, srcMAC [6]byte
	copy(dstMAC[:], frame[0:6])
	copy(srcMAC[:], frame[6:12])
	ethType := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	for tags := 0; tags < 4 && (ethType == 0x8100 || ethType == 0x88A8 || ethType == 0x9100); tags++ {
		if len(frame) < off+4 {
			return nil, zero, zero, false, false
		}
		ethType = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	if ethType == 0x8864 { // PPPoE Session Stage (6B PPPoE header + 2B PPP protocol)
		if len(frame) < off+8 {
			return nil, zero, zero, false, false
		}
		pppProto := binary.BigEndian.Uint16(frame[off+6 : off+8])
		off += 8
		switch pppProto {
		case 0x0021:
			ethType = 0x0800
		case 0x0057:
			ethType = 0x86DD
		default:
			return nil, zero, zero, false, false
		}
	}

	payload := frame[off:]
	switch ethType {
	case 0x0800: // IPv4
		if len(payload) < 20 || (payload[0]>>4) != 4 {
			return nil, zero, zero, false, false
		}
		totalLen := int(binary.BigEndian.Uint16(payload[2:4]))
		if totalLen >= 20 && totalLen <= len(payload) {
			payload = payload[:totalLen]
		}
	case 0x86DD: // IPv6
		if len(payload) < 40 || (payload[0]>>4) != 6 {
			return nil, zero, zero, false, false
		}
		pLen := int(binary.BigEndian.Uint16(payload[4:6]))
		if pLen > 0 && 40+pLen <= len(payload) {
			payload = payload[:40+pLen]
		}
	default:
		return nil, zero, zero, false, false
	}

	cp := make([]byte, len(payload))
	copy(cp, payload)
	if (cp[0]>>4) == 6 && binary.BigEndian.Uint16(cp[4:6]) == 0 && len(cp) > 40 && len(cp)-40 <= 65535 {
		binary.BigEndian.PutUint16(cp[4:6], uint16(len(cp)-40))
	}
	return cp, srcMAC, dstMAC, true, true
}

// ComputeCanonicalStreamID computes a symmetric bidirectional stream hash so both
// client->server and server->client packets pin to the exact same DPI worker.
func ComputeCanonicalStreamID(ipPayload []byte) (ParsedPacketMeta, bool) {
	if len(ipPayload) < 20 {
		return ParsedPacketMeta{}, false
	}
	var (
		srcIP, dstIP []byte
		proto        uint8
		l4Off        int
		nonFirstFrag bool
	)
	switch ipPayload[0] >> 4 {
	case 4:
		ihl := int(ipPayload[0]&0x0F) * 4
		if ihl < 20 || len(ipPayload) < ihl {
			return ParsedPacketMeta{}, false
		}
		fragOff := binary.BigEndian.Uint16(ipPayload[6:8]) & 0x1FFF
		nonFirstFrag = fragOff != 0
		proto = ipPayload[9]
		srcIP = ipPayload[12:16]
		dstIP = ipPayload[16:20]
		l4Off = ihl
	case 6:
		if len(ipPayload) < 40 {
			return ParsedPacketMeta{}, false
		}
		proto = ipPayload[6]
		srcIP = ipPayload[8:24]
		dstIP = ipPayload[24:40]
		l4Off = 40
		// Walk IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, AH=51, DestOpts=60, Mobility=135).
		for hops := 0; hops < 16; hops++ {
			switch proto {
			case 0, 43, 60, 135:
				if len(ipPayload) < l4Off+2 {
					return ParsedPacketMeta{}, false
				}
				next := ipPayload[l4Off]
				hdrLen := (int(ipPayload[l4Off+1]) + 1) * 8
				if l4Off+hdrLen > len(ipPayload) {
					return ParsedPacketMeta{}, false
				}
				proto = next
				l4Off += hdrLen
			case 51: // IPsec AH (RFC 4302): length in 32-bit words minus 2
				if len(ipPayload) < l4Off+2 {
					return ParsedPacketMeta{}, false
				}
				next := ipPayload[l4Off]
				hdrLen := (int(ipPayload[l4Off+1]) + 2) * 4
				if hdrLen < 12 || l4Off+hdrLen > len(ipPayload) {
					return ParsedPacketMeta{}, false
				}
				proto = next
				l4Off += hdrLen
			case 44: // Fragment header (fixed 8 bytes)
				if len(ipPayload) < l4Off+8 {
					return ParsedPacketMeta{}, false
				}
				if (binary.BigEndian.Uint16(ipPayload[l4Off+2:l4Off+4]) & 0xFFF8) != 0 {
					nonFirstFrag = true
				}
				proto = ipPayload[l4Off]
				l4Off += 8
				if nonFirstFrag {
					// RFC 8200: non-first fragments carry raw fragmented payload after the
					// Fragment Header even when NextHeader points to a fragmentable extension header.
					hops = 16
				}
			default:
				hops = 16
			}
		}
	default:
		return ParsedPacketMeta{}, false
	}

	var srcPort, dstPort uint16
	if !nonFirstFrag && (proto == 6 || proto == 17) && len(ipPayload) >= l4Off+4 {
		srcPort = binary.BigEndian.Uint16(ipPayload[l4Off : l4Off+2])
		dstPort = binary.BigEndian.Uint16(ipPayload[l4Off+2 : l4Off+4])
	}

	aIP, bIP := srcIP, dstIP
	aPort, bPort := srcPort, dstPort
	cmp := bytes.Compare(aIP, bIP)
	if cmp > 0 || (cmp == 0 && aPort > bPort) {
		aIP, bIP = bIP, aIP
		aPort, bPort = bPort, aPort
	}

	h := fnv.New32a()
	_, _ = h.Write(aIP)
	_, _ = h.Write(bIP)
	var tail [5]byte
	binary.BigEndian.PutUint16(tail[0:2], aPort)
	binary.BigEndian.PutUint16(tail[2:4], bPort)
	tail[4] = proto
	_, _ = h.Write(tail[:])

	sCopy := make(net.IP, len(srcIP))
	copy(sCopy, srcIP)
	dCopy := make(net.IP, len(dstIP))
	copy(dCopy, dstIP)

	return ParsedPacketMeta{
		StreamID:     h.Sum32(),
		SrcIP:        sCopy,
		DstIP:        dCopy,
		SrcPort:      srcPort,
		DstPort:      dstPort,
		Proto:        proto,
		L4Offset:     l4Off,
		NonFirstFrag: nonFirstFrag,
	}, true
}

// IsPrivateOrSpecialIP reports whether ip must never be inserted into a dynamic block set.
func IsPrivateOrSpecialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Carrier-grade NAT 100.64.0.0/10
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

// EncodeNFTIPKey encodes an IPv4 (4B) or IPv6 (16B) address for Linux nf_tables Netlink sets.
func EncodeNFTIPKey(ip net.IP) ([]byte, bool) {
	if ip == nil {
		return nil, false
	}
	if v4 := ip.To4(); v4 != nil {
		out := make([]byte, 4)
		copy(out, v4)
		return out, false
	}
	if v6 := ip.To16(); v6 != nil {
		out := make([]byte, 16)
		copy(out, v6)
		return out, true
	}
	return nil, false
}

// EncodeNFTPairKey encodes a concatenated (clientIP . remoteIP) key for blocked_pair_v4/v6.
func EncodeNFTPairKey(clientIP, remoteIP net.IP) ([]byte, bool, bool) {
	if clientIP == nil || remoteIP == nil {
		return nil, false, false
	}
	c4, r4 := clientIP.To4(), remoteIP.To4()
	if (c4 == nil) != (r4 == nil) {
		return nil, false, false
	}
	if c4 != nil {
		out := make([]byte, 8)
		copy(out[0:4], c4)
		copy(out[4:8], r4)
		return out, false, true
	}
	out := make([]byte, 32)
	copy(out[0:16], clientIP.To16())
	copy(out[16:32], remoteIP.To16())
	return out, true, true
}

// EncodeNFTRerouteTupleKey encodes a 4-tuple (clientIP . remoteIP . clientPort . remotePort)
// key padded to 4-byte nf_tables register boundaries for reroute_rst_v4/v6.
func EncodeNFTRerouteTupleKey(clientIP, remoteIP net.IP, clientPort, remotePort uint16) ([]byte, bool, bool) {
	if clientIP == nil || remoteIP == nil || clientPort == 0 || remotePort == 0 {
		return nil, false, false
	}
	c4, r4 := clientIP.To4(), remoteIP.To4()
	if (c4 == nil) != (r4 == nil) {
		return nil, false, false
	}
	if c4 != nil {
		out := make([]byte, 16)
		copy(out[0:4], c4)
		copy(out[4:8], r4)
		binary.BigEndian.PutUint16(out[8:10], clientPort)
		binary.BigEndian.PutUint16(out[12:14], remotePort)
		return out, false, true
	}
	out := make([]byte, 40)
	copy(out[0:16], clientIP.To16())
	copy(out[16:32], remoteIP.To16())
	binary.BigEndian.PutUint16(out[32:34], clientPort)
	binary.BigEndian.PutUint16(out[36:38], remotePort)
	return out, true, true
}

// EncodeNFTFlow5TupleKey encodes a 5-tuple (clientIP . remoteIP . proto . clientPort . remotePort)
// key padded to 4-byte nf_tables register boundaries for blocked_flow_v4/v6.
func EncodeNFTFlow5TupleKey(clientIP, remoteIP net.IP, proto uint8, clientPort, remotePort uint16) ([]byte, bool, bool) {
	if clientIP == nil || remoteIP == nil || (proto != 6 && proto != 17) || clientPort == 0 || remotePort == 0 {
		return nil, false, false
	}
	c4, r4 := clientIP.To4(), remoteIP.To4()
	if (c4 == nil) != (r4 == nil) {
		return nil, false, false
	}
	if c4 != nil {
		out := make([]byte, 20)
		copy(out[0:4], c4)
		copy(out[4:8], r4)
		out[8] = proto
		binary.BigEndian.PutUint16(out[12:14], clientPort)
		binary.BigEndian.PutUint16(out[16:18], remotePort)
		return out, false, true
	}
	out := make([]byte, 44)
	copy(out[0:16], clientIP.To16())
	copy(out[16:32], remoteIP.To16())
	out[32] = proto
	binary.BigEndian.PutUint16(out[36:38], clientPort)
	binary.BigEndian.PutUint16(out[40:42], remotePort)
	return out, true, true
}

// BuildNFTBlockEnforcerScript generates a zero-kmod nftables table (using only stock
// firewall4 modules: nf_tables, nft_hash, nft_reject) to enforce DPI block decisions
// and TCP reroute resets when running in AF_PACKET fallback mode on kernels without kmod-nft-queue.
// Single-flow stream blocks strictly use 5-tuple sets (blocked_flow_v4/v6) so sibling
// connections from the same client or other LAN clients sharing a CDN IP are never impacted.
// Explicit manual/blacklist IP blocks use blocked_v4/v6, and TCP reroute resets use 4-tuple sets.
func BuildNFTBlockEnforcerScript(rst bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", nftBlockTableName)
	b.WriteString("  set blocked_v4 {\n    type ipv4_addr\n    size 8192\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set blocked_v6 {\n    type ipv6_addr\n    size 8192\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set blocked_flow_v4 {\n    type ipv4_addr . ipv4_addr . inet_proto . inet_service . inet_service\n    size 8192\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set blocked_flow_v6 {\n    type ipv6_addr . ipv6_addr . inet_proto . inet_service . inet_service\n    size 8192\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set reroute_rst_v4 {\n    type ipv4_addr . ipv4_addr . inet_service . inet_service\n    size 8192\n    flags timeout\n    timeout 3s\n  }\n")
	b.WriteString("  set reroute_rst_v6 {\n    type ipv6_addr . ipv6_addr . inet_service . inet_service\n    size 8192\n    flags timeout\n    timeout 3s\n  }\n")
	b.WriteString("  chain forward_block {\n")
	b.WriteString("    type filter hook forward priority filter - 5; policy accept;\n")
	if rst {
		b.WriteString("    ip saddr . ip daddr . tcp sport . tcp dport @reroute_rst_v4 counter reject with tcp reset\n")
		b.WriteString("    ip6 saddr . ip6 daddr . tcp sport . tcp dport @reroute_rst_v6 counter reject with tcp reset\n")
		b.WriteString("    ip daddr . ip saddr . tcp dport . tcp sport @reroute_rst_v4 counter reject with tcp reset\n")
		b.WriteString("    ip6 daddr . ip6 saddr . tcp dport . tcp sport @reroute_rst_v6 counter reject with tcp reset\n")
		b.WriteString("    ip saddr . ip daddr . meta l4proto . th sport . th dport @blocked_flow_v4 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip6 saddr . ip6 daddr . meta l4proto . th sport . th dport @blocked_flow_v6 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip daddr . ip saddr . meta l4proto . th dport . th sport @blocked_flow_v4 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip6 daddr . ip6 saddr . meta l4proto . th dport . th sport @blocked_flow_v6 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip daddr @blocked_v4 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip6 daddr @blocked_v6 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip saddr @blocked_v4 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip6 saddr @blocked_v6 meta l4proto tcp counter reject with tcp reset\n")
	}
	b.WriteString("    ip saddr . ip daddr . meta l4proto . th sport . th dport @blocked_flow_v4 counter drop\n")
	b.WriteString("    ip6 saddr . ip6 daddr . meta l4proto . th sport . th dport @blocked_flow_v6 counter drop\n")
	b.WriteString("    ip daddr . ip saddr . meta l4proto . th dport . th sport @blocked_flow_v4 counter drop\n")
	b.WriteString("    ip6 daddr . ip6 saddr . meta l4proto . th dport . th sport @blocked_flow_v6 counter drop\n")
	b.WriteString("    ip daddr @blocked_v4 counter drop\n")
	b.WriteString("    ip6 daddr @blocked_v6 counter drop\n")
	b.WriteString("    ip saddr @blocked_v4 counter drop\n")
	b.WriteString("    ip6 saddr @blocked_v6 counter drop\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}
