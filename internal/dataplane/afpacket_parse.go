// SPDX-License-Identifier: GPL-3.0-or-later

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

// ParsedPacketMeta holds L3/L4 metadata extracted from a raw IPv4/IPv6 packet.
type ParsedPacketMeta struct {
	StreamID uint32
	SrcIP    net.IP
	DstIP    net.IP
	SrcPort  uint16
	DstPort  uint16
	Proto    uint8
}

// ParseEthernetToIP strips the Ethernet header (including up to two 802.1Q / 802.1ad
// VLAN tags) and returns an owned copy of the enclosed IPv4 or IPv6 packet.
func ParseEthernetToIP(frame []byte) ([]byte, bool) {
	if len(frame) < 14 {
		return nil, false
	}
	ethType := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	for tags := 0; tags < 2 && (ethType == 0x8100 || ethType == 0x88A8); tags++ {
		if len(frame) < off+4 {
			return nil, false
		}
		ethType = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}

	payload := frame[off:]
	switch ethType {
	case 0x0800: // IPv4
		if len(payload) < 20 || (payload[0]>>4) != 4 {
			return nil, false
		}
		totalLen := int(binary.BigEndian.Uint16(payload[2:4]))
		if totalLen >= 20 && totalLen <= len(payload) {
			payload = payload[:totalLen]
		}
	case 0x86DD: // IPv6
		if len(payload) < 40 || (payload[0]>>4) != 6 {
			return nil, false
		}
		pLen := int(binary.BigEndian.Uint16(payload[4:6]))
		if 40+pLen <= len(payload) {
			payload = payload[:40+pLen]
		}
	default:
		return nil, false
	}

	cp := make([]byte, len(payload))
	copy(cp, payload)
	return cp, true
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
	)
	switch ipPayload[0] >> 4 {
	case 4:
		ihl := int(ipPayload[0]&0x0F) * 4
		if ihl < 20 || len(ipPayload) < ihl {
			return ParsedPacketMeta{}, false
		}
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
		// Walk IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60).
		for hops := 0; hops < 8; hops++ {
			switch proto {
			case 0, 43, 60:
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
			case 44: // Fragment header (fixed 8 bytes)
				if len(ipPayload) < l4Off+8 {
					return ParsedPacketMeta{}, false
				}
				proto = ipPayload[l4Off]
				l4Off += 8
			default:
				hops = 8
			}
		}
	default:
		return ParsedPacketMeta{}, false
	}

	var srcPort, dstPort uint16
	if (proto == 6 || proto == 17) && len(ipPayload) >= l4Off+4 {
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
		StreamID: h.Sum32(),
		SrcIP:    sCopy,
		DstIP:    dCopy,
		SrcPort:  srcPort,
		DstPort:  dstPort,
		Proto:    proto,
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

// BuildNFTBlockEnforcerScript generates a zero-kmod nftables table (using only stock
// firewall4 modules: nf_tables, nft_hash, nft_reject) to enforce DPI block decisions
// and TCP reroute resets when running in AF_PACKET fallback mode on kernels without kmod-nft-queue.
// Uses composite (src . dst) sets for per-device DPI blocks so whitelisted LAN devices
// are never collateral-damaged, plus global (dst) sets for manual/blacklist IP blocks
// and short-lived 4-tuple sets for clean TCP reroute resets.
func BuildNFTBlockEnforcerScript(rst bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", nftBlockTableName)
	b.WriteString("  set blocked_v4 {\n    type ipv4_addr\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set blocked_v6 {\n    type ipv6_addr\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set blocked_pair_v4 {\n    type ipv4_addr . ipv4_addr\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set blocked_pair_v6 {\n    type ipv6_addr . ipv6_addr\n    flags timeout\n    timeout 10m\n  }\n")
	b.WriteString("  set reroute_rst_v4 {\n    type ipv4_addr . ipv4_addr . inet_service . inet_service\n    flags timeout\n    timeout 3s\n  }\n")
	b.WriteString("  set reroute_rst_v6 {\n    type ipv6_addr . ipv6_addr . inet_service . inet_service\n    flags timeout\n    timeout 3s\n  }\n")
	b.WriteString("  chain forward_block {\n")
	b.WriteString("    type filter hook forward priority filter - 5; policy accept;\n")
	if rst {
		b.WriteString("    ip saddr . ip daddr . tcp sport . tcp dport @reroute_rst_v4 counter reject with tcp reset\n")
		b.WriteString("    ip6 saddr . ip6 daddr . tcp sport . tcp dport @reroute_rst_v6 counter reject with tcp reset\n")
		b.WriteString("    ip saddr . ip daddr @blocked_pair_v4 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip6 saddr . ip6 daddr @blocked_pair_v6 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip daddr @blocked_v4 meta l4proto tcp counter reject with tcp reset\n")
		b.WriteString("    ip6 daddr @blocked_v6 meta l4proto tcp counter reject with tcp reset\n")
	}
	b.WriteString("    ip saddr . ip daddr @blocked_pair_v4 counter drop\n")
	b.WriteString("    ip6 saddr . ip6 daddr @blocked_pair_v6 counter drop\n")
	b.WriteString("    ip daddr . ip saddr @blocked_pair_v4 counter drop\n")
	b.WriteString("    ip6 daddr . ip6 saddr @blocked_pair_v6 counter drop\n")
	b.WriteString("    ip daddr @blocked_v4 counter drop\n")
	b.WriteString("    ip6 daddr @blocked_v6 counter drop\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}
