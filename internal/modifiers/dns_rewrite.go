// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package modifiers

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	pkgmod "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
)

const (
	dnsTypeA     uint16 = 1
	dnsTypeAAAA  uint16 = 28
	dnsClassIN   uint16 = 1
	maxDNSName   int    = 255
	maxDNSJumps  int    = 32
	maxDNSPacket int    = 4096
)

// DNSRewriteModifier rewrites matching DNS queries or responses into a forged
// sinkhole A/AAAA response (e.g., 0.0.0.0 / :: or a custom captive portal IP)
// using a strictly bounded RFC 1035 wire parser/builder immune to compression-bomb OOMs.
type DNSRewriteModifier struct{}

var _ pkgmod.Modifier = (*DNSRewriteModifier)(nil)

func (m *DNSRewriteModifier) Name() string { return "dns_rewrite" }

func (m *DNSRewriteModifier) Compile(args map[string]any) (pkgmod.UDPModifier, error) {
	var ip4, ip6 net.IP
	ttl := uint32(60)
	if v, ok := args["a"].(string); ok && v != "" {
		ip4 = net.ParseIP(v).To4()
		if ip4 == nil {
			return nil, fmt.Errorf("dns_rewrite: invalid IPv4 address %q", v)
		}
	}
	if v, ok := args["aaaa"].(string); ok && v != "" {
		ip6 = net.ParseIP(v).To16()
		if ip6 == nil || ip6.To4() != nil {
			return nil, fmt.Errorf("dns_rewrite: invalid IPv6 address %q", v)
		}
	}
	switch v := args["ttl"].(type) {
	case int:
		if v > 0 {
			ttl = uint32(v)
		}
	case int64:
		if v > 0 {
			ttl = uint32(v)
		}
	case uint32:
		if v > 0 {
			ttl = v
		}
	case float64:
		if v > 0 {
			ttl = uint32(v)
		}
	}
	if ip4 == nil && ip6 == nil {
		ip4 = net.IPv4zero.To4()
		ip6 = net.IPv6zero
	}
	return &dnsRewriteInstance{ip4: ip4, ip6: ip6, ttl: ttl}, nil
}

type dnsRewriteInstance struct {
	ip4 net.IP
	ip6 net.IP
	ttl uint32
}

// unpackWireQName decodes a single RFC 1035 domain name at offset off into canonical
// uncompressed wire format (including terminating 0x00 root label), strictly rejecting
// pointer loops, out-of-bounds jumps, and oversized names (>255 octets).
func unpackWireQName(pkt []byte, off int) (wireName []byte, nextOff int, err error) {
	if off < 12 || off >= len(pkt) {
		return nil, 0, errors.New("dns_rewrite: question offset out of bounds")
	}
	cur := off
	jumped := false
	jumps := 0
	out := make([]byte, 0, 64)

	for {
		if cur >= len(pkt) {
			return nil, 0, errors.New("dns_rewrite: truncated qname")
		}
		l := int(pkt[cur])
		if l == 0 {
			out = append(out, 0)
			if len(out) > maxDNSName {
				return nil, 0, errors.New("dns_rewrite: qname exceeds 255 octets")
			}
			if !jumped {
				nextOff = cur + 1
			}
			return out, nextOff, nil
		}
		if (l & 0xC0) == 0xC0 {
			if cur+1 >= len(pkt) {
				return nil, 0, errors.New("dns_rewrite: truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if ptr >= len(pkt) || ptr == cur {
				return nil, 0, errors.New("dns_rewrite: invalid compression pointer")
			}
			if !jumped {
				nextOff = cur + 2
				jumped = true
			}
			jumps++
			if jumps > maxDNSJumps {
				return nil, 0, errors.New("dns_rewrite: compression pointer loop")
			}
			cur = ptr
			continue
		}
		if (l & 0xC0) != 0 {
			return nil, 0, errors.New("dns_rewrite: invalid DNS label type bits")
		}
		if l > 63 || cur+1+l > len(pkt) {
			return nil, 0, errors.New("dns_rewrite: label length out of bounds")
		}
		if len(out)+1+l+1 > maxDNSName {
			return nil, 0, errors.New("dns_rewrite: qname exceeds 255 octets")
		}
		out = append(out, byte(l))
		out = append(out, pkt[cur+1:cur+1+l]...)
		cur += 1 + l
	}
}

func (d *dnsRewriteInstance) Rewrite(payload []byte) ([]byte, error) {
	if len(payload) < 12 || len(payload) > maxDNSPacket {
		return nil, errors.New("dns_rewrite: invalid packet length")
	}
	qdCount := binary.BigEndian.Uint16(payload[4:6])
	if qdCount == 0 || qdCount > 8 {
		return nil, errors.New("dns_rewrite: invalid question count")
	}

	wireName, qEnd, err := unpackWireQName(payload, 12)
	if err != nil {
		return nil, err
	}
	if qEnd+4 > len(payload) {
		return nil, errors.New("dns_rewrite: truncated question footer")
	}
	qType := binary.BigEndian.Uint16(payload[qEnd : qEnd+2])
	qClass := binary.BigEndian.Uint16(payload[qEnd+2 : qEnd+4])

	var rdata []byte
	var ansType uint16
	if qClass == dnsClassIN || qClass == 255 {
		switch qType {
		case dnsTypeA:
			if d.ip4 != nil {
				rdata = d.ip4
				ansType = dnsTypeA
			}
		case dnsTypeAAAA:
			if d.ip6 != nil {
				rdata = d.ip6
				ansType = dnsTypeAAAA
			}
		}
	}

	anCount := uint16(0)
	ansLen := 0
	if len(rdata) > 0 {
		anCount = 1
		// Compressed pointer (0xC00C -> offset 12) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA
		ansLen = 12 + len(rdata)
	}

	out := make([]byte, 12+len(wireName)+4+ansLen)
	// Transaction ID
	out[0], out[1] = payload[0], payload[1]
	// Flags: QR=1, preserve Opcode (bits 14..11) and RD (bit 8); force AA=0, TC=0, RA=1, Z=0, RCODE=0.
	origFlags := binary.BigEndian.Uint16(payload[2:4])
	respFlags := uint16(0x8080) | (origFlags & 0x7900)
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], 1)       // QDCOUNT = 1
	binary.BigEndian.PutUint16(out[6:8], anCount) // ANCOUNT = 0 or 1
	// NSCOUNT (8:10) and ARCOUNT (10:12) remain 0.

	pos := 12
	pos += copy(out[pos:], wireName)
	binary.BigEndian.PutUint16(out[pos:pos+2], qType)
	binary.BigEndian.PutUint16(out[pos+2:pos+4], qClass)
	pos += 4

	if anCount == 1 {
		out[pos] = 0xC0
		out[pos+1] = 0x0C // pointer to QNAME at offset 12
		binary.BigEndian.PutUint16(out[pos+2:pos+4], ansType)
		binary.BigEndian.PutUint16(out[pos+4:pos+6], dnsClassIN)
		binary.BigEndian.PutUint32(out[pos+6:pos+10], d.ttl)
		binary.BigEndian.PutUint16(out[pos+10:pos+12], uint16(len(rdata)))
		copy(out[pos+12:], rdata)
	}
	return out, nil
}
