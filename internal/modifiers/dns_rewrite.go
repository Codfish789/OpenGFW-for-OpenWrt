// SPDX-License-Identifier: GPL-3.0-or-later

package modifiers

import (
	"errors"
	"fmt"
	"net"

	pkgmod "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// DNSRewriteModifier rewrites matching DNS queries or responses into a forged
// sinkhole A/AAAA response (e.g., 0.0.0.0 / :: or a custom captive portal IP).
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

func (d *dnsRewriteInstance) Rewrite(payload []byte) (out []byte, err error) {
	if len(payload) < 12 || len(payload) > 4096 {
		return nil, errors.New("dns_rewrite: invalid packet length")
	}
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = fmt.Errorf("dns_rewrite: malformed DNS payload: %v", r)
		}
	}()

	var msg layers.DNS
	if err := msg.DecodeFromBytes(payload, gopacket.NilDecodeFeedback); err != nil {
		return nil, err
	}
	if len(msg.Questions) == 0 {
		return nil, errors.New("dns_rewrite: empty question section")
	}

	q := msg.Questions[0]
	msg.QR = true
	msg.RA = true
	msg.ResponseCode = layers.DNSResponseCodeNoErr
	msg.Authorities = nil
	msg.Additionals = nil
	msg.Answers = nil

	switch q.Type {
	case layers.DNSTypeA:
		if d.ip4 != nil {
			msg.Answers = []layers.DNSResourceRecord{{
				Name:  q.Name,
				Type:  layers.DNSTypeA,
				Class: layers.DNSClassIN,
				TTL:   d.ttl,
				IP:    d.ip4,
			}}
		}
	case layers.DNSTypeAAAA:
		if d.ip6 != nil {
			msg.Answers = []layers.DNSResourceRecord{{
				Name:  q.Name,
				Type:  layers.DNSTypeAAAA,
				Class: layers.DNSClassIN,
				TTL:   d.ttl,
				IP:    d.ip6,
			}}
		}
	}

	buf := gopacket.NewSerializeBuffer()
	if err := msg.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		return nil, err
	}
	out = make([]byte, len(buf.Bytes()))
	copy(out, buf.Bytes())
	return out, nil
}
