// SPDX-License-Identifier: GPL-3.0-or-later

package classic

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"time"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ============================================================================
// DNS Analyzer (UDP & TCP) — ALSO feeds shared intel.Hub DNS Cache!
// ============================================================================

// DNSAnalyzer decodes DNS queries/responses and feeds observed A/AAAA answers
// into the shared intelligence hub to power REALITY & Hysteria 2 SNI checks.
type DNSAnalyzer struct{}

var (
	_ pkganalyzer.UDPAnalyzer = (*DNSAnalyzer)(nil)
	_ pkganalyzer.TCPAnalyzer = (*DNSAnalyzer)(nil)
)

func (a *DNSAnalyzer) Name() string   { return "dns" }
func (a *DNSAnalyzer) ByteLimit() int { return 0 } // Stateless multi-message protocol

func (a *DNSAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &dnsUDPStream{ctx: ctx}
}

func (a *DNSAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &dnsTCPStream{ctx: ctx}
}

type dnsUDPStream struct {
	ctx     pkganalyzer.Context
	invalid int
}

func (s *dnsUDPStream) Feed(_ pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	props := decodeDNSAndFeedIntel(payload, s.ctx)
	if props == nil {
		s.invalid++
		return nil, s.invalid >= 4
	}
	s.invalid = 0
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, false
}

func (s *dnsUDPStream) Close(_ bool) *protocol.PropUpdate { return nil }

type dnsTCPStream struct {
	ctx  pkganalyzer.Context
	cBuf []byte
	sBuf []byte
}

func (s *dnsTCPStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	bufPtr := &s.cBuf
	if dir == pkganalyzer.DirServerToClient {
		bufPtr = &s.sBuf
	}
	if len(*bufPtr)+len(data) > 16384 {
		return nil, true
	}
	*bufPtr = append(*bufPtr, data...)
	if len(*bufPtr) < 2 {
		return nil, false
	}
	msgLen := int(binary.BigEndian.Uint16((*bufPtr)[0:2]))
	if msgLen < 12 || msgLen > 8192 {
		return nil, true
	}
	if len(*bufPtr) < 2+msgLen {
		return nil, false
	}
	msg := (*bufPtr)[2 : 2+msgLen]
	*bufPtr = (*bufPtr)[2+msgLen:]
	props := decodeDNSAndFeedIntel(msg, s.ctx)
	if props == nil {
		return nil, true
	}
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, false
}

func (s *dnsTCPStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

func decodeDNSAndFeedIntel(raw []byte, ctx pkganalyzer.Context) (props protocol.Props) {
	if len(raw) < 12 || len(raw) > 4096 {
		return nil
	}
	// Pre-validate DNS header counts & opcode before invoking gopacket's DNS decoder
	// (prevents out-of-bounds panics in gopacket on non-DNS binary UDP streams such as WireGuard).
	flags := binary.BigEndian.Uint16(raw[2:4])
	opcode := (flags >> 11) & 0x0F
	qdCount := binary.BigEndian.Uint16(raw[4:6])
	anCount := binary.BigEndian.Uint16(raw[6:8])
	nsCount := binary.BigEndian.Uint16(raw[8:10])
	arCount := binary.BigEndian.Uint16(raw[10:12])
	if opcode > 5 || qdCount == 0 || qdCount > 16 || anCount > 64 || nsCount > 64 || arCount > 64 {
		return nil
	}
	if int(qdCount)*5+12 > len(raw) {
		return nil
	}

	defer func() {
		if recover() != nil {
			props = nil
		}
	}()

	var msg layers.DNS
	if err := msg.DecodeFromBytes(raw, gopacket.NilDecodeFeedback); err != nil {
		return nil
	}
	if len(msg.Questions) == 0 && len(msg.Answers) == 0 {
		return nil
	}

	qname := ""
	questions := make([]protocol.Props, 0, len(msg.Questions))
	for i, q := range msg.Questions {
		name := strings.ToLower(string(q.Name))
		if i == 0 {
			qname = name
		}
		questions = append(questions, protocol.Props{
			"name": name,
			"type": uint16(q.Type),
		})
	}

	var resolvedIPs []net.IP
	var minTTL uint32 = 300
	answers := make([]protocol.Props, 0, len(msg.Answers))
	for _, rr := range msg.Answers {
		name := strings.ToLower(string(rr.Name))
		ap := protocol.Props{
			"name": name,
			"type": uint16(rr.Type),
			"ttl":  rr.TTL,
		}
		switch rr.Type {
		case layers.DNSTypeA, layers.DNSTypeAAAA:
			if rr.IP != nil {
				ap["ip"] = rr.IP.String()
				resolvedIPs = append(resolvedIPs, append(net.IP(nil), rr.IP...))
				if rr.TTL > 0 && rr.TTL < minTTL {
					minTTL = rr.TTL
				}
				if ctx.Intel != nil && name != "" {
					ctx.Intel.RecordDNS(name, []net.IP{rr.IP}, time.Duration(rr.TTL)*time.Second)
				}
			}
		case layers.DNSTypeCNAME:
			ap["cname"] = strings.ToLower(string(rr.CNAME))
		}
		answers = append(answers, ap)
	}

	// Also associate the original question name with all resolved IPs (crucial for CNAME chains!).
	if msg.QR && ctx.Intel != nil && qname != "" && len(resolvedIPs) > 0 {
		ctx.Intel.RecordDNS(qname, resolvedIPs, time.Duration(minTTL)*time.Second)
	}

	return protocol.Props{
		"id":        msg.ID,
		"qr":        msg.QR,
		"qname":     qname,
		"questions": questions,
		"answers":   answers,
	}
}

// ============================================================================
// HTTP/1.x Analyzer (detects Host, CONNECT proxies, and WebSocket upgrades)
// ============================================================================

type HTTPAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*HTTPAnalyzer)(nil)

func (a *HTTPAnalyzer) Name() string   { return "http" }
func (a *HTTPAnalyzer) ByteLimit() int { return 8192 }

func (a *HTTPAnalyzer) NewTCPStream(_ pkganalyzer.Context) pkganalyzer.TCPStream {
	return &httpStream{}
}

type httpStream struct {
	buf []byte
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("CONNECT "), []byte("PATCH "),
}

func (s *httpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, skip != 0
	}
	if len(s.buf) == 0 {
		matched := false
		for _, m := range httpMethods {
			if len(data) >= len(m) && bytes.HasPrefix(data, m) {
				matched = true
				break
			}
			if len(data) < len(m) && bytes.HasPrefix(m, data) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, true
		}
	}
	if len(s.buf)+len(data) > 8192 {
		return nil, true
	}
	s.buf = append(s.buf, data...)

	idx := bytes.Index(s.buf, []byte("\r\n\r\n"))
	if idx < 0 {
		return nil, false
	}

	lines := strings.Split(string(s.buf[:idx]), "\r\n")
	if len(lines) == 0 {
		return nil, true
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 2 {
		return nil, true
	}
	method, path := parts[0], parts[1]
	headers := make(map[string]string, len(lines))
	for _, line := range lines[1:] {
		if k, v, ok := strings.Cut(line, ":"); ok {
			headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}

	host := strings.ToLower(headers["host"])
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	upgrade := strings.ToLower(headers["upgrade"])
	isWS := upgrade == "websocket"
	isConnect := method == "CONNECT"

	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"valid":        true,
			"method":       method,
			"path":         path,
			"host":         host,
			"user_agent":   headers["user-agent"],
			"is_websocket": isWS,
			"is_connect":   isConnect,
			"req": protocol.Props{
				"method": method,
				"path":   path,
				"host":   host,
			},
		},
	}, true
}

func (s *httpStream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	return nil
}

// ============================================================================
// SSH Analyzer (TCP)
// ============================================================================

type SSHAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*SSHAnalyzer)(nil)

func (a *SSHAnalyzer) Name() string   { return "ssh" }
func (a *SSHAnalyzer) ByteLimit() int { return 512 }

func (a *SSHAnalyzer) NewTCPStream(_ pkganalyzer.Context) pkganalyzer.TCPStream {
	return &sshStream{}
}

type sshStream struct {
	buf []byte
}

func (s *sshStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, skip != 0
	}
	if len(s.buf)+len(data) > 512 {
		return nil, true
	}
	s.buf = append(s.buf, data...)
	if len(s.buf) >= 4 && !bytes.HasPrefix(s.buf, []byte("SSH-")) {
		return nil, true
	}
	if idx := bytes.IndexByte(s.buf, '\n'); idx >= 0 {
		banner := strings.TrimSpace(string(s.buf[:idx]))
		if strings.HasPrefix(banner, "SSH-1.") || strings.HasPrefix(banner, "SSH-2.") {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": true, "banner": banner},
			}, true
		}
		return nil, true
	}
	return nil, false
}

func (s *sshStream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	return nil
}

// ============================================================================
// SOCKS4 / SOCKS4a / SOCKS5 Analyzer (TCP)
// ============================================================================

type SOCKSAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*SOCKSAnalyzer)(nil)

func (a *SOCKSAnalyzer) Name() string   { return "socks" }
func (a *SOCKSAnalyzer) ByteLimit() int { return 512 }

func (a *SOCKSAnalyzer) NewTCPStream(_ pkganalyzer.Context) pkganalyzer.TCPStream {
	return &socksStream{}
}

type socksStream struct {
	buf []byte
}

func (s *socksStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, skip != 0
	}
	if len(s.buf)+len(data) > 512 {
		return nil, true
	}
	s.buf = append(s.buf, data...)

	// SOCKS5 client greeting: VER=0x05, NMETHODS (1..8), METHODS...
	if s.buf[0] == 0x05 {
		if len(s.buf) < 2 {
			return nil, false
		}
		nMethods := int(s.buf[1])
		if nMethods == 0 || nMethods > 8 {
			return nil, true
		}
		if len(s.buf) < 2+nMethods {
			return nil, false
		}
		// Standard SOCKS5 methods are 0x00 (no auth), 0x01 (GSSAPI), 0x02 (user/pass).
		for _, m := range s.buf[2 : 2+nMethods] {
			if m > 0x09 && m != 0x80 {
				return nil, true
			}
		}
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": true, "version": 5},
		}, true
	}

	// SOCKS4/4a connect/bind: VER=0x04, CMD=0x01|0x02, DSTPORT(2), DSTIP(4), USERID, 0x00.
	if s.buf[0] == 0x04 {
		if len(s.buf) < 9 {
			return nil, false
		}
		if s.buf[1] != 0x01 && s.buf[1] != 0x02 {
			return nil, true
		}
		if bytes.IndexByte(s.buf[8:], 0x00) >= 0 {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": true, "version": 4},
			}, true
		}
		return nil, false
	}

	return nil, true
}

func (s *socksStream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	return nil
}
