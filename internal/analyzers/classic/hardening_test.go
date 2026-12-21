// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package classic

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestStage1ParserHardening(t *testing.T) {
	// 1. DNS wire parser must reject forward/cyclic compression pointer bombs in O(1) without panicking.
	bomb := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C, // self-referencing pointer at offset 12!
		0x00, 0x01, 0x00, 0x01,
	}
	if _, ok := parseDNSWire(bomb); ok {
		t.Fatalf("DNS compression pointer cycle must be rejected")
	}

	// 2. DNS tunnel exemption must be suffix-anchored: embedding cloudfront.net in a subdomain must NOT bypass.
	evasive := "a8f3k9m2p5q7r1t4v6x8z0b2d4f6h8j0k2m4.cloudfront.net.evil-tunnel.org"
	if _, _, _, susp := inspectDNSTunnelQuery(evasive); !susp {
		t.Fatalf("expected subdomain-embedded cloudfront.net DNS tunnel query to remain flagged")
	}
	if _, _, _, susp := inspectDNSTunnelQuery("a8f3k9m2p5q7r1t4v6x8z0b2d4f6h8j0k2m4.d111111abcdef8.cloudfront.net"); susp {
		t.Fatalf("legitimate cloudfront.net suffix must stay exempted")
	}

	// 3. HTTP parser must skip up to 2 leading CRLFs AND preserve security-critical Host header past 64 junk headers.
	var sb strings.Builder
	sb.WriteString("\r\nGET /index.html HTTP/1.1\r\n")
	for i := 0; i < 70; i++ {
		sb.WriteString("X-Junk-")
		sb.WriteString(strings.Repeat("a", 2))
		sb.WriteByte(byte('0' + (i / 10)))
		sb.WriteByte(byte('0' + (i % 10)))
		sb.WriteString(": pad\r\n")
	}
	sb.WriteString("Host: blocked.example.com\r\n\r\n")
	h := (&HTTPAnalyzer{}).NewTCPStream(pkganalyzer.Context{})
	upd, _ := h.Feed(pkganalyzer.DirClientToServer, true, false, 0, []byte(sb.String()))
	if upd == nil || upd.Props.String("host") != "blocked.example.com" {
		t.Fatalf("expected leading CRLF + 70-header flood to still preserve Host, got %+v", upd)
	}

	// 4. TLS incremental handshake assembler must handle 1-byte split TLS records cleanly!
	sni := "split-record.example.com"
	var ext []byte
	listLen := 1 + 2 + len(sni)
	ext = append(ext, 0x00, 0x00)
	ext = binary.BigEndian.AppendUint16(ext, uint16(listLen+2))
	ext = binary.BigEndian.AppendUint16(ext, uint16(listLen))
	ext = append(ext, 0x00)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)))
	ext = append(ext, sni...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	// Wrap EVERY single handshake byte in its own 1-byte TLS Handshake record (5B hdr + 1B payload).
	var splitStream []byte
	for _, b := range hs {
		splitStream = append(splitStream, 0x16, 0x03, 0x01, 0x00, 0x01, b)
	}
	ts := (&tlsanalyzer.Analyzer{}).NewTCPStream(pkganalyzer.Context{
		Flow: protocol.FlowMeta{SrcIP: net.ParseIP("192.168.1.5"), DstIP: net.ParseIP("198.51.100.1"), DstPort: 443},
	})
	tUpd, _ := ts.Feed(pkganalyzer.DirClientToServer, true, false, 0, splitStream)
	if tUpd == nil || tUpd.Props.String("sni") != sni {
		t.Fatalf("1-byte split TLS record attack bypassed SNI extraction! got=%+v", tUpd)
	}
}
