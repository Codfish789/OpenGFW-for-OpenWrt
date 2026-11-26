// SPDX-License-Identifier: GPL-3.0-or-later

package tlsanalyzer

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"math"
	"strconv"
	"strings"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	RecordHandshake   = 0x16
	RecordAppData     = 0x17
	RecordChangeSpec  = 0x14
	HandshakeClientHi = 0x01
	HandshakeServerHi = 0x02

	extServerName        = 0x0000
	extSupportedGroups   = 0x000a
	extECPointFormats    = 0x000b
	extALPN              = 0x0010
	extSupportedVersions = 0x002b
	extEncryptedClientHi = 0xfe0d
	extEncryptedSNI      = 0xffce

	maxHandshakeBuffer = 16384
)

// ClientHelloInfo holds parsed fields from a TLS ClientHello message.
type ClientHelloInfo struct {
	LegacyVersion     uint16
	SessionID         []byte
	SessionIDEntropy  float64
	CipherSuites      []uint16
	Extensions        []uint16
	SupportedGroups   []uint16
	ECPointFormats    []uint8
	SupportedVersions []uint16
	SNI               string
	ALPN              []string
	HasECH            bool
	HasESNI           bool
	JA3               string
}

// SupportsTLS13 reports whether the ClientHello advertises TLS 1.3 (0x0304).
func (c ClientHelloInfo) SupportsTLS13() bool {
	for _, v := range c.SupportedVersions {
		if v == 0x0304 {
			return true
		}
	}
	return false
}

// ParseClientHello safely parses a TLS Handshake ClientHello body (excluding the 4-byte handshake header).
func ParseClientHello(b []byte) (ClientHelloInfo, bool) {
	var info ClientHelloInfo
	if len(b) < 38 {
		return info, false
	}
	pos := 0
	info.LegacyVersion = binary.BigEndian.Uint16(b[pos : pos+2])
	if info.LegacyVersion < 0x0300 || info.LegacyVersion > 0x0304 {
		return info, false
	}
	pos += 2
	pos += 32 // Client Random

	sidLen := int(b[pos])
	pos++
	if pos+sidLen > len(b) {
		return info, false
	}
	if sidLen > 0 {
		info.SessionID = append([]byte(nil), b[pos:pos+sidLen]...)
		info.SessionIDEntropy = ShannonEntropy(info.SessionID)
	}
	pos += sidLen

	if pos+2 > len(b) {
		return info, false
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if csLen == 0 || csLen%2 != 0 || pos+csLen > len(b) {
		return info, false
	}
	info.CipherSuites = make([]uint16, csLen/2)
	for i := range info.CipherSuites {
		info.CipherSuites[i] = binary.BigEndian.Uint16(b[pos+i*2 : pos+i*2+2])
	}
	pos += csLen

	if pos+1 > len(b) {
		return info, false
	}
	compLen := int(b[pos])
	pos++
	if compLen == 0 || pos+compLen > len(b) {
		return info, false
	}
	pos += compLen

	if pos == len(b) {
		info.JA3 = computeJA3(info)
		return info, true
	}
	if pos+2 > len(b) {
		return info, false
	}
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(b) {
		return info, false
	}
	end := pos + extTotal
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(b[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return info, false
		}
		extData := b[pos : pos+extLen]
		pos += extLen

		info.Extensions = append(info.Extensions, extType)
		switch extType {
		case extServerName:
			if sni, ok := parseSNI(extData); ok {
				info.SNI = sni
			}
		case extALPN:
			if alpns, ok := parseALPN(extData); ok {
				info.ALPN = alpns
			}
		case extSupportedVersions:
			if len(extData) >= 3 {
				l := int(extData[0])
				if l%2 == 0 && 1+l <= len(extData) {
					for i := 1; i < 1+l; i += 2 {
						info.SupportedVersions = append(info.SupportedVersions, binary.BigEndian.Uint16(extData[i:i+2]))
					}
				}
			}
		case extSupportedGroups:
			if len(extData) >= 4 {
				l := int(binary.BigEndian.Uint16(extData[0:2]))
				if l%2 == 0 && 2+l <= len(extData) {
					for i := 2; i < 2+l; i += 2 {
						info.SupportedGroups = append(info.SupportedGroups, binary.BigEndian.Uint16(extData[i:i+2]))
					}
				}
			}
		case extECPointFormats:
			if len(extData) >= 2 {
				l := int(extData[0])
				if 1+l <= len(extData) {
					info.ECPointFormats = append(info.ECPointFormats, extData[1:1+l]...)
				}
			}
		case extEncryptedClientHi:
			info.HasECH = true
		case extEncryptedSNI:
			info.HasESNI = true
		}
	}

	info.JA3 = computeJA3(info)
	return info, true
}

func parseSNI(data []byte) (string, bool) {
	if len(data) < 5 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) || listLen < 3 {
		return "", false
	}
	nameType := data[2]
	nameLen := int(binary.BigEndian.Uint16(data[3:5]))
	if nameType != 0 || 5+nameLen > 2+listLen || nameLen == 0 {
		return "", false
	}
	return strings.ToLower(string(data[5 : 5+nameLen])), true
}

func parseALPN(data []byte) ([]string, bool) {
	if len(data) < 3 {
		return nil, false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return nil, false
	}
	pos := 2
	end := 2 + listLen
	var out []string
	for pos < end {
		l := int(data[pos])
		pos++
		if l == 0 || pos+l > end {
			return nil, false
		}
		out = append(out, string(data[pos:pos+l]))
		pos += l
	}
	return out, true
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func computeJA3(c ClientHelloInfo) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(int(c.LegacyVersion)))
	b.WriteByte(',')
	writeU16List(&b, c.CipherSuites)
	b.WriteByte(',')
	writeU16List(&b, c.Extensions)
	b.WriteByte(',')
	writeU16List(&b, c.SupportedGroups)
	b.WriteByte(',')
	for i, f := range c.ECPointFormats {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.Itoa(int(f)))
	}
	sum := md5.Sum([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func writeU16List(b *strings.Builder, vals []uint16) {
	first := true
	for _, v := range vals {
		if isGREASE(v) {
			continue
		}
		if !first {
			b.WriteByte('-')
		}
		first = false
		b.WriteString(strconv.Itoa(int(v)))
	}
}

// ShannonEntropy computes byte-level Shannon entropy in bits/byte (range 0..8).
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	var ent float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// ExtractClientHelloFromRecords parses one or more TLS Handshake records and
// returns the reassembled ClientHello payload when complete.
func ExtractClientHelloFromRecords(buf []byte) (body []byte, needMore bool, invalid bool) {
	if len(buf) < 5 {
		return nil, true, false
	}
	if buf[0] != RecordHandshake || buf[1] != 0x03 || buf[2] > 0x04 {
		return nil, false, true
	}

	var hs []byte
	pos := 0
	for pos+5 <= len(buf) {
		if buf[pos] != RecordHandshake || buf[pos+1] != 0x03 || buf[pos+2] > 0x04 {
			return nil, false, true
		}
		recLen := int(binary.BigEndian.Uint16(buf[pos+3 : pos+5]))
		if recLen == 0 || recLen > 16384 {
			return nil, false, true
		}
		if pos+5+recLen > len(buf) {
			// Check if we already have enough handshake bytes from prior records.
			if len(hs) >= 4 {
				hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
				if hs[0] == HandshakeClientHi && len(hs) >= 4+hsLen {
					return hs[4 : 4+hsLen], false, false
				}
			}
			return nil, true, false
		}
		hs = append(hs, buf[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(hs) >= 4 {
			if hs[0] != HandshakeClientHi {
				return nil, false, true
			}
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hsLen < 38 || hsLen > maxHandshakeBuffer {
				return nil, false, true
			}
			if len(hs) >= 4+hsLen {
				return hs[4 : 4+hsLen], false, false
			}
		}
	}
	return nil, true, false
}

// Analyzer extracts TLS handshake attributes (SNI, ALPN, JA3, ECH, TLS 1.3 flags).
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "tls" }
func (a *Analyzer) ByteLimit() int { return maxHandshakeBuffer }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx pkganalyzer.Context
	buf []byte
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, false
	}
	if len(s.buf)+len(data) > maxHandshakeBuffer {
		return nil, true
	}
	s.buf = append(s.buf, data...)

	body, needMore, invalid := ExtractClientHelloFromRecords(s.buf)
	if invalid {
		return nil, true
	}
	if needMore {
		return nil, false
	}
	ch, ok := ParseClientHello(body)
	if !ok {
		return nil, true
	}

	props := protocol.Props{
		"valid":            true,
		"sni":              ch.SNI,
		"alpn":             ch.ALPN,
		"ja3":              ch.JA3,
		"ech":              ch.HasECH,
		"esni":             ch.HasESNI,
		"tls13":            ch.SupportsTLS13(),
		"session_id_len":   len(ch.SessionID),
		"session_entropy":  ch.SessionIDEntropy,
		"req": protocol.Props{
			"sni":   ch.SNI,
			"alpn":  ch.ALPN,
			"ja3":   ch.JA3,
			"ech":   ch.HasECH,
			"tls13": ch.SupportsTLS13(),
		},
	}
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, true
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	return nil
}
