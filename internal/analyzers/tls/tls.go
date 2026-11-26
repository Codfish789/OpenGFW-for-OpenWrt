// SPDX-License-Identifier: GPL-3.0-or-later

package tlsanalyzer

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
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
	extSignatureAlgs     = 0x000d
	extALPN              = 0x0010
	extSupportedVersions = 0x002b
	extEncryptedClientHi = 0xfe0d
	extEncryptedSNI      = 0xffce

	maxHandshakeBuffer = 16384
)

// ClientHelloInfo holds parsed fields and JA3/JA4 fingerprints from a TLS ClientHello.
type ClientHelloInfo struct {
	LegacyVersion     uint16
	SessionID         []byte
	SessionIDEntropy  float64
	CipherSuites      []uint16
	Extensions        []uint16
	SupportedGroups   []uint16
	SignatureAlgs     []uint16
	ECPointFormats    []uint8
	SupportedVersions []uint16
	SNI               string
	ALPN              []string
	HasECH            bool
	HasESNI           bool
	JA3               string
	JA4               string
}

// ServerHelloInfo holds parsed fields and JA4S fingerprint from a TLS ServerHello.
type ServerHelloInfo struct {
	LegacyVersion   uint16
	SelectedVersion uint16
	SessionID       []byte
	CipherSuite     uint16
	Extensions      []uint16
	ALPN            string
	JA4S            string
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

// NegotiatedVersion returns the highest non-GREASE TLS version advertised by the client.
func (c ClientHelloInfo) NegotiatedVersion() uint16 {
	best := c.LegacyVersion
	for _, v := range c.SupportedVersions {
		if !isGREASE(v) && v > best {
			best = v
		}
	}
	return best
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
		info.JA4 = computeJA4(info, "t")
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
		case extSignatureAlgs:
			if len(extData) >= 4 {
				l := int(binary.BigEndian.Uint16(extData[0:2]))
				if l%2 == 0 && 2+l <= len(extData) {
					for i := 2; i < 2+l; i += 2 {
						info.SignatureAlgs = append(info.SignatureAlgs, binary.BigEndian.Uint16(extData[i:i+2]))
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
	info.JA4 = computeJA4(info, "t")
	return info, true
}

// ParseServerHello safely parses a TLS Handshake ServerHello body (excluding 4-byte header).
func ParseServerHello(b []byte) (ServerHelloInfo, bool) {
	var info ServerHelloInfo
	if len(b) < 38 {
		return info, false
	}
	pos := 0
	info.LegacyVersion = binary.BigEndian.Uint16(b[pos : pos+2])
	info.SelectedVersion = info.LegacyVersion
	if info.LegacyVersion < 0x0300 || info.LegacyVersion > 0x0304 {
		return info, false
	}
	pos += 2
	pos += 32 // Server Random

	sidLen := int(b[pos])
	pos++
	if pos+sidLen+3 > len(b) {
		return info, false
	}
	if sidLen > 0 {
		info.SessionID = append([]byte(nil), b[pos:pos+sidLen]...)
	}
	pos += sidLen

	info.CipherSuite = binary.BigEndian.Uint16(b[pos : pos+2])
	pos += 2
	pos++ // compression method

	if pos < len(b) {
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
			case extSupportedVersions:
				if len(extData) == 2 {
					info.SelectedVersion = binary.BigEndian.Uint16(extData)
				}
			case extALPN:
				if alpns, ok := parseALPN(extData); ok && len(alpns) > 0 {
					info.ALPN = alpns[0]
				}
			}
		}
	}

	info.JA4S = computeJA4S(info)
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

func tlsVersionTag(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	default:
		return "00"
	}
}

func alpnTag(alpn string) string {
	if alpn == "" {
		return "00"
	}
	if len(alpn) == 1 {
		return alpn + alpn
	}
	first := alpn[0]
	last := alpn[len(alpn)-1]
	isAlnum := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	if !isAlnum(first) || !isAlnum(last) {
		return fmt.Sprintf("%02x", first)[:1] + fmt.Sprintf("%02x", last)[1:]
	}
	return string([]byte{first, last})
}

func sha256Trunc12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// computeJA4 implements the FoxIO JA4 TLS client fingerprint specification.
func computeJA4(c ClientHelloInfo, protoChar string) string {
	sniFlag := "i"
	if c.SNI != "" {
		sniFlag = "d"
	}
	var ciphers []uint16
	for _, cs := range c.CipherSuites {
		if !isGREASE(cs) {
			ciphers = append(ciphers, cs)
		}
	}
	var allExts, filteredExts []uint16
	for _, e := range c.Extensions {
		if isGREASE(e) {
			continue
		}
		allExts = append(allExts, e)
		if e != extServerName && e != extALPN {
			filteredExts = append(filteredExts, e)
		}
	}
	cCnt := min(len(ciphers), 99)
	eCnt := min(len(allExts), 99)
	firstALPN := ""
	if len(c.ALPN) > 0 {
		firstALPN = c.ALPN[0]
	}

	partA := fmt.Sprintf("%s%s%s%02d%02d%s", protoChar, tlsVersionTag(c.NegotiatedVersion()), sniFlag, cCnt, eCnt, alpnTag(firstALPN))

	slices.Sort(ciphers)
	slices.Sort(filteredExts)
	partB := sha256Trunc12(joinHex16(ciphers))

	extSig := joinHex16(filteredExts)
	if len(c.SignatureAlgs) > 0 {
		extSig = extSig + "_" + joinHex16(c.SignatureAlgs)
	}
	partC := sha256Trunc12(extSig)
	return partA + "_" + partB + "_" + partC
}

// computeJA4S implements the FoxIO JA4S TLS server fingerprint specification.
func computeJA4S(s ServerHelloInfo) string {
	eCnt := min(len(s.Extensions), 99)
	partA := fmt.Sprintf("t%s%02d%s", tlsVersionTag(s.SelectedVersion), eCnt, alpnTag(s.ALPN))
	partB := fmt.Sprintf("%04x", s.CipherSuite)
	partC := sha256Trunc12(joinHex16(s.Extensions))
	return partA + "_" + partB + "_" + partC
}

func joinHex16(vals []uint16) string {
	if len(vals) == 0 {
		return ""
	}
	var b strings.Builder
	for i, v := range vals {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%04x", v)
	}
	return b.String()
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

// ExtractHandshakeFromRecords parses one or more TLS Handshake records and
// returns the reassembled message body matching expectedType (ClientHello or ServerHello).
func ExtractHandshakeFromRecords(buf []byte, expectedType byte) (body []byte, needMore bool, invalid bool) {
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
			if len(hs) >= 4 {
				hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
				if hs[0] == expectedType && len(hs) >= 4+hsLen {
					return hs[4 : 4+hsLen], false, false
				}
			}
			return nil, true, false
		}
		hs = append(hs, buf[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(hs) >= 4 {
			if hs[0] != expectedType {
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

// ExtractClientHelloFromRecords parses ClientHello handshake records.
func ExtractClientHelloFromRecords(buf []byte) (body []byte, needMore bool, invalid bool) {
	return ExtractHandshakeFromRecords(buf, HandshakeClientHi)
}

// Analyzer extracts TLS ClientHello + ServerHello attributes (SNI, ALPN, JA3, JA4, JA4S, ECH).
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "tls" }
func (a *Analyzer) ByteLimit() int { return maxHandshakeBuffer * 2 }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx       pkganalyzer.Context
	cBuf      []byte
	sBuf      []byte
	cDone     bool
	sDone     bool
	clientSID []byte
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}

	if dir == pkganalyzer.DirClientToServer {
		if s.cDone {
			return nil, false
		}
		if len(s.cBuf)+len(data) > maxHandshakeBuffer {
			return nil, true
		}
		s.cBuf = append(s.cBuf, data...)
		body, needMore, invalid := ExtractClientHelloFromRecords(s.cBuf)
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
		s.cDone = true
		s.clientSID = ch.SessionID
		s.cBuf = nil

		props := protocol.Props{
			"valid":           true,
			"sni":             ch.SNI,
			"alpn":            ch.ALPN,
			"ja3":             ch.JA3,
			"ja4":             ch.JA4,
			"ech":             ch.HasECH,
			"esni":            ch.HasESNI,
			"tls13":           ch.SupportsTLS13(),
			"session_id_len":  len(ch.SessionID),
			"session_entropy": ch.SessionIDEntropy,
			"req": protocol.Props{
				"sni":   ch.SNI,
				"alpn":  ch.ALPN,
				"ja3":   ch.JA3,
				"ja4":   ch.JA4,
				"ech":   ch.HasECH,
				"tls13": ch.SupportsTLS13(),
			},
		}
		// Keep stream active briefly until ServerHello arrives (or quota closes).
		return &protocol.PropUpdate{Op: protocol.UpdateMerge, Props: props}, s.sDone
	}

	// Server -> Client: parse ServerHello for JA4S & negotiated TLS 1.3 telemetry.
	if s.sDone {
		return nil, false
	}
	if len(s.sBuf)+len(data) > maxHandshakeBuffer {
		s.sDone = true
		return nil, s.cDone
	}
	s.sBuf = append(s.sBuf, data...)
	body, needMore, invalid := ExtractHandshakeFromRecords(s.sBuf, HandshakeServerHi)
	if invalid {
		s.sDone = true
		return nil, s.cDone
	}
	if needMore {
		return nil, false
	}
	sh, ok := ParseServerHello(body)
	if !ok {
		s.sDone = true
		return nil, s.cDone
	}
	s.sDone = true
	s.sBuf = nil

	sidEcho := len(s.clientSID) > 0 && bytes.Equal(s.clientSID, sh.SessionID)
	props := protocol.Props{
		"server_version":      fmt.Sprintf("0x%04x", sh.SelectedVersion),
		"server_tls13":        sh.SelectedVersion == 0x0304,
		"server_cipher":       fmt.Sprintf("0x%04x", sh.CipherSuite),
		"server_session_echo": sidEcho,
		"ja4s":                sh.JA4S,
		"resp": protocol.Props{
			"ja4s":    sh.JA4S,
			"tls13":   sh.SelectedVersion == 0x0304,
			"cipher":  fmt.Sprintf("0x%04x", sh.CipherSuite),
			"sid_echo": sidEcho,
		},
	}
	return &protocol.PropUpdate{Op: protocol.UpdateMerge, Props: props}, s.cDone
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}
