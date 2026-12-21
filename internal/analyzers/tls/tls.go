// SPDX-License-Identifier: LicenseRef-MITNC-1.0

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
	"time"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	RecordHandshake   = 0x16
	RecordAppData     = 0x17
	RecordChangeSpec  = 0x14
	HandshakeClientHi = 0x01
	HandshakeServerHi = 0x02

	extServerName          = 0x0000
	extSupportedGroups     = 0x000a
	extECPointFormats      = 0x000b
	extSignatureAlgs       = 0x000d
	extALPN                = 0x0010
	extSupportedVersions   = 0x002b
	extKeyShare            = 0x0033
	extQUICTransportParams = 0x0039
	extEncryptedClientHi   = 0xfe0d
	extEncryptedSNI        = 0xffce

	maxHandshakeBuffer = 20480
	maxSharedPostHSRec = 40
)

// ClientHelloInfo holds parsed fields and JA3/JA4 fingerprints from a TLS ClientHello.
type ClientHelloInfo struct {
	LegacyVersion       uint16
	SessionID           []byte
	SessionIDEntropy    float64
	CipherSuites        []uint16
	Extensions          []uint16
	SupportedGroups     []uint16
	SignatureAlgs       []uint16
	KeyShareGroups      []uint16
	ECPointFormats      []uint8
	SupportedVersions   []uint16
	QUICTransportParams []byte
	SNI                 string
	ALPN                []string
	HasECH              bool
	HasESNI             bool
	JA3                 string
	JA4                 string
}

// ServerHelloInfo holds parsed fields and JA4S fingerprint from a TLS ServerHello.
type ServerHelloInfo struct {
	LegacyVersion       uint16
	SelectedVersion     uint16
	SessionID           []byte
	CipherSuite         uint16
	Extensions          []uint16
	ALPN                string
	JA4S                string
	IsHelloRetryRequest bool
}

// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic Server Random.
var tlsHelloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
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
		case extKeyShare:
			if len(extData) >= 6 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if 2+listLen <= len(extData) {
					kpos := 2
					kend := 2 + listLen
					for kpos+4 <= kend {
						grp := binary.BigEndian.Uint16(extData[kpos : kpos+2])
						klen := int(binary.BigEndian.Uint16(extData[kpos+2 : kpos+4]))
						kpos += 4
						if kpos+klen > kend {
							break
						}
						if !isGREASE(grp) {
							info.KeyShareGroups = append(info.KeyShareGroups, grp)
						}
						kpos += klen
					}
				}
			}
		case extQUICTransportParams:
			if len(extData) > 0 && len(extData) <= 2048 {
				info.QUICTransportParams = append([]byte(nil), extData...)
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
	if bytes.Equal(b[pos:pos+32], tlsHelloRetryRequestRandom[:]) {
		info.IsHelloRetryRequest = true
	}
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

const maxRFC1035HostnameLen = 253

func isValidSNIBytes(b []byte) bool {
	if len(b) == 0 || len(b) > maxRFC1035HostnameLen {
		return false
	}
	for _, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func parseSNI(data []byte) (string, bool) {
	if len(data) < 5 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) || listLen < 3 {
		return "", false
	}
	end := 2 + listLen
	for pos := 2; pos+3 <= end; {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", false
		}
		if nameType == 0 {
			raw := data[pos : pos+nameLen]
			if !isValidSNIBytes(raw) {
				return "", false
			}
			return strings.ToLower(string(raw)), true
		}
		pos += nameLen
	}
	return "", false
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

// ComputeJA4QUIC computes the FoxIO JA4_q fingerprint ("q" prefix) for a QUIC ClientHello.
func ComputeJA4QUIC(c ClientHelloInfo) string {
	return computeJA4(c, "q")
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
// Per RFC 8446 §5.1, legacy_record_version minor byte is ignored (major byte 0x03),
// and middlebox-compatibility ChangeCipherSpec (0x14) records before ServerHello are skipped.
func ExtractHandshakeFromRecords(buf []byte, expectedType byte) (body []byte, needMore bool, invalid bool) {
	if len(buf) < 5 {
		return nil, true, false
	}

	var hs []byte
	pos := 0
	for pos+5 <= len(buf) {
		ct := buf[pos]
		if buf[pos+1] != 0x03 {
			return nil, false, true
		}
		recLen := int(binary.BigEndian.Uint16(buf[pos+3 : pos+5]))
		if ct == RecordChangeSpec && expectedType == HandshakeServerHi && recLen > 0 && recLen <= 64 {
			if pos+5+recLen > len(buf) {
				return nil, true, false
			}
			pos += 5 + recLen
			continue
		}
		if ct != RecordHandshake {
			return nil, false, true
		}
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

// Analyzer extracts TLS ClientHello + ServerHello attributes (SNI, ALPN, JA3, JA4, JA4S, ECH)
// and populates SharedFlowState.TLS ONCE per flow (including TLS 1.3 Server Cert-Flight size
// and post-handshake ApplicationData record sizes/timestamps) for zero-duplication Stage-2 detectors.
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "tls" }
func (a *Analyzer) ByteLimit() int { return 256 * 1024 }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx}
}

type recordFramingTracker struct {
	hdr    [5]byte
	hLen   int
	rem    int
	curCT  byte
	curLen int
	bad    bool
}

type parsedTLSRec struct {
	ct     byte
	length int
}

func (t *recordFramingTracker) feed(data []byte) []parsedTLSRec {
	if t.bad || len(data) == 0 {
		return nil
	}
	var out []parsedTLSRec
	for len(data) > 0 {
		if t.rem > 0 {
			n := t.rem
			if n > len(data) {
				n = len(data)
			}
			t.rem -= n
			data = data[n:]
			if t.rem == 0 {
				out = append(out, parsedTLSRec{ct: t.curCT, length: t.curLen})
			}
			continue
		}
		need := 5 - t.hLen
		if len(data) < need {
			copy(t.hdr[t.hLen:], data)
			t.hLen += len(data)
			break
		}
		copy(t.hdr[t.hLen:], data[:need])
		data = data[need:]
		t.hLen = 0
		ct := t.hdr[0]
		// RFC 8446 §5.1: ignore legacy_record_version minor byte (require major 0x03).
		if ct < 0x14 || ct > 0x17 || t.hdr[1] != 0x03 {
			t.bad = true
			break
		}
		recLen := int(binary.BigEndian.Uint16(t.hdr[3:5]))
		if recLen == 0 || recLen > 18432 {
			t.bad = true
			break
		}
		t.curCT = ct
		t.curLen = recLen
		t.rem = recLen
	}
	return out
}

// handshakeRecordAssembler incrementally strips 5-byte TLS Handshake record headers
// in O(N) time and buffers ONLY handshake message body bytes (up to maxHandshakeBuffer),
// defeating 1-byte split TLS record attacks and supporting large PQ ML-KEM ClientHellos.
type handshakeRecordAssembler struct {
	hdr     [5]byte
	hLen    int
	recRem  int
	skipRec bool // true while draining middlebox-compat ChangeCipherSpec (0x14) after HRR
	hsBuf   []byte
	hsNeed  int // 4 + hsLen once header is read; 0 if unknown
	invalid bool
}

func (a *handshakeRecordAssembler) feed(data []byte, expectedType byte) (body []byte, ready bool, invalid bool) {
	if a.invalid {
		return nil, false, true
	}
	for len(data) > 0 {
		if a.recRem > 0 {
			n := a.recRem
			if n > len(data) {
				n = len(data)
			}
			if a.skipRec {
				a.recRem -= n
				data = data[n:]
				if a.recRem == 0 {
					a.skipRec = false
				}
				continue
			}
			// Only retain up to the exact needed handshake bytes (or cap).
			take := n
			if a.hsNeed > 0 {
				want := a.hsNeed - len(a.hsBuf)
				if want < 0 {
					want = 0
				}
				if take > want {
					take = want
				}
			}
			if take > 0 {
				if len(a.hsBuf)+take > maxHandshakeBuffer {
					a.invalid = true
					return nil, false, true
				}
				a.hsBuf = append(a.hsBuf, data[:take]...)
				if a.hsNeed == 0 && len(a.hsBuf) >= 4 {
					if a.hsBuf[0] != expectedType {
						a.invalid = true
						return nil, false, true
					}
					hsLen := int(a.hsBuf[1])<<16 | int(a.hsBuf[2])<<8 | int(a.hsBuf[3])
					if hsLen < 38 || 4+hsLen > maxHandshakeBuffer {
						a.invalid = true
						return nil, false, true
					}
					a.hsNeed = 4 + hsLen
				}
			}
			a.recRem -= n
			data = data[n:]
			if a.hsNeed > 0 && len(a.hsBuf) >= a.hsNeed {
				return a.hsBuf[4:a.hsNeed], true, false
			}
			continue
		}
		need := 5 - a.hLen
		if len(data) < need {
			copy(a.hdr[a.hLen:], data)
			a.hLen += len(data)
			break
		}
		copy(a.hdr[a.hLen:], data[:need])
		data = data[need:]
		a.hLen = 0
		// RFC 8446 §5.1: ignore legacy_record_version minor byte (require major 0x03).
		if a.hdr[1] != 0x03 {
			a.invalid = true
			return nil, false, true
		}
		recLen := int(binary.BigEndian.Uint16(a.hdr[3:5]))
		if a.hdr[0] == RecordChangeSpec && expectedType == HandshakeServerHi && recLen > 0 && recLen <= 64 {
			a.recRem = recLen
			a.skipRec = true
			continue
		}
		if a.hdr[0] != RecordHandshake {
			a.invalid = true
			return nil, false, true
		}
		if recLen == 0 || recLen > 16384 {
			a.invalid = true
			return nil, false, true
		}
		a.recRem = recLen
	}
	return nil, false, false
}

type stream struct {
	ctx            pkganalyzer.Context
	cAsm           handshakeRecordAssembler
	sAsm           handshakeRecordAssembler
	cDone          bool
	sDone          bool
	clientPostHS   bool
	clientSID      []byte
	cTrack         recordFramingTracker
	sTrack         recordFramingTracker
	serverHSBytes  int
	serverHSRecs   int
	postHSCount    int
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	now := time.Now()
	if s.ctx.Shared != nil && !s.ctx.Shared.Timing.LastPacketTime.IsZero() {
		now = s.ctx.Shared.Timing.LastPacketTime
	}

	// Always advance directional TLS record framing trackers from byte 0 so Stage-2
	// detectors never lose record alignment after fragmented ClientHello / ServerHello!
	var recs []parsedTLSRec
	if dir == pkganalyzer.DirClientToServer {
		recs = s.cTrack.feed(data)
	} else {
		recs = s.sTrack.feed(data)
	}

	var upd *protocol.PropUpdate

	if dir == pkganalyzer.DirClientToServer && !s.cDone {
		body, ready, invalid := s.cAsm.feed(data, HandshakeClientHi)
		if invalid {
			s.cAsm.hsBuf = nil
			return nil, true
		}
		if ready {
			ch, ok := ParseClientHello(body)
			s.cAsm.hsBuf = nil
			if !ok {
				return nil, true
			}
			s.cDone = true
			s.clientSID = ch.SessionID

			if s.ctx.Shared != nil {
				st := &s.ctx.Shared.TLS
				st.ClientHelloParsed = true
				st.SNI = ch.SNI
				st.ALPN = ch.ALPN
				st.JA3 = ch.JA3
				st.JA4 = ch.JA4
				st.TLS13 = ch.SupportsTLS13()
				st.HasECH = ch.HasECH
				st.HasESNI = ch.HasESNI
				st.SessionID = ch.SessionID
				st.SessionIDEntropy = ch.SessionIDEntropy
				st.KeyShareGroups = ch.KeyShareGroups
				st.CipherCount = len(ch.CipherSuites)
				st.ExtCount = len(ch.Extensions)
				st.Extensions = ch.Extensions
				st.ClientHelloTime = now
			}

			upd = &protocol.PropUpdate{
				Op: protocol.UpdateMerge,
				Props: protocol.Props{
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
				},
			}
		}
	} else if dir == pkganalyzer.DirServerToClient && !s.sDone {
		body, ready, invalid := s.sAsm.feed(data, HandshakeServerHi)
		if invalid {
			s.sDone = true
			s.sAsm.hsBuf = nil
		} else if ready {
			sh, ok := ParseServerHello(body)
			if ok && sh.IsHelloRetryRequest {
				// RFC 8446 §4.1.3 HelloRetryRequest is NOT the final ServerHello; reset the
				// handshake assembler to parse the genuine ServerHello that follows.
				s.sAsm = handshakeRecordAssembler{}
			} else {
				s.sDone = true
				s.sAsm.hsBuf = nil
				if ok {
					sidEcho := len(s.clientSID) > 0 && bytes.Equal(s.clientSID, sh.SessionID)
					if s.ctx.Shared != nil {
						st := &s.ctx.Shared.TLS
						st.ServerHelloParsed = true
						st.ServerTLS13 = sh.SelectedVersion == 0x0304
						st.ServerSessionEcho = sidEcho
						st.ServerCipher = sh.CipherSuite
						st.JA4S = sh.JA4S
						st.ServerHelloTime = now
						if !st.ClientHelloTime.IsZero() {
							st.HandshakeRTT = now.Sub(st.ClientHelloTime)
						}
					}
					upd = &protocol.PropUpdate{
						Op: protocol.UpdateMerge,
						Props: protocol.Props{
							"server_version":      fmt.Sprintf("0x%04x", sh.SelectedVersion),
							"server_tls13":        sh.SelectedVersion == 0x0304,
							"server_cipher":       fmt.Sprintf("0x%04x", sh.CipherSuite),
							"server_session_echo": sidEcho,
							"ja4s":                sh.JA4S,
							"resp": protocol.Props{
								"ja4s":     sh.JA4S,
								"tls13":    sh.SelectedVersion == 0x0304,
								"cipher":   fmt.Sprintf("0x%04x", sh.CipherSuite),
								"sid_echo": sidEcho,
							},
						},
					}
				}
			}
		}
	}

	// Record TLS 1.3 Server Certificate Flight size & post-handshake AppData profile into SharedFlowState.
	if s.cDone && len(recs) > 0 {
		for _, r := range recs {
			if r.ct != RecordAppData {
				continue
			}
			if dir == pkganalyzer.DirServerToClient && !s.clientPostHS {
				s.serverHSBytes += r.length
				s.serverHSRecs++
				if s.ctx.Shared != nil {
					s.ctx.Shared.TLS.ServerCertFlightBytes = s.serverHSBytes
					s.ctx.Shared.TLS.ServerHSRecords = s.serverHSRecs
				}
				continue
			}
			if dir == pkganalyzer.DirClientToServer {
				// Ignore TLS 1.3 0-RTT Early Data arriving before ServerHello so it cannot
				// prematurely end ServerCertFlightBytes accumulation!
				if !s.sDone {
					continue
				}
				s.clientPostHS = true
			}
			s.postHSCount++
			if s.ctx.Shared != nil {
				st := &s.ctx.Shared.TLS
				if dir == pkganalyzer.DirClientToServer {
					st.ClientAppBytes += r.length
				} else {
					st.ServerAppBytes += r.length
				}
				if len(st.PostHSRecords) < maxSharedPostHSRec {
					st.PostHSRecords = append(st.PostHSRecords, pkganalyzer.TLSRecordObs{
						Dir:    dir,
						Length: r.length,
						Time:   now,
					})
				}
			}
		}
	}

	// Done once we have captured handshake + bounded post-handshake profile (or framing breaks).
	done := false
	if s.cDone && s.sDone {
		if s.ctx.Shared == nil {
			// Standalone unit test without SharedFlowState: finish immediately after ServerHello.
			done = true
		} else if s.postHSCount >= maxSharedPostHSRec || s.cTrack.bad || s.sTrack.bad {
			done = true
		}
	}
	return upd, done
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.cAsm.hsBuf = nil
	s.sAsm.hsBuf = nil
	return nil
}
