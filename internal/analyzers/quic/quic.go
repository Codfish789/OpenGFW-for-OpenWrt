// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	VersionV1 uint32 = 0x00000001 // RFC 9000 / 9001
	VersionV2 uint32 = 0x6b3343cf // RFC 9369

	maxQUICPackets = 16
	maxCryptoBytes = 16384
)

var (
	initialSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	initialSaltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// InitialInfo summarizes a decrypted QUIC Initial packet and its embedded TLS ClientHello.
type InitialInfo struct {
	Version     uint32
	DCID        []byte
	SCID        []byte
	ClientHello tlsanalyzer.ClientHelloInfo
	HasHello    bool
}

// CryptoSegment holds a single QUIC CRYPTO frame's byte offset and slice.
type CryptoSegment struct {
	Offset uint64
	Data   []byte
}

// DecryptInitial decrypts one or more coalesced QUIC v1/v2 Initial packets in a UDP
// datagram using pure Go stdlib crypto (RFC 9001 / RFC 9369) and extracts all CRYPTO
// frame segments containing the TLS ClientHello.
func DecryptInitial(pkt []byte) (version uint32, dcid, scid []byte, segments []CryptoSegment, err error) {
	pos := 0
	var firstErr error
	foundAny := false
	for steps := 0; steps < 16 && pos+20 <= len(pkt); steps++ {
		sub := pkt[pos:]
		first := sub[0]
		// Long Header (bit 7 = 1). Allow RFC 9287 Fixed-Bit Greasing when version is known v1/v2.
		if (first & 0x80) == 0 {
			break
		}
		ver := binary.BigEndian.Uint32(sub[1:5])
		if ver != VersionV1 && ver != VersionV2 {
			if firstErr == nil {
				firstErr = errors.New("unsupported QUIC version")
			}
			break
		}
		if len(sub) < 7 {
			break
		}
		dcidLen := int(sub[5])
		if dcidLen > 20 || 6+dcidLen >= len(sub) {
			if firstErr == nil {
				firstErr = errors.New("invalid dcid length")
			}
			break
		}
		scidOff := 6 + dcidLen
		scidLen := int(sub[scidOff])
		if scidLen > 20 || scidOff+1+scidLen >= len(sub) {
			if firstErr == nil {
				firstErr = errors.New("invalid scid length")
			}
			break
		}
		bodyOff := scidOff + 1 + scidLen
		pktType := (first & 0x30) >> 4
		isInitial := (ver == VersionV1 && pktType == 0x00) || (ver == VersionV2 && pktType == 0x01)
		if !isInitial {
			// Skip coalesced non-Initial long-header packet (0-RTT / Handshake) cleanly.
			isRetry := (ver == VersionV1 && pktType == 0x03) || (ver == VersionV2 && pktType == 0x00)
			if isRetry {
				break
			}
			pLen, n, ok := readVarInt(sub[bodyOff:])
			if !ok || pLen == 0 || uint64(bodyOff+n)+pLen > uint64(len(sub)) {
				break
			}
			pos += bodyOff + n + int(pLen)
			continue
		}

		v, d, s, segs, endOff, decErr := decryptSingleInitial(sub)
		if decErr != nil {
			if firstErr == nil {
				firstErr = decErr
			}
			if endOff <= 0 {
				break
			}
			pos += endOff
			continue
		}
		if !foundAny {
			version, dcid, scid = v, d, s
			foundAny = true
		}
		segments = append(segments, segs...)
		if endOff <= 0 {
			break
		}
		pos += endOff
	}
	if foundAny {
		return version, dcid, scid, segments, nil
	}
	if firstErr != nil {
		return 0, nil, nil, nil, firstErr
	}
	return 0, nil, nil, nil, errors.New("no QUIC Initial packet found")
}

func decryptSingleInitial(pkt []byte) (version uint32, dcid, scid []byte, segments []CryptoSegment, packetEnd int, err error) {
	if len(pkt) < 20 {
		return 0, nil, nil, nil, 0, errors.New("packet too short")
	}
	first := pkt[0]
	if (first & 0x80) == 0 {
		return 0, nil, nil, nil, 0, errors.New("not a QUIC long header")
	}
	version = binary.BigEndian.Uint32(pkt[1:5])
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	pktType := (first & 0x30) >> 4
	switch version {
	case VersionV1:
		if pktType != 0x00 {
			return 0, nil, nil, nil, 0, errors.New("not QUIC v1 Initial")
		}
		salt = initialSaltV1
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case VersionV2:
		if pktType != 0x01 {
			return 0, nil, nil, nil, 0, errors.New("not QUIC v2 Initial")
		}
		salt = initialSaltV2
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return 0, nil, nil, nil, 0, errors.New("unsupported QUIC version")
	}

	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen >= len(pkt) {
		return 0, nil, nil, nil, 0, errors.New("invalid dcid length")
	}
	dcid = pkt[pos : pos+dcidLen]
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen >= len(pkt) {
		return 0, nil, nil, nil, 0, errors.New("invalid scid length")
	}
	scid = pkt[pos : pos+scidLen]
	pos += scidLen

	tokenLen, n, ok := readVarInt(pkt[pos:])
	if !ok || tokenLen >= uint64(len(pkt)-pos-n) {
		return 0, nil, nil, nil, 0, errors.New("invalid token length")
	}
	pos += n + int(tokenLen)

	pktLen, n, ok := readVarInt(pkt[pos:])
	if !ok || pktLen < 20 || pktLen > uint64(len(pkt)-pos-n) {
		return 0, nil, nil, nil, 0, errors.New("invalid payload length")
	}
	pos += n
	pnOffset := pos
	packetEnd = pnOffset + int(pktLen)
	if pnOffset+4+16 > packetEnd {
		return 0, nil, nil, nil, packetEnd, errors.New("truncated header protection sample")
	}

	initialSecret := hkdfExtract(salt, dcid)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", 32)
	key := hkdfExpandLabel(clientSecret, keyLabel, 16)
	iv := hkdfExpandLabel(clientSecret, ivLabel, 12)
	hpKey := hkdfExpandLabel(clientSecret, hpLabel, 16)

	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return 0, nil, nil, nil, packetEnd, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])

	header := make([]byte, pnOffset+4)
	copy(header, pkt[:pnOffset+4])
	header[0] ^= mask[0] & 0x0F
	pnLen := int(header[0]&0x03) + 1
	for i := 0; i < pnLen; i++ {
		header[pnOffset+i] ^= mask[1+i]
	}
	aad := header[:pnOffset+pnLen]

	var nonce [12]byte
	copy(nonce[:], iv)
	for i := 0; i < pnLen; i++ {
		nonce[12-pnLen+i] ^= aad[pnOffset+i]
	}

	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return 0, nil, nil, nil, packetEnd, err
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return 0, nil, nil, nil, packetEnd, err
	}

	ciphertext := pkt[pnOffset+pnLen : packetEnd]
	plaintext, err := gcm.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return 0, nil, nil, nil, packetEnd, err
	}

	segments = extractCryptoFrames(plaintext)
	return version, dcid, scid, segments, packetEnd, nil
}

func extractCryptoFrames(plain []byte) []CryptoSegment {
	var segs []CryptoSegment
	pos := 0
	for pos < len(plain) {
		ft, n, ok := readVarInt(plain[pos:])
		if !ok {
			return segs
		}
		pos += n
		switch ft {
		case 0x00, 0x01: // PADDING / PING
			continue
		case 0x02, 0x03: // ACK / ACK_ECN (skip RFC 9000 Section 19.3 fields cleanly)
			for i := 0; i < 2; i++ {
				_, n, ok := readVarInt(plain[pos:])
				if !ok {
					return segs
				}
				pos += n
			}
			rangeCnt, n, ok := readVarInt(plain[pos:])
			if !ok || rangeCnt > 64 {
				// Bail cleanly if rangeCnt exceeds cap so remaining ranges are never misread as frame types!
				return segs
			}
			pos += n
			_, n, ok = readVarInt(plain[pos:])
			if !ok {
				return segs
			}
			pos += n
			for r := uint64(0); r < rangeCnt; r++ {
				_, n1, ok1 := readVarInt(plain[pos:])
				if !ok1 {
					return segs
				}
				pos += n1
				_, n2, ok2 := readVarInt(plain[pos:])
				if !ok2 {
					return segs
				}
				pos += n2
			}
			if ft == 0x03 {
				for i := 0; i < 3; i++ {
					_, n, ok := readVarInt(plain[pos:])
					if !ok {
						return segs
					}
					pos += n
				}
			}
		case 0x06: // CRYPTO frame
			off, n, ok := readVarInt(plain[pos:])
			if !ok {
				return segs
			}
			pos += n
			length, n, ok := readVarInt(plain[pos:])
			if !ok || length > uint64(len(plain)-pos-n) {
				return segs
			}
			pos += n
			segs = append(segs, CryptoSegment{Offset: off, Data: plain[pos : pos+int(length)]})
			pos += int(length)
		default:
			return segs
		}
	}
	return segs
}

// ParseInitialHello decrypts a single QUIC Initial packet and parses the TLS ClientHello if complete.
func ParseInitialHello(pkt []byte) (InitialInfo, bool) {
	ver, dcid, scid, segs, err := DecryptInitial(pkt)
	if err != nil {
		return InitialInfo{}, false
	}
	info := InitialInfo{Version: ver, DCID: dcid, SCID: scid}
	var reasm CryptoReassembler
	for _, seg := range segs {
		reasm.Insert(seg.Offset, seg.Data)
	}
	if ch, ok := reasm.TryClientHello(); ok {
		info.ClientHello = ch
		info.HasHello = true
	}
	return info, true
}

func readVarInt(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length, true
}

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context

	mac := hmac.New(sha256.New, secret)
	mac.Write(info)
	mac.Write([]byte{1})
	out := mac.Sum(nil)
	return out[:length]
}

// TransportParams holds key RFC 9000 / RFC 9221 QUIC Transport Parameters extracted
// from TLS extension 0x0039 inside the decrypted QUIC Initial ClientHello.
type TransportParams struct {
	Present          bool
	MaxIdleTimeout   uint64
	InitialMaxData   uint64
	DisableMigration bool
	HasDatagram      bool
	MaxDatagramSize  uint64
}

// ParseTransportParams decodes QUIC transport parameters (TLS extension 0x0039).
func ParseTransportParams(b []byte) TransportParams {
	var tp TransportParams
	if len(b) == 0 {
		return tp
	}
	pos := 0
	for pos < len(b) {
		id, n1, ok1 := readVarInt(b[pos:])
		if !ok1 {
			break
		}
		pos += n1
		pLen, n2, ok2 := readVarInt(b[pos:])
		if !ok2 || pLen > uint64(len(b)-pos-n2) {
			break
		}
		pos += n2
		val := b[pos : pos+int(pLen)]
		pos += int(pLen)
		tp.Present = true
		switch id {
		case 0x01: // max_idle_timeout
			if v, _, ok := readVarInt(val); ok {
				tp.MaxIdleTimeout = v
			}
		case 0x04: // initial_max_data
			if v, _, ok := readVarInt(val); ok {
				tp.InitialMaxData = v
			}
		case 0x0c: // disable_active_migration (zero-length presence flag)
			tp.DisableMigration = true
		case 0x20: // max_datagram_frame_size (RFC 9221 — Hysteria 2, TUIC, MASQUE, Juicity)
			if v, _, ok := readVarInt(val); ok {
				tp.HasDatagram = true
				tp.MaxDatagramSize = v
			}
		}
	}
	return tp
}

type cryptoRange struct {
	start int
	end   int
}

// CryptoReassembler reassembles fragmented & potentially out-of-order QUIC CRYPTO frames
// with exact gap/hole tracking so missing middle segments never produce zero-filled corrupt ClientHellos.
type CryptoReassembler struct {
	buf    []byte
	ranges []cryptoRange
}

func (r *CryptoReassembler) Insert(offset uint64, data []byte) bool {
	if offset > maxCryptoBytes || len(data) == 0 || int(offset)+len(data) > maxCryptoBytes {
		return false
	}
	start := int(offset)
	end := start + len(data)
	if end > len(r.buf) {
		next := make([]byte, end)
		copy(next, r.buf)
		r.buf = next
	}
	copy(r.buf[start:end], data)

	// Insert and coalesce covered byte interval [start, end).
	r.ranges = append(r.ranges, cryptoRange{start: start, end: end})
	// Keep small slice sorted and merged (typically 1..4 entries for PQ ClientHello).
	for i := len(r.ranges) - 1; i > 0 && r.ranges[i].start < r.ranges[i-1].start; i-- {
		r.ranges[i], r.ranges[i-1] = r.ranges[i-1], r.ranges[i]
	}
	merged := r.ranges[:0]
	for _, cur := range r.ranges {
		if len(merged) == 0 || cur.start > merged[len(merged)-1].end {
			merged = append(merged, cur)
		} else if cur.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = cur.end
		}
	}
	r.ranges = merged
	return true
}

// ContiguousLen returns the number of contiguous received bytes starting from offset 0.
func (r *CryptoReassembler) ContiguousLen() int {
	if len(r.ranges) == 0 || r.ranges[0].start != 0 {
		return 0
	}
	return r.ranges[0].end
}

func (r *CryptoReassembler) TryClientHello() (tlsanalyzer.ClientHelloInfo, bool) {
	contig := r.ContiguousLen()
	if contig < 42 || r.buf[0] != tlsanalyzer.HandshakeClientHi {
		return tlsanalyzer.ClientHelloInfo{}, false
	}
	chLen := int(r.buf[1])<<16 | int(r.buf[2])<<8 | int(r.buf[3])
	if chLen < 38 || 4+chLen > contig {
		return tlsanalyzer.ClientHelloInfo{}, false
	}
	return tlsanalyzer.ParseClientHello(r.buf[4 : 4+chLen])
}

// Analyzer extracts QUIC Initial metadata (SNI, ALPN, JA4_q, Transport Params, version, ECH)
// and populates SharedFlowState.QUIC ONCE per UDP flow for Stage-2 detectors.
type Analyzer struct{}

var _ pkganalyzer.UDPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "quic" }
func (a *Analyzer) ByteLimit() int { return 0 }

func (a *Analyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx     pkganalyzer.Context
	pkts    int
	invalid int
	crypto  CryptoReassembler
}

func (s *stream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if dir != pkganalyzer.DirClientToServer {
		return nil, false
	}
	s.pkts++
	ver, _, _, segs, err := DecryptInitial(payload)
	if err != nil {
		// Don't count QUIC v1/v2 non-Initial long-header packets (0-RTT / Handshake) as invalid
		// before a fragmented PQ ClientHello completes!
		isNonInitialLong := false
		if len(payload) >= 5 && (payload[0]&0x80) != 0 {
			pVer := binary.BigEndian.Uint32(payload[1:5])
			pType := (payload[0] & 0x30) >> 4
			if (pVer == VersionV1 && pType != 0x00) || (pVer == VersionV2 && pType != 0x01) {
				isNonInitialLong = true
			}
		}
		if !isNonInitialLong {
			s.invalid++
		}
		return nil, s.invalid >= 3 || s.pkts >= maxQUICPackets
	}
	if s.ctx.Shared != nil {
		s.ctx.Shared.QUIC.InitialDecrypted = true
		s.ctx.Shared.QUIC.Version = ver
	}
	for _, seg := range segs {
		s.crypto.Insert(seg.Offset, seg.Data)
	}
	if ch, ok := s.crypto.TryClientHello(); ok {
		ja4q := tlsanalyzer.ComputeJA4QUIC(ch)
		tp := ParseTransportParams(ch.QUICTransportParams)
		if s.ctx.Shared != nil {
			sq := &s.ctx.Shared.QUIC
			sq.ClientHelloParsed = true
			sq.Version = ver
			sq.SNI = ch.SNI
			sq.ALPN = ch.ALPN
			sq.JA4Q = ja4q
			sq.HasECH = ch.HasECH
			sq.HasTransportParams = tp.Present
			sq.HasDatagram = tp.HasDatagram
			sq.MaxDatagramSize = tp.MaxDatagramSize
			sq.InitialMaxData = tp.InitialMaxData
			sq.MaxIdleTimeout = tp.MaxIdleTimeout
			sq.DisableMigration = tp.DisableMigration
		}
		clampedDGSize := tp.MaxDatagramSize
		if clampedDGSize > 65535 {
			clampedDGSize = 65535
		}
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"valid":             true,
				"version":           ver,
				"sni":               ch.SNI,
				"alpn":              ch.ALPN,
				"ja4":               ja4q,
				"ech":               ch.HasECH,
				"has_datagram":      tp.HasDatagram,
				"max_datagram_size": int(clampedDGSize),
				"non_standard_port": s.ctx.Flow.DstPort != 443,
				"req": protocol.Props{
					"sni":  ch.SNI,
					"alpn": ch.ALPN,
					"ja4":  ja4q,
					"ech":  ch.HasECH,
				},
			},
		}, true
	}
	return nil, s.pkts >= maxQUICPackets
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.crypto = CryptoReassembler{}
	return nil
}
