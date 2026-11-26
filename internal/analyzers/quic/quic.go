// SPDX-License-Identifier: GPL-3.0-or-later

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

	maxQUICPackets = 8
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

// DecryptInitial decrypts a QUIC v1/v2 Initial packet using pure Go stdlib crypto
// (RFC 9001 / RFC 9369) and extracts CRYPTO frame bytes containing the TLS ClientHello.
func DecryptInitial(pkt []byte) (version uint32, dcid, scid, cryptoPayload []byte, cryptoOffset uint64, err error) {
	if len(pkt) < 20 {
		return 0, nil, nil, nil, 0, errors.New("packet too short")
	}
	first := pkt[0]
	// Must be Long Header (bit 7 = 1) with Fixed Bit (bit 6 = 1).
	if (first & 0xC0) != 0xC0 {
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
	if !ok || pos+n+int(tokenLen) >= len(pkt) {
		return 0, nil, nil, nil, 0, errors.New("invalid token length")
	}
	pos += n + int(tokenLen)

	pktLen, n, ok := readVarInt(pkt[pos:])
	if !ok || pktLen < 20 || pos+n+int(pktLen) > len(pkt) {
		return 0, nil, nil, nil, 0, errors.New("invalid payload length")
	}
	pos += n
	pnOffset := pos
	packetEnd := pnOffset + int(pktLen)
	if pnOffset+4+16 > packetEnd {
		return 0, nil, nil, nil, 0, errors.New("truncated header protection sample")
	}

	// Derive client initial secrets per RFC 9001 Section 5.2.
	initialSecret := hkdfExtract(salt, dcid)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", 32)
	key := hkdfExpandLabel(clientSecret, keyLabel, 16)
	iv := hkdfExpandLabel(clientSecret, ivLabel, 12)
	hpKey := hkdfExpandLabel(clientSecret, hpLabel, 16)

	// Remove header protection using AES-128-ECB on the 16-byte sample at pnOffset+4.
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return 0, nil, nil, nil, 0, err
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

	// Construct nonce by XORing packet number into the rightmost bytes of IV.
	var nonce [12]byte
	copy(nonce[:], iv)
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pn = (pn << 8) | uint64(aad[pnOffset+i])
		nonce[12-pnLen+i] ^= aad[pnOffset+i]
	}

	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return 0, nil, nil, nil, 0, err
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return 0, nil, nil, nil, 0, err
	}

	ciphertext := pkt[pnOffset+pnLen : packetEnd]
	plaintext, err := gcm.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return 0, nil, nil, nil, 0, err
	}

	// Extract CRYPTO frame(s) from decrypted Initial payload.
	off, data, ok := extractCryptoFrame(plaintext)
	if !ok {
		return version, dcid, scid, nil, 0, nil
	}
	return version, dcid, scid, data, off, nil
}

func extractCryptoFrame(plain []byte) (uint64, []byte, bool) {
	pos := 0
	for pos < len(plain) {
		ft := plain[pos]
		pos++
		switch ft {
		case 0x00, 0x01: // PADDING or PING
			continue
		case 0x06: // CRYPTO frame
			off, n, ok := readVarInt(plain[pos:])
			if !ok {
				return 0, nil, false
			}
			pos += n
			length, n, ok := readVarInt(plain[pos:])
			if !ok || pos+n+int(length) > len(plain) {
				return 0, nil, false
			}
			pos += n
			return off, plain[pos : pos+int(length)], true
		default:
			// Other frame types (e.g., ACK) are ignored for initial inspection.
			return 0, nil, false
		}
	}
	return 0, nil, false
}

// ParseInitialHello decrypts a single QUIC Initial packet and parses the TLS ClientHello if complete.
func ParseInitialHello(pkt []byte) (InitialInfo, bool) {
	ver, dcid, scid, cryptoData, off, err := DecryptInitial(pkt)
	if err != nil {
		return InitialInfo{}, false
	}
	info := InitialInfo{Version: ver, DCID: dcid, SCID: scid}
	if off == 0 && len(cryptoData) >= 42 && cryptoData[0] == tlsanalyzer.HandshakeClientHi {
		chLen := int(cryptoData[1])<<16 | int(cryptoData[2])<<8 | int(cryptoData[3])
		if chLen >= 38 && 4+chLen <= len(cryptoData) {
			if ch, ok := tlsanalyzer.ParseClientHello(cryptoData[4 : 4+chLen]); ok {
				info.ClientHello = ch
				info.HasHello = true
			}
		}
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

// CryptoReassembler reassembles fragmented QUIC CRYPTO frames by byte offset.
type CryptoReassembler struct {
	buf    []byte
	filled int
}

func (r *CryptoReassembler) Insert(offset uint64, data []byte) bool {
	if offset > maxCryptoBytes || len(data) == 0 || int(offset)+len(data) > maxCryptoBytes {
		return false
	}
	end := int(offset) + len(data)
	if end > len(r.buf) {
		next := make([]byte, end)
		copy(next, r.buf)
		r.buf = next
	}
	copy(r.buf[int(offset):end], data)
	if end > r.filled {
		r.filled = end
	}
	return true
}

func (r *CryptoReassembler) TryClientHello() (tlsanalyzer.ClientHelloInfo, bool) {
	if len(r.buf) < 42 || r.buf[0] != tlsanalyzer.HandshakeClientHi {
		return tlsanalyzer.ClientHelloInfo{}, false
	}
	chLen := int(r.buf[1])<<16 | int(r.buf[2])<<8 | int(r.buf[3])
	if chLen < 38 || 4+chLen > len(r.buf) {
		return tlsanalyzer.ClientHelloInfo{}, false
	}
	return tlsanalyzer.ParseClientHello(r.buf[4 : 4+chLen])
}

// Analyzer extracts QUIC Initial metadata (SNI, ALPN, version, ECH).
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
	ver, _, _, cryptoData, off, err := DecryptInitial(payload)
	if err != nil {
		s.invalid++
		return nil, s.invalid >= 3 || s.pkts >= maxQUICPackets
	}
	if len(cryptoData) > 0 {
		s.crypto.Insert(off, cryptoData)
	}
	if ch, ok := s.crypto.TryClientHello(); ok {
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"valid":             true,
				"version":           ver,
				"sni":               ch.SNI,
				"alpn":              ch.ALPN,
				"ech":               ch.HasECH,
				"non_standard_port": s.ctx.Flow.DstPort != 443,
				"req": protocol.Props{
					"sni":  ch.SNI,
					"alpn": ch.ALPN,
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
