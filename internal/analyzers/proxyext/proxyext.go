// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package proxyext

import (
	"encoding/binary"
	"math"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// ============================================================================
// simple-obfs TLS / Snell obfs-tls Analyzer (TCP)
// ============================================================================

// ObfsAnalyzer identifies Shadowsocks / Snell simple-obfs TLS masquerading
// (obfs-tls), where the encrypted proxy stream is stuffed into a TLS ClientHello
// SessionTicket extension (0x0023) lacking modern TLS 1.2/1.3 negotiation
// extensions (signature_algorithms, supported_versions, key_share) and answered
// by a minimal forged ServerHello + ChangeCipherSpec + ApplicationData without
// a Certificate record.
type ObfsAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*ObfsAnalyzer)(nil)

func (a *ObfsAnalyzer) Name() string   { return "obfs" }
func (a *ObfsAnalyzer) ByteLimit() int { return 8192 }

func (a *ObfsAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &obfsStream{ctx: ctx}
}

type obfsStream struct {
	ctx              pkganalyzer.Context
	cBuf             []byte
	sBuf             []byte
	clientParsed     bool
	obfsTLSCandidate bool
	sni              string
	ticketLen        int
	ticketEntropy    float64
	done             bool
}

type obfsCHFeatures struct {
	valid          bool
	sni            string
	sessionIDLen   int
	cipherCount    int
	extCount       int
	hasSigAlgs     bool
	hasSuppVer     bool
	hasKeyShare    bool
	ticketLen      int
	ticketEntropy  float64
}

func inspectObfsClientHello(data []byte) (obfsCHFeatures, bool) {
	body, needMore, invalid := tlsanalyzer.ExtractClientHelloFromRecords(data)
	if invalid {
		return obfsCHFeatures{}, true
	}
	if needMore {
		return obfsCHFeatures{}, false
	}
	if len(body) < 38 {
		return obfsCHFeatures{}, true
	}
	pos := 2 + 32 // client_version + random
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+2 > len(body) {
		return obfsCHFeatures{}, true
	}
	pos += sidLen

	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen == 0 || csLen%2 != 0 || pos+csLen+1 > len(body) {
		return obfsCHFeatures{}, true
	}
	pos += csLen

	compLen := int(body[pos])
	pos++
	if pos+compLen+2 > len(body) {
		return obfsCHFeatures{}, true
	}
	pos += compLen

	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(body) {
		extTotal = len(body) - pos
	}
	end := pos + extTotal

	feat := obfsCHFeatures{
		valid:        true,
		sessionIDLen: sidLen,
		cipherCount:  csLen / 2,
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		extData := body[pos : pos+extLen]
		feat.extCount++
		switch extType {
		case 0x0000: // server_name
			if len(extData) >= 5 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if listLen+2 <= len(extData) && extData[2] == 0x00 {
					nLen := int(binary.BigEndian.Uint16(extData[3:5]))
					if 5+nLen <= len(extData) {
						feat.sni = string(extData[5 : 5+nLen])
					}
				}
			}
		case 0x000d: // signature_algorithms
			feat.hasSigAlgs = true
		case 0x002b: // supported_versions
			feat.hasSuppVer = true
		case 0x0033: // key_share
			feat.hasKeyShare = true
		case 0x0023: // session_ticket
			feat.ticketLen = extLen
			if extLen >= 32 {
				feat.ticketEntropy = shannonEntropy(extData)
			}
		}
		pos += extLen
	}
	return feat, true
}

func (s *obfsStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if s.done || skip != 0 || len(data) == 0 {
		return nil, s.done || skip != 0
	}
	if dir == pkganalyzer.DirClientToServer {
		if s.clientParsed {
			return nil, false
		}
		if len(s.cBuf)+len(data) > 4096 {
			s.done = true
			return nil, true
		}
		s.cBuf = append(s.cBuf, data...)
		feat, ready := inspectObfsClientHello(s.cBuf)
		if !ready {
			return nil, false
		}
		s.clientParsed = true
		s.cBuf = nil
		// simple-obfs obfs-tls signature:
		// - Valid TLS ClientHello carrying a >=32B high-entropy SessionTicket (0x0023)
		// - Missing signature_algorithms (0x000d), supported_versions (0x002b), and key_share (0x0033)
		// - Minimal extension list (<= 6 extensions)
		if !feat.valid || feat.ticketLen < 32 || feat.hasSigAlgs || feat.hasSuppVer || feat.hasKeyShare || feat.extCount > 6 {
			s.done = true
			return nil, true
		}
		if feat.ticketEntropy < 4.8 && feat.sessionIDLen != 32 {
			s.done = true
			return nil, true
		}
		s.obfsTLSCandidate = true
		s.sni = feat.sni
		s.ticketLen = feat.ticketLen
		s.ticketEntropy = feat.ticketEntropy
		return nil, false
	}

	// Server-to-client confirmation: simple-obfs server replies with ServerHello (0x16)
	// followed immediately by ChangeCipherSpec (0x14) and ApplicationData (0x17)
	// without sending any Certificate (0x0b) handshake message.
	if !s.obfsTLSCandidate {
		return nil, false
	}
	if len(s.sBuf)+len(data) > 4096 {
		s.done = true
		return nil, true
	}
	s.sBuf = append(s.sBuf, data...)

	sawSH := false
	sawCert := false
	sawCCS := false
	sawPostCCSHS := false
	sawApp := false
	pos := 0
	for pos+5 <= len(s.sBuf) {
		ct := s.sBuf[pos]
		// RFC 8446 §5.1: accept any 0x03xx legacy_record_version.
		if s.sBuf[pos+1] != 0x03 {
			s.done = true
			return nil, true
		}
		recLen := int(binary.BigEndian.Uint16(s.sBuf[pos+3 : pos+5]))
		if pos+5+recLen > len(s.sBuf) {
			break
		}
		payload := s.sBuf[pos+5 : pos+5+recLen]
		switch ct {
		case 0x16:
			if sawCCS {
				// Legitimate RFC 5077 TLS 1.2 session-ticket resumption sends an encrypted
				// Finished handshake record (0x16) after ChangeCipherSpec; simple-obfs does not.
				sawPostCCSHS = true
			} else {
				// Walk ALL coalesced handshake messages inside this TLS 0x16 record so a
				// Certificate (0x0b) packed behind ServerHello (0x02) is never missed.
				hp := 0
				for hp+4 <= len(payload) {
					hsType := payload[hp]
					hsLen := int(payload[hp+1])<<16 | int(payload[hp+2])<<8 | int(payload[hp+3])
					switch hsType {
					case 0x02:
						sawSH = true
					case 0x0b:
						sawCert = true
					}
					if hp+4+hsLen > len(payload) {
						break
					}
					hp += 4 + hsLen
				}
			}
		case 0x14:
			sawCCS = true
		case 0x17:
			sawApp = true
		}
		pos += 5 + recLen
	}
	if sawCert || sawPostCCSHS {
		s.done = true
		return nil, true
	}
	if sawSH && sawCCS && sawApp {
		s.done = true
		s.sBuf = nil
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"detected":       true,
				"variant":        "obfs_tls",
				"sni":            s.sni,
				"ticket_len":     s.ticketLen,
				"ticket_entropy": s.ticketEntropy,
				"confidence":     "high",
			},
		}, true
	}
	return nil, false
}

func (s *obfsStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

// ============================================================================
// Tor TLS Cell-Periodicity Analyzer (TCP)
// ============================================================================

// TorAnalyzer identifies Tor ORPort / Bridge TLS connections by measuring
// 514-byte (link v4+) and 512-byte (link v3) fixed cell periodicity across
// post-handshake TLS ApplicationData records with constant AEAD overhead.
type TorAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*TorAnalyzer)(nil)

func (a *TorAnalyzer) Name() string   { return "tor" }
func (a *TorAnalyzer) ByteLimit() int { return 32768 }

func (a *TorAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &torStream{ctx: ctx}
}

type torRec struct {
	dir pkganalyzer.Direction
	n   int
}

type torStream struct {
	ctx        pkganalyzer.Context
	sawTLS     bool
	notTLS     bool
	done       bool
	cBuf       []byte
	sBuf       []byte
	cRecNeed   int
	sRecNeed   int
	cRecType   byte
	sRecType   byte
	localRecs  []torRec
}

func (s *torStream) feedLocal(dir pkganalyzer.Direction, data []byte) {
	var buf *[]byte
	var need *int
	var rType *byte
	if dir == pkganalyzer.DirClientToServer {
		buf, need, rType = &s.cBuf, &s.cRecNeed, &s.cRecType
	} else {
		buf, need, rType = &s.sBuf, &s.sRecNeed, &s.sRecType
	}
	*buf = append(*buf, data...)
	for len(*buf) > 0 && len(s.localRecs) < 32 {
		if *need > 0 {
			if len(*buf) < *need {
				*need -= len(*buf)
				*buf = (*buf)[:0]
				return
			}
			*buf = (*buf)[*need:]
			*need = 0
			continue
		}
		if len(*buf) < 5 {
			return
		}
		ct := (*buf)[0]
		if (ct != 0x14 && ct != 0x15 && ct != 0x16 && ct != 0x17) || (*buf)[1] != 0x03 {
			s.notTLS = true
			return
		}
		recLen := int(binary.BigEndian.Uint16((*buf)[3:5]))
		if recLen > 16640 {
			s.notTLS = true
			return
		}
		s.sawTLS = true
		*rType = ct
		if ct == 0x17 && recLen >= 500 && recLen < 16000 {
			s.localRecs = append(s.localRecs, torRec{dir: dir, n: recLen})
		}
		*buf = (*buf)[5:]
		if len(*buf) >= recLen {
			*buf = (*buf)[recLen:]
		} else {
			*need = recLen - len(*buf)
			*buf = (*buf)[:0]
		}
	}
}

func evaluateTorCells(recs []torRec) (matched bool, cellSize int, overhead int, aligned int, total int) {
	if len(recs) < 6 {
		return false, 0, 0, 0, len(recs)
	}
	overheads := []int{17, 24, 16} // TLS 1.3 AEAD (17), TLS 1.2 AES-GCM (24), TLS 1.2 ChaCha20 (16)
	cells := []int{514}            // Tor link v4+ (514B) only; drop deprecated 512B to avoid power-of-two TLS block FPs
	for _, cell := range cells {
		for _, ov := range overheads {
			hits := 0
			cHits := 0
			sHits := 0
			for _, r := range recs {
				body := r.n - ov
				if body >= cell && body%cell == 0 && body/cell <= 16 {
					hits++
					if r.dir == pkganalyzer.DirClientToServer {
						cHits++
					} else {
						sHits++
					}
				}
			}
			// Require >=5 cell-aligned records, both directions participating,
			// and >=75% alignment across eligible records.
			if hits >= 5 && cHits >= 1 && sHits >= 1 && hits*4 >= len(recs)*3 {
				return true, cell, ov, hits, len(recs)
			}
		}
	}
	return false, 0, 0, 0, len(recs)
}

func (s *torStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if s.done || skip != 0 || len(data) == 0 {
		return nil, s.done || skip != 0
	}
	// Tor relays never run behind major public CDNs.
	if s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP) {
		s.done = true
		return nil, true
	}

	var recs []torRec
	if s.ctx.Shared != nil && s.ctx.Shared.TLS.ClientHelloParsed {
		for _, obs := range s.ctx.Shared.TLS.PostHSRecords {
			if obs.Length >= 500 && obs.Length < 16000 {
				recs = append(recs, torRec{dir: obs.Dir, n: obs.Length})
			}
		}
	} else {
		s.feedLocal(dir, data)
		if s.notTLS {
			s.done = true
			return nil, true
		}
		recs = s.localRecs
	}

	if ok, cell, ov, hits, total := evaluateTorCells(recs); ok {
		s.done = true
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"detected":      true,
				"variant":       "tor_tls",
				"cell_size":     cell,
				"aead_overhead": ov,
				"aligned_recs":  hits,
				"total_recs":    total,
				"confidence":    "high",
			},
		}, true
	}
	if len(recs) >= 16 {
		s.done = true
		return nil, true
	}
	return nil, false
}

func (s *torStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	s.localRecs = nil
	return nil
}

// ============================================================================
// Telegram MTProto Proxy FakeTLS Analyzer (TCP)
// ============================================================================

// MTProtoAnalyzer identifies Telegram MTProto Proxy FakeTLS ("ee" secret)
// tunnels: a TLS 1.3 ClientHello carrying a 32-byte HMAC-derived SessionID to a
// non-CDN IP (with borrowed SNI), answered by ServerHello + ChangeCipherSpec +
// a single dummy-certificate ApplicationData record, followed immediately by
// the client sending ChangeCipherSpec + an exact 64-byte ApplicationData record
// wrapping the raw MTProto Obfuscated2 initialization header (which cannot be
// a real TLS 1.3 Finished message, always 53B for SHA-256 or 69B for SHA-384).
type MTProtoAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*MTProtoAnalyzer)(nil)

func (a *MTProtoAnalyzer) Name() string   { return "mtproto" }
func (a *MTProtoAnalyzer) ByteLimit() int { return 8192 }

func (a *MTProtoAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &mtprotoStream{ctx: ctx}
}

type mtprotoStream struct {
	ctx            pkganalyzer.Context
	done           bool
	clientParsed   bool
	candidateCH    bool
	sni            string
	serverTLS13    bool
	serverSawCCS   bool
	serverAppRecs  int
	clientSawCCS   bool
	cBuf           []byte
	sBuf           []byte
	cRecNeed       int
	sRecNeed       int
}

func (s *mtprotoStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if s.done || skip != 0 || len(data) == 0 {
		return nil, s.done || skip != 0
	}
	if s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP) {
		s.done = true
		return nil, true
	}

	if dir == pkganalyzer.DirClientToServer {
		if !s.clientParsed {
			if s.ctx.Shared != nil && s.ctx.Shared.TLS.ClientHelloParsed {
				st := &s.ctx.Shared.TLS
				s.clientParsed = true
				if st.TLS13 && len(st.SessionID) == 32 && st.SessionIDEntropy >= 4.2 {
					s.candidateCH = true
					s.sni = st.SNI
				} else {
					s.done = true
					return nil, true
				}
				// Advance past the initial ClientHello record in local framing tracker
				// so we catch the client's post-ServerHello CCS + 64B AppData cleanly.
				if len(s.cBuf) > 0 {
					rem := append(s.cBuf, data...)
					s.cBuf = nil
					return s.scanClientRecords(rem)
				}
				return s.scanClientRecords(data)
			}
			if len(s.cBuf)+len(data) > 16384 {
				s.done = true
				return nil, true
			}
			s.cBuf = append(s.cBuf, data...)
			body, needMore, invalid := tlsanalyzer.ExtractClientHelloFromRecords(s.cBuf)
			if invalid {
				s.done = true
				return nil, true
			}
			if needMore {
				return nil, false
			}
			ch, ok := tlsanalyzer.ParseClientHello(body)
			s.clientParsed = true
			if ok && ch.SupportsTLS13() && len(ch.SessionID) == 32 && ch.SessionIDEntropy >= 4.2 {
				s.candidateCH = true
				s.sni = ch.SNI
			} else {
				s.done = true
				return nil, true
			}
			rem := s.cBuf
			s.cBuf = nil
			return s.scanClientRecords(rem)
		}
		if !s.candidateCH {
			s.done = true
			return nil, true
		}
		return s.scanClientRecords(data)
	}

	// Server-to-client parsing.
	if !s.candidateCH {
		return nil, false
	}
	return s.scanServerRecords(data)
}

func (s *mtprotoStream) scanServerRecords(data []byte) (*protocol.PropUpdate, bool) {
	if len(s.sBuf)+len(data) > 8192 {
		s.done = true
		return nil, true
	}
	s.sBuf = append(s.sBuf, data...)
	for len(s.sBuf) > 0 {
		if s.sRecNeed > 0 {
			if len(s.sBuf) < s.sRecNeed {
				s.sRecNeed -= len(s.sBuf)
				s.sBuf = s.sBuf[:0]
				return nil, false
			}
			s.sBuf = s.sBuf[s.sRecNeed:]
			s.sRecNeed = 0
			continue
		}
		if len(s.sBuf) < 5 {
			return nil, false
		}
		ct := s.sBuf[0]
		if (ct != 0x14 && ct != 0x15 && ct != 0x16 && ct != 0x17) || s.sBuf[1] != 0x03 {
			s.done = true
			return nil, true
		}
		recLen := int(binary.BigEndian.Uint16(s.sBuf[3:5]))
		if recLen > 16640 {
			s.done = true
			return nil, true
		}
		if ct == 0x16 && !s.serverTLS13 {
			if len(s.sBuf) < 5+recLen {
				return nil, false
			}
			hs := s.sBuf[5 : 5+recLen]
			if len(hs) > 4 && hs[0] == 0x02 {
				sh, ok := tlsanalyzer.ParseServerHello(hs[4:])
				if ok && sh.SelectedVersion == 0x0304 {
					s.serverTLS13 = true
				}
			}
		} else if ct == 0x14 {
			s.serverSawCCS = true
		} else if ct == 0x17 {
			s.serverAppRecs++
		}
		s.sBuf = s.sBuf[5:]
		if len(s.sBuf) >= recLen {
			s.sBuf = s.sBuf[recLen:]
		} else {
			s.sRecNeed = recLen - len(s.sBuf)
			s.sBuf = s.sBuf[:0]
		}
	}
	return nil, false
}

func (s *mtprotoStream) scanClientRecords(data []byte) (*protocol.PropUpdate, bool) {
	if len(s.cBuf)+len(data) > 8192 {
		s.done = true
		return nil, true
	}
	s.cBuf = append(s.cBuf, data...)
	for len(s.cBuf) > 0 {
		if s.cRecNeed > 0 {
			if len(s.cBuf) < s.cRecNeed {
				s.cRecNeed -= len(s.cBuf)
				s.cBuf = s.cBuf[:0]
				return nil, false
			}
			s.cBuf = s.cBuf[s.cRecNeed:]
			s.cRecNeed = 0
			continue
		}
		if len(s.cBuf) < 5 {
			return nil, false
		}
		ct := s.cBuf[0]
		if (ct != 0x14 && ct != 0x15 && ct != 0x16 && ct != 0x17) || s.cBuf[1] != 0x03 {
			s.done = true
			return nil, true
		}
		recLen := int(binary.BigEndian.Uint16(s.cBuf[3:5]))
		if recLen > 16640 {
			s.done = true
			return nil, true
		}
		if ct == 0x14 && s.serverTLS13 {
			s.clientSawCCS = true
		} else if ct == 0x17 && s.serverTLS13 && s.serverSawCCS && s.serverAppRecs == 1 && s.clientSawCCS {
			// Exact 64-byte raw Obfuscated2 init wrapped in TLS 0x17 AppData
			// (real TLS 1.3 Finished is 53B for SHA-256 or 69B for SHA-384).
			if recLen == 64 {
				sniOK := true
				if s.ctx.Intel != nil && s.sni != "" {
					res, _ := pkgintel.VerifySNIForClient(s.ctx.Intel, s.sni, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP)
					if res == pkgintel.SNIConsistent {
						sniOK = false
					}
				}
				if sniOK {
					s.done = true
					return &protocol.PropUpdate{
						Op: protocol.UpdateReplace,
						Props: protocol.Props{
							"detected":   true,
							"variant":    "mtproto_faketls",
							"sni":        s.sni,
							"confidence": "high",
						},
					}, true
				}
			}
			s.done = true
			return nil, true
		}
		s.cBuf = s.cBuf[5:]
		if len(s.cBuf) >= recLen {
			s.cBuf = s.cBuf[recLen:]
		} else {
			s.cRecNeed = recLen - len(s.cBuf)
			s.cBuf = s.cBuf[:0]
		}
	}
	return nil, false
}

func (s *mtprotoStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, x := range b {
		counts[x]++
	}
	n := float64(len(b))
	var ent float64
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			ent -= p * math.Log2(p)
		}
	}
	return ent
}
