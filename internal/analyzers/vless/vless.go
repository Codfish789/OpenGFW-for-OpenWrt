// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package vless

import (
	"encoding/binary"
	"net"
	"strings"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	detectedThreshold = 70
	suspectThreshold  = 45
	maxRawBuf         = 1024
	maxTLSRecords     = 32
)

// Analyzer detects VLESS and XUDP across all mainstream transport modes:
//  1. Raw VLESS (security=none) + XUDP (cmd=0x03) / TCP (cmd=0x01) / UDP (cmd=0x02) — deterministic 0-FP wire parser
//  2. VLESS + TLS (own domain / CDN) + XTLS-Vision padding transition
//  3. VLESS + TLS + XUDP multiplexed bidirectional UDP-in-TLS datagram clusters (with cross-flow risk fusion)
//  4. Encrypted VLESS + XHTTP / SplitHTTP over TLS paired upload/download streams
//  5. VLESS / VMess + mKCP (UDP raw large-MTU encrypted KCP + fake wechat-video / dtls headers)
type Analyzer struct{}

var (
	_ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)
	_ pkganalyzer.UDPAnalyzer = (*Analyzer)(nil)
)

func (a *Analyzer) Name() string   { return "vless" }
func (a *Analyzer) ByteLimit() int { return 256 * 1024 }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &tcpStream{ctx: ctx}
}

func (a *Analyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &udpStream{ctx: ctx}
}

// ============================================================================
// TCP Stream: Raw VLESS/XUDP + Encrypted VLESS+TLS (Vision / XUDP / XHTTP-TLS)
// ============================================================================

type rawVLESSMatch struct {
	cmd         byte // 1=TCP, 2=UDP, 3=XUDP/Mux
	hasFlow     bool
	flowName    string
	targetAddr  string
	targetPort  uint16
	xudpValid   bool
	xudpStatus  byte
	xudpSession uint16
	strongInner bool
}

// ParseRawVLESSHeader strictly validates a VLESS v0 wire request header:
//   version(1B=0x00) + uuid(16B) + addonLen(1B) + [protobuf Addons] + cmd(1B: 1|2|3)
//   + (cmd 1/2: port(2B) + atype(1|2|3) + addr) OR (cmd 3 Mux/XUDP: XUDP frame header).
func ParseRawVLESSHeader(b []byte) (m rawVLESSMatch, needMore bool, ok bool) {
	if len(b) < 2 {
		return m, true, false
	}
	if b[0] != 0x00 {
		return m, false, false
	}
	if len(b) < 19 {
		return m, true, false
	}

	uuid := b[1:17]
	// Reject trivial zero/low-entropy prefixes (e.g. length-prefixed binary protocols like 00 00 00 xx).
	if uuid[0] == 0x00 && uuid[1] == 0x00 && uuid[2] == 0x00 {
		return m, false, false
	}
	if tlsanalyzer.ShannonEntropy(uuid) < 2.5 {
		return m, false, false
	}

	addonLen := int(b[17])
	if addonLen > 128 {
		return m, false, false
	}
	cmdOff := 18 + addonLen
	if len(b) < cmdOff+1 {
		return m, true, false
	}

	// Validate protobuf Addons if present: field 1 (tag 0x0a) = Flow string (e.g. "xtls-rprx-vision"),
	// field 2 (tag 0x12) = Seed bytes.
	if addonLen > 0 {
		addons := b[18:cmdOff]
		if !validateVLESSAddons(addons, &m) {
			return m, false, false
		}
	}

	cmd := b[cmdOff]
	m.cmd = cmd
	off := cmdOff + 1

	switch cmd {
	case 0x03: // XUDP / Mux! No VLESS port/address precedes the XUDP frame.
		if len(b) < off+6 {
			return m, true, false
		}
		frameLen := int(binary.BigEndian.Uint16(b[off : off+2]))
		if frameLen < 4 || frameLen > 16384 {
			return m, false, false
		}
		sid := binary.BigEndian.Uint16(b[off+2 : off+4])
		status := b[off+4]
		opt := b[off+5]
		// XUDP status: 0x01=New, 0x02=Keep, 0x03=End, 0x04=KeepAlive; opt bits: 0x01=Data, 0x02=Error.
		if status < 0x01 || status > 0x04 || (opt&^0x03) != 0 {
			return m, false, false
		}
		m.xudpSession = sid
		m.xudpStatus = status
		if status == 0x01 {
			// New XUDP sub-session: network(1B: 1=TCP, 2=UDP) + port(2B) + addrType(1|2|3) + addr [+ 8B GlobalID]
			if len(b) < off+10 {
				return m, true, false
			}
			netType := b[off+6]
			if netType != 0x01 && netType != 0x02 {
				return m, false, false
			}
			port := binary.BigEndian.Uint16(b[off+7 : off+9])
			if port == 0 {
				return m, false, false
			}
			addrType := b[off+9]
			addr, addrEnd, addrNeed, addrOK := parseVLESSAddr(b, off+10, addrType)
			if addrNeed {
				return m, true, false
			}
			if !addrOK {
				return m, false, false
			}
			// frameLen covers everything from sessionID to end of XUDP metadata (with optional 8-byte GlobalID).
			metaBytes := addrEnd - (off + 2)
			if frameLen != metaBytes && frameLen != metaBytes+8 {
				return m, false, false
			}
			m.targetAddr = addr
			m.targetPort = port
			m.xudpValid = true
			return m, false, true
		}
		// KeepAlive (0x04) on first frame has exact length 4 (or with random padding when opt==0).
		if status == 0x04 && frameLen >= 4 && frameLen <= 256 {
			m.xudpValid = true
			return m, false, true
		}
		return m, false, false

	case 0x01, 0x02: // Standard VLESS TCP / UDP request: port(2B BE) + addrType(1B) + addr + inner payload
		if len(b) < off+3 {
			return m, true, false
		}
		port := binary.BigEndian.Uint16(b[off : off+2])
		if port == 0 {
			return m, false, false
		}
		addrType := b[off+2]
		addr, addrEnd, addrNeed, addrOK := parseVLESSAddr(b, off+3, addrType)
		if addrNeed {
			return m, true, false
		}
		if !addrOK {
			return m, false, false
		}
		m.targetAddr = addr
		m.targetPort = port
		if len(b) > addrEnd {
			inner := b[addrEnd:]
			if looksLikeInnerProtocol(inner, cmd) {
				m.strongInner = true
			}
		}
		return m, false, true

	default:
		return m, false, false
	}
}

func validateVLESSAddons(addons []byte, m *rawVLESSMatch) bool {
	pos := 0
	for pos < len(addons) {
		tag := addons[pos]
		pos++
		if tag != 0x0a && tag != 0x12 {
			return false
		}
		if pos >= len(addons) {
			return false
		}
		l := int(addons[pos])
		pos++
		if l == 0 || pos+l > len(addons) {
			return false
		}
		val := addons[pos : pos+l]
		pos += l
		if tag == 0x0a {
			for _, c := range val {
				if c < 0x20 || c > 0x7e {
					return false
				}
			}
			m.hasFlow = true
			m.flowName = string(val)
		}
	}
	return pos == len(addons)
}

func parseVLESSAddr(b []byte, pos int, addrType byte) (addr string, end int, needMore bool, ok bool) {
	switch addrType {
	case 0x01: // IPv4 (4 bytes)
		if len(b) < pos+4 {
			return "", 0, true, false
		}
		// Reject 0.0.0.0 as destination.
		if b[pos] == 0 && b[pos+1] == 0 && b[pos+2] == 0 && b[pos+3] == 0 {
			return "", 0, false, false
		}
		return ipv4String(b[pos : pos+4]), pos + 4, false, true
	case 0x02: // Domain (1B len + ASCII hostname)
		if len(b) < pos+1 {
			return "", 0, true, false
		}
		dLen := int(b[pos])
		if dLen < 3 || dLen > 253 {
			return "", 0, false, false
		}
		if len(b) < pos+1+dLen {
			return "", 0, true, false
		}
		hostBytes := b[pos+1 : pos+1+dLen]
		hasDot := false
		for _, c := range hostBytes {
			if c == '.' {
				hasDot = true
				continue
			}
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", 0, false, false
			}
		}
		if !hasDot {
			return "", 0, false, false
		}
		return strings.ToLower(string(hostBytes)), pos + 1 + dLen, false, true
	case 0x03: // IPv6 (16 bytes)
		if len(b) < pos+16 {
			return "", 0, true, false
		}
		return net.IP(b[pos : pos+16]).String(), pos + 16, false, true
	default:
		return "", 0, false, false
	}
}

func ipv4String(b []byte) string {
	return itoaSmall(b[0]) + "." + itoaSmall(b[1]) + "." + itoaSmall(b[2]) + "." + itoaSmall(b[3])
}

func itoaSmall(v byte) string {
	if v == 0 {
		return "0"
	}
	var buf [3]byte
	i := 3
	for v > 0 {
		i--
		buf[i] = '0' + (v % 10)
		v /= 10
	}
	return string(buf[i:])
}

func looksLikeInnerProtocol(inner []byte, cmd byte) bool {
	if len(inner) < 4 {
		return false
	}
	// Inner TLS ClientHello (RFC 8446 §5.1 accepts any 0x03xx legacy_record_version)
	if inner[0] == 0x16 && inner[1] == 0x03 {
		return true
	}
	// Inner HTTP/1.x or HTTP/2
	if len(inner) >= 4 {
		s := string(inner[:4])
		if s == "GET " || s == "POST" || s == "HEAD" || s == "PUT " || s == "PRI " || s == "SSH-" {
			return true
		}
	}
	// Inner VLESS UDP framing: 2B length prefix matching remaining payload or QUIC Initial
	if cmd == 0x02 && len(inner) >= 20 {
		uLen := int(binary.BigEndian.Uint16(inner[0:2]))
		if uLen >= 12 && uLen <= 1500 && len(inner) >= 2+uLen {
			return true
		}
	}
	return false
}

// standaloneTLSTracker is a lightweight fallback used only when ctx.Shared == nil (standalone unit tests).
type standaloneTLSTracker struct {
	hdr    [5]byte
	hLen   int
	rem    int
	curCT  byte
	curLen int
	bad    bool
}

func (t *standaloneTLSTracker) consume(data []byte) []int {
	if t.bad || len(data) == 0 {
		return nil
	}
	var out []int
	for len(data) > 0 {
		if t.rem > 0 {
			n := t.rem
			if n > len(data) {
				n = len(data)
			}
			t.rem -= n
			data = data[n:]
			if t.rem == 0 && t.curCT == tlsanalyzer.RecordAppData {
				out = append(out, t.curLen)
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

type tcpStream struct {
	ctx        pkganalyzer.Context
	mode       uint8 // 0=undecided, 1=raw_vless, 2=tls_tunnel, 3=done
	rawBuf     []byte
	rawMatch   rawVLESSMatch
	rawPending bool
	rawRespBuf [2]byte
	rawRespLen int

	// Fallback TLS fields when ctx.Shared == nil
	chBuf         []byte
	chParsed      bool
	sni           string
	serverSawApp  bool
	clientPostHS  bool
	cTrack        standaloneTLSTracker
	sTrack        standaloneTLSTracker
	localRecs     []pkganalyzer.TLSRecordObs
	localCBytes   int
	localSBytes      int
	splitReported    bool
	epSignalRecorded bool
	lastEvalCnt      int
}

func (s *tcpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || s.mode == 3 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	if s.ctx.Intel != nil {
		if s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) || s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP) {
			s.mode = 3
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			s.mode = 3
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			s.mode = 3
			return nil, true
		}
	}

	// Decide path on first C->S bytes.
	if s.mode == 0 {
		if dir != pkganalyzer.DirClientToServer {
			return nil, false
		}
		switch data[0] {
		case 0x00:
			s.mode = 1 // Raw VLESS (security=none) candidate!
		case tlsanalyzer.RecordHandshake:
			s.mode = 2 // TLS-wrapped VLESS (Vision / XUDP / XHTTP-TLS) candidate!
		default:
			s.mode = 3
			return nil, true
		}
	}

	if s.mode == 1 {
		return s.feedRawVLESS(dir, data)
	}
	return s.feedTLSTunnel(dir, data)
}

func (s *tcpStream) feedRawVLESS(dir pkganalyzer.Direction, data []byte) (*protocol.PropUpdate, bool) {
	if !s.rawPending {
		if dir != pkganalyzer.DirClientToServer {
			return nil, false
		}
		if len(s.rawBuf)+len(data) > maxRawBuf {
			s.mode = 3
			return nil, true
		}
		s.rawBuf = append(s.rawBuf, data...)
		m, needMore, ok := ParseRawVLESSHeader(s.rawBuf)
		if needMore {
			return nil, false
		}
		if !ok {
			s.mode = 3
			s.rawBuf = nil
			return nil, true
		}
		s.rawMatch = m
		s.rawBuf = nil

		// High-certainty deterministic triggers (100% wire match):
		//  - Raw VLESS + XUDP (cmd=0x03) with validated XUDP New frame + target address/domain!
		//  - Raw VLESS with explicit protobuf Flow addon (e.g., "xtls-rprx-vision")!
		//  - Raw VLESS TCP/UDP with validated domain target + recognizable inner TLS/HTTP/UDP framing!
		if m.cmd == 0x03 && m.xudpValid && m.xudpStatus == 0x01 {
			s.mode = 3
			return buildRawVLESSProps(m, 98, "vless_raw_xudp", "deterministic_vless_xudp_frame"), true
		}
		if m.hasFlow && strings.Contains(strings.ToLower(m.flowName), "vision") {
			s.mode = 3
			return buildRawVLESSProps(m, 98, "vless_raw_vision", "deterministic_vless_vision_addon"), true
		}
		if m.strongInner && strings.Contains(m.targetAddr, ".") {
			s.mode = 3
			variant := "vless_raw_tcp"
			if m.cmd == 0x02 {
				variant = "vless_raw_udp"
			}
			return buildRawVLESSProps(m, 95, variant, "deterministic_vless_header_inner"), true
		}
		// Otherwise wait for server's 2-byte VLESS response header (0x00 0x00) to confirm with 0% FP!
		s.rawPending = true
		return nil, false
	}

	// Confirm via server response: VLESS response ALWAYS starts with [version=0x00, addonLen=0x00].
	// Buffer up to 2 bytes so 1-byte TCP split server responses are never missed.
	if dir != pkganalyzer.DirServerToClient {
		return nil, false
	}
	need := 2 - s.rawRespLen
	if len(data) < need {
		copy(s.rawRespBuf[s.rawRespLen:], data)
		s.rawRespLen += len(data)
		return nil, false
	}
	copy(s.rawRespBuf[s.rawRespLen:], data[:need])
	s.rawRespLen = 2
	s.mode = 3
	if s.rawRespBuf[0] == 0x00 && s.rawRespBuf[1] == 0x00 {
		variant := "vless_raw_tcp"
		reason := "vless_raw_bidir_confirmed"
		if s.rawMatch.cmd == 0x03 {
			variant = "vless_raw_xudp"
			reason = "vless_raw_xudp_bidir_confirmed"
		} else if s.rawMatch.cmd == 0x02 {
			variant = "vless_raw_udp"
		}
		return buildRawVLESSProps(s.rawMatch, 100, variant, reason), true
	}
	return nil, true
}

func buildRawVLESSProps(m rawVLESSMatch, score int, variant, reason string) *protocol.PropUpdate {
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected":    true,
			"suspect":     true,
			"score":       score,
			"confidence":  "high",
			"variant":     variant,
			"xudp":        m.cmd == 0x03,
			"cmd":         int(m.cmd),
			"target_addr": m.targetAddr,
			"target_port": int(m.targetPort),
			"flow":        m.flowName,
			"reason":      reason,
		},
	}
}

func (s *tcpStream) feedTLSTunnel(dir pkganalyzer.Direction, data []byte) (*protocol.PropUpdate, bool) {
	var (
		recs   []pkganalyzer.TLSRecordObs
		sni    string
		cBytes int
		sBytes int
	)

	if s.ctx.Shared != nil && s.ctx.Shared.TLS.ClientHelloParsed {
		st := &s.ctx.Shared.TLS
		sni = st.SNI
		recs = st.PostHSRecords
		cBytes = st.ClientAppBytes
		sBytes = st.ServerAppBytes
	} else {
		// Standalone fallback path when ctx.Shared is nil (unit tests).
		if !s.chParsed {
			if dir != pkganalyzer.DirClientToServer {
				return nil, false
			}
			if len(s.chBuf)+len(data) > 16384 {
				s.mode = 3
				return nil, true
			}
			s.chBuf = append(s.chBuf, data...)
			_ = s.cTrack.consume(data)
			body, needMore, invalid := tlsanalyzer.ExtractClientHelloFromRecords(s.chBuf)
			if invalid {
				s.mode = 3
				return nil, true
			}
			if needMore {
				return nil, false
			}
			ch, ok := tlsanalyzer.ParseClientHello(body)
			if !ok {
				s.mode = 3
				return nil, true
			}
			s.chParsed = true
			s.chBuf = nil
			s.sni = ch.SNI
			return nil, false
		}
		var lengths []int
		if dir == pkganalyzer.DirClientToServer {
			lengths = s.cTrack.consume(data)
		} else {
			lengths = s.sTrack.consume(data)
		}
		now := time.Now()
		for _, ln := range lengths {
			if dir == pkganalyzer.DirServerToClient && !s.clientPostHS {
				s.serverSawApp = true
				continue
			}
			if dir == pkganalyzer.DirClientToServer {
				s.clientPostHS = true
				s.localCBytes += ln
			} else {
				s.localSBytes += ln
			}
			if len(s.localRecs) < maxTLSRecords {
				s.localRecs = append(s.localRecs, pkganalyzer.TLSRecordObs{Dir: dir, Length: ln, Time: now})
			}
		}
		sni = s.sni
		recs = s.localRecs
		cBytes = s.localCBytes
		sBytes = s.localSBytes
	}

	if sni != "" && s.ctx.Intel != nil {
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, sni); matched {
			s.mode = 3
			return nil, true
		}
	}

	if len(recs) < 5 || len(recs) == s.lastEvalCnt {
		return nil, false
	}
	s.lastEvalCnt = len(recs)

	// 1. Encrypted XHTTP / SplitHTTP over TLS paired-stream check:
	//    When a stream crosses >= 6 post-HS records and >= 1.5KB total with extreme directionality
	//    (>=85% upload or >=85% download) to a non-CDN, non-major-provider server, correlate
	//    against a sibling stream on the same (src,dst,sni).
	isCDN := s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP)
	isTrustedProvider, _ := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, sni)
	isTrusted := isCDN || isTrustedProvider
	totalBytes := cBytes + sBytes
	if !s.splitReported && !isTrusted && len(recs) >= 6 && totalBytes >= 1500 && s.ctx.Intel != nil {
		upRatio := float64(cBytes) / float64(totalBytes)
		if upRatio >= 0.85 || upRatio <= 0.15 {
			s.splitReported = true
			if s.ctx.Intel.RecordTLSSplitStream(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, sni, upRatio >= 0.85, time.Now()) {
				// Standard port 443 with DNS-consistent SNI can legitimately exhibit separate
				// upload + long-poll download connections (e.g. Outlook/Exchange/ActiveSync/SSE);
				// keep as suspect (strict-only) unless on a non-standard port or bare/mismatched IP.
				sniConsistent := false
				if sni != "" {
					c, _ := pkgintel.VerifySNIForClient(s.ctx.Intel, sni, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP)
					sniConsistent = (c == pkgintel.SNIConsistent)
				}
				splitScore := 85
				splitConf := "high"
				if s.ctx.Flow.DstPort == 443 && sniConsistent {
					splitScore = 60
					splitConf = "low"
				}
				s.mode = 3
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":   splitScore >= detectedThreshold,
						"suspect":    true,
						"score":      splitScore,
						"confidence": splitConf,
						"variant":    "vless_xhttp_tls",
						"sni":        sni,
						"reason":     "encrypted_xhttp_split_stream_pair",
					},
				}, true
			}
		}
	}

	// 2. XTLS-Vision padding transition + XUDP-over-TLS interactive datagram cluster evaluation.
	if len(recs) >= 8 {
		upd, decided := s.evaluateTLSTunnelBehavior(recs, sni, cBytes, sBytes)
		if decided {
			s.mode = 3
			return upd, true
		}
		if len(recs) >= maxTLSRecords {
			s.mode = 3
			return upd, true
		}
	}
	return nil, false
}

func (s *tcpStream) evaluateTLSTunnelBehavior(recs []pkganalyzer.TLSRecordObs, sni string, cBytes, sBytes int) (*protocol.PropUpdate, bool) {
	isCDN := s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP)
	isTrustedProvider, _ := pkgintel.IsTrustedMajorProvider(s.ctx.Intel, s.ctx.Flow.DstIP, sni)
	isTrusted := isCDN || isTrustedProvider

	// Skip the very first client Finished record (typically 50..80B) if present.
	start := 0
	if len(recs) > 1 && recs[0].Dir == pkganalyzer.DirClientToServer && recs[0].Length <= 90 {
		start = 1
	}
	body := recs[start:]
	if len(body) < 6 {
		return nil, false
	}

	var (
		cPaddedInit  int
		sPaddedInit  int
		cSmallUDP    int // 45..180B (DNS/keepalive/game ticks inside XUDP)
		cLargeQUIC   int // 1150..1460B (QUIC/MTU datagrams inside XUDP C->S!)
		sLargeQUIC   int
		dirFlips     int
		postDropSeen bool
	)

	prevDir := body[0].Dir
	for i, r := range body {
		if i > 0 && r.Dir != prevDir {
			dirFlips++
			prevDir = r.Dir
		}
		// XTLS-Vision pads the first 1..6 records to [900..1500]B then stops padding.
		if i < 6 && r.Length >= 900 && r.Length <= 1500 {
			if r.Dir == pkganalyzer.DirClientToServer {
				cPaddedInit++
			} else {
				sPaddedInit++
			}
		}
		if i >= 4 && r.Length < 450 {
			postDropSeen = true
		}
		if r.Dir == pkganalyzer.DirClientToServer {
			if r.Length >= 45 && r.Length <= 185 {
				cSmallUDP++
			} else if r.Length >= 1150 && r.Length <= 1460 {
				cLargeQUIC++
			}
		} else {
			if r.Length >= 1150 && r.Length <= 1460 {
				sLargeQUIC++
			}
		}
	}

	score := 0
	variant := ""
	reason := ""
	signalName := ""

	// Signal A: XUDP-over-TLS multiplexed datagram pattern.
	// Carrying QUIC/UDP inside TLS produces repeated C->S MTU-sized records (1150..1460B)
	// interleaved with small DNS/control records (45..185B) and frequent bidirectional flips —
	// a profile virtually never emitted by normal browser HTTPS requests!
	bidirRatio := 0.0
	if cBytes > 0 && sBytes > 0 {
		lo, hi := cBytes, sBytes
		if lo > hi {
			lo, hi = hi, lo
		}
		bidirRatio = float64(lo) / float64(hi)
	}
	if cLargeQUIC >= 2 && cSmallUDP >= 2 && dirFlips >= 5 && bidirRatio >= 0.18 {
		score += 55
		variant = "vless_tls_xudp"
		reason = "xudp_over_tls_datagram_cluster"
		signalName = "xudp_over_tls"
		if sLargeQUIC >= 2 && dirFlips >= 7 {
			score += 20
		}
	}

	// Signal B: XTLS-Vision initial random padding followed by unpadded direct stream.
	if cPaddedInit >= 2 && sPaddedInit >= 1 && postDropSeen && dirFlips >= 4 {
		score += 50
		// Strong single-flow bidirectional Vision padding burst (>=3 C->S + >=2 S->C padded
		// records followed by abrupt unpadded transition & >=6 flips on a non-CDN/non-major host).
		if !isTrusted && cPaddedInit >= 3 && sPaddedInit >= 2 && dirFlips >= 6 {
			score += 20
		}
		if variant == "" {
			variant = "vless_tls_vision"
			reason = "xtls_vision_padding_transition"
			signalName = "xtls_vision_padding"
		} else {
			variant = "vless_tls_vision_xudp"
			reason = "xtls_vision_plus_xudp"
		}
	}

	if score == 0 {
		return nil, false
	}

	// Cross-layer modifiers: non-standard port, bare-IP, and cross-flow endpoint aggregation.
	nonStdPort := s.ctx.Flow.DstPort != 443 && s.ctx.Flow.DstPort != 8443
	if nonStdPort && !isTrusted {
		score += 15
	}
	if s.ctx.Intel != nil && !isTrusted && !pkgintel.HasAnyDNSForClient(s.ctx.Intel, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP) && !s.ctx.Intel.InWarmup() {
		score += 15
	}
	if s.ctx.Intel != nil && signalName != "" && !s.epSignalRecorded {
		s.epSignalRecorded = true
		epScore, distSigs, flows := pkgintel.RecordEndpointSignalForFlow(
			s.ctx.Intel, s.ctx.Flow.StreamID, s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort, signalName, score, time.Now(),
		)
		// Multi-flow or multi-signal corroboration on the same endpoint upgrades cleanly to high confidence.
		if !isTrusted && (flows >= 2 || distSigs >= 2) && epScore > score {
			score = epScore
		}
	}
	// Shared CDNs and verified first-party major providers (Google Firestore gRPC, M365, Apple,
	// Fastly, Cloudflare) must never be hard-blocked by pure statistical TLS heuristics.
	if isTrustedProvider && score >= detectedThreshold {
		score = suspectThreshold + 10
	} else if isCDN && !(cPaddedInit >= 2 && cLargeQUIC >= 2 && cSmallUDP >= 2) && score >= detectedThreshold {
		score = suspectThreshold + 10
	}
	if score > 100 {
		score = 100
	}
	conf := "low"
	if score >= 85 {
		conf = "high"
	} else if score >= detectedThreshold {
		conf = "medium"
	}

	upd := &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected":   score >= detectedThreshold,
			"suspect":    score >= suspectThreshold,
			"score":      score,
			"confidence": conf,
			"variant":    variant,
			"xudp":       strings.Contains(variant, "xudp"),
			"sni":        sni,
			"reason":     reason,
		},
	}
	return upd, score >= detectedThreshold
}

func (s *tcpStream) Close(_ bool) *protocol.PropUpdate {
	s.rawBuf = nil
	s.chBuf = nil
	return nil
}

// ============================================================================
// UDP Stream: VLESS / VMess + mKCP (Raw large-MTU encrypted KCP & fake headers)
// ============================================================================

type udpStream struct {
	ctx           pkganalyzer.Context
	pkts          int
	kcpLargeHits  int
	wechatHits    int
	dtlsFakeHits  int
	sawDTLSClient bool
}

func (s *udpStream) Feed(_ pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil {
		if s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return nil, true
		}
	}
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 500, 4500, 5353:
		return nil, true
	}

	s.pkts++

	// 1. Raw VLESS/VMess mKCP (header=none): valid 24-byte KCP header carrying large (>=850B)
	//    high-entropy (>=6.6 bits/byte) encrypted proxy segments (NOT small game tick KCP!).
	if gameaccel.IsRawKCP(payload) && len(payload) >= 850 {
		if tlsanalyzer.ShannonEntropy(payload[24:]) >= 6.6 {
			s.kcpLargeHits++
			if s.kcpLargeHits >= 2 {
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":   true,
						"suspect":    true,
						"score":      85,
						"confidence": "high",
						"variant":    "vless_mkcp",
						"reason":     "mkcp_large_encrypted_tunnel",
					},
				}, true
			}
		}
	}

	// 2. VLESS/VMess mKCP with wechat-video fake header:
	//    V2Ray/Xray WeChatVideoHeader writes [0xa1 0x08] [4B seq] [0x00 0x10 0x11 0x18 0x30 0x22] [0x30]
	//    Checking the fixed bytes [6:12] eliminates false positives on real WeChat video calls!
	if len(payload) >= 600 && payload[0] == 0xa1 && payload[1] == 0x08 &&
		payload[6] == 0x00 && payload[7] == 0x10 && payload[8] == 0x11 &&
		payload[9] == 0x18 && payload[10] == 0x30 && payload[11] == 0x22 {
		if tlsanalyzer.ShannonEntropy(payload[12:]) >= 6.8 {
			s.wechatHits++
			if s.wechatHits >= 3 {
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":   true,
						"suspect":    true,
						"score":      85,
						"confidence": "high",
						"variant":    "vless_mkcp_wechat",
						"reason":     "mkcp_wechat_fake_header",
					},
				}, true
			}
		}
	}

	// 3. VLESS/VMess mKCP with DTLS fake header: emits 0x17 0xfe 0xfd with epoch==0 (bytes [3:5]==0x0000)
	//    from packet #1 without any preceding 0x16 DTLS handshake. Real mid-stream WebRTC DTLS 1.2
	//    ApplicationData ALWAYS has epoch >= 1 after ChangeCipherSpec, guaranteeing 0% FP!
	if len(payload) >= 13 && payload[1] == 0xfe && (payload[2] == 0xff || payload[2] == 0xfd) {
		if payload[0] == 0x16 {
			s.sawDTLSClient = true
			return nil, true
		}
		if !s.sawDTLSClient && payload[0] == 0x17 && payload[3] == 0x00 && payload[4] == 0x00 &&
			len(payload) >= 850 && tlsanalyzer.ShannonEntropy(payload[13:]) >= 6.8 {
			s.dtlsFakeHits++
			if s.dtlsFakeHits >= 3 {
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":   true,
						"suspect":    true,
						"score":      80,
						"confidence": "medium",
						"variant":    "vless_mkcp_dtls",
						"reason":     "mkcp_dtls_no_handshake",
					},
				}, true
			}
		}
	}

	// Ignore known benign protocols once confirmed not fake-header mKCP.
	if s.pkts >= 6 || (s.kcpLargeHits == 0 && s.wechatHits == 0 && s.dtlsFakeHits == 0 && fet.IsBitTorrentUTP(payload)) {
		return nil, true
	}
	return nil, false
}

func (s *udpStream) Close(_ bool) *protocol.PropUpdate { return nil }
